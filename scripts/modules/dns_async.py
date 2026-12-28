#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Criba DNS rápida: descarta por lotes los nombres que NO existen.

La segunda pasada del descubrimiento prueba decenas de miles de nombres y casi
todos dan NXDOMAIN. Resolverlos uno a uno con dnspython gasta la CPU en Python.
Aquí se manda la pregunta por UDP con asyncio y solo se miran la cabecera y el
código de respuesta.

Regla de oro: esta criba SOLO DESCARTA, nunca afirma. Un nombre se descarta si
un resolutor contesta de forma inequívoca que no existe. Todo lo demás (tiene
registros, respuesta truncada, SERVFAIL, sin respuesta, respuesta rara) se
devuelve para que lo confirme el resolutor de siempre, que además repite por TCP
si hace falta. Así no se pierde ningún nombre ni entra ningún falso positivo.

«Inequívoco» significa una de estas dos cosas:
  · NXDOMAIN, o «existe pero sin A ni AAAA», acompañado del SOA de la zona;
  · la misma negativa SIN SOA dada por dos resolutores distintos. Quad9 contesta
    justo así (NXDOMAIN sin sección de autoridad) a los dominios que BLOQUEA por
    maliciosos: fiarse de uno solo escondería un subdominio nuestro comprometido.
"""

import asyncio
import ipaddress
import random
import socket
import struct
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

_A, _AAAA = 1, 28
_NOERROR, _NXDOMAIN = 0, 3

# Sockets por resolutor. Cada uno sale por un puerto aleatorio que elige el
# sistema; con el ID aleatorio, dificulta que un tercero cuele una respuesta.
_SOCKETS_POR_SERVIDOR = 4
# Consultas seguidas sin respuesta para dejar de usar un resolutor.
_MAX_FALLOS_SEGUIDOS = 60


class CribaNoDisponible(RuntimeError):
    """El camino rápido no sirve aquí (UDP/53 cerrado, sin resolutores…)."""


@dataclass
class Criba:
    """Resultado: cada nombre pedido está en UNA de las tres listas."""
    inexistentes: Set[str] = field(default_factory=set)
    por_confirmar: List[str] = field(default_factory=list)
    sin_respuesta: List[str] = field(default_factory=list)
    consultas: int = 0
    segundos: float = 0.0
    por_servidor: Dict[str, Dict[str, int]] = field(default_factory=dict)


# ------------------------------------------------------------
# Mensajes DNS (lo justo: una pregunta y la cabecera de la respuesta)
# ------------------------------------------------------------
def nombre_valido(nombre: str) -> bool:
    """¿Se puede preguntar por este nombre? (etiquetas de 1 a 63 octetos, 253 en total)."""
    nombre = (nombre or "").rstrip(".")
    if not nombre or len(nombre) > 253 or not nombre.isascii():
        return False
    return all(0 < len(e) <= 63 for e in nombre.split("."))


def _pregunta(nombre: str, tipo: int) -> bytes:
    """Sección «question» de un mensaje DNS (clase IN)."""
    partes = nombre.rstrip(".").encode("ascii").split(b".")
    return b"".join(bytes((len(p),)) + p for p in partes) + b"\0" + struct.pack("!HH", tipo, 1)


def _respuesta_valida(datos: bytes, pregunta: bytes) -> bool:
    """¿Es una respuesta y contesta exactamente a lo que se preguntó?"""
    if len(datos) < 12 + len(pregunta):
        return False
    _, flags, qd = struct.unpack_from("!HHH", datos)
    if not flags & 0x8000 or qd != 1:
        return False
    # Las longitudes de etiqueta (<= 63) no se confunden con letras al pasar a minúsculas.
    return datos[12:12 + len(pregunta)].lower() == pregunta.lower()


def _clasificar(datos: bytes) -> str:
    """'nx' / 'nx_sin_soa' / 'vacia' / 'vacia_sin_soa' / 'confirmar' / 'fallo'."""
    _, flags, _, an, ns, _ = struct.unpack_from("!HHHHHH", datos)
    rcode = flags & 0x000F
    if rcode not in (_NOERROR, _NXDOMAIN):
        return "fallo"  # SERVFAIL, REFUSED…: que lo intente otro resolutor
    if flags & 0x0200 or an:
        # Truncada, con registros, o NXDOMAIN tras un CNAME (CNAME colgante).
        return "confirmar"
    base = "nx" if rcode == _NXDOMAIN else "vacia"
    return base if ns else base + "_sin_soa"


# ------------------------------------------------------------
# Transporte
# ------------------------------------------------------------
class _Canal(asyncio.DatagramProtocol):
    """Un socket UDP conectado a un resolutor (el sistema descarta otros orígenes)."""

    def __init__(self):
        self.transporte = None
        self.pendientes: Dict[int, Tuple[bytes, asyncio.Future]] = {}

    def connection_made(self, transport):
        self.transporte = transport

    def datagram_received(self, data, addr):
        if len(data) < 12:
            return
        espera = self.pendientes.get(struct.unpack_from("!H", data)[0])
        # Si no coincide con lo preguntado se ignora y se SIGUE esperando: puede
        # ser una respuesta tardía a otra consulta, o una falsificada.
        if espera and not espera[1].done() and _respuesta_valida(data, espera[0]):
            espera[1].set_result(data)

    def error_received(self, exc):
        # ICMP «puerto cerrado»: no tiene sentido agotar el tiempo de espera.
        for _, fut in self.pendientes.values():
            if not fut.done():
                fut.set_exception(OSError(str(exc)))

    def connection_lost(self, exc):
        self.error_received(exc or OSError("socket cerrado"))


class _Servidor:
    def __init__(self, ip: str, puerto: int, qps: float):
        self.ip, self.puerto = ip, puerto
        self.intervalo = 1.0 / qps
        self.siguiente = 0.0          # cuándo puede salir la próxima consulta
        self.canales: List[_Canal] = []
        self.enviadas = self.contestadas = self.fallos_seguidos = 0

    @property
    def vivo(self) -> bool:
        return self.fallos_seguidos < _MAX_FALLOS_SEGUIDOS

    async def abrir(self, loop) -> None:
        for _ in range(_SOCKETS_POR_SERVIDOR):
            _, canal = await loop.create_datagram_endpoint(
                _Canal, remote_addr=(self.ip, self.puerto))
            sock = canal.transporte.get_extra_info("socket")
            if sock is not None:
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
                except OSError:
                    pass
            self.canales.append(canal)

    def cerrar(self) -> None:
        for c in self.canales:
            if c.transporte is not None:
                c.transporte.close()

    async def preguntar(self, pregunta: bytes, timeout: float) -> Optional[bytes]:
        """Respuesta validada, o None si no llegó a tiempo. Respeta el ritmo máximo."""
        loop = asyncio.get_running_loop()
        ahora = loop.time()
        turno = max(ahora, self.siguiente)
        self.siguiente = turno + self.intervalo
        if turno > ahora:
            await asyncio.sleep(turno - ahora)
        canal = random.choice(self.canales)
        while True:
            ident = random.getrandbits(16)
            if ident not in canal.pendientes:
                break
        fut = loop.create_future()
        canal.pendientes[ident] = (pregunta, fut)
        self.enviadas += 1
        try:
            canal.transporte.sendto(struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + pregunta)
            datos = await asyncio.wait_for(fut, timeout)
        except (asyncio.TimeoutError, OSError):
            self.fallos_seguidos += 1
            return None
        finally:
            canal.pendientes.pop(ident, None)
        self.fallos_seguidos = 0
        self.contestadas += 1
        return datos


# ------------------------------------------------------------
# Criba
# ------------------------------------------------------------
async def _consultar(nombre: str, servidores: Sequence[_Servidor], timeout: float,
                     intentos: int, unico: bool) -> str:
    """'inexistente' | 'confirmar' | 'sin_respuesta' para un nombre."""
    orden = random.sample(list(servidores), len(servidores))
    for tipo in (_A, _AAAA):
        pregunta = _pregunta(nombre, tipo)
        negativas: Set[str] = set()   # resolutores que negaron sin aportar el SOA
        resultado = ""
        for i in range(max(intentos, 1)):
            vivos = [s for s in orden if s.vivo]
            if not vivos:
                return "sin_respuesta"
            # Se rota de resolutor en cada intento, y se evita repetir el que ya negó.
            otros = [s for s in vivos if s.ip not in negativas] or vivos
            srv = otros[i % len(otros)]
            datos = await srv.preguntar(pregunta, timeout)
            if datos is None:
                continue
            clase = _clasificar(datos)
            if clase == "confirmar":
                return "confirmar"
            if clase == "fallo":
                continue
            if clase.endswith("_sin_soa"):
                negativas.add(srv.ip)
                if len(negativas) < 2 and not unico:
                    continue
                clase = clase[: -len("_sin_soa")]
            resultado = clase
            break
        if resultado == "nx":
            return "inexistente"
        if resultado != "vacia":
            # Una sola negativa sin SOA y nadie que la corrobore: a confirmar.
            return "confirmar" if negativas else "sin_respuesta"
        # «Existe pero sin A»: puede tener solo AAAA, se pregunta también.
    return "inexistente"


async def _cribar(nombres: List[str], ips: Sequence[str], puerto: int, qps: float,
                  concurrencia: int, timeout: float, intentos: int,
                  limite_s: Optional[float]) -> Criba:
    loop = asyncio.get_running_loop()
    inicio = loop.time()
    servidores: List[_Servidor] = []
    out = Criba()
    try:
        for ip in ips:
            srv = _Servidor(ip, puerto, qps)
            servidores.append(srv)
            try:
                await srv.abrir(loop)
            except OSError:
                srv.cerrar()
                servidores.remove(srv)
        if not servidores:
            raise CribaNoDisponible("no se pudo abrir ningún socket UDP hacia los resolutores")
        unico = len(servidores) == 1
        cola = deque(nombres)

        async def obrero():
            while cola:
                nombre = cola.popleft()
                if ((limite_s is not None and loop.time() - inicio > limite_s)
                        or not any(s.vivo for s in servidores)):
                    out.sin_respuesta.append(nombre)
                    continue
                res = await _consultar(nombre, servidores, timeout, intentos, unico)
                if res == "inexistente":
                    out.inexistentes.add(nombre)
                elif res == "confirmar":
                    out.por_confirmar.append(nombre)
                else:
                    out.sin_respuesta.append(nombre)

        await asyncio.gather(*(obrero() for _ in range(min(concurrencia, len(nombres)))))
    finally:
        for srv in servidores:
            srv.cerrar()
    out.consultas = sum(s.enviadas for s in servidores)
    out.por_servidor = {s.ip: {"enviadas": s.enviadas, "contestadas": s.contestadas} for s in servidores}
    if not any(s.contestadas for s in servidores):
        raise CribaNoDisponible("ningún resolutor contestó por UDP")
    return out


def cribar(nombres: Iterable[str], servidores: Sequence[str], qps: float = 700,
           concurrencia: int = 300, timeout: float = 2.0, intentos: int = 3,
           puerto: int = 53, limite_s: Optional[float] = None) -> Criba:
    """Separa los nombres que seguro no existen de los que hay que confirmar.

    :param servidores: IPs de los resolutores (se reparten la carga).
    :param qps:        consultas por segundo COMO MÁXIMO a cada resolutor. Google
                       corta a partir de 1.500 por IP; se va a la mitad.
    :param limite_s:   tope de tiempo. Lo que no dé tiempo a mirar sale en
                       `sin_respuesta`, nunca como inexistente.
    :raises CribaNoDisponible: si nadie contesta; quien llama debe usar entonces
                       el resolutor de siempre para todos los nombres.
    """
    ips = []
    for s in servidores:
        try:
            ips.append(str(ipaddress.ip_address(str(s).strip())))
        except ValueError:
            continue  # DoH, nombre con puerto…: eso solo lo entiende dnspython
    ips = list(dict.fromkeys(ips))
    if not ips:
        raise CribaNoDisponible("no hay resolutores con IP a los que preguntar por UDP")
    validos, imposibles, con_tildes = [], [], []
    for n in dict.fromkeys(nombres):
        if not n.isascii():
            con_tildes.append(n)  # dominio internacionalizado: lo codifica dnspython
        else:
            (validos if nombre_valido(n) else imposibles).append(n)
    t0 = time.monotonic()
    out = (asyncio.run(_cribar(validos, ips, puerto, max(1.0, float(qps)), max(1, int(concurrencia)),
                               timeout, intentos, limite_s))
           if validos else Criba())
    # Un nombre que no cabe en un mensaje DNS no puede existir.
    out.inexistentes.update(imposibles)
    out.por_confirmar += con_tildes
    out.segundos = time.monotonic() - t0
    return out
