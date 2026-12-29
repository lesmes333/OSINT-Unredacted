#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
¿Puede alguien enviar correo haciéndose pasar por el dominio?

Lee los registros DNS con los que un dominio protege su correo y sus
certificados, y da un veredicto llano:

  SPF       qué servidores pueden enviar en su nombre (RFC 7208)
  DKIM      firma de los mensajes; SOLO se prueban selectores habituales, así
            que «no encontrado» nunca se presenta como «no hay DKIM»
  DMARC     qué debe hacer quien recibe un correo falso (RFC 9989)
  MTA-STS   obliga a cifrar el correo entrante (RFC 8461)
  TLS-RPT   informes de fallos de ese cifrado (RFC 8460)
  DNSSEC    firma de las respuestas DNS (DS en el padre + DNSKEY)
  CAA       qué autoridades pueden emitir certificados (RFC 8659)

Son consultas DNS sobre el propio dominio. La única petición web es la política
MTA-STS (https://mta-sts.<dominio>/.well-known/mta-sts.txt), que solo se lee si
el dominio la anuncia; se evita con CORREO_MTA_STS_HTTP=0.

Una consulta sin respuesta NO es un registro ausente: ese control queda «sin
comprobar» y no genera ningún aviso.
"""

import base64
import ipaddress
import os
import random
import re
import string
from typing import Callable, Dict, List, NamedTuple, Optional, Sequence, Tuple

import dns.flags
import dns.rdatatype
import dns.resolver

from . import estado
from .rdap import registrable
from .utils import get_logger, make_session, run_parallel

log = get_logger()

PRESENTE, AUSENTE, SIN_RESPUESTA = "presente", "ausente", "sin_respuesta"

# Selectores DKIM de los servicios de correo más usados. Se amplía con DKIM_SELECTORES.
SELECTORES_DKIM = (
    "selector1", "selector2",            # Microsoft 365
    "google",                            # Google Workspace
    "k1", "k2", "k3",                    # Mailchimp / Mandrill
    "mandrill", "s1", "s2",              # SendGrid y otros
    "brevo1", "brevo2", "mail",          # Brevo (antes Sendinblue)
    "mailjet", "mg", "smtp", "smtpapi", "pm", "zendesk1", "zendesk2",
    "hs1", "hs2", "sf1", "sf2", "zoho", "zmail", "protonmail", "protonmail2", "protonmail3",
    "fm1", "fm2", "fm3", "default", "dkim", "email", "key1", "sig1", "cm",
)

_POLITICAS = ("none", "quarantine", "reject")
# Peso de cada aviso para ordenar y para el nivel global.
_ORDEN = {"Crítica": 0, "Alta": 1, "Media": 2, "Baja": 3}


class Respuesta(NamedTuple):
    estado: str
    valores: Tuple[str, ...] = ()
    validada: bool = False   # el resolutor comprobó la firma DNSSEC (bit AD)
    inexistente: bool = False  # NXDOMAIN: no falta ese registro, falta el nombre entero


Consultor = Callable[[str, str], Respuesta]


def consultar_dns(nombre: str, tipo: str) -> Respuesta:
    """Consulta real. Separa «no existe» de «no contestó»."""
    servidores = [s.strip() for s in os.getenv("DNS_SERVERS", "1.1.1.1,8.8.8.8,9.9.9.9").split(",") if s.strip()]
    resolver = dns.resolver.Resolver(configure=not servidores)
    if servidores:
        random.shuffle(servidores)
        resolver.nameservers = servidores
    resolver.timeout, resolver.lifetime = 3.0, 8.0
    resolver.use_edns(0, dns.flags.DO, 1232)
    resolver.flags = dns.flags.RD | dns.flags.AD
    for _ in range(2):
        try:
            ans = resolver.resolve(nombre, tipo)
        except dns.resolver.NXDOMAIN:
            return Respuesta(AUSENTE, inexistente=True)
        except dns.resolver.NoAnswer:
            return Respuesta(AUSENTE)
        except Exception:  # noqa: BLE001
            continue
        if tipo in ("NS", "DS", "DNSKEY") and ans.canonical_name != ans.qname:
            return Respuesta(AUSENTE)     # es un alias: lo contestado es de la zona a la que apunta
        if ans.rdtype == dns.rdatatype.TXT:
            # Un TXT largo llega troceado: los trozos se unen SIN espacio.
            valores = tuple(b"".join(r.strings).decode("utf-8", "replace") for r in ans)
        else:
            valores = tuple(r.to_text() for r in ans)
        return Respuesta(PRESENTE, valores, bool(ans.response.flags & dns.flags.AD))
    return Respuesta(SIN_RESPUESTA)


def _etiquetas(texto: str) -> Dict[str, str]:
    """'v=DMARC1; p=none' → {'v': 'DMARC1', 'p': 'none'} (la primera aparición manda)."""
    out: Dict[str, str] = {}
    for trozo in texto.split(";"):
        clave, sep, valor = trozo.partition("=")
        if sep and clave.strip():
            out.setdefault(clave.strip().lower(), valor.strip())
    return out


def _sin_comprobar(motivo: str = "el DNS no contestó") -> Dict:
    return {"estado": "sin_comprobar", "detalle": motivo,
            "consulta": estado.consulta(estado.NO_COMPROBADO, motivo)}


# Lo que se dice cuando el DNS contesta que el propio dominio no existe.
NO_EXISTE = "el dominio no existe o el DNS de esta red está interceptado"


# ------------------------------------------------------------
# SPF
# ------------------------------------------------------------
_ES_SPF = re.compile(r"^v=spf1(?: |$)", re.I)


_MODIFICADOR_SPF = re.compile(r"^[a-z][a-z0-9_.-]*=", re.I)
_IPV6_GLOBAL = ipaddress.ip_network("2000::/3")


def _red_spf(mecanismo: str, valor: str):
    """Red de un «ip4:» o «ip6:», o None si no es válida."""
    try:
        red = ipaddress.ip_network(valor, strict=False)
    except ValueError:
        return None
    return red if red.version == int(mecanismo[-1]) else None


def _cubre_internet(redes: List) -> bool:
    """¿Las redes autorizadas suman media Internet o más? («0.0.0.0/0», dos «/1»…)"""
    v4 = ipaddress.collapse_addresses(r for r in redes if r.version == 4)
    v6 = ipaddress.collapse_addresses(r for r in redes if r.version == 6 and r.overlaps(_IPV6_GLOBAL))
    return (sum(r.num_addresses for r in v4) >= 2 ** 31
            or sum(min(r.num_addresses, _IPV6_GLOBAL.num_addresses) for r in v6) >= _IPV6_GLOBAL.num_addresses // 2)


class _ContadorSPF:
    """Recorre un SPF como lo haría un receptor y cuenta sus consultas DNS (máximo 10)."""

    def __init__(self, consultar: Consultor):
        self.consultar = consultar
        self.consultas = 0
        self.incompleto: List[str] = []   # includes que no se pudieron leer
        self.rotos: List[str] = []        # includes sin SPF: error permanente
        self.abiertos: List[str] = []     # includes que aceptan a cualquiera
        self.bucles: List[str] = []
        self.por_rangos: set = set()      # dominios cuyos ip4/ip6 suman casi todo Internet
        self.invalidos: List[str] = []    # términos que no existen: error permanente
        self.nombres: List[Tuple[str, str]] = []  # (a | mx, nombre) escritos en el SPF del propio dominio

    def recorrer(self, registro: str, dominio: str, camino: Tuple[str, ...] = ()) -> str:
        """Suma las consultas del registro y devuelve el calificador de su `all` ('' si no tiene)."""
        camino = camino + (dominio,)
        final, redirige = "", ""
        redes = []
        for termino in registro.split()[1:]:
            t = termino.lower()
            m = re.match(r"^([+\-~?]?)(all|include|a|mx|ptr|exists|ip4|ip6)(?=$|[:/])(?::([^/]*))?", t)
            red = _red_spf(m.group(2), t.partition(":")[2]) if m and m.group(2) in ("ip4", "ip6") else None
            if (not m and not _MODIFICADOR_SPF.match(t)) or (m and m.group(2) in ("ip4", "ip6") and red is None):
                self.invalidos.append(termino)   # vale en cualquier sitio, también detrás de «all»
                continue
            if final:
                continue  # lo que va detrás de «all» no se evalúa nunca
            if not m:
                if t.startswith("redirect="):
                    redirige = t[len("redirect="):]
                continue
            calificador, mecanismo, destino = m.group(1) or "+", m.group(2), (m.group(3) or "").rstrip(".")
            if mecanismo == "all":
                final = calificador
                continue
            if red is not None and calificador == "+":
                redes.append(red)
            if mecanismo in ("a", "mx", "ptr", "exists", "include"):
                self.consultas += 1
            if mecanismo in ("a", "mx") and destino and "%" not in destino and len(camino) == 1:
                self.nombres.append((mecanismo, destino))
            if mecanismo == "include":
                abre = self._incluido(destino, camino) == "+" or destino in self.por_rangos
                if abre and calificador == "+":
                    self.abiertos.append(destino)
        if _cubre_internet(redes):
            self.por_rangos.add(dominio)
        if not final and redirige:
            self.consultas += 1
            redirige = redirige.rstrip(".")
            final = self._incluido(redirige, camino)
            if redirige in self.por_rangos:
                self.por_rangos.add(dominio)
        return final

    def _incluido(self, destino: str, camino: Tuple[str, ...]) -> str:
        if not destino or "%" in destino:
            self.incompleto.append(destino or "(vacío)")  # depende del mensaje: no se puede evaluar aquí
            return ""
        if destino in camino:
            self.bucles.append(destino)
            return ""
        if self.consultas > 40:   # muy por encima del límite: no hace falta seguir
            return ""
        r = self.consultar(destino, "TXT")
        if r.estado == SIN_RESPUESTA:
            self.incompleto.append(destino)
            return ""
        registros = [v for v in r.valores if _ES_SPF.match(v)]
        if len(registros) != 1:
            self.rotos.append(destino)
            return ""
        return self.recorrer(registros[0], destino, camino)


def _no_existe(mecanismo: str, nombre: str, consultar: Consultor) -> bool:
    """¿El DNS dice que el «a:» o «mx:» de un SPF no lleva a nada? Con solo IPv6 o sin respuesta, no."""
    return all(consultar(nombre, t).estado == AUSENTE for t in (("MX",) if mecanismo == "mx" else ("A", "AAAA")))


def _spf(dominio: str, consultar: Consultor) -> Dict:
    r = consultar(dominio, "TXT")
    if r.estado == SIN_RESPUESTA:
        return _sin_comprobar()
    registros = [v.strip() for v in r.valores if _ES_SPF.match(v.strip())]
    base = {"consulta": estado.consulta(estado.OK), "registro": registros[0] if registros else ""}
    if not registros:
        return {**base, "estado": "falta", "detalle": "no hay registro SPF"}
    if len(registros) > 1:
        return {**base, "estado": "error", "registros": registros,
                "detalle": f"hay {len(registros)} registros SPF: con más de uno, los receptores los ignoran todos"}
    c = _ContadorSPF(consultar)
    final = c.recorrer(registros[0], dominio)
    out = {**base, "estado": "ok", "final": final + "all" if final else "", "consultas_dns": c.consultas,
           "limite_superado": c.consultas > 10, "includes_rotos": sorted(set(c.rotos)),
           "includes_sin_evaluar": sorted(set(c.incompleto)), "includes_abiertos": sorted(set(c.abiertos))}
    if c.incompleto:
        out["consulta"] = estado.consulta(
            estado.PARCIAL, "sin evaluar: " + ", ".join(sorted(set(c.incompleto))))
    al_menos = "al menos " if c.incompleto else ""
    if final == "+" or c.abiertos or dominio in c.por_rangos:
        out.update(estado="abierto", detalle="autoriza a CUALQUIER servidor a enviar en nombre del dominio")
    elif c.invalidos:
        out.update(estado="error", detalle="tiene términos que no existen o están mal escritos ("
                                           + ", ".join(sorted(set(c.invalidos))) + "): los receptores lo dan por erróneo")
    elif c.consultas > 10:
        out.update(estado="error", detalle=f"necesita {al_menos}{c.consultas} consultas DNS y el máximo son 10: "
                                           "los receptores lo dan por erróneo")
    elif c.rotos or c.bucles:
        out.update(estado="error", detalle="incluye dominios sin SPF válido: "
                                           + ", ".join(sorted(set(c.rotos + c.bucles))))
    elif final in ("-", "~"):
        out["detalle"] = (("rechaza" if final == "-" else "marca como sospechoso")
                          + f" lo no autorizado ({al_menos}{c.consultas} de 10 consultas DNS)")
    elif c.incompleto:
        out.update(estado="sin_comprobar", detalle="no se pudo leer entero")
    else:
        out.update(estado="debil", detalle="no dice qué hacer con los servidores no autorizados (falta -all o ~all)")
    sobran = out["nombres_inexistentes"] = sorted({n for m, n in c.nombres if _no_existe(m, n, consultar)})
    if sobran and out["estado"] == "ok":
        out["detalle"] += "; incluye nombres que no llevan a ningún servidor: " + ", ".join(sobran)
    return out


# ------------------------------------------------------------
# DMARC
# ------------------------------------------------------------
def _bajar(politica: str) -> str:
    """Con t=y (o el antiguo pct=0) se aplica un nivel menos (RFC 9989, 4.7)."""
    return {"reject": "quarantine"}.get(politica, "none")


def _dmarc(dominio: str, consultar: Consultor) -> Dict:
    # Si el nombre no tiene política propia se sube por el árbol del DNS.
    partes = dominio.split(".")
    encontrado, origen = [], ""
    for i in range(0, max(1, len(partes) - 1)):
        candidato = ".".join(partes[i:])
        r = consultar(f"_dmarc.{candidato}", "TXT")
        if r.estado == SIN_RESPUESTA:
            return _sin_comprobar()
        encontrado = [v.strip() for v in r.valores if re.match(r"^v\s*=\s*DMARC1\s*(;|$)", v.strip())]
        if encontrado:
            origen = candidato
            break
    base = {"consulta": estado.consulta(estado.OK), "registro": encontrado[0] if encontrado else "",
            "politica": "", "politica_efectiva": ""}
    if not encontrado:
        return {**base, "estado": "falta", "detalle": "no hay registro DMARC"}
    if len(encontrado) > 1:
        return {**base, "estado": "error", "registros": encontrado,
                "detalle": f"hay {len(encontrado)} registros DMARC: con más de uno no se aplica ninguno"}
    e = _etiquetas(encontrado[0])
    heredado = origen != dominio
    p = e.get("p", "").lower()
    sp = e.get("sp", "").lower()
    p = p if p in _POLITICAS else "none"       # ausente o ilegible equivale a «none»
    sp = sp if sp in _POLITICAS else p
    np = e.get("np", "").lower()
    np = np if np in _POLITICAS else sp
    aplicable = sp if heredado else p
    pct = e.get("pct", "")
    pct_n = int(pct) if pct.isdigit() else 100
    pruebas = " y ".join((["t=y"] if e.get("t", "").lower() == "y" else []) + (["pct=0"] if pct_n == 0 else []))
    efectiva = _bajar(aplicable) if pruebas else aplicable
    destinos = [u.strip()[len("mailto:"):].split("!")[0].lower() for u in e.get("rua", "").split(",")
                if u.strip().lower().startswith("mailto:")]
    out = {**base, "estado": {"none": "solo_vigila", "quarantine": "ok", "reject": "ok"}[efectiva],
           "politica": aplicable, "politica_efectiva": efectiva, "subdominios": sp,
           "inexistentes": np, "heredado_de": origen if heredado else "", "pct": pct_n,
           "en_pruebas": bool(pruebas), "pruebas_por": pruebas, "informes": len(destinos), "informes_sin_permiso": []}
    # Un buzón de informes en otro dominio tiene que aceptarlos expresamente.
    for dom in sorted({d.rsplit("@", 1)[-1] for d in destinos if "@" in d}):
        if registrable(dom) == registrable(origen):
            continue
        r = consultar(f"{origen}._report._dmarc.{dom}", "TXT")
        if r.estado != SIN_RESPUESTA and not any(v.strip().startswith("v=DMARC1") for v in r.valores):
            out["informes_sin_permiso"].append(dom)
    textos = {"none": "solo vigila: los correos falsos se entregan igual",
              "quarantine": "manda a correo no deseado los mensajes falsos",
              "reject": "rechaza los mensajes falsos"}
    out["detalle"] = textos[efectiva] + (" (en modo pruebas)" if pruebas else "")
    return out


# ------------------------------------------------------------
# DKIM
# ------------------------------------------------------------
def _bits_rsa(der: bytes) -> Optional[int]:
    """Tamaño de una clave pública RSA en DER (None si no se entiende)."""
    def leer(b: bytes, i: int) -> Tuple[int, int, int]:
        tag, largo, i = b[i], b[i + 1], i + 2
        if largo & 0x80:
            n = largo & 0x7F
            largo, i = int.from_bytes(b[i:i + n], "big"), i + n
        return tag, i, largo

    try:
        tag, i, _ = leer(der, 0)                 # SEQUENCE
        if tag != 0x30:
            return None
        tag, j, largo = leer(der, i)
        if tag == 0x30:                          # AlgorithmIdentifier → BIT STRING → SEQUENCE
            tag, j, _ = leer(der, j + largo)
            if tag != 0x03:
                return None
            tag, j, _ = leer(der, j + 1)
            tag, j, largo = leer(der, j)
        if tag != 0x02:                          # INTEGER = módulo
            return None
        modulo = der[j:j + largo]
        return int.from_bytes(modulo, "big").bit_length() if len(modulo) == largo else None
    except IndexError:
        return None


def _es_dkim(valor: str) -> Optional[Dict]:
    e = _etiquetas(valor)
    if "p" not in e or e.get("v", "DKIM1").upper() != "DKIM1":
        return None
    clave = re.sub(r"\s+", "", e["p"])
    if "v" not in e and not re.fullmatch(r"[A-Za-z0-9+/]{40,}=*", clave):
        return None  # la versión es opcional, pero entonces tiene que parecer una clave
    tipo = (e.get("k") or "rsa").lower()
    out = {"tipo": tipo, "revocada": not clave, "bits": None, "en_pruebas": "y" in e.get("t", "").lower().split(":")}
    if clave and tipo == "rsa":
        try:
            out["bits"] = _bits_rsa(base64.b64decode(clave + "=" * (-len(clave) % 4)))
        except ValueError:
            pass
    return out


def _dkim(dominio: str, consultar: Consultor, selectores: Sequence[str]) -> Dict:
    selectores = list(dict.fromkeys(s.strip().lower() for s in selectores if s.strip()))
    inventado = "".join(random.choices(string.ascii_lowercase, k=14))
    respuestas = dict(run_parallel(lambda s: consultar(f"{s}._domainkey.{dominio}", "TXT"),
                                   [inventado] + selectores, max_workers=8, label="dkim"))
    # Un comodín TXT contesta a cualquier selector: lo que diga él no cuenta.
    comodin = respuestas.pop(inventado)
    de_comodin = set(comodin.valores) if isinstance(comodin, Respuesta) else set()
    hallados, perdidos = [], 0
    for sel in selectores:
        r = respuestas.get(sel)
        if not isinstance(r, Respuesta) or r.estado == SIN_RESPUESTA:
            perdidos += 1
            continue
        for v in r.valores:
            ficha = _es_dkim(v) if v not in de_comodin else None
            if ficha:
                hallados.append({"selector": sel, **ficha})
                break
    out = {"selectores": hallados, "probados": len(selectores),
           "consulta": estado.por_cobertura(len(selectores) - perdidos, len(selectores),
                                            f"{perdidos} selectores sin respuesta" if perdidos else "")}
    activos = [h for h in hallados if not h["revocada"]]
    if activos:
        cortas = [h["selector"] for h in activos if h["tipo"] == "rsa" and h["bits"] and h["bits"] < 1024]
        out.update(estado="debil" if cortas else "ok",
                   detalle=f"{len(activos)} clave(s) activas: " + ", ".join(
                       h["selector"] + (f" (RSA {h['bits']})" if h["bits"] else "") for h in activos))
    elif perdidos == len(selectores):
        out.update(estado="sin_comprobar", detalle="el DNS no contestó")
    else:
        out.update(estado="no_encontrado",
                   detalle=f"ninguno de los {len(selectores)} selectores habituales; puede usar otro nombre, "
                           "así que esto no demuestra que falte DKIM")
    return out


# ------------------------------------------------------------
# MTA-STS, TLS-RPT, DNSSEC y CAA
# ------------------------------------------------------------
def leer_politica_mta_sts(dominio: str) -> Tuple[Optional[str], str]:
    """(texto de la política, motivo si no se pudo leer). Sin seguir redirecciones (RFC 8461)."""
    sesion = make_session(retries=0)
    try:
        with sesion.get(f"https://mta-sts.{dominio}/.well-known/mta-sts.txt", timeout=10,
                        allow_redirects=False, stream=True) as r:
            if r.status_code != 200:
                return None, f"HTTP {r.status_code}"
            return r.raw.read(65536, decode_content=True).decode("utf-8", "replace"), ""
    except Exception as e:  # noqa: BLE001
        return None, type(e).__name__


def _mx_fuera(mx: Respuesta, patrones: List[str]) -> List[str]:
    """Servidores de correo que la política no nombra. «*.» cubre exactamente un nivel."""
    servidores = {v.split()[-1].rstrip(".").lower() for v in mx.valores if v.strip()} - {""}
    return sorted(s for s in servidores if s not in patrones and "*." + s.partition(".")[2] not in patrones)


def _mta_sts(dominio: str, consultar: Consultor, leer_politica, mx: Respuesta) -> Dict:
    r = consultar(f"_mta-sts.{dominio}", "TXT")
    if r.estado == SIN_RESPUESTA:
        return _sin_comprobar()
    ok = estado.consulta(estado.OK)
    registros = [v for v in r.valores if re.match(r"^v=STSv1\s*;", v.strip())]
    if len(registros) != 1:
        return {"estado": "falta", "modo": "", "detalle": "no está configurado", "consulta": ok}
    if leer_politica is None:
        return {"estado": "anunciado", "modo": "", "detalle": "anunciado en DNS; política sin leer",
                "consulta": estado.consulta(estado.PARCIAL, "no se leyó la política web")}
    texto, motivo = leer_politica(dominio)
    if texto is None:
        return {"estado": "error", "modo": "", "consulta": estado.consulta(estado.PARCIAL, f"política: {motivo}"),
                "detalle": f"anunciado en DNS, pero no se pudo leer la política ({motivo})"}
    campos: Dict[str, List[str]] = {}
    for linea in texto.splitlines():
        clave, _, valor = linea.partition(":")
        campos.setdefault(clave.strip().lower(), []).append(valor.strip().lower())
    modo = campos.get("mode", [""])[0]
    if modo not in ("enforce", "testing", "none"):
        return {"estado": "error", "modo": "", "detalle": "la política no es válida", "consulta": ok}
    if modo == "none":
        return {"estado": "falta", "modo": modo, "detalle": "desactivado", "consulta": ok}
    patrones = [p.rstrip(".") for p in campos.get("mx", []) if p]
    faltan = [n for n, bien in (("version: STSv1", campos.get("version", [""])[0] == "stsv1"), ("mx", patrones),
                                ("max_age", re.fullmatch(r"\d{1,10}", campos.get("max_age", [""])[0]))) if not bien]
    if faltan:
        return {"estado": "error", "modo": modo, "consulta": ok,
                "detalle": f"a la política le falta {' y '.join(faltan)}, que es obligatorio: quien envía no la tiene en cuenta"}
    out = {"estado": "ok", "modo": modo, "detalle": "obliga a cifrar el correo entrante", "consulta": ok} if modo == "enforce" \
        else {"estado": "debil", "modo": modo, "detalle": "en pruebas: avisa pero no obliga", "consulta": ok}
    if mx.estado == SIN_RESPUESTA:
        out["consulta"] = estado.consulta(estado.PARCIAL, "no se pudo contrastar la política con los servidores de correo")
        return out
    fuera = _mx_fuera(mx, patrones)
    if fuera:
        out.update(mx_fuera=fuera, detalle=f"faltan en la política servidores que reciben el correo ({', '.join(fuera)}): " + (
            "quien aplica MTA-STS no les entrega los mensajes" if modo == "enforce" else
            "está en pruebas, pero al pasarla a enforce se perdería correo"))
        if modo == "enforce":
            out["estado"] = "error"
    return out


def _tls_rpt(dominio: str, consultar: Consultor) -> Dict:
    r = consultar(f"_smtp._tls.{dominio}", "TXT")
    if r.estado == SIN_RESPUESTA:
        return _sin_comprobar()
    hay = any(re.match(r"^v=TLSRPTv1\s*;", v.strip()) for v in r.valores)
    return {"estado": "ok" if hay else "falta", "detalle": "recibe informes" if hay else "no está configurado",
            "consulta": estado.consulta(estado.OK)}


def _dnssec(dominio: str, consultar: Consultor) -> Dict:
    # Un subdominio sin zona propia va firmado con la del dominio del que cuelga.
    tope = registrable(dominio)
    partes = dominio.split(".")
    ds = clave = None
    for i in range(len(partes) - 1):
        zona = ".".join(partes[i:])
        ds, clave = consultar(zona, "DS"), consultar(zona, "DNSKEY")
        if zona == tope or not (ds.estado == clave.estado == AUSENTE):
            break
        propia = consultar(zona, "NS").estado
        if propia == SIN_RESPUESTA:
            return _sin_comprobar()
        if propia == PRESENTE:
            break     # tiene zona propia y no está firmada: la firma de más arriba no la cubre
    if ds is None:
        return _sin_comprobar()
    ok = estado.consulta(estado.OK)
    if ds.estado == SIN_RESPUESTA or (clave.estado == SIN_RESPUESTA and ds.estado != PRESENTE):
        return _sin_comprobar()
    if ds.estado == PRESENTE and clave.estado == PRESENTE:
        return {"estado": "ok", "detalle": "firmado" + (" y validado" if clave.validada else ""), "consulta": ok}
    if ds.estado == PRESENTE and clave.estado == AUSENTE:
        return {"estado": "error", "consulta": ok,
                "detalle": "el registro del dominio anuncia una firma que la zona no tiene: "
                           "quien valida DNSSEC no puede resolver el dominio"}
    if ds.estado == PRESENTE:
        return _sin_comprobar("hay firma anunciada, pero la clave no se pudo leer")
    if clave.estado == PRESENTE:
        return {"estado": "debil", "consulta": ok,
                "detalle": "la zona está firmada, pero falta el registro DS en el registrador: no protege"}
    return {"estado": "falta", "detalle": "sin firmar", "consulta": ok}


def _caa(dominio: str, consultar: Consultor) -> Dict:
    partes = dominio.split(".")
    for i in range(0, max(1, len(partes) - 1)):
        candidato = ".".join(partes[i:])
        r = consultar(candidato, "CAA")
        if r.estado == SIN_RESPUESTA:
            return _sin_comprobar()
        if r.valores:
            # {etiqueta: autoridades}. Un valor vacío («;») prohíbe emitir a todas.
            reglas: Dict[str, set] = {}
            for m in (re.match(r'^\d+\s+(issue|issuewild)\s+"([^"]*)"', v, re.I) for v in r.valores):
                if m:
                    reglas.setdefault(m.group(1).lower(), set()).add(m.group(2).split(";")[0].strip())
            quien = {k: ", ".join(sorted(v - {""})) or "ninguna" for k, v in reglas.items()}
            if "issue" not in reglas:
                return {"estado": "debil", "emisores": [], "consulta": estado.consulta(estado.OK),
                        "detalle": "solo limita los certificados comodín; los normales los puede emitir cualquier autoridad"
                        if reglas else "hay CAA, pero no limita qué autoridad puede emitir"}
            return {"estado": "ok", "emisores": sorted(reglas["issue"] - {""}), "consulta": estado.consulta(estado.OK),
                    "detalle": "solo pueden emitir: " + quien["issue"]
                    + (f"; certificados comodín: {quien['issuewild']}" if "issuewild" in quien else "")}
    return {"estado": "falta", "emisores": [], "consulta": estado.consulta(estado.OK),
            "detalle": "cualquier autoridad puede emitir certificados del dominio"}


# ------------------------------------------------------------
# Veredicto
# ------------------------------------------------------------
def _problemas(dominio: str, c: Dict[str, Dict], recibe: Optional[bool]) -> List[Dict]:
    out: List[Dict] = []

    def aviso(control: str, prioridad: str, texto: str, accion: str) -> None:
        out.append({"control": control, "prioridad": prioridad, "texto": texto, "accion": accion})

    spf, dmarc, dkim = c["spf"], c["dmarc"], c["dkim"]
    ya_publicada = f"la política {dmarc.get('politica')} ya está publicada, pero en modo pruebas se aplica un nivel menos."
    if dmarc["estado"] == "falta" and recibe is False and spf.get("final") == "-all" and spf["estado"] == "ok":
        # No envía ni recibe: no hay correo legítimo que vigilar antes de rechazarlo todo.
        aviso("DMARC", "Media", "Falta DMARC: el dominio no usa correo, pero nada pide a los receptores que rechacen el que lo suplante.",
              f'Publicar en _dmarc.{dominio} un TXT "v=DMARC1; p=reject;". No hace falta pasar antes por p=none, porque no hay correo propio que cortar.')
    elif dmarc["estado"] == "falta":
        aviso("DMARC", "Alta", "Falta DMARC: nada pide a los receptores que paren los correos que suplantan al dominio.",
              f'Publicar en _dmarc.{dominio} un TXT "v=DMARC1; p=none; rua=mailto:…", revisar los informes unas '
              "semanas y subir a quarantine y después a reject.")
    elif dmarc["estado"] == "error":
        aviso("DMARC", "Alta", f"DMARC no se aplica: {dmarc['detalle']}.", "Dejar un único registro DMARC.")
    elif dmarc["estado"] == "solo_vigila":
        por = dmarc["pruebas_por"]
        if por and dmarc["politica"] != "none":
            accion = f"Revisar en los informes que el correo legítimo pasa y quitar {por}: {ya_publicada} Después se puede subir a reject."
        else:
            accion = "Revisar en los informes que el correo legítimo pasa y subir la política a quarantine y después a reject." \
                     + (f" Quitar también {por}: mientras siga, se aplica un nivel menos del que se pida." if por else "")
        aviso("DMARC", "Alta", "DMARC solo vigila: un correo que suplante al dominio se entrega igual."
              + (" Está en modo pruebas." if por else ""), accion)
    elif dmarc["estado"] == "ok":
        if not dmarc["heredado_de"] and "none" in (dmarc["subdominios"], dmarc["inexistentes"]):
            np_puesto = _etiquetas(dmarc["registro"]).get("np", "").lower() == "none"
            if dmarc["subdominios"] != "none":
                aviso("DMARC", "Media", "La política no cubre los subdominios que no existen (np=none): se puede suplantar "
                      f"un nombre inventado de tipo algo.{dominio}.", "Quitar np=none o subirlo a reject.")
            elif dmarc["inexistentes"] != "none":
                aviso("DMARC", "Media", "La política no cubre los subdominios que existen (sp=none): se pueden suplantar, "
                      "aunque no los inventados.", "Quitar sp=none o subirlo a quarantine o reject.")
            else:
                aviso("DMARC", "Media", "La política no cubre los subdominios (sp=none): se puede suplantar "
                      f"cualquier nombre de tipo algo.{dominio}.",
                      f"Quitar sp=none{' y np=none' if np_puesto else ''} o subirlo a quarantine o reject.")
        elif dmarc["pruebas_por"] and not dmarc["heredado_de"] and "quarantine" in (dmarc["subdominios"], dmarc["inexistentes"]):
            cuales = "" if dmarc["subdominios"] == "quarantine" else " que no existen"
            aviso("DMARC", "Media", f"La política de los subdominios{cuales} es quarantine y, con {dmarc['pruebas_por']}, no se aplica: "
                  f"se puede suplantar un nombre de tipo algo.{dominio}.", f"Cuando los informes estén limpios, quitar {dmarc['pruebas_por']}.")
        if 0 < dmarc["pct"] < 100:
            aviso("DMARC", "Media", f"La política solo se pide para el {dmarc['pct']} % de los mensajes (pct).",
                  "Quitar la etiqueta pct; el estándar actual ya no la contempla.")
        if dmarc["politica_efectiva"] == "quarantine":
            por = dmarc["pruebas_por"]
            aviso("DMARC", "Baja", "Los correos falsos van a la carpeta de no deseados en vez de rechazarse.",
                  "Cuando los informes estén limpios, " + (f"quitar {por}: {ya_publicada}" if por else "subir a p=reject."))
    if dmarc["estado"] in ("ok", "solo_vigila"):
        if not dmarc["informes"]:
            # Un dominio que no usa correo y ya lo rechaza todo apenas los necesita.
            cerrado = recibe is False and dmarc["politica_efectiva"] == "reject"
            aviso("DMARC", "Baja" if cerrado else "Media", "No se piden informes (rua): no hay forma de ver quién envía en nombre del dominio.",
                  "Añadir rua=mailto: con un buzón que alguien revise.")
        for dom in dmarc["informes_sin_permiso"]:
            aviso("DMARC", "Media", f"Los informes van a {dom}, que no ha publicado su permiso para recibirlos: "
                  "muchos receptores no los enviarán.", f"Pedir a {dom} que publique {dominio}._report._dmarc.{dom}.")
    if spf["estado"] == "falta":
        aviso("SPF", "Media", "Falta SPF: no se dice qué servidores pueden enviar en nombre del dominio.",
              "Publicar un SPF con los servicios que envían correo, terminado en -all"
              + (' ("v=spf1 -all" si no se envía ninguno).' if recibe is False else "."))
    elif spf["estado"] == "abierto":
        aviso("SPF", "Crítica", "El SPF autoriza a cualquier servidor del mundo a enviar en nombre del dominio"
              + (f" (por incluir {', '.join(spf['includes_abiertos'])})." if spf.get("includes_abiertos")
                 else " (+all)." if spf.get("final") == "+all" else " (los rangos de IP que autoriza suman casi todo Internet)."),
              "Terminar el SPF en -all y quitar lo que lo abre.")
    elif spf["estado"] == "error":
        aviso("SPF", "Alta", f"El SPF no es válido: {spf['detalle']}.",
              "Corregirlo: un solo registro, bien escrito, 10 consultas DNS como mucho y sin dominios que ya no existan.")
    elif spf["estado"] == "debil":
        aviso("SPF", "Media", f"El SPF {spf['detalle']}.", "Terminarlo en -all.")
    sobran = spf.get("nombres_inexistentes") or []
    if len(sobran) > 2:     # la norma recomienda admitir dos consultas vacías (RFC 7208, 4.6.4)
        aviso("SPF", "Baja", f"El SPF incluye {len(sobran)} nombres que no llevan a ningún servidor ({', '.join(sobran)}): "
              "algunos receptores lo dan por erróneo.", "Quitarlos del SPF"
              + (" o corregirlos: «mx:» solo vale para un nombre con registro MX; para un servidor suelto es «a:»."
                 if any(f"mx:{n}" in spf["registro"].lower() for n in sobran) else "."))
    if dkim["estado"] == "debil":
        aviso("DKIM", "Alta", "Hay claves DKIM de menos de 1024 bits, que se pueden romper.",
              "Generar claves de 2048 bits.")
    elif any(h["bits"] == 1024 and not h["revocada"] for h in dkim["selectores"]):
        aviso("DKIM", "Baja", "Hay claves DKIM de 1024 bits; lo recomendado son 2048.",
              "Renovarlas a 2048 bits en la próxima rotación.")
    if c["dnssec"]["estado"] in ("error", "debil"):
        aviso("DNSSEC", "Alta" if c["dnssec"]["estado"] == "error" else "Media",
              f"DNSSEC a medias: {c['dnssec']['detalle']}.", "Revisar el registro DS en el registrador.")
    elif c["dnssec"]["estado"] == "falta":
        aviso("DNSSEC", "Baja", "El DNS del dominio no está firmado (DNSSEC).", "Valorar activarlo en el proveedor de DNS.")
    if c["caa"]["estado"] in ("falta", "debil"):
        aviso("CAA", "Baja", f"CAA: {c['caa']['detalle']}.",
              "Publicar un CAA con las autoridades que se usan de verdad." if c["caa"]["estado"] == "falta" else
              "Añadir al CAA un registro issue por cada autoridad que se usa de verdad.")
    if recibe is not False:
        if c["mta_sts"]["estado"] == "error":
            aviso("MTA-STS", "Media", f"MTA-STS mal configurado: {c['mta_sts']['detalle']}.",
                  f"Hacer que https://mta-sts.{dominio}/.well-known/mta-sts.txt entregue la política." if not estado.comprobado(c["mta_sts"]) else
                  ("Añadir esos servidores a la política (una línea mx: por cada uno)" if c["mta_sts"].get("mx_fuera")
                   else "Corregir la política publicada") + f" y cambiar el id del registro _mta-sts.{dominio}, para que se vuelva a leer.")
        elif c["mta_sts"]["estado"] == "debil":
            aviso("MTA-STS", "Baja", f"MTA-STS: {c['mta_sts']['detalle']}; el cifrado del correo entrante se puede degradar.",
                  ("Añadir esos servidores a la política (una línea mx: por cada uno) y después" if c["mta_sts"].get("mx_fuera")
                   else "Cuando los informes TLS-RPT no den fallos,") + " pasarla de testing a enforce y cambiar el id del registro.")
        elif c["mta_sts"]["estado"] == "falta":
            aviso("MTA-STS", "Baja", f"MTA-STS: {c['mta_sts']['detalle']}; el cifrado del correo entrante "
                  "se puede degradar.", "Publicar la política en modo testing y pasarla a enforce.")
        if c["tls_rpt"]["estado"] == "falta":
            aviso("TLS-RPT", "Baja", "TLS-RPT no está configurado: no se reciben avisos si falla el cifrado del correo.",
                  "Publicar _smtp._tls con un buzón que alguien revise.")
    return sorted(out, key=lambda a: _ORDEN[a["prioridad"]])


def _veredicto(c: Dict[str, Dict]) -> Tuple[str, str]:
    """(suplantable, frase). Decide DMARC, que es lo que miran los receptores."""
    d, s = c["dmarc"]["estado"], c["spf"]["estado"]
    if d == "sin_comprobar":
        return "sin_comprobar", "No se pudo comprobar DMARC: no se sabe si el dominio está protegido contra suplantación."
    if s == "abierto":
        return "si", "Se puede suplantar: el SPF da por bueno cualquier servidor, y con eso también se supera DMARC."
    if d == "ok" and c["dmarc"]["politica_efectiva"] == "reject":
        return "no", "Protegido: se pide a los receptores que rechacen los correos que suplanten al dominio."
    if d == "ok":
        return "en_parte", "Protegido en parte: los correos que suplanten al dominio deben ir a no deseados."
    motivo = {"falta": "no tiene DMARC", "error": "su DMARC no es válido", "solo_vigila": "su DMARC solo vigila"}[d]
    return "si", f"Se puede suplantar: {motivo}, así que un correo falso no se bloquea por esa vía."


def analizar_correo_dns(domain: str, consultar: Optional[Consultor] = None,
                        selectores: Optional[Sequence[str]] = None, leer_politica=None) -> Dict:
    """Protección del correo de un dominio. Ver la descripción del módulo.

    :param consultar:     función (nombre, tipo) → Respuesta; por defecto, DNS real.
    :param selectores:    selectores DKIM a probar; por defecto los habituales
                          más los de DKIM_SELECTORES (separados por comas).
    :param leer_politica: función dominio → (texto, motivo) para la política MTA-STS.
    :return: dict con «veredicto», «suplantable» (si / en_parte / no /
             sin_comprobar), «problemas» ordenados por prioridad, el detalle de
             cada control en «controles» y el bloque «consulta».
    """
    domain = (domain or "").strip().lower().rstrip(".")
    if leer_politica is None and os.getenv("CORREO_MTA_STS_HTTP", "1").strip().lower() not in ("0", "false", "no"):
        leer_politica = leer_politica_mta_sts
    consultar = consultar or consultar_dns
    if selectores is None:
        selectores = list(SELECTORES_DKIM) + os.getenv("DKIM_SELECTORES", "").replace(";", ",").split(",")
    log.info(f"[*] Protección del correo de {domain} (SPF, DKIM, DMARC, MTA-STS, TLS-RPT, DNSSEC, CAA)")

    mx = consultar(domain, "MX")
    # «0 .» (MX nulo, RFC 7505) = el dominio declara que no recibe correo.
    recibe = None if mx.estado == SIN_RESPUESTA else any(v.split()[-1] != "." for v in mx.valores)
    tareas = {
        "spf": lambda: _spf(domain, consultar),
        "dkim": lambda: _dkim(domain, consultar, selectores),
        "dmarc": lambda: _dmarc(domain, consultar),
        "mta_sts": lambda: _mta_sts(domain, consultar, leer_politica, mx),
        "tls_rpt": lambda: _tls_rpt(domain, consultar),
        "dnssec": lambda: _dnssec(domain, consultar),
        "caa": lambda: _caa(domain, consultar),
    }
    if mx.inexistente:
        # De un dominio que no existe no se puede decir que le falte DMARC: puede ser una
        # errata al escribirlo o una red (portal cautivo, filtro) que contesta «no existe» a todo.
        controles = {n: _sin_comprobar(NO_EXISTE) for n in tareas}
        controles["dkim"]["selectores"] = []
        frase = f"No se pudo comprobar: {NO_EXISTE}."
        log.warning(f"    [!] {domain}: {NO_EXISTE}. Revisa que esté bien escrito")
        return {"dominio": domain, "consulta": estado.consulta(estado.NO_COMPROBADO, NO_EXISTE),
                "veredicto": frase, "suplantable": "sin_comprobar", "recibe_correo": None, "mx": [],
                "controles": controles, "problemas": []}
    controles: Dict[str, Dict] = {}
    for nombre, res in run_parallel(lambda n: tareas[n](), list(tareas), max_workers=len(tareas), label="correo_dns"):
        controles[nombre] = res if isinstance(res, dict) else _sin_comprobar(f"error: {type(res).__name__}")
    controles = {n: controles[n] for n in tareas}
    controles["dkim"].setdefault("selectores", [])
    suplantable, frase = _veredicto(controles)
    problemas = _problemas(domain, controles, recibe)
    completos = [n for n, c in controles.items() if c["consulta"]["estado"] == estado.OK]
    a_medias = sorted(set(controles) - set(completos))
    con = estado.por_cobertura(len(completos), len(controles),
                               "sin comprobar del todo: " + ", ".join(a_medias) if a_medias else "")
    log.info(f"    [{'+' if suplantable == 'no' else '!'}] {frase}")
    return {"dominio": domain, "consulta": con, "veredicto": frase, "suplantable": suplantable,
            "recibe_correo": recibe, "mx": list(mx.valores), "controles": controles, "problemas": problemas}
