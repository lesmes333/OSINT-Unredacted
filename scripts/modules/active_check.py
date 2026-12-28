#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Módulo de verificación de actividad de hosts.

Métodos:
  1. ICMP (ping del sistema operativo).
  2. TCP (conexión a uno o varios puertos, p.ej. 80 y 443).

La verificación de múltiples hosts se ejecuta de forma CONCURRENTE mediante un
ThreadPoolExecutor, lo que reduce drásticamente el tiempo cuando hay decenas o
cientos de subdominios.
"""

import errno
import platform
import socket
import subprocess
from typing import Dict, List, Sequence, Tuple

from . import hosting
from .utils import get_logger, run_parallel

log = get_logger()

_NO_EXISTE = {getattr(socket, n) for n in ("EAI_NONAME", "EAI_NODATA") if hasattr(socket, n)}


class ActiveChecker:
    """Verifica si un host está activo combinando ICMP y TCP, en paralelo."""

    def __init__(self, threads: int = 50):
        self.sistema = platform.system().lower()  # 'windows', 'linux', 'darwin'
        self.threads = threads

    # ------------------------------------------------------------
    # ICMP (ping)
    # ------------------------------------------------------------
    def check_icmp(self, host: str) -> Tuple[bool, str]:
        try:
            if self.sistema == "windows":
                param = ["ping", "-n", "1", "-w", "2000", host]
            else:
                # -W va en segundos en Linux y en MILISEGUNDOS en macOS: con «2»,
                # en un Mac casi ningún host llegaba a contestar a tiempo.
                param = ["ping", "-c", "1", "-W", "2000" if self.sistema == "darwin" else "2", host]
            result = subprocess.run(param, capture_output=True, text=True, timeout=5)
            if result.returncode == 0:
                return True, f"ICMP: {host} responde (Echo Reply)"
            return False, f"ICMP: {host} no responde"
        except subprocess.TimeoutExpired:
            return False, f"ICMP: timeout en {host}"
        except Exception as e:  # noqa: BLE001
            return False, f"ICMP: error - {e}"

    # ------------------------------------------------------------
    # TCP (conexión a un puerto)
    # ------------------------------------------------------------
    def estado_tcp(self, host: str, port: int = 80, timeout: float = 3) -> str:
        """«abierto», «cerrado» (contesta con RST: la máquina está viva) o «sin_respuesta».

        Se prueban todas las direcciones del nombre, también IPv6. connect_ex()
        devuelve el RST como código, no como excepción.
        """
        try:
            destinos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            return "sin_respuesta"
        estado = "sin_respuesta"
        for familia, tipo, proto, _cn, direccion in destinos[:4]:
            try:
                with socket.socket(familia, tipo, proto) as sock:
                    sock.settimeout(timeout)
                    codigo = sock.connect_ex(direccion)
            except OSError:
                continue
            if codigo == 0:
                return "abierto"
            if codigo == errno.ECONNREFUSED:
                estado = "cerrado"
        return estado

    def check_tcp(self, host: str, port: int = 80, timeout: int = 3) -> Tuple[bool, str]:
        """(¿host vivo?, detalle). Un RST demuestra que hay máquina aunque el puerto esté cerrado."""
        estado = self.estado_tcp(host, port, timeout)
        if estado == "abierto":
            return True, f"TCP/{port}: {host} abierto (SYN+ACK)"
        if estado == "cerrado":
            return True, f"TCP/{port}: {host} vivo (RST, puerto cerrado)"
        return False, f"TCP/{port}: {host} sin respuesta"

    # ------------------------------------------------------------
    # Verificación combinada de un host
    # ------------------------------------------------------------
    def check_host(self, host: str, ports: Sequence[int] = (80, 443)) -> Dict:
        host = host.strip()
        nada = {"host": host, "estado": "", "metodo_deteccion": "", "puertos_abiertos": []}
        try:
            ips = [d[4][0] for d in socket.getaddrinfo(host, None)]
        except (OSError, UnicodeError) as e:
            # Si no existe no hay a quién preguntar: con miles de nombres muertos, un ping a cada uno eran minutos.
            if isinstance(e, UnicodeError) or e.errno in _NO_EXISTE:
                return {**nada, "estado": "NO ACTIVA", "metodo_deteccion": "DNS", "detalle": "El nombre no lleva a ninguna IP"}
            return {**nada, "detalle": f"El DNS no contestó: no se sabe ({e.strerror or type(e).__name__})"}
        if any(not hosting.ip_publica(ip) for ip in ips):
            # Contestaría la red de quien lanza el análisis. Sin estado: los informes lo escriben como
            # «sin comprobar», no como «no responde».
            return {**nada, "detalle": "Apunta a una IP privada: no se comprueba"}
        icmp_ok, icmp_msg = self.check_icmp(host)
        if icmp_ok:
            return {
                "host": host,
                "estado": "ACTIVA",
                "metodo_deteccion": "ICMP",
                "puertos_abiertos": [],
                "detalle": icmp_msg,
            }

        # ICMP falló: probar puertos TCP
        estados = {port: self.estado_tcp(host, port) for port in ports}
        abiertos = [port for port, est in estados.items() if est == "abierto"]
        cerrados = [port for port, est in estados.items() if est == "cerrado"]
        if abiertos:
            return {
                "host": host,
                "estado": "ACTIVA",
                "metodo_deteccion": "TCP",
                "puertos_abiertos": abiertos,
                "detalle": f"TCP abierto en {abiertos}",
            }
        if cerrados:
            return {
                "host": host,
                "estado": "ACTIVA",
                "metodo_deteccion": "TCP",
                "puertos_abiertos": [],
                "detalle": f"Viva: rechaza la conexión (RST) en {cerrados}, sin puertos abiertos de los mirados",
            }

        return {
            "host": host,
            "estado": "NO ACTIVA",
            "metodo_deteccion": "ICMP+TCP",
            "puertos_abiertos": [],
            "detalle": "Sin respuesta a ICMP ni TCP",
        }

    # ------------------------------------------------------------
    # Verificación concurrente de múltiples hosts
    # ------------------------------------------------------------
    def check_multiple_hosts(self, hosts: List[str], ports: Sequence[int] = (80, 443)) -> List[Dict]:
        hosts = [h.strip() for h in hosts if h and h.strip()]
        log.info(f"    [*] Verificando {len(hosts)} hosts (concurrencia: {self.threads})...")
        resultados = [
            res
            for _, res in run_parallel(
                lambda h: self.check_host(h, ports), hosts, max_workers=self.threads, label="active_check"
            )
            if isinstance(res, dict)
        ]
        # Ordenar: activos primero, luego alfabético
        resultados.sort(key=lambda r: (r["estado"] != "ACTIVA", r["host"]))
        return resultados

    # ------------------------------------------------------------
    # Resumen estadístico
    # ------------------------------------------------------------
    def generar_resumen(self, resultados: List[Dict]) -> Dict:
        total = len(resultados)
        activos = sum(1 for r in resultados if r.get("estado") == "ACTIVA")
        sin_comprobar = sum(1 for r in resultados if not r.get("estado"))
        comprobados = total - sin_comprobar
        return {
            "total_hosts": total,
            "activos": activos,
            "no_activos": comprobados - activos,
            "sin_comprobar": sin_comprobar,
            "detectados_por_icmp": sum(
                1 for r in resultados if r.get("estado") == "ACTIVA" and r.get("metodo_deteccion") == "ICMP"
            ),
            "detectados_por_tcp": sum(
                1 for r in resultados if r.get("estado") == "ACTIVA" and r.get("metodo_deteccion") == "TCP"
            ),
            "porcentaje_actividad": round((activos / comprobados) * 100, 2) if comprobados else 0,
        }
