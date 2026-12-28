#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Inventario de activos en clear web: qué tenemos, dónde está y qué expone.

El descubrimiento (discovery.py) responde a "¿qué nombres cuelgan del dominio?".
Este módulo responde a las tres preguntas que vienen después y que son las que
realmente hacen falta para gestionar la superficie externa:

    ¿A qué IP resuelve cada activo?      → resolución A/AAAA/CNAME de TODOS los hosts
    ¿Dónde está alojado?                 → AWS / Google / Azure / IONOS / OVH… (hosting.py)
    ¿Qué está expuesto a Internet?       → barrido TCP + huella HTTP de lo que responde

Y con eso construye un LISTADO de activos: una fila por host con su IP, su
proveedor, su ASN, su país, su rDNS, sus puertos abiertos, el entorno al que
pertenece (producción / desarrollo / preproducción) y un nivel de riesgo.

Por qué el entorno importa tanto: un puerto 6443 abierto en un `k8stest.` no es
lo mismo que un 443 en el portal corporativo. Los entornos no productivos suelen
desplegarse sin el mismo control que producción y acaban con paneles, APIs y
bases de datos accesibles desde Internet. El inventario los marca explícitamente
y los sube de prioridad.

Alcance del barrido de puertos: es una conexión TCP (SYN+ACK, tres vías) contra
activos del propio dominio analizado. No es explotación ni fuerza bruta: es la
misma comprobación que ya hacía active_check.py, ampliada a un catálogo de
puertos sensibles. Se puede desactivar por completo con --no-portscan.
"""

import codecs
import csv
import datetime as _dt
import errno
import hashlib
import io
import json
import os
import pathlib
import random
import re
import socket
import sqlite3
import ssl
import string
import tempfile
import time
from typing import Dict, List, Optional, Sequence, Set, Tuple

import dns.resolver

from . import ajustes_locales, estado, hosting, red
from .discovery import huella_servicio_abandonado, servicio_abandonado as _servicio_abandonado
from .dns_zone import KnownInfra
from .utils import escribir_atomico, get_logger, make_session, run_parallel

log = get_logger()

# Los servicios expuestos en puertos internos casi nunca tienen un certificado
# válido: el aviso de verificación se repetiría en cada sondeo sin aportar nada.
try:
    import urllib3

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except Exception:  # noqa: BLE001
    pass


# ============================================================
# Catálogo de puertos
# ============================================================
# puerto -> (servicio, riesgo_base)
#   critico → nunca debería estar abierto a Internet (datos o control del host)
#   alto    → administración o entorno de desarrollo accesible
#   medio   → servicio legítimo pero que amplía superficie
#   bajo    → web pública normal
PORT_CATALOG: Dict[int, Tuple[str, str]] = {
    # ── Web pública (esperado) ──
    80: ("HTTP", "bajo"),
    443: ("HTTPS", "bajo"),
    # ── Acceso remoto / administración ──
    21: ("FTP", "alto"),
    22: ("SSH", "medio"),
    23: ("Telnet", "critico"),
    3389: ("RDP", "critico"),
    5900: ("VNC", "critico"),
    5901: ("VNC", "critico"),
    111: ("RPCbind", "alto"),
    135: ("MSRPC", "critico"),
    139: ("NetBIOS", "critico"),
    445: ("SMB", "critico"),
    161: ("SNMP", "alto"),
    512: ("rexec", "critico"),
    513: ("rlogin", "critico"),
    514: ("rsh/syslog", "alto"),
    873: ("rsync", "alto"),
    # ── Correo ──
    25: ("SMTP", "medio"),
    110: ("POP3", "medio"),
    143: ("IMAP", "medio"),
    465: ("SMTPS", "medio"),
    587: ("SMTP (submission)", "medio"),
    993: ("IMAPS", "medio"),
    995: ("POP3S", "medio"),
    # ── Bases de datos (nunca expuestas) ──
    1433: ("MSSQL", "critico"),
    1521: ("Oracle DB", "critico"),
    3306: ("MySQL/MariaDB", "critico"),
    5432: ("PostgreSQL", "critico"),
    5984: ("CouchDB", "critico"),
    6379: ("Redis", "critico"),
    7000: ("Cassandra", "critico"),
    7001: ("Cassandra / WebLogic", "critico"),
    8086: ("InfluxDB", "critico"),
    9042: ("Cassandra CQL", "critico"),
    9200: ("Elasticsearch", "critico"),
    9300: ("Elasticsearch (cluster)", "critico"),
    11211: ("Memcached", "critico"),
    27017: ("MongoDB", "critico"),
    27018: ("MongoDB", "critico"),
    28017: ("MongoDB HTTP", "critico"),
    50000: ("DB2/SAP", "alto"),
    # ── Contenedores y orquestación ──
    2375: ("Docker API (sin TLS)", "critico"),
    2376: ("Docker API (TLS)", "critico"),
    2379: ("etcd cliente", "critico"),
    2380: ("etcd peer", "critico"),
    6443: ("Kubernetes API", "critico"),
    8001: ("Kubernetes API (proxy)", "critico"),
    8443: ("HTTPS alt. / K8s / Plesk", "alto"),
    10250: ("Kubelet API", "critico"),
    10255: ("Kubelet (solo lectura)", "critico"),
    10256: ("kube-proxy", "alto"),
    4194: ("cAdvisor", "alto"),
    2181: ("ZooKeeper", "critico"),
    5000: ("Docker Registry / dev server", "alto"),
    9000: ("MinIO / Portainer / SonarQube", "alto"),
    9001: ("MinIO consola / supervisord", "alto"),
    9443: ("Portainer HTTPS", "alto"),
    # ── Colas y mensajería ──
    4369: ("Erlang EPMD", "critico"),
    5672: ("AMQP/RabbitMQ", "alto"),
    15672: ("RabbitMQ management", "critico"),
    9092: ("Kafka", "alto"),
    61616: ("ActiveMQ", "alto"),
    # ── Observabilidad y paneles ──
    3000: ("Grafana / app dev", "alto"),
    5601: ("Kibana", "critico"),
    8500: ("Consul", "critico"),
    8088: ("Panel/alt HTTP", "alto"),
    9090: ("Prometheus", "alto"),
    9100: ("node_exporter", "alto"),
    9093: ("Alertmanager", "alto"),
    19999: ("Netdata", "alto"),
    # ── Servidores de aplicación y proxys ──
    8000: ("HTTP alternativo / dev", "alto"),
    8008: ("HTTP alternativo", "alto"),
    8080: ("HTTP proxy / Tomcat / Jenkins", "alto"),
    8081: ("Nexus / alt HTTP", "alto"),
    8090: ("Confluence / alt HTTP", "alto"),
    8161: ("ActiveMQ consola", "alto"),
    8834: ("Nessus", "alto"),
    8888: ("Jupyter / alt HTTP", "alto"),
    9091: ("Transmission / alt", "alto"),
    4443: ("HTTPS alternativo", "alto"),
    # ── Paneles de hosting ──
    2082: ("cPanel", "alto"),
    2083: ("cPanel SSL", "alto"),
    2086: ("WHM", "alto"),
    2087: ("WHM SSL", "alto"),
    2095: ("Webmail", "medio"),
    2096: ("Webmail SSL", "medio"),
    8006: ("Proxmox", "critico"),
    10000: ("Webmin", "critico"),
    # ── VPN / túnel ──
    # 10443, 4433 y 8444 son los puertos habituales del portal de una VPN SSL o de
    # la administración de un cortafuegos. Sin mirarlos, una VPN en uso parecía un
    # nombre muerto (no sirve web en 80/443) y se proponía borrar su DNS.
    4433: ("HTTPS alt. (VPN SSL / administración)", "medio"),
    8444: ("HTTPS alt. (VPN SSL / administración)", "medio"),
    10443: ("HTTPS alt. (VPN SSL / administración)", "medio"),
    1194: ("OpenVPN", "medio"),
    1723: ("PPTP", "alto"),
    4500: ("IPsec NAT-T", "medio"),
    # ── Otros ──
    53: ("DNS", "medio"),
    389: ("LDAP", "alto"),
    636: ("LDAPS", "medio"),
    3128: ("Squid proxy", "alto"),
    5060: ("SIP", "medio"),
    6000: ("X11", "critico"),
    7547: ("TR-069 CWMP", "critico"),
    # ── Industrial / IoT / mensajería ──
    502: ("Modbus TCP (industrial, sin autenticación)", "critico"),
    1883: ("MQTT sin TLS", "alto"),
    8883: ("MQTT sobre TLS", "medio"),
}
# Los de los servicios propios de cada organización (ajustes_locales.json).
_PUERTOS_PROPIOS = ajustes_locales.puertos()
PORT_CATALOG.update(_PUERTOS_PROPIOS)

# Perfiles de barrido. El nombre se elige con --port-profile.
PORT_PROFILES: Dict[str, Tuple[int, ...]] = {
    # Solo comprobar que el activo vive y sirve web.
    "rapido": (80, 443, 8080, 8443, 22),
    # Por defecto: web + administración + bases de datos + contenedores.
    # Cubre lo que más a menudo queda abierto por error.
    "estandar": (
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445,
        465, 587, 636, 873, 993, 995, 1194, 1433, 1521, 2082, 2083, 2086, 2087,
        2181, 2375, 2376, 2379, 3000, 3128, 3306, 3389, 4443, 5000, 5432, 5601,
        5672, 5900, 5984, 6379, 6443, 8000, 8006, 8008, 8080, 8081, 8086, 8088,
        8090, 8443, 8500, 8888, 9000, 9001, 9042, 9090, 9092, 9100, 9200, 9300,
        9443, 10000, 10250, 10255, 11211, 15672, 19999, 27017, 61616,
        # Industrial y mensajería (502, 1883, 8883).
        502, 1883, 8883,
        # Portales de VPN SSL y de administración de cortafuegos.
        4433, 8444, 10443,
        *_PUERTOS_PROPIOS,
    ),
    # Todo el catálogo. Más lento; para una revisión trimestral a fondo.
    "completo": tuple(sorted(PORT_CATALOG)),
}

# ============================================================
# Entornos
# ============================================================
# Etiquetas que delatan un entorno NO productivo en el nombre del host.
# Se buscan como componente del nombre (separado por . o -) o como prefijo/sufijo
# de una etiqueta, para cazar tanto `dev.ejemplo.io` como `k8stest.ejemplo.io`.
ENV_PATTERNS: List[Tuple[str, Tuple[str, ...]]] = [
    ("desarrollo", ("dev", "devel", "develop", "development", "dev1", "dev2",
                    "sandbox", "lab", "labs", "poc", "test", "testing", "tst",
                    "qa", "beta", "alpha", "demo", "int", "integration")),
    ("preproduccion", ("pre", "preprod", "pre-prod", "staging", "stage", "stg",
                       "uat", "canary", "next")),
    ("produccion", ("prod", "production", "prd", "live", "www")),
]

# Etiquetas propias de una red interna. No dicen si es producción o pruebas, pero que
# cualquiera pueda leer el nombre ya da pistas de cómo es la red por dentro.
_ETIQUETAS_INTERNAS = {"lan", "wlan", "vlan", "intranet", "internal", "interno", "interna",
                       "local", "localdomain", "localhost", "corp", "homelab"}

# Servicios que, si aparecen en un entorno no productivo, son hallazgo por sí solos.
_INFRA_HINTS = ("k8s", "kube", "kubernetes", "docker", "rancher", "openshift",
                "nomad", "swarm", "argocd", "jenkins", "gitlab", "nexus",
                "harbor", "registry", "vault", "consul", "grafana", "kibana",
                "elastic", "minio", "portainer", "rabbit", "kafka")


# Marcas que pueden ir PEGADAS a otra palabra dentro de una etiqueta
# (`k8stest`, `apidev`, `webtest`). Las demás solo cuentan como etiqueta
# exacta: "pre" pegado cazaría `prensa` o `premium`, "int" cazaría `print` y
# "lab" cualquier `laboral`, y cada falso positivo es un activo que acaba
# mal clasificado como entorno de desarrollo.
_ENV_PEGADAS = ("dev", "devel", "develop", "test", "testing", "staging",
                "preprod", "prod", "demo", "sandbox", "stg", "uat", "qa")


def classify_environment(host: str, domain: str) -> Dict:
    """Deduce el entorno de un host por su nombre y si es infraestructura interna.

    Devuelve {entorno, etiqueta_detectada, es_infra…}. Sin coincidencias se asume
    'produccion' (un nombre sin marcas suele ser público y productivo) y se dice en
    `supuesto`. Un nombre de red interna sin más marcas se queda en "": sin determinar.
    """
    sub = host[: -(len(domain) + 1)] if host.endswith("." + domain) else host
    low = sub.lower()
    # Trocear en etiquetas y, dentro de cada etiqueta, en palabras alfanuméricas
    # (k8stest → ['k8stest']; se comprueba también por contención).
    labels = [l for l in re.split(r"[.\-_]", low) if l]
    # Variante sin dígitos finales: `dev2`, `test01`, `demo3` → dev/test/demo.
    labels_base = [re.sub(r"\d+$", "", l) for l in labels]
    detected, entorno = "", ""
    for nombre_entorno, marcas in ENV_PATTERNS:
        for marca in marcas:
            exacta = marca in labels or marca in labels_base
            # Como sufijo vale cualquier marca pegable (apidev, k8stest); como
            # prefijo solo las de 4+ letras, porque "dev" delante cazaría
            # `device` y "qa"/"stg" delante casi cualquier cosa.
            pegada = marca in _ENV_PEGADAS and any(
                l != marca and (l.endswith(marca) or (len(marca) >= 4 and l.startswith(marca)))
                for l in labels_base)
            if exacta or pegada:
                detected, entorno = marca, nombre_entorno
                break
        if entorno:
            break
    es_infra = any(h in low for h in _INFRA_HINTS)
    interno = bool(_ETIQUETAS_INTERNAS & set(labels_base))
    return {
        "entorno": entorno or ("" if interno else "produccion"),
        "supuesto": not entorno and not interno,
        "nombre_interno": interno,
        "etiqueta_detectada": detected,
        "es_infra": es_infra,
        "no_productivo": entorno in ("desarrollo", "preproduccion"),
    }


# ============================================================
# Resolución DNS completa
# ============================================================
def _resolver() -> dns.resolver.Resolver:
    r = dns.resolver.Resolver(configure=True)
    servers = os.getenv("DNS_SERVERS", "1.1.1.1,8.8.8.8,9.9.9.9")
    ns = [s.strip() for s in servers.split(",") if s.strip()]
    if ns:
        r.nameservers = ns
    r.timeout = 3.0
    r.lifetime = 5.0
    return r


def resolve_host(host: str) -> Dict:
    """Resuelve un host: CNAME, A y AAAA, y la cadena de alias completa.

    El CNAME importa tanto como la IP: revela servicios de terceros (Shopify,
    Azure, CloudFront) y, si apunta a un destino que ya no existe, es un
    candidato a secuestro de subdominio. `cnames` es el destino directo;
    `cadena_cname`, todos los saltos hasta la IP (un alias propio que acaba en un
    SaaS solo se reconoce mirando el final de la cadena).
    """
    r = _resolver()
    out = {"host": host, "cnames": [], "cadena_cname": [], "ips": [], "ipv6": [],
           "nxdomain": False, "estado_dns": ""}
    try:
        ans = r.resolve(host, "CNAME")
        for rdata in ans:
            out["cnames"].append(str(rdata.target).rstrip("."))
    except dns.resolver.NXDOMAIN:
        out["nxdomain"] = True
        out["estado_dns"] = "nxdomain"
        return out
    except Exception:  # noqa: BLE001
        pass
    sin_registro = 0
    for rtype, key in (("A", "ips"), ("AAAA", "ipv6")):
        try:
            ans = r.resolve(host, rtype)
            for rdata in ans:
                val = str(rdata)
                if val not in out[key]:
                    out[key].append(val)
            for destino in _saltos_cname(ans):
                if destino not in out["cadena_cname"]:
                    out["cadena_cname"].append(destino)
        except dns.resolver.NXDOMAIN:
            out["nxdomain"] = True
        except dns.resolver.NoAnswer:
            # El nombre EXISTE en DNS pero no tiene registro de este tipo
            # (p. ej. solo TXT/MX). No es un nombre borrado: es un nombre sin IP.
            sin_registro += 1
        except Exception:  # noqa: BLE001
            continue
    # La consulta CNAME pudo agotar el tiempo y la A no: el alias se ve igual en
    # la respuesta. Sin él, un SaaS pasaría por una máquina propia.
    if not out["cnames"] and out["cadena_cname"]:
        out["cnames"] = out["cadena_cname"][:1]
    if not out["cadena_cname"]:
        out["cadena_cname"] = list(out["cnames"])
    # Estado DNS en una palabra, para no volver a deducirlo en cada informe:
    #   resuelve        → tiene IP
    #   cname_sin_ip    → CNAME cuyo destino no da IP (candidato a colgante)
    #   sin_registro_a  → el nombre existe pero no tiene A/AAAA (solo TXT/MX…)
    #   nxdomain        → el nombre ya no está en DNS
    #   sin_respuesta   → el resolver no contestó (timeout/SERVFAIL)
    if out["ips"] or out["ipv6"]:
        out["estado_dns"] = "resuelve"
    elif out["cnames"]:
        out["estado_dns"] = "cname_sin_ip"
    elif out["nxdomain"]:
        out["estado_dns"] = "nxdomain"
    elif sin_registro == 2:
        out["estado_dns"] = "sin_registro_a"
    else:
        out["estado_dns"] = "sin_respuesta"
    return out


def _saltos_cname(respuesta) -> List[str]:
    """Destinos CNAME por los que pasó una respuesta A/AAAA, en orden."""
    out: List[str] = []
    try:
        for rrset in respuesta.chaining_result.cnames:
            for rdata in rrset:
                out.append(str(rdata.target).rstrip("."))
    except (AttributeError, TypeError):
        pass
    return out


def check_dangling_cname(cname: str) -> bool:
    """True si el destino del CNAME no existe (candidato a subdomain takeover).

    Se pregunta a cada servidor DNS por separado y solo cuenta si TODOS los que
    contestan dicen NXDOMAIN (y contestan al menos dos, si hay dos): de aquí sale
    un «borrar YA el registro», y un resolver con un mal día no puede bastar.
    """
    if not cname:
        return False
    base = _resolver()
    servidores = list(base.nameservers)[:3]
    negativos = 0
    for servidor in servidores:
        r = _resolver()
        r.nameservers = [servidor]
        try:
            r.resolve(cname, "A")
            return False
        except dns.resolver.NXDOMAIN:
            negativos += 1
        except dns.resolver.NoAnswer:
            return False      # el nombre existe, aunque no tenga A
        except Exception:  # noqa: BLE001
            continue          # este servidor no contestó: no opina
    return negativos >= min(2, len(servidores)) and negativos > 0


# ============================================================
# Barrido TCP y huella HTTP
# ============================================================
class SondeoFallido(Exception):
    """El puerto no se llegó a comprobar por un problema NUESTRO (red, descriptores)."""


# Errores de esta máquina, no del destino: sin ruta, sin descriptores, sin memoria.
# Un puerto que no se pudo mirar no es un puerto cerrado.
_ERRORES_LOCALES = {errno.ENETUNREACH, errno.ENETDOWN, errno.EMFILE, errno.ENFILE, errno.ENOBUFS,
                    errno.ENOMEM, errno.EADDRNOTAVAIL, errno.EPERM, errno.EACCES}


def scan_port(ip: str, port: int, timeout: float = 2.0) -> Optional[Dict]:
    """Conexión TCP a (ip, puerto). Devuelve dict si está ABIERTO, None si no.

    Lanza SondeoFallido si no se pudo ni intentar (fallo local de red o recursos).
    """
    try:
        with socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET,
                           socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            codigo = sock.connect_ex((ip, port))
            if codigo in _ERRORES_LOCALES:
                raise SondeoFallido(errno.errorcode.get(codigo, str(codigo)))
            if codigo != 0:
                return None
            banner = ""
            # Banner pasivo: solo se lee lo que el servicio envía al conectar
            # (SSH, SMTP, FTP, Redis… se presentan solos). No se envía payload.
            try:
                sock.settimeout(1.5)
                data = sock.recv(160)
                banner = data.decode("utf-8", "replace").strip().split("\n")[0][:120]
            except Exception:  # noqa: BLE001
                pass
    except SondeoFallido:
        raise
    except OSError as e:
        if e.errno in _ERRORES_LOCALES:
            raise SondeoFallido(errno.errorcode.get(e.errno, str(e.errno))) from e
        return None
    return describir_puerto(ip, port, banner)


def describir_puerto(ip: str, port: int, banner: str = "") -> Dict:
    """Pone nombre a un puerto abierto y dice cuánto se sabe de verdad.

    El número de puerto solo permite SUPONER el servicio. Si alguien lo confirmó
    con una sonda (confirmaciones_nmap.json, fichero local), manda esa
    confirmación. `identificacion` distingue los dos casos: 'confirmado' o
    'supuesto por el número de puerto'.
    """
    # Importación aquí dentro: nmap_import ya importa el catálogo de este módulo.
    from .nmap_import import CONFIRMACIONES
    conf = CONFIRMACIONES.get((ip, "tcp", port))
    if conf:
        nivel = (conf.get("criticidad") or "").strip().lower().replace("í", "i")
        base = PORT_CATALOG.get(port, ("desconocido", "medio"))
        return {"puerto": port,
                "servicio": conf.get("producto") or conf.get("servicio") or base[0],
                "riesgo_base": nivel if nivel in ("critico", "alto", "medio", "bajo") else base[1],
                "banner": banner, "identificacion": "confirmado",
                "motivo": conf.get("motivo", "")}
    servicio, riesgo = PORT_CATALOG.get(port, ("desconocido", "medio"))
    return {"puerto": port, "servicio": servicio, "riesgo_base": riesgo, "banner": banner,
            "identificacion": "supuesto por el número de puerto"}


def con_nmap(desc: Dict, entrada: Optional[Dict], fecha: str) -> Dict:
    """Añade a la descripción de un puerto lo que un nmap anterior identificó con una sonda.

    Sin esto, un Redis en el 16379 era «desconocido» porque el número no está en el
    catálogo. En un puerto catalogado solo cuenta si es peor de lo que se suponía, y
    en 80 y 443 nunca: un proxy delante de la web es lo normal.
    """
    from .nmap_import import identificado, resumen_servicio
    if not entrada or desc["identificacion"] == "confirmado" or not identificado(entrada):
        return desc
    puerto = desc["puerto"]
    nivel = str(entrada.get("criticidad") or "").lower().replace("í", "i")
    if nivel not in _RIESGO_ORDEN or puerto in (80, 443) or (
            puerto in PORT_CATALOG and not (nivel == "critico" and desc["riesgo_base"] != "critico")):
        return desc
    return dict(desc, servicio=resumen_servicio(entrada), riesgo_base=nivel, identificacion="confirmado",
                motivo=f"{entrada.get('motivo', '')} (identificado por nmap el {fecha})".strip())


_HTTP_PORTS = {80, 443, 3000, 4433, 4443, 5000, 5601, 8000, 8001, 8006, 8008, 8080,
               8081, 8088, 8090, 8443, 8444, 8834, 8888, 9000, 9001, 9090, 9093,
               9200, 9443, 9998, 10000, 10443, 15672, 19999, 2082, 2083, 2086, 2087}
_TLS_PORTS = {443, 4433, 4443, 8443, 8444, 9443, 10000, 10443, 2083, 2087, 8006}
# Puertos cuyo certificado se lee en busca de nombres nuevos.
_PUERTOS_CERTIFICADO = (443, 4433, 4443, 8443, 8444, 9443, 10443)


def probe_session():
    """Sesión para los sondeos HTTP: SIN reintentos.

    Los reintentos de `make_session` existen para APIs que fallan de forma
    transitoria. Aquí sobran y hacen daño: un 502 de un panel interno es la
    respuesta real (interesa registrarla), y un puerto que no habla HTTP se
    reintentaría tres veces por nada, triplicando el tiempo de la fase.
    """
    return make_session(retries=0, backoff=0)


# Tope de lo que se lee de una respuesta. Basta para el título y la huella, y una
# descarga enorme (o servida gota a gota) en la raíz no puede retener la fase.
_MAX_CUERPO = 1_048_576


def _leer_cuerpo(r, plazo: float) -> bytes:
    """Cuerpo de la respuesta, con tope de tamaño y de tiempo total."""
    partes, total, fin = [], 0, time.monotonic() + plazo
    try:
        for trozo in r.iter_content(65536):
            partes.append(trozo)
            total += len(trozo)
            if total >= _MAX_CUERPO or time.monotonic() > fin:
                break
    except Exception:  # noqa: BLE001  (corte a mitad: vale lo leído)
        pass
    finally:
        r.close()
    return b"".join(partes)[:_MAX_CUERPO]


def _texto_cuerpo(r, datos: bytes) -> str:
    """Primeros 20.000 bytes en texto. Sin charset declarado se prueba UTF-8 antes que latin-1."""
    datos = datos[:20000]
    declarado = "charset" in (r.headers.get("Content-Type") or "").lower()
    if declarado and r.encoding:
        try:
            return datos.decode(r.encoding, "replace")
        except LookupError:
            pass
    try:
        # Decodificador incremental: el corte a 20.000 puede partir un carácter.
        return codecs.getincrementaldecoder("utf-8")().decode(datos)
    except UnicodeDecodeError:
        return datos.decode("latin-1")


def _titulo(texto: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", texto, re.I | re.S)
    return re.sub(r"\s+", " ", m.group(1)).strip()[:120] if m else ""


# Cabeceras de seguridad que se anotan de cada web (sin peticiones de más).
_CABECERAS_SEGURIDAD = (
    ("hsts", "Strict-Transport-Security"), ("csp", "Content-Security-Policy"),
    ("x_frame_options", "X-Frame-Options"), ("x_content_type_options", "X-Content-Type-Options"),
    ("referrer_policy", "Referrer-Policy"),
)


def _cabeceras_seguridad(r) -> Dict[str, str]:
    return {clave: (r.headers.get(nombre) or "")[:200] for clave, nombre in _CABECERAS_SEGURIDAD}


def _cookies(r) -> List[Dict]:
    """Nombre y atributos de las cookies que pone la web. NUNCA su valor."""
    try:
        lineas = list(r.raw.headers.getlist("Set-Cookie"))
    except Exception:  # noqa: BLE001
        una = r.headers.get("Set-Cookie")
        lineas = [una] if isinstance(una, str) else []
    out = []
    for linea in lineas[:20]:
        partes = [p.strip() for p in linea.split(";")]
        atributos = {p.split("=", 1)[0].strip().lower() for p in partes[1:]}
        out.append({"nombre": partes[0].split("=", 1)[0][:60], "secure": "secure" in atributos,
                    "httponly": "httponly" in atributos, "samesite": "samesite" in atributos})
    return out


def servicio_abandonado(activo: Dict) -> Dict:
    """{servicio, cname, reclamable, nota} si el CNAME lleva a un recurso borrado de un
    proveedor externo que sigue resolviendo (por eso no lo ve la comprobación de CNAME
    colgante). El catálogo está en `discovery.SERVICIOS_ABANDONABLES`: se exigen a la vez
    el destino y la página de error de ESE proveedor."""
    cadena = activo.get("cadena_cname") or activo.get("cnames") or []
    for h in activo.get("http") or []:
        r = _servicio_abandonado(cadena, h.get("firma") or "")
        if r:
            return {"servicio": r["servicio"], "cname": r["destino"], "reclamable": r["reclamable"], "nota": r["nota"]}
    return {}


def servicio_reclamable(activo: Dict) -> Dict:
    """Lo mismo, solo si OTRA persona puede (o quizá pueda) crear el recurso y publicar
    con nuestro nombre. Si el proveedor exige demostrar la propiedad del dominio es un
    registro muerto, no un riesgo de secuestro."""
    r = servicio_abandonado(activo)
    return r if r.get("reclamable") in ("si", "posible") else {}


def _http_hacia_tls(status: int, texto: str) -> bool:
    """¿Es la queja de un servidor TLS al que se le ha hablado en HTTP plano?"""
    low = (texto or "").lower()
    return status == 400 and ("plain http request" in low or "http request to an https server" in low)


def probe_http(host: str, port: int, timeout: float = 5.0, session=None) -> Optional[Dict]:
    """Petición HTTP(S) mínima a un puerto abierto para identificar qué sirve.

    Un GET a la raíz basta para distinguir "la web corporativa" de "el panel de
    Grafana sin autenticar". Se usa el nombre del host (no la IP) para que el
    servidor virtual correcto responda.
    """
    session = session or probe_session()
    scheme = "https" if port in _TLS_PORTS else "http"
    # Puerto TLS mal adivinado: probar con el otro esquema. En 80 y 443 no se
    # adivina nada: un 443 que solo contesta «400, me has hablado en HTTP» tiene el
    # HTTPS roto, y darlo por respuesta lo hacía pasar por una web correcta.
    esquemas = [scheme] if port in (80, 443) else [scheme, "http" if scheme == "https" else "https"]
    for scheme in esquemas:
        try:
            r = session.get(f"{scheme}://{host}:{port}/", timeout=timeout,
                            allow_redirects=False, verify=False, stream=True)
        except Exception:  # noqa: BLE001
            continue
        datos = _leer_cuerpo(r, timeout * 3)
        texto = _texto_cuerpo(r, datos)
        if scheme == "http" and _http_hacia_tls(r.status_code, texto):
            continue
        return {
            "url": f"{scheme}://{host}:{port}/",
            "status": r.status_code,
            "titulo": _titulo(texto),
            "server": r.headers.get("Server", "")[:80],
            "powered_by": r.headers.get("X-Powered-By", "")[:80],
            "redirect": r.headers.get("Location", "")[:160],
            "auth": "WWW-Authenticate" in r.headers,
            # Tamaño de la respuesta: junto al código y el título forma la "huella"
            # que permite reconocer la página por defecto de un balanceador.
            "longitud": len(datos),
            # Cabecera Via y primeras letras del cuerpo: un 503 "unconditional drop
            # overload" con "Via: 1.1 google" es el balanceador diciendo que conoce
            # el nombre pero no tiene backend con capacidad (no un servicio roto).
            "via": r.headers.get("Via", "")[:40],
            "cuerpo": _cuerpo_breve(r.status_code, datos, texto),
            "cabeceras": _cabeceras_seguridad(r),
            "cookies": _cookies(r),
            "firma": huella_servicio_abandonado(r.status_code, texto),
        }
    return None


# Mensajes con los que un balanceador basado en Envoy (GCP, Istio, Traffic
# Director) responde cuando la ruta existe pero no hay backend que la atienda.
_SENALES_BACKEND_APAGADO = ("unconditional drop overload", "no healthy upstream",
                            "upstream connect error", "upstream request timeout")


def _cuerpo_breve(status: int, datos: bytes, texto: str) -> str:
    """Primeros caracteres del cuerpo en texto plano (solo para respuestas cortas de error)."""
    if status >= 400 and len(datos) <= 512:
        return re.sub(r"\s+", " ", texto[:120]).strip()
    return ""


def _detalle_http(status: int, titulo: str = "", ancho: int = 40) -> str:
    """«HTTP 500 Internal Server Error», sin repetir el código si ya va en el título."""
    titulo = (titulo or "").strip()
    if titulo.startswith(str(status)):
        titulo = titulo[len(str(status)):].lstrip(" -:·|")
    return f"HTTP {status} {titulo[:ancho]}".strip()


def _backend_apagado(resp: Dict) -> bool:
    """¿El 5xx viene del balanceador por falta de backend, no de un servicio roto?"""
    if not resp or int(resp.get("status") or 0) not in (502, 503):
        return False
    cuerpo = (resp.get("cuerpo") or "").lower()
    return any(s in cuerpo for s in _SENALES_BACKEND_APAGADO)


def probe_default_response(ip: str, domain: str, port: int = 443, timeout: float = 5.0,
                           session=None) -> Optional[Dict]:
    """Qué devuelve una IP compartida cuando se le pide un host que NO existe.

    Un balanceador (GCP, nginx ingress, ALB…) sirve decenas de nombres desde la
    misma IP y, para los que no tiene configurados, responde siempre lo mismo:
    un 403/404 genérico, una página por defecto… Esa respuesta es su "huella".
    Si un nombre REAL de nuestro DNS recibe exactamente esa misma huella, el
    balanceador no lo conoce: el registro DNS está huérfano y se puede borrar.

    Se pide con un nombre aleatorio del propio dominio en la cabecera Host (los
    balanceadores enrutan por Host), sin tocar DNS.
    """
    session = session or probe_session()
    sufijo = "".join(random.choices(string.ascii_lowercase + string.digits, k=10))
    falso = f"osint-sonda-{sufijo}.{domain}"
    scheme = "https" if port in _TLS_PORTS else "http"
    try:
        r = session.get(f"{scheme}://{ip}:{port}/", headers={"Host": falso},
                        timeout=timeout, allow_redirects=False, verify=False, stream=True)
    except Exception:  # noqa: BLE001
        return None
    datos = _leer_cuerpo(r, timeout * 3)
    texto = _texto_cuerpo(r, datos)
    return {"status": r.status_code, "titulo": _titulo(texto), "longitud": len(datos),
            "redirect": r.headers.get("Location", "")[:160], "sonda": falso,
            "server": r.headers.get("Server", "")[:80], "cuerpo": _cuerpo_breve(r.status_code, datos, texto)}


def _mismo_cuerpo(resp: Dict, huella: Dict, host: str) -> bool:
    """¿Dicen lo mismo dos respuestas de error cortas? (sin contar el nombre pedido, que va dentro a veces)"""
    a = (resp.get("cuerpo") or "").lower().replace(host.lower(), "*")
    b = (huella.get("cuerpo") or "").lower().replace(huella.get("sonda", "\0").lower(), "*")
    if a and b and max(int(resp.get("longitud", 0)), int(huella.get("longitud", 0))) > 100:
        # Solo se guarda el principio, y con nombres de distinto largo no se corta en el mismo sitio.
        n = min(len(a), len(b))
        a, b = a[:n], b[:n]
    return a == b


def _misma_huella(resp: Dict, huella: Dict, host: str = "") -> bool:
    """¿La respuesta de un host coincide con la respuesta por defecto de su IP?

    Se exige que coincidan código, título, servidor, texto del error (si es corto)
    y tamaño (±24 bytes). El tamaño solo no basta: el 404 JSON de una API viva y
    el «404 page not found» del balanceador se llevan tres bytes. En una
    redirección por defecto el destino lleva el nombre pedido, así que se
    compara sustituyendo el nombre de la sonda por el host real.
    """
    if not resp or not huella:
        return False
    if resp.get("status") != huella.get("status"):
        return False
    if (resp.get("titulo") or "") != (huella.get("titulo") or ""):
        return False
    if resp.get("status") in (301, 302, 303, 307, 308):
        esperado = (huella.get("redirect") or "").replace(huella.get("sonda", "\0"), host)
        return bool(esperado) and (resp.get("redirect") or "") == esperado
    # Las huellas de inventarios antiguos no llevan ni servidor ni cuerpo.
    if "server" in huella and (resp.get("server") or "") != huella["server"]:
        return False
    if "cuerpo" in huella and not _mismo_cuerpo(resp, huella, host):
        return False
    return abs(int(resp.get("longitud", 0)) - int(huella.get("longitud", 0))) <= 24


_DETALLE_TLS_SIN_SONDA = "HTTPS operativo (certificado válido); la raíz no contestó a la sonda a tiempo"


def _tls_valido(activo: Dict) -> bool:
    """El 443 negocia TLS con un certificado válido para el nombre.

    Si es así, el HTTPS existe aunque la sonda HTTP no haya recibido la raíz
    a tiempo (CDN de ficheros, portadas pesadas…): no es un "sin HTTPS".
    """
    tls = activo.get("tls") or {}
    return bool(tls.get("comprobado") and tls.get("valido") and not tls.get("problema"))


def _host_de_url(url: str) -> str:
    m = re.match(r"https?://([^/:?#]+)", url or "")
    return m.group(1).lower().rstrip(".") if m else ""


def classify_web_state(activo: Dict, huellas: Dict[str, Dict], propios: Sequence[str] = ()) -> Dict:
    """Resume en una palabra cómo responde el servicio web de un activo.

        ok                 → 2xx en 443 (o en 80 si no hay 443)
        redirige           → 3xx dentro del mismo dominio (http→https, www…)
        migrado            → 3xx a otro dominio PROPIO (p. ej. ejemplo.com → ejemplo.net)
        redirige_fuera     → 3xx a un dominio ajeno
        sin_backend        → responde la página por defecto del balanceador (DNS huérfano)
        sitio_por_defecto  → responde el sitio por defecto de la IP (sin configuración propia)
        restringido        → 401/403 propio (no es la huella por defecto)
        sin_contenido      → 404/410 en la raíz
        caido              → 5xx o puerto web abierto que no contesta
        backend_apagado    → el balanceador conoce el nombre pero no tiene backend
                             con capacidad (503 "unconditional drop overload" de GCP)
        solo_http          → 80 responde y 443 no
        sin_web            → resuelve pero no hay servicio web
        no_resuelve        → sin IP
    """
    if not activo.get("resuelve"):
        return {"estado": "no_resuelve", "detalle": ""}
    por_puerto = {}
    for h in activo.get("http", []) or []:
        try:
            puerto = int(h["url"].rsplit(":", 1)[1].rstrip("/"))
        except (ValueError, IndexError):
            continue
        por_puerto[puerto] = h
    puertos_abiertos = {p["puerto"] for p in activo.get("puertos_abiertos", []) or []}
    r443, r80 = por_puerto.get(443), por_puerto.get(80)
    ip = (activo.get("ips") or [""])[0]
    huella = huellas.get(f"{ip}:443") if ip else None
    huella80 = huellas.get(f"{ip}:80") if ip else None
    host = activo["host"]
    dominio = activo.get("_dominio", "")
    propios = [p for p in propios if p] or ([dominio] if dominio else [])

    def _destino(location: str) -> str:
        """'mismo' | 'propio' | 'ajeno' según a dónde apunte la redirección."""
        dest = _host_de_url(location)
        if not dest:
            return "mismo"
        if dest in (host, "www." + host) or host == "www." + dest:
            return "mismo"
        if dominio and (dest == dominio or dest.endswith("." + dominio)):
            return "mismo"
        if any(dest == d or dest.endswith("." + d) for d in propios):
            return "propio"
        return "ajeno"

    # Si el sondeo HTTP de 443 no llegó a tiempo pero la comprobación TLS sí
    # negoció un certificado válido, el servicio HTTPS existe: no es "solo HTTP".
    tls = activo.get("tls") or {}
    if r443 is None and tls.get("comprobado") and tls.get("valido"):
        if r80 and r80.get("status") in (301, 302, 307, 308) and _destino(r80.get("redirect", "")) == "mismo":
            return {"estado": "ok", "detalle": "HTTPS responde (TLS válido); sondeo HTTP de 443 sin respuesta a tiempo"}
        if not r80:
            return {"estado": "ok", "detalle": "HTTPS responde (TLS válido); sondeo HTTP sin respuesta a tiempo"}

    principal = r443 or r80
    if principal is None:
        if 443 in puertos_abiertos or 80 in puertos_abiertos:
            return {"estado": "caido", "detalle": "puerto web abierto pero sin respuesta HTTP"}
        if activo.get("tras_cdn"):
            return {"estado": "sin_web", "detalle": "tras CDN, sin respuesta"}
        return {"estado": "sin_web", "detalle": "sin servicio en 80/443"}

    # Huella del balanceador: la señal más valiosa de todo el inventario. Con un 5xx
    # no dice nada: con el servicio caído, todos los nombres responden igual.
    como_inventado = bool(_misma_huella(r443, huella, host) if r443 else _misma_huella(r80, huella80, host))
    if r443 and como_inventado and huella["status"] < 500:
        if huella["status"] >= 400:
            return {"estado": "sin_backend",
                    "detalle": f"responde la página por defecto del balanceador (HTTP {r443['status']})"}
        return {"estado": "sitio_por_defecto",
                "detalle": f"misma respuesta que un host inexistente (HTTP {r443['status']})"}
    if not r443 and como_inventado and 400 <= huella80["status"] < 500:
        if _tls_valido(activo):
            # Hay HTTPS con certificado para el nombre: lo que diga el :80 no lo deja huérfano.
            return {"estado": "ok", "detalle": _DETALLE_TLS_SIN_SONDA}
        return {"estado": "sin_backend",
                "detalle": f"responde la página por defecto del balanceador en :80 (HTTP {r80['status']})"}

    st = principal.get("status", 0)
    if st in (301, 302, 303, 307, 308):
        loc = principal.get("redirect", "")
        tipo = _destino(loc)
        # http→https del mismo nombre sin nada en 443: el servicio no está.
        if principal is r80 and r443 is None and tipo == "mismo":
            if _tls_valido(activo):
                return {"estado": "ok", "detalle": _DETALLE_TLS_SIN_SONDA}
            return {"estado": "solo_http", "detalle": f"solo responde :80 (redirige a {loc})"}
        if tipo == "propio":
            return {"estado": "migrado", "detalle": loc}
        if tipo == "ajeno":
            return {"estado": "redirige_fuera", "detalle": loc}
        return {"estado": "redirige", "detalle": loc}
    if 200 <= st < 300:
        if r443 is None:
            if _tls_valido(activo):
                return {"estado": "ok", "detalle": _DETALLE_TLS_SIN_SONDA}
            return {"estado": "solo_http", "detalle": "sin HTTPS; responde en :80"}
        return {"estado": "ok", "detalle": principal.get("titulo", "")[:60]}
    if st in (401, 403, 407):
        return {"estado": "restringido", "detalle": f"HTTP {st}" + (" con autenticación" if principal.get("auth") else "")}
    if st in (404, 410):
        return {"estado": "sin_contenido", "detalle": f"HTTP {st} en la raíz"}
    if st >= 500:
        if _backend_apagado(principal):
            return {"estado": "backend_apagado",
                    "detalle": f"el balanceador conoce el nombre pero no tiene backend activo "
                               f"(HTTP {st} «{principal.get('cuerpo', '')[:40]}»)"}
        return {"estado": "caido", "detalle": _detalle_http(st, principal.get("titulo", ""))
                + (", lo mismo que a un nombre inventado" if como_inventado else "")}
    return {"estado": "ok", "detalle": f"HTTP {st}"}


def _distingue_nombres(activos: List[Dict], ip: str, huellas: Dict[str, Dict]) -> bool:
    """¿Algún nombre de la IP recibe una respuesta distinta a la de un nombre inventado?"""
    for a in activos:
        for h in a.get("http") or []:
            puerto = next((p for p in (443, 80) if h["url"].endswith(f":{p}/")), None)
            huella = huellas.get(f"{ip}:{puerto}")
            if huella and not _misma_huella(h, huella, a["host"]):
                return True
    return False


def _ajustar_sitios_unicos(activos: List[Dict], huellas: Dict[str, Dict],
                           balanceadores: Sequence[str] = ()) -> None:
    """Corrige el falso huérfano y el falso "sitio por defecto" de los servidores de un solo sitio.

    "Responde igual que un nombre inventado" solo delata un nombre sin
    configurar cuando el servidor distingue nombres: si en la misma IP hay
    otro nombre que responde distinto. Un servidor con un único sitio
    (intranet.ejemplo.com: 302 → /login a cualquier Host) responde lo mismo a todo
    y NO está sin configurar. La excepción es una huella vacía (200 sin
    cuerpo ni título ni redirección): eso no es un sitio, es la ausencia de
    uno, y se mantiene como "sitio por defecto" aunque no haya otro nombre.

    Lo mismo con los errores: una API que da 404 en la raíz, o un panel que pide
    contraseña, se lo dice a cualquier Host. Salvo en `balanceadores` (IPs que la
    casa declara como tales), sin otro nombre con respuesta propia no se puede
    hablar de huérfano: el activo queda con el estado de su respuesta y con
    `responde_igual_a_todo` (el código HTTP) para que la higiene lo cuente.
    """
    por_ip: Dict[str, List[Dict]] = {}
    for a in activos:
        if a.get("ips"):
            por_ip.setdefault(a["ips"][0], []).append(a)
    for ip, lista in por_ip.items():
        huerfanos = [a for a in lista if a.get("estado_web") == "sin_backend"]
        if huerfanos and ip not in balanceadores and not _distingue_nombres(lista, ip, huellas):
            for a in huerfanos:
                web = classify_web_state(a, {})
                a["responde_igual_a_todo"] = next(h["status"] for p in (443, 80) for h in a["http"]
                                                  if h["url"].endswith(f":{p}/"))
                a["estado_web"] = web["estado"]
                a["estado_web_detalle"] = (f"{web['detalle']}; la IP responde lo mismo a cualquier nombre, así que "
                                           "no se puede saber si este está configurado")
        huella = huellas.get(f"{ip}:443") or huellas.get(f"{ip}:80") or {}
        vacia = (not huella.get("titulo") and not huella.get("redirect")
                 and int(huella.get("longitud") or 0) == 0)
        if vacia:
            continue
        estados = {a.get("estado_web") for a in lista}
        if "sitio_por_defecto" not in estados or (estados - {"sitio_por_defecto", "no_resuelve"}):
            continue  # hay nombres con respuesta propia: el servidor sí distingue
        for a in lista:
            if a.get("estado_web") == "sitio_por_defecto":
                a["estado_web"] = "ok"
                a["estado_web_detalle"] = ("servidor de un solo sitio: responde igual a cualquier nombre "
                                           f"(HTTP {huella.get('status')}"
                                           + (f" → {huella.get('redirect')}" if huella.get("redirect") else "")
                                           + ")")


def tls_names(ip: str, port: int = 443, timeout: float = 5.0) -> List[str]:
    """Nombres del certificado TLS presentado por una IP (CN + SAN).

    Un certificado puede delatar activos que no aparecen en ninguna fuente
    pasiva: el servidor lo entrega aunque el nombre no esté publicado.

    El certificado se pide en binario y se decodifica aparte: sin verificación,
    `getpeercert()` devuelve siempre un diccionario vacío y esta búsqueda no
    podía encontrar nunca nada.
    """
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=None) as ssock:
                der = ssock.getpeercert(binary_form=True)
        return nombres_de_certificado(der) if der else []
    except Exception:  # noqa: BLE001
        return []


def nombres_de_certificado(der: bytes) -> List[str]:
    """Nombres DNS (CN + SAN) de un certificado en DER, sin comodín ni duplicados."""
    cert = _decode_cert_unverified(der)
    names = [v for campo in cert.get("subject", ()) for k, v in campo if k == "commonName"]
    names += [v for tipo, v in cert.get("subjectAltName", ()) if tipo == "DNS"]
    return sorted({n.lower().removeprefix("*.").rstrip(".") for n in names if n})


# ============================================================
# Certificados TLS
# ============================================================
def _cert_name_matches(host: str, names: Sequence[str]) -> bool:
    """¿Alguno de los nombres del certificado cubre `host`? (comodín de un nivel)."""
    host = host.lower()
    for n in names:
        n = n.lower()
        if n == host:
            return True
        if n.startswith("*."):
            base = n[2:]
            if host.endswith("." + base) and "." not in host[: -(len(base) + 1)]:
                return True
    return False


def _decode_cert_unverified(der: bytes) -> Dict:
    """Decodifica un certificado DER sin verificarlo (vía la utilidad interna de ssl).

    Python solo rellena getpeercert() cuando la verificación ha tenido éxito;
    para un certificado caducado o autofirmado hay que decodificarlo aparte.
    """
    pem = ssl.DER_cert_to_PEM_cert(der)
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
        fh.write(pem)
        ruta = fh.name
    try:
        return ssl._ssl._test_decode_cert(ruta)  # type: ignore[attr-defined]
    finally:
        try:
            os.unlink(ruta)
        except OSError:
            pass


def _fill_cert_fields(out: Dict, cert: Dict, host: str) -> None:
    names: List[str] = []
    for field in cert.get("subject", ()):
        for k, v in field:
            if k == "commonName":
                out["cn"] = v
                names.append(v)
    for typ, val in cert.get("subjectAltName", ()):
        if typ == "DNS":
            names.append(val)
    out["nombres"] = sorted({n.lower() for n in names})
    out["wildcard"] = any(n.startswith("*.") for n in out["nombres"])
    out["cubre_nombre"] = _cert_name_matches(host, out["nombres"])
    emisor = {}
    for field in cert.get("issuer", ()):
        for k, v in field:
            emisor[k] = v
    out["emisor"] = emisor.get("organizationName") or emisor.get("commonName") or ""
    out["autofirmado"] = cert.get("issuer") == cert.get("subject")
    try:
        caduca = _dt.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        out["caduca_el"] = caduca.strftime("%Y-%m-%d")
        ahora = _dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None)
        out["dias_restantes"] = (caduca - ahora).days
    except (KeyError, ValueError):
        pass


_TLS_VACIO = {"comprobado": False, "valido": False, "problema": "", "caduca_el": "",
              "dias_restantes": None, "emisor": "", "cn": "", "nombres": [],
              "cubre_nombre": None, "autofirmado": False, "wildcard": False,
              # Huella SHA-256 del certificado servido: permite saber si es EL MISMO
              # que aparece en otro sitio (p. ej. subido con su clave a un repositorio).
              "huella": ""}


def check_tls(host: str, port: int = 443, timeout: float = 6.0) -> Dict:
    """Estado del certificado TLS que sirve `host` (conectando con SNI = host).

    Es lo que ve un navegador: si el certificado caduca, no cubre el nombre o
    no es de confianza, el usuario recibe un aviso. Devuelve `problema` vacío
    si todo es correcto, o una explicación corta en caso contrario.
    """
    out = {**_TLS_VACIO, "nombres": []}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                cert = ss.getpeercert()
                out["huella"] = hashlib.sha256(ss.getpeercert(binary_form=True) or b"").hexdigest()
        out["comprobado"], out["valido"] = True, True
        _fill_cert_fields(out, cert, host)
        if out["dias_restantes"] is not None and out["dias_restantes"] <= 15:
            out["problema"] = f"caduca en {out['dias_restantes']} días ({out['caduca_el']})"
        return out
    except ssl.SSLCertVerificationError as e:
        out["comprobado"] = True
        motivo = (getattr(e, "verify_message", "") or str(e)).lower()
    except ssl.SSLError as e:
        out["comprobado"] = True
        out["problema"] = f"fallo en la negociación TLS ({str(e)[:60]})"
        return out
    except (socket.timeout, TimeoutError):
        out["problema"] = f"sin respuesta en {port}"
        return out
    except OSError as e:
        out["problema"] = f"sin TLS en {port} ({type(e).__name__})"
        return out

    # La verificación ha fallado: segunda conexión SIN verificar para poder
    # explicar por qué (caducado, nombre no cubierto, autofirmado…).
    ctx2 = ssl.create_default_context()
    ctx2.check_hostname = False
    ctx2.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            with ctx2.wrap_socket(s, server_hostname=host) as ss:
                der = ss.getpeercert(binary_form=True)
        if der:
            out["huella"] = hashlib.sha256(der).hexdigest()
            _fill_cert_fields(out, _decode_cert_unverified(der), host)
    except Exception:  # noqa: BLE001
        pass

    if "expired" in motivo or (out["dias_restantes"] is not None and out["dias_restantes"] < 0):
        out["problema"] = f"CADUCADO el {out['caduca_el'] or '?'}"
    elif "hostname mismatch" in motivo or "doesn't match" in motivo or out["cubre_nombre"] is False:
        out["problema"] = ("no cubre el nombre (certificado para "
                           + (", ".join(out["nombres"][:3]) or "otro nombre") + ")")
    elif "self" in motivo and "signed" in motivo:
        out["autofirmado"] = True
        out["problema"] = "autofirmado"
    elif "unable to get local issuer" in motivo or "unable to get issuer" in motivo:
        out["problema"] = "cadena incompleta o CA no reconocida (falta el intermedio)"
    else:
        out["problema"] = f"no verificable ({motivo[:60]})"
    return out


# ============================================================
# Riesgo
# ============================================================
_RIESGO_ORDEN = {"critico": 3, "alto": 2, "medio": 1, "bajo": 0, "": 0}
_RIESGO_NOMBRE = {3: "CRÍTICO", 2: "ALTO", 1: "MEDIO", 0: "BAJO"}
# Nivel de un activo propio cuyos puertos no se han mirado y sin histórico: no es
# «BAJO», es que no se sabe.
SIN_EVALUAR = "SIN EVALUAR"

# Paneles que no deberían verse desde Internet, por el título de la página. Como
# palabra entera: buscados como trozo, «consul» casaba con «Consulta tu factura» y
# «argo» con «Cargo», y una web normal salía con riesgo ALTO.
_PANELES = ("grafana", "kibana", "jenkins", "portainer", "rabbitmq", "argo cd", "argocd", "argo",
            "nexus", "harbor", "phpmyadmin", "adminer", "traefik", "consul", "minio", "prometheus",
            "swagger", "index of /", "plesk", "cpanel", "webmin", "proxmox")
_RE_PANEL = re.compile(r"(?<![a-záéíóúñ])(" + "|".join(re.escape(p) for p in _PANELES) + r")(?![a-záéíóúñ])")


def _fecha_corta(ts: str) -> str:
    """2026-01-02 09:00:00 → 02-01-2026."""
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})", ts or "")
    return f"{m.group(3)}-{m.group(2)}-{m.group(1)}" if m else (ts or "fecha desconocida")


def marcar_maquinas_de_produccion(activos: List[Dict]) -> None:
    """Un puerto es de la máquina, no del nombre: si en todas las IP de un nombre de pruebas
    la mayoría de los nombres son de producción, sus puertos se valoran como los de producción."""
    cuenta: Dict[str, List[int]] = {}
    for a in activos:
        for ip in a.get("ips") or []:
            cuenta.setdefault(ip, [0, 0])[bool(a["entorno_info"].get("no_productivo"))] += 1
    for a in activos:
        ips = a.get("ips") or []
        if a["entorno_info"].get("no_productivo") and ips and all(cuenta[ip][0] > cuenta[ip][1] for ip in ips):
            a["entorno_info"]["maquina_de_produccion"] = True


def evaluar_riesgo(activo: Dict) -> Dict:
    """Asigna nivel de riesgo a un activo y explica POR QUÉ, en lenguaje llano.

    La lógica que importa: el riesgo de un puerto no es absoluto, depende del
    entorno. Un 6443 es crítico siempre; un 8080 es medio en producción pero
    alto en un `devel` porque ahí suele no haber ni autenticación ni WAF.
    """
    motivos: List[str] = []
    nivel = 0
    entorno = activo.get("entorno_info", {})
    no_prod = entorno.get("no_productivo", False)
    puertos_no_prod = no_prod and not entorno.get("maquina_de_produccion")
    puertos = list(activo.get("puertos_abiertos", []) or [])
    # Los puertos que hoy no se han podido mirar valen por lo último que se supo de
    # ellos, también si otros sí se miraron: no haber mirado no convierte un puerto
    # crítico en riesgo bajo.
    hoy = {p["puerto"] for p in puertos}
    historicos = [p for p in activo.get("puertos_historicos") or [] if p["puerto"] not in hoy]
    puertos += historicos

    for p in puertos:
        base = _RIESGO_ORDEN.get(p.get("riesgo_base", ""), 0)
        # Un servicio no-web abierto en un entorno no productivo sube un escalón:
        # ahí no suele haber ni autenticación ni WAF delante.
        if puertos_no_prod and p["puerto"] not in (80, 443) and base < 3:
            base += 1
        if base > nivel:
            nivel = base
        if base >= 2:
            if p.get("visto_el"):
                motivos.append(f"puerto {p['puerto']} visto abierto el {_fecha_corta(p['visto_el'])}, "
                               f"no comprobado hoy ({p['servicio']})"
                               + (" · la IP ha cambiado desde entonces" if p.get("otra_ip") else ""))
            else:
                motivos.append(f"puerto {p['puerto']} abierto ({p['servicio']})")

    if no_prod and puertos:
        etiqueta = activo["entorno_info"].get("etiqueta_detectada", "")
        solo_web = all(p["puerto"] in (80, 443) for p in puertos)
        if solo_web:
            # Un entorno de desarrollo publicado por web es habitual y no es en
            # sí mismo un fallo: se deja constancia y se mantiene en MEDIO para
            # que no ahogue a los hallazgos que sí requieren acción. Si el sondeo
            # HTTP encuentra un panel detrás, las reglas de abajo lo suben solas.
            motivos.append(f"entorno no productivo publicado en web (‘{etiqueta}’)")
            nivel = max(nivel, 1)
        elif not puertos_no_prod:
            motivos.append(f"entorno no productivo (‘{etiqueta}’) en una máquina que es sobre todo de producción")
            nivel = max(nivel, 1)
        else:
            motivos.append(
                f"entorno no productivo con servicios NO web accesibles desde Internet (‘{etiqueta}’)"
                + (", según el último barrido" if all(p.get("visto_el") for p in puertos
                                                      if p["puerto"] not in (80, 443)) else ""))
            nivel = max(nivel, 2)
    if activo.get("entorno_info", {}).get("es_infra") and no_prod:
        motivos.append("infraestructura interna (k8s/CI/registry) en entorno no productivo")
        nivel = max(nivel, 1)
    if entorno.get("nombre_interno"):
        # Deja constancia sin subir el riesgo: el nombre solo da pistas.
        motivos.append("nombre de red interna a la vista de cualquiera"
                       + (" en los registros públicos de certificados"
                          if {"certspotter", "crt.sh", "crtsh"} & set(activo.get("fuentes") or []) else ""))
    if activo.get("cname_colgante"):
        motivos.append("CNAME apunta a un destino inexistente (riesgo de secuestro de subdominio)")
        nivel = max(nivel, 2)

    if activo.get("cname_reclamable"):
        rec = activo["cname_reclamable"]
        motivos.append(f"CNAME a un recurso borrado de {rec.get('servicio', '?')} ({rec.get('cname', '?')}): "
                       + ("otra persona puede crearlo y publicar con nuestro nombre" if rec.get("reclamable") != "posible"
                          else f"otra persona podría crearlo con nuestro nombre ({rec.get('nota') or 'según el proveedor'})"))
        nivel = max(nivel, 2)
    elif activo.get("servicio_abandonado"):
        rec = activo["servicio_abandonado"]
        motivos.append(f"CNAME a un recurso borrado de {rec.get('servicio', '?')} ({rec.get('cname', '?')}): "
                       f"registro muerto, nadie más puede reclamarlo ({rec.get('nota', '')})")
        nivel = max(nivel, 1)
    for f in activo.get("ficheros_expuestos") or []:
        motivos.append(f"fichero sensible publicado en {f.get('url', '?')} ({f.get('que', '')})")
        nivel = 3
    # Puertos que ven otros (Shodan, Netlas, un nmap anterior) y nuestro barrido no
    # ha confirmado: se dicen, pero no pasan de MEDIO porque pueden estar cerrados ya.
    ajenos = sorted({p["puerto"] for p in activo.get("puertos_externos") or []
                     if not p.get("confirmado") and p["puerto"] not in (80, 443)}
                    - {p["puerto"] for p in puertos})
    if ajenos:
        motivos.append("puertos vistos desde fuera y sin confirmar por nuestro barrido: "
                       + ", ".join(str(x) for x in ajenos[:10]))
        nivel = max(nivel, 1)

    # Certificado: lo que ve el navegador del cliente.
    tls = activo.get("tls") or {}
    if tls.get("comprobado") and tls.get("problema"):
        p = tls["problema"]
        if p.startswith("CADUCADO"):
            motivos.append(f"certificado TLS {p}")
            nivel = max(nivel, 2)
        elif p.startswith("caduca en"):
            motivos.append(f"certificado TLS {p}")
            nivel = max(nivel, 1)
        elif p.startswith("no cubre") or p.startswith("autofirmado") or p.startswith("cadena"):
            motivos.append(f"certificado TLS {p}")
            nivel = max(nivel, 1)

    # Nombre de un entorno en el balanceador del otro: o el nombre engaña o el
    # despliegue está donde no toca. En ambos casos hay que mirarlo.
    incoh = activo.get("entorno_info", {}).get("incoherencia", "")
    if incoh:
        motivos.append(incoh)
        nivel = max(nivel, 1)
    for h in activo.get("http", []) or []:
        if h.get("status") in (401, 403) and h["url"].split(":")[-1].rstrip("/") not in ("80", "443"):
            motivos.append(f"servicio con autenticación en {h['url']}")
        if h.get("status") == 200 and h.get("titulo"):
            m = _RE_PANEL.search(h["titulo"].lower())
            if m:
                motivos.append(f"panel ‘{h['titulo']}’ accesible en {h['url']}")
                nivel = max(nivel, 3 if m.group(1) in ("phpmyadmin", "adminer", "webmin",
                                                       "proxmox", "index of /") else 2)

    # Activo propio con IP cuyos puertos no se han mirado y del que tampoco hay
    # histórico: decir «BAJO» sería inventárselo.
    sin_mirar = (activo.get("puertos_comprobados") is False and activo.get("resuelve")
                 and not historicos and not activo.get("barrido_no_procede"))
    if sin_mirar:
        motivos.append(f"puertos sin comprobar ({activo.get('barrido_motivo') or 'no se barrieron'})"
                       " y sin histórico")
        if nivel == 0:
            return {"nivel": SIN_EVALUAR, "nivel_num": 0, "motivos": list(dict.fromkeys(motivos))}

    return {
        "nivel": _RIESGO_NOMBRE.get(nivel, "BAJO"),
        "nivel_num": nivel,
        "motivos": list(dict.fromkeys(motivos)),
    }


# Nubes genéricas: en ellas sí puede haber máquinas nuestras. Todo lo demás que
# devuelva la heurística de CNAME (Microsoft 365, Shopify, Zendesk, Vercel…) es
# un servicio de terceros que gestionamos pero no alojamos.
_IAAS_GENERICOS = {"AWS", "Google Cloud", "Azure", "Oracle Cloud", "DigitalOcean",
                   "Linode", "Hetzner", "OVH", "IONOS", "Vultr", "Scaleway", "Contabo",
                   "Alibaba Cloud", "desconocido", ""}


_FUENTE_PROPIA = "nuestro barrido"


def puertos_historicos(output_dir: str, dominio: str) -> Dict[str, Dict]:
    """Últimos puertos abiertos conocidos de cada host: {host: {ips, puertos: {n: fecha}}}.

    Sale del histórico (intel.db), abierto en solo lectura. Sin histórico, o si no
    se puede leer, devuelve {} y el activo quedará «sin evaluar», no «BAJO».
    """
    ruta = pathlib.Path(output_dir or ".").resolve() / "intel.db"
    if not ruta.is_file():
        return {}
    out: Dict[str, Dict] = {}
    try:
        conn = sqlite3.connect(ruta.as_uri() + "?mode=ro", uri=True, timeout=10)
        try:
            for host, port, visto, ips in conn.execute(
                    "SELECT p.host, p.port, p.last_seen, a.ips FROM asset_ports p "
                    "JOIN assets a ON a.host = p.host WHERE a.domain = ?", (dominio,)):
                e = out.setdefault(host, {"ips": set((ips or "").split()), "puertos": {}})
                e["puertos"][int(port)] = visto or ""
        finally:
            conn.close()
    except sqlite3.Error as e:
        log.warning(f"    [!] No se pudo leer el histórico de puertos: {e}")
        return {}
    return out


# ============================================================
# Certificados agrupados y cabeceras por aplicación
# ============================================================
def agrupar_certificados(activos: Sequence[Dict]) -> List[Dict]:
    """Un elemento por CERTIFICADO servido (no por nombre), del que antes caduca al que más dura.

    Renovar un comodín es una tarea aunque lo usen cien nombres. Vale también para
    inventarios antiguos: solo usa el bloque `tls` de cada activo.
    `tercero` = todos sus nombres son de un proveedor externo (lo renueva él).
    """
    grupos: Dict[Tuple, Dict] = {}
    for a in activos:
        t = a.get("tls") or {}
        if not t.get("comprobado") or not (t.get("huella") or t.get("caduca_el")):
            continue
        clave = (t["huella"],) if t.get("huella") else (t.get("cn"), t.get("caduca_el"), t.get("emisor"))
        g = grupos.setdefault(clave, {
            "huella": t.get("huella", ""), "cn": t.get("cn", ""), "emisor": t.get("emisor", ""),
            "caduca_el": t.get("caduca_el", ""), "dias_restantes": t.get("dias_restantes"),
            "nombres": list(t.get("nombres") or [])[:20], "wildcard": bool(t.get("wildcard")),
            "autofirmado": bool(t.get("autofirmado")),
            "hosts": [], "no_cubre": [], "sin_backend": [], "tercero": True})
        g["hosts"].append(a["host"])
        if t.get("cubre_nombre") is False:
            g["no_cubre"].append(a["host"])
        if a.get("estado_web") == "sin_backend":
            g["sin_backend"].append(a["host"])
        if not a.get("es_tercero"):
            g["tercero"] = False
    for g in grupos.values():
        for clave in ("hosts", "no_cubre", "sin_backend"):
            g[clave] = sorted(set(g[clave]))
        g["total_hosts"] = len(g["hosts"])
        # Los que de verdad dependen de renovarlo: el certificado vale para ellos.
        g["dependen"] = len(set(g["hosts"]) - set(g["no_cubre"]))
    return sorted(grupos.values(), key=lambda g: (g["dias_restantes"] is None, g["dias_restantes"] or 0, g["cn"]))


def resumen_cabeceras(activos: Sequence[Dict]) -> List[Dict]:
    """Cabeceras de seguridad que faltan, por APLICACIÓN y no por nombre.

    Una aplicación = misma IP, título y servidor. Solo cuentan las páginas HTTPS
    que se sirven (200): en una redirección o un error no dicen nada de la web.
    """
    grupos: Dict[Tuple, Dict] = {}
    for a in activos:
        if a.get("es_tercero"):
            continue
        for h in a.get("http") or []:
            if h.get("status") != 200 or not str(h.get("url", "")).startswith("https://") or "cabeceras" not in h:
                continue
            cab = h["cabeceras"]
            faltan = [nombre for clave, nombre in _CABECERAS_SEGURIDAD if not cab.get(clave)]
            # CSP con frame-ancestors sustituye a X-Frame-Options en cualquier navegador actual.
            if "X-Frame-Options" in faltan and "frame-ancestors" in (cab.get("csp") or "").lower():
                faltan.remove("X-Frame-Options")
            flojas = sorted({c["nombre"] for c in h.get("cookies") or [] if not c["secure"] or not c["httponly"]})
            clave = ((a.get("ips") or [""])[0], h.get("titulo", ""), h.get("server", ""), tuple(faltan), tuple(flojas))
            g = grupos.setdefault(clave, {"aplicacion": h.get("titulo") or "(sin título)", "ip": clave[0],
                                          "hosts": [], "faltan": faltan, "cookies_sin_proteger": flojas})
            g["hosts"].append(a["host"])
    out = [dict(g, hosts=sorted(set(g["hosts"]))) for g in grupos.values()
           if g["faltan"] or g["cookies_sin_proteger"]]
    return sorted(out, key=lambda g: (-len(g["faltan"]), -len(g["hosts"]), g["ip"]))


# Ficheros que delatan un despliegue mal hecho. Se valida el CONTENIDO: muchas webs
# contestan 200 con su portada a cualquier ruta.
_RE_VARIABLE = re.compile(r"^\s*(?:export\s+)?[A-Z][A-Z0-9_]{2,}\s*=\s*\S", re.M)


def _es_git(status: int, texto: str) -> str:
    t = texto.strip()
    if status == 200 and (t.startswith("ref: refs/") or re.fullmatch(r"[0-9a-f]{40}", t)):
        return "repositorio git descargable"
    return ""


def _es_env(status: int, texto: str) -> str:
    n = len(_RE_VARIABLE.findall(texto))
    # Nunca se guarda ni el nombre ni el valor de las variables: solo cuántas hay.
    return (f"fichero de configuración con {n} variable(s)"
            if status == 200 and n >= 2 and "<html" not in texto.lower() else "")


_FICHEROS_EXPUESTOS = (("/.git/HEAD", _es_git), ("/.env", _es_env))


def _base_web(url: str) -> str:
    """Dirección base de una web sondeada, sin el puerto si es el habitual de su esquema."""
    base = url.rstrip("/")
    for esquema, puerto in (("https://", ":443"), ("http://", ":80")):
        if base.startswith(esquema):
            base = base.removesuffix(puerto)
    return base


def leer_security_txt(base: str, timeout: float = 5.0, session=None) -> Dict:
    """/.well-known/security.txt (RFC 9116): a quién avisar de un fallo de seguridad.

    Que falte no es una fuga: se anota aparte de los ficheros expuestos. Un bloqueo o
    un corte es «sin comprobar», no «falta».
    """
    url = f"{base}/.well-known/security.txt"
    out = {"url": url, "estado": "sin comprobar", "caduca": "", "detalle": ""}
    try:
        r = (session or probe_session()).get(url, timeout=timeout, allow_redirects=False, verify=False, stream=True)
        texto = _texto_cuerpo(r, _leer_cuerpo(r, timeout * 2))
    except Exception as e:  # noqa: BLE001
        return dict(out, detalle=type(e).__name__)
    if r.status_code in (301, 302, 303, 307, 308):
        return dict(out, estado="redirige", detalle=(r.headers.get("Location") or "")[:160])
    if r.status_code in (200, 404, 410):
        if r.status_code != 200 or "<html" in texto.lower() or not re.search(r"^Contact:\s*\S", texto, re.M | re.I):
            return dict(out, estado="falta")
        m = re.search(r"^Expires:\s*(\d{4}-\d{2}-\d{2})", texto, re.M | re.I)
        if not m:
            return dict(out, estado="sin fecha de caducidad")
        return dict(out, estado="caducado" if m.group(1) < time.strftime("%Y-%m-%d") else "publicado", caduca=m.group(1))
    return dict(out, detalle=f"HTTP {r.status_code}")


def buscar_ficheros_expuestos(host: str, timeout: float = 5.0, session=None, fallos: List[str] = None,
                              base: str = "") -> List[Dict]:
    """Pide /.git/HEAD y /.env a una web propia. Devuelve solo lo validado por contenido.
    `base` es su dirección si no es https://host. En `fallos` se anotan las direcciones
    que no contestaron: de esas no se sabe nada."""
    session = session or probe_session()
    out = []
    for ruta, valida in _FICHEROS_EXPUESTOS:
        url = f"{base or 'https://' + host}{ruta}"
        try:
            r = session.get(url, timeout=timeout, allow_redirects=False, verify=False, stream=True)
        except Exception:  # noqa: BLE001
            if fallos is not None:
                fallos.append(url)
            continue
        que = valida(r.status_code, _texto_cuerpo(r, _leer_cuerpo(r, timeout * 2)))
        if que:
            out.append({"url": url, "que": que})
    return out


# ============================================================
# Inventario
# ============================================================
class AssetInventory:
    """Construye el listado de activos del dominio con su hosting y su exposición."""

    def __init__(self, domain: str, hosts: Sequence[str], sources: Dict = None,
                 threads: int = 20, port_profile: str = "estandar",
                 scan_ports: bool = True, cache_dir: str = "outputs",
                 extra_ports: Sequence[int] = (), infra: Optional[KnownInfra] = None,
                 check_certs: bool = True, dominios_propios: Sequence[str] = (),
                 puertos_conocidos: Optional[Dict[str, Dict[int, List[str]]]] = None):
        self.domain = domain
        self.output_dir = cache_dir
        # {ip: {puerto: [fuentes]}} de lo que otros han visto abierto (Netlas…). Se
        # suma a InternetDB, al último nmap y al histórico para barrerlos también.
        self.puertos_conocidos = puertos_conocidos or {}
        self.externos: Dict[str, Dict[int, List[str]]] = {}
        self.internetdb: Dict[str, Dict] = {}
        self.historico: Dict[str, Dict] = {}
        self.nmap: Tuple[str, Dict[str, Dict[int, dict]]] = ("", {})     # (fecha, {ip: {puerto: servicio}})
        self.no_barrer: Dict[str, str] = {}      # ip -> por qué no se barre
        self.barrido: Dict[str, Dict] = {}       # ip -> {puertos, errores, extra}
        self.cobertura: Dict[str, Dict] = {}     # fase -> bloque «consulta»
        self.inspectores: List[str] = []         # quién firma el HTTPS de esta red, si no es cada web
        # Infraestructura conocida (balanceadores prod/devel…): permite decir si
        # un nombre se sirve desde donde debería y detectar DNS huérfanos.
        self.infra = infra or KnownInfra()
        self.check_certs = check_certs
        # Otros dominios de la organización: una redirección hacia ellos es una
        # migración (tienda.ejemplo.com → tienda.ejemplo.net), no una fuga.
        self.dominios_propios = sorted({domain, *[d.strip().lower() for d in dominios_propios if d]})
        self.huellas: Dict[str, Dict] = {}
        # El apex siempre forma parte del inventario, aunque discovery no lo liste.
        # Se descartan los comodines y los registros de servicio DNS (_dmarc,
        # _domainkey, _acme-challenge…): son configuración del dominio, no
        # activos con IP, puertos ni proveedor que inventariar.
        self.hosts = sorted({
            h.strip().lower().rstrip(".") for h in list(hosts) + [domain]
            if h and not h.startswith("*.") and not any(
                parte.startswith("_") for parte in h.split("."))
        })
        self.sources = sources or {}
        self.threads = threads
        self.scan_ports = scan_ports
        self.ports = list(PORT_PROFILES.get(port_profile, PORT_PROFILES["estandar"]))
        for p in extra_ports:
            if p not in self.ports:
                self.ports.append(int(p))
        self.port_profile = port_profile
        self.cache_dir = os.path.join(cache_dir, hosting.CACHE_DIRNAME)
        self.ranges: Optional[hosting.CloudRanges] = None
        self.ip_info: Dict[str, Dict] = {}
        self.assets: List[Dict] = []
        self.tls_extra: List[str] = []

    # ---------- 1. resolución ----------
    def _resolve_all(self) -> Dict[str, Dict]:
        log.info(f"[*] Resolviendo {len(self.hosts)} activos (A/AAAA/CNAME)...")
        resultados: Dict[str, Dict] = {}
        for _, res in run_parallel(resolve_host, self.hosts,
                                   max_workers=max(10, self.threads * 2),
                                   label="resolucion"):
            if isinstance(res, dict):
                resultados[res["host"]] = res
        # Segundo intento, con menos prisa, para los que el DNS no contestó: con
        # cientos de consultas a la vez, un timeout suelto es lo normal.
        mudos = [h for h in self.hosts if resultados.get(h, {}).get("estado_dns", "sin_respuesta") == "sin_respuesta"]
        if mudos:
            for _, res in run_parallel(resolve_host, mudos, max_workers=8, label="resolucion_2"):
                if isinstance(res, dict):
                    resultados[res["host"]] = res
        mudos = [h for h in mudos if resultados.get(h, {}).get("estado_dns", "sin_respuesta") == "sin_respuesta"]
        self.cobertura["dns"] = estado.por_cobertura(
            len(self.hosts) - len(mudos), len(self.hosts), f"el DNS no contestó por {len(mudos)} nombre(s)")
        if mudos:
            log.warning(f"    [!] El DNS no contestó por {len(mudos)} nombre(s): quedan sin comprobar, no como borrados")
        vivos = sum(1 for r in resultados.values() if r["ips"] or r["ipv6"])
        log.info(f"    [+] {vivos}/{len(self.hosts)} activos resuelven a una IP")
        return resultados

    # ---------- 2. hosting ----------
    def _classify_ips(self, resoluciones: Dict[str, Dict]) -> None:
        ips: Set[str] = set()
        for r in resoluciones.values():
            ips.update(r["ips"])
            ips.update(r["ipv6"])
        if not ips:
            return
        log.info(f"[*] Clasificando el hosting de {len(ips)} IPs únicas...")
        self.ranges = hosting.CloudRanges(
            self.cache_dir, ttl_hours=float(os.getenv("HOSTING_RANGES_TTL_H", hosting.DEFAULT_TTL_H))
        )
        self.ranges.load()
        # CNAME asociado a cada IP (ayuda a la heurística cuando falla el resto).
        cname_de_ip: Dict[str, str] = {}
        for r in resoluciones.values():
            if r["cnames"]:
                for ip in r["ips"] + r["ipv6"]:
                    cname_de_ip.setdefault(ip, r["cnames"][0])

        def _clasificar(ip: str) -> Dict:
            return hosting.classify_ip(ip, self.ranges, cname=cname_de_ip.get(ip, ""))

        for _, info in run_parallel(_clasificar, sorted(ips),
                                    max_workers=max(10, self.threads),
                                    label="hosting"):
            if isinstance(info, dict):
                self.ip_info[info["ip"]] = info
        resumen = {}
        for info in self.ip_info.values():
            resumen[info["proveedor"]] = resumen.get(info["proveedor"], 0) + 1
        for prov, n in sorted(resumen.items(), key=lambda kv: -kv[1]):
            log.info(f"    [+] {prov}: {n} IP(s)")

    # ---------- 2bis. de quién es cada activo ----------
    def _atribuir(self, r: Dict) -> Dict:
        """Proveedor de un activo y si es de un tercero, a partir de su IP y su CNAME."""
        ips = r["ips"] + r["ipv6"]
        infos = [self.ip_info.get(ip, {"ip": ip, "proveedor": "desconocido"}) for ip in ips]
        # Proveedor del activo: el de su primera IP; si no resuelve a IP pero
        # tiene CNAME, se deduce del CNAME (típico de SaaS de terceros).
        proveedor, servicio, region = "", "", ""
        if infos:
            proveedor = infos[0].get("proveedor", "")
            servicio = infos[0].get("servicio", "")
            region = infos[0].get("region", "")
        # Se mira toda la cadena de alias: un nombre propio intermedio puede acabar
        # en un SaaS. Manda el primer SaaS concreto; si no hay, la primera pista.
        pistas = [h for h in (hosting.provider_from_name(c) for c in
                              list(r.get("cnames") or []) + list(r.get("cadena_cname") or [])) if h]
        hit_cname = next((h for h in pistas if h[0] not in _IAAS_GENERICOS), pistas[0] if pistas else None)
        if (not proveedor or proveedor == "desconocido") and hit_cname:
            proveedor, servicio = hit_cname
        elif hit_cname and infos and infos[0].get("es_cdn") and hit_cname[0] not in hosting.FRONTING_PROVIDERS:
            # La IP es de un CDN, pero el CNAME dice quién hay detrás. Para el
            # inventario interesa el servicio real (Shopify, Zendesk…), no el
            # CDN que lo publica; que está tras un CDN se anota aparte.
            proveedor, servicio = hit_cname
        elif hit_cname and hit_cname[0] not in _IAAS_GENERICOS:
            # La IP cae en los rangos de otro (Azure, AWS…), pero el CNAME dice que
            # es un SaaS concreto (autodiscover → Exchange Online). El SaaS es la
            # atribución útil: no es una máquina nuestra en esa nube.
            proveedor, servicio = hit_cname
        # Un nombre que no resuelve no tiene proveedor que averiguar: decirlo
        # así en el listado es más útil que un "desconocido" ambiguo, que se
        # confundiría con "resuelve pero no hemos sabido atribuirlo".
        if not ips and not r["cnames"]:
            proveedor = "no resuelve"
        propia = any(self.infra.lookup(ip) for ip in r["ips"])
        # Un CNAME/ALIAS a un SaaS o un CDN (CloudFront, M365, Shopify…) es
        # infraestructura de un tercero: no es una "IP desconocida" nuestra.
        # «Google» a secas solo es de Google si lo dicen sus rangos oficiales: por
        # ASN también salen así las IP de clientes de Google Cloud, es decir, las
        # nuestras, y darlas por ajenas las dejaría sin barrer.
        google_ajeno = proveedor == "Google" and not propia and (
            bool(hit_cname) or not infos or infos[0].get("metodo") == "rangos oficiales")
        es_tercero = (bool(infos and infos[0].get("es_cdn"))
                      or bool(hit_cname and hit_cname[0] not in _IAAS_GENERICOS)
                      or proveedor in ("Microsoft 365", "Microsoft", "Cloudflare")
                      or (proveedor in hosting.PROVEEDORES_SOLO_SAAS and not propia)
                      or google_ajeno)
        return {"infos": infos, "proveedor": proveedor, "servicio": servicio, "region": region,
                "hit_cname": hit_cname, "es_tercero": es_tercero}

    def _decidir_alcance(self, resoluciones: Dict[str, Dict]) -> None:
        """Marca las IPs que NO se barren y por qué. Va antes de abrir ninguna conexión.

        Barrer la IP de un CDN, de Microsoft 365 o de un bucket sería barrer al
        proveedor, no a nosotros: máquinas ajenas y fuera de alcance.
        """
        for ip, info in self.ip_info.items():
            if not hosting.ip_publica(ip):
                # Una IP privada en el DNS público (10.x, 192.168.x…) no es un activo
                # de Internet: desde aquí podría alcanzarse una red interna ajena.
                self.no_barrer[ip] = "IP privada o reservada"
            elif info.get("es_cdn"):
                self.no_barrer[ip] = f"tras CDN/WAF ({info.get('proveedor', '?')}): el origen está oculto"
        for r in resoluciones.values():
            at = self._atribuir(r)
            hit = at["hit_cname"]
            # También por el rango oficial de la IP: el dominio raíz no puede llevar
            # CNAME, así que llega al bucket o a GitHub Pages por un registro A o ALIAS.
            servicio = hit[1] if hit else at["servicio"]
            compartido = bool({servicio, at["servicio"]} & hosting.SERVICIOS_COMPARTIDOS)
            if not (at["es_tercero"] or compartido):
                continue
            quien = at["proveedor"] or (hit[0] if hit else "?")
            for ip in r["ips"] + r["ipv6"]:
                if not self.infra.lookup(ip):     # lo declarado como nuestro, es nuestro
                    self.no_barrer.setdefault(ip, f"IP de un tercero ({quien}"
                                              + (f" · {servicio}" if servicio else "") + ")")

    def _barribles(self) -> List[str]:
        return sorted(ip for ip in self.ip_info if ip not in self.no_barrer and ":" not in ip)

    # ---------- 2ter. qué ven otros ----------
    def _vista_externa(self, resoluciones: Dict[str, Dict]) -> None:
        """Reúne los puertos que otras fuentes han visto abiertos en las IPs propias.

        Va ANTES del barrido para comprobarlos uno a uno aunque no estén en el
        perfil: un servicio en un puerto poco común es justo lo que el perfil no ve.
        """
        propias = self._barribles()

        def _anotar(ip: str, puerto, fuente: str) -> None:
            fuentes = self.externos.setdefault(ip, {}).setdefault(int(puerto), [])
            if fuente not in fuentes:
                fuentes.append(fuente)

        for ip in propias:
            for puerto, fuentes in (self.puertos_conocidos.get(ip) or {}).items():
                for f in ([fuentes] if isinstance(fuentes, str) else fuentes):
                    _anotar(ip, puerto, f)
        from .nmap_import import puertos_ultimo_nmap
        self.nmap = fecha_nmap, por_ip = puertos_ultimo_nmap(self.output_dir)
        for ip in propias:
            for puerto in por_ip.get(ip, ()):
                _anotar(ip, puerto, f"nmap del {fecha_nmap}")
        self.historico = puertos_historicos(self.output_dir, self.domain)
        for host, h in self.historico.items():
            for ip in resoluciones.get(host, {}).get("ips", []):
                if ip in propias and ip in h["ips"]:
                    for puerto, visto in h["puertos"].items():
                        _anotar(ip, puerto, f"{_FUENTE_PROPIA} del {_fecha_corta(visto)}")
        if not hosting.internetdb_activo():
            self.cobertura["internetdb"] = estado.consulta(estado.OMITIDO, "INVENTARIO_INTERNETDB=0")
            return
        if not propias:
            self.cobertura["internetdb"] = estado.consulta(estado.OMITIDO, "ninguna IP propia")
            return
        log.info(f"[*] Contrastando {len(propias)} IP(s) propias con Shodan InternetDB (sin clave ni créditos)...")
        self.internetdb = hosting.consultar_internetdb(
            propias, os.path.join(self.output_dir, ".internetdb_cache.json"))
        for ip, d in self.internetdb.items():
            fuente = "Shodan InternetDB" + ("" if d.get("consultado") else f" ({_fecha_corta(d.get('fecha', ''))})")
            for puerto in d.get("puertos") or []:
                _anotar(ip, puerto, fuente)
        buenas = sum(1 for d in self.internetdb.values() if d.get("consultado"))
        motivos = sorted({d["error"] for d in self.internetdb.values() if not d.get("consultado") and d.get("error")})
        self.cobertura["internetdb"] = estado.por_cobertura(buenas, len(propias), ", ".join(motivos))
        if buenas < len(propias):
            log.warning(f"    [!] InternetDB no contestó por {len(propias) - buenas} IP(s): {', '.join(motivos)}")

    # ---------- 3. puertos ----------
    def _scan(self) -> Dict[str, List[Dict]]:
        """Barrido TCP por IP única (no por host: varias webs comparten IP)."""
        if not self.scan_ports:
            self.cobertura["puertos"] = estado.consulta(estado.OMITIDO, "--no-portscan")
            return {}
        motivos: Dict[str, int] = {}
        for ip in self.ip_info:
            m = self.no_barrer.get(ip) or ("solo se barre IPv4" if ":" in ip else "")
            if m:
                motivos[m] = motivos.get(m, 0) + 1
        for m, n in sorted(motivos.items(), key=lambda kv: -kv[1]):
            log.info(f"    [i] {n} IP(s) sin barrer: {m}")
        objetivos = self._barribles()
        if not objetivos:
            self.cobertura["puertos"] = estado.consulta(estado.OMITIDO, "ninguna IP propia que barrer")
            return {}
        extra = {ip: sorted(set(self.externos.get(ip, {})) - set(self.ports)) for ip in objetivos}
        pares = [(ip, p) for ip in objetivos for p in list(self.ports) + extra[ip]]
        log.info(f"[*] Barrido TCP: {len(objetivos)} IPs × {len(self.ports)} puertos "
                 f"(perfil '{self.port_profile}') + {sum(map(len, extra.values()))} vistos por otras fuentes "
                 f"= {len(pares)} comprobaciones")
        timeout = float(os.getenv("PORT_SCAN_TIMEOUT", "2"))
        workers = int(os.getenv("PORT_SCAN_THREADS", "120"))
        abiertos: Dict[str, List[Dict]] = {}
        fallidos: List[Tuple[str, int]] = []

        def _pasada(lista, hilos):
            malos = []
            for par, res in run_parallel(lambda t: scan_port(t[0], t[1], timeout), lista,
                                         max_workers=hilos, label="portscan"):
                if isinstance(res, dict):
                    abiertos.setdefault(par[0], []).append(self._con_nmap(par[0], res))
                elif isinstance(res, Exception):
                    malos.append(par)
            return malos

        fallidos = _pasada(pares, workers)
        if fallidos:
            # Suele ser falta de descriptores con demasiadas conexiones a la vez.
            fallidos = _pasada(fallidos, max(5, workers // 6))
        sin_mirar: Dict[str, Set[int]] = {}
        for ip, p in fallidos:
            sin_mirar.setdefault(ip, set()).add(p)
        for ip in objetivos:
            self.barrido[ip] = {"puertos": len(self.ports) + len(extra[ip]), "errores": len(sin_mirar.get(ip, ())),
                                "extra": extra[ip], "sin_mirar": sin_mirar.get(ip, set())}
        for ip in abiertos:
            abiertos[ip].sort(key=lambda d: d["puerto"])
        self.cobertura["puertos"] = estado.por_cobertura(
            len(pares) - len(fallidos), len(pares), f"{len(fallidos)} puerto(s) sin comprobar por un error local de red")
        if fallidos:
            log.warning(f"    [!] {len(fallidos)} puerto(s) no se pudieron comprobar (error local de red): "
                        "no se dan por cerrados")
        total = sum(len(v) for v in abiertos.values())
        log.info(f"    [+] {total} puerto(s) abierto(s) en {len(abiertos)} IP(s)")
        return abiertos

    def _con_nmap(self, ip: str, desc: Dict) -> Dict:
        fecha, por_ip = self.nmap
        return con_nmap(desc, por_ip.get(ip, {}).get(desc["puerto"]), fecha)

    def _mirado_hoy(self, ips: Sequence[str], puerto: int) -> bool:
        """¿El barrido de hoy supo decir si ese puerto está abierto en todas esas IPs?"""
        barridos = [self.barrido.get(ip) for ip in ips]
        return bool(barridos) and all(b and puerto not in b["sin_mirar"] and (puerto in self.ports or puerto in b["extra"])
                                      for b in barridos)

    def _anotar_puertos(self, activo: Dict) -> None:
        """Qué se sabe de los puertos de un activo y qué no se ha mirado."""
        host, v4 = activo["host"], activo["ips"]
        abiertos = {(p.get("ip"), p["puerto"]) for p in activo["puertos_abiertos"]}
        # Con IPv4 y IPv6, manda la IPv4: es la que se barre.
        fuera = [self.no_barrer[ip] for ip in (v4 or activo["ipv6"]) if ip in self.no_barrer]
        motivo = ""
        if not activo["resuelve"]:
            motivo = "no resuelve"
        elif fuera:
            motivo = fuera[0]
        elif not v4:
            motivo = "solo tiene IPv6, que no se barre"
        elif not self.scan_ports:
            motivo = "escaneo sin barrido de puertos (--no-portscan)"
        elif any(ip not in self.barrido or self.barrido[ip]["errores"] for ip in v4):
            motivo = "error local de red durante el barrido"
        activo["puertos_comprobados"] = not motivo
        activo["barrido_motivo"] = motivo
        # True = no se barre porque no toca (no es una máquina nuestra en Internet).
        activo["barrido_no_procede"] = bool(fuera) or not activo["resuelve"]
        activo["puertos_extra_mirados"] = sorted({p for ip in v4 for p in self.barrido.get(ip, {}).get("extra", [])})
        # Solo lo que han visto OTROS. Lo de nuestros barridos anteriores ha servido
        # para volver a mirarlo; si hoy está cerrado, está cerrado.
        activo["puertos_externos"] = [
            {"ip": ip, "puerto": p, "fuentes": ajenas, "confirmado": (ip, p) in abiertos}
            for ip in v4 for p, fuentes in sorted(self.externos.get(ip, {}).items())
            if (ajenas := [f for f in fuentes if not f.startswith(_FUENTE_PROPIA)])]
        activo["puertos_historicos"] = []
        h = self.historico.get(host)
        if motivo and h and not activo["barrido_no_procede"]:
            cambiada = not (set(v4 + activo["ipv6"]) & h["ips"])
            ip = v4[0] if v4 else ""
            for p, visto in sorted(h["puertos"].items()):
                if not self._mirado_hoy(v4, p):         # el que se miró y está cerrado, está cerrado
                    activo["puertos_historicos"].append(
                        dict(self._con_nmap(ip, describir_puerto(ip, p)), visto_el=visto, otra_ip=cambiada))
        vistas = [self.internetdb[ip] for ip in v4 if ip in self.internetdb]
        activo["vista_externa"] = ("" if not vistas else
                                   "ok" if all(d.get("consultado") for d in vistas) else "fallo")
        # CVE que Shodan deduce por la versión del banner: pistas, no confirmadas.
        activo["cve_sin_confirmar"] = sorted({c for d in vistas for c in d.get("vulns") or []})

    # ---------- 3bis. nombres en los certificados servidos ----------
    def _tls_discovery(self, puertos_por_ip: Dict[str, List[Dict]],
                       activos: Sequence[Dict] = ()) -> List[str]:
        """Lee el certificado de las IPs con TLS abierto y busca nombres nuevos.

        Un servidor entrega su certificado a quien se conecte, y ese certificado
        suele cubrir varios nombres. Si alguno pertenece al dominio y no está en
        el inventario, es un activo que no aparecía en ninguna fuente pasiva.
        """
        objetivos = []
        for ip, puertos in puertos_por_ip.items():
            info = self.ip_info.get(ip, {})
            if info.get("es_cdn"):
                continue
            for p in puertos:
                if p["puerto"] in _PUERTOS_CERTIFICADO:
                    objetivos.append((ip, p["puerto"]))
        conocidos = set(self.hosts)
        # Los certificados ya leídos nombre a nombre (con SNI) también cuentan: un
        # balanceador entrega uno distinto según el nombre que se le pida.
        vistos = {n.removeprefix("*.") for a in activos for n in (a.get("tls") or {}).get("nombres") or []}
        nuevos: Set[str] = {n for n in vistos if n.endswith("." + self.domain) and n not in conocidos}
        for _, names in run_parallel(lambda t: tls_names(t[0], t[1]), objetivos,
                                     max_workers=max(5, self.threads // 2),
                                     label="tls_san", timeout=60):
            if not isinstance(names, list):
                continue
            for n in names:
                if (n == self.domain or n.endswith("." + self.domain)) and n not in conocidos:
                    nuevos.add(n)
        if nuevos:
            log.info(f"    [+] {len(nuevos)} nombre(s) del dominio vistos solo en "
                     f"certificados TLS: {', '.join(sorted(nuevos)[:5])}")
        return sorted(nuevos)

    # ---------- 4. huella HTTP ----------
    def _http_fingerprint(self, activos: List[Dict]) -> None:
        objetivos: List[Tuple[str, int]] = []
        for a in activos:
            vistos: Set[int] = set()
            for p in a.get("puertos_abiertos", []):
                if p["puerto"] in _HTTP_PORTS:
                    objetivos.append((a["host"], p["puerto"]))
                    vistos.add(p["puerto"])
            # Los puertos web se sondean SIEMPRE que el nombre resuelva, aunque
            # no haya barrido (--no-portscan) o la IP esté tras un CDN (que no
            # se barre): el estado del servicio web es lo que dice si un DNS
            # sirve para algo. Son dos peticiones por activo.
            if a.get("resuelve"):
                for puerto in (443, 80):
                    if puerto not in vistos:
                        objetivos.append((a["host"], puerto))
        if not objetivos:
            return
        objetivos_set = set(objetivos)
        log.info(f"[*] Identificando {len(objetivos)} servicio(s) web expuestos...")
        por_host: Dict[str, List[Dict]] = {}
        # Una sola sesión compartida: el pool de conexiones se reutiliza entre
        # sondeos en vez de levantar uno nuevo por cada puerto.
        sesion = probe_session()
        timeout = float(os.getenv("HTTP_PROBE_TIMEOUT", "5"))
        # Presupuesto global: un puerto que acepta la conexión pero nunca
        # responde no debe dejar colgada toda la fase.
        presupuesto = float(os.getenv("HTTP_PROBE_BUDGET_S", "120"))
        workers = max(10, self.threads)
        # El presupuesto fijo se queda corto cuando hay muchos objetivos (cada
        # sondeo puede agotar su timeout dos veces: https y luego http). Si se
        # agota, los sondeos cancelados se pierden y un 443 sano parecería
        # "solo HTTP". Se escala con el número de objetivos.
        presupuesto = max(presupuesto, (len(objetivos) / workers) * timeout * 2.5 + 15)
        hechos = run_parallel(lambda t: probe_http(t[0], t[1], timeout, sesion),
                              objetivos, max_workers=workers,
                              label="http_probe", timeout=presupuesto)
        por_par: Dict[Tuple[str, int], Dict] = {par: res for par, res in hechos if isinstance(res, dict)}
        # Segunda oportunidad. Un «caído» o un «sin HTTPS» manda trabajo a alguien,
        # así que no puede salir de una sola petición:
        #   · el :80 contestó y el :443 no (casi siempre una raíz lenta);
        #   · el puerto está abierto pero no llegó respuesta HTTP;
        #   · contestó con un 5xx (un reinicio de un minuto no es una caída);
        #   · se agotó el presupuesto y no se llegó a preguntar.
        abiertos = {(a["host"], p["puerto"]) for a in activos for p in a.get("puertos_abiertos", [])}
        terminados = {par for par, _ in hechos}
        reintentos = [par for par in objetivos if (
            par not in terminados
            or (par not in por_par and par[1] in (80, 443)
                and (par in abiertos or (par[1] == 443 and (par[0], 80) in por_par)))
            or (par in por_par and par[1] in (80, 443) and por_par[par]["status"] >= 500))]
        if reintentos:
            log.info(f"    [*] Segundo intento con {len(reintentos)} servicio(s) web que no contestaron o dieron error...")
            hechos2 = run_parallel(lambda t: probe_http(t[0], t[1], timeout * 2, sesion),
                                   reintentos, max_workers=workers,
                                   label="http_probe_retry", timeout=presupuesto)
            terminados |= {par for par, _ in hechos2}
            for par, res in hechos2:
                if not isinstance(res, dict):
                    continue
                if par in por_par and res["status"] < 500:
                    res["inestable"] = True      # falló y luego contestó bien
                por_par[par] = res
        self.cobertura["http"] = estado.por_cobertura(
            len(terminados), len(objetivos_set), "se agotó el tiempo de la fase")
        if len(terminados) < len(objetivos_set):
            log.warning(f"    [!] {len(objetivos_set) - len(terminados)} sondeo(s) web sin hacer por falta de tiempo "
                        "(sube HTTP_PROBE_BUDGET_S)")
        for par, res in por_par.items():
            por_host.setdefault(par[0], []).append(res)
        for a in activos:
            if a["host"] in por_host:
                a["http"] = sorted(por_host[a["host"]], key=lambda d: d["url"])

    # ---------- 4bis. huella por defecto de las IPs compartidas ----------
    def _default_fingerprints(self, activos: List[Dict]) -> None:
        """Toma la respuesta "por defecto" de cada IP que sirve varios nombres.

        Se hace con los balanceadores declarados en infra_conocida.json, con
        cualquier IP a la que apunten 3 o más nombres (un balanceador o un
        servidor virtual compartido) y con toda IP que no sea de un tercero:
        aunque en ESTE dominio solo tenga un nombre, puede ser el mismo servidor
        que en otro dominio sirve diez (pruebas.ejemplo.net en el servidor
        de ejemplo.com) y, sin huella, su "200 vacío" pasaría por un sitio OK.
        """
        cuenta: Dict[str, int] = {}
        propias: Set[str] = set()
        for a in activos:
            for ip in a.get("ips", []):
                cuenta[ip] = cuenta.get(ip, 0) + 1
                if not a.get("es_tercero") and not a.get("tras_cdn"):
                    propias.add(ip)
        objetivos = sorted({ip for ip, n in cuenta.items()
                            if n >= 3 or self.infra.is_balancer(ip) or ip in propias}
                           - {ip for ip, info in self.ip_info.items() if info.get("es_cdn")})
        if not objetivos:
            return
        log.info(f"[*] Tomando la huella por defecto de {len(objetivos)} IP(s) compartida(s)...")
        sesion = probe_session()
        timeout = float(os.getenv("HTTP_PROBE_TIMEOUT", "5"))
        pares = [(ip, p) for ip in objetivos for p in (443, 80)]
        plazo = max(60.0, len(pares) / 8 * timeout * 1.5 + 15)
        for par, res in run_parallel(lambda t: probe_default_response(t[0], self.domain, t[1], timeout, sesion),
                                     pares, max_workers=8, label="huella_lb", timeout=plazo):
            if isinstance(res, dict):
                self.huellas[f"{par[0]}:{par[1]}"] = res
                log.info(f"    [+] {par[0]}:{par[1]} → host desconocido recibe HTTP {res['status']} "
                         f"«{res.get('titulo', '')[:30]}» ({res['longitud']} bytes)")

    # ---------- 4ter. certificados ----------
    def _check_certs(self, activos: List[Dict]) -> None:
        if not self.check_certs:
            return
        objetivos = [a for a in activos if a.get("resuelve")]
        if not objetivos:
            return
        log.info(f"[*] Comprobando el certificado TLS de {len(objetivos)} activo(s)...")
        timeout = float(os.getenv("TLS_CHECK_TIMEOUT", "6"))
        workers = max(10, self.threads)
        # Cada nombre puede necesitar dos conexiones. Con un tope fijo, a partir de
        # cierto tamaño los últimos se quedaban sin mirar y sin decirlo.
        presupuesto = max(float(os.getenv("TLS_CHECK_BUDGET_S", "90")),
                          (len(objetivos) / workers) * timeout * 2 + 15)
        por_nombre = {a["host"]: a for a in objetivos}
        hechos = set()

        def _pasada(nombres: List[str], espera: float) -> None:
            for host, res in run_parallel(lambda h: check_tls(h, 443, espera), nombres,
                                          max_workers=workers, label="tls_check", timeout=presupuesto):
                hechos.add(host)
                if isinstance(res, dict):
                    por_nombre[host]["tls"] = res

        _pasada(list(por_nombre), timeout)
        # Segundo intento para lo que pudo ser pasajero: sin tiempo, o negociación
        # cortada en un nombre cuyo 443 se sabe que atiende.
        repetir = []
        for host, a in por_nombre.items():
            t = a.get("tls") or {}
            atiende = (any(p["puerto"] == 443 for p in a.get("puertos_abiertos") or [])
                       or any(str(h.get("url", "")).startswith("https://") for h in a.get("http") or []))
            if host not in hechos or (atiende and not t.get("comprobado")) \
                    or str(t.get("problema", "")).startswith("fallo en la negociación"):
                repetir.append(host)
        if repetir:
            _pasada(repetir, timeout * 2)
        ajenos = self._descartar_inspeccionados(objetivos)
        self.cobertura["tls"] = estado.por_cobertura(
            len(hechos - ajenos), len(objetivos),
            f"tu red inspecciona el HTTPS: el certificado que llega es de «{', '.join(self.inspectores)}» y no el del "
            "dominio" if ajenos else "se agotó el tiempo de la fase")
        if len(hechos) < len(objetivos):
            log.warning(f"    [!] {len(objetivos) - len(hechos)} certificado(s) sin comprobar por falta de tiempo "
                        "(sube TLS_CHECK_BUDGET_S)")
        problemas = sum(1 for a in objetivos if a["tls"].get("comprobado") and a["tls"].get("problema"))
        if problemas:
            log.info(f"    [!] {problemas} activo(s) con problemas de certificado")

    def _descartar_inspeccionados(self, activos: List[Dict]) -> Set[str]:
        """Nombres cuyo certificado lo ha puesto la red y no el servidor.

        No basta con que lo firme alguien desconocido: eso también es un certificado interno
        mal puesto, y hay que avisarlo. Tiene que ser el mismo que firma las webs de control."""
        vistos = {(a.get("tls") or {}).get("emisor") for a in activos}
        self.inspectores = [e for e in red.inspectores() if e in vistos] if vistos - {None, ""} else []
        ajenos = set()
        for a in activos:
            t = a.get("tls") or {}
            if t.get("emisor") and t["emisor"] in self.inspectores:
                a["tls"] = {**_TLS_VACIO, "nombres": [], "interceptado": True, "emisor_visto": t["emisor"]}
                ajenos.add(a["host"])
        if ajenos:
            log.warning(f"    [!] Tu red inspecciona el HTTPS: {len(ajenos)} certificado(s) son de "
                        f"«{', '.join(self.inspectores)}», no del dominio. No se da ninguno por comprobado")
        return ajenos

    # ---------- 4quater. ficheros expuestos (opcional) ----------
    @staticmethod
    def _webs_a_mirar(a: Dict) -> Tuple[List[Dict], bool]:
        """(webs del activo donde buscar ficheros, ¿son todas las que tiene?).

        El 80 solo cuenta si no hay HTTPS: lo normal es que redirija a él. En el resto
        de puertos puede haber otra aplicación, con sus propios ficheros.
        """
        por_puerto = {int(h["url"].rstrip("/").rsplit(":", 1)[1]): h for h in a.get("http") or []}
        if 443 in por_puerto:
            por_puerto.pop(80, None)
        ajena = a.get("estado_web") in ("sin_backend", "migrado", "redirige_fuera")     # lo dicen el 443 y el 80
        webs = [h for n, h in sorted(por_puerto.items(), key=lambda x: (x[0] != 443, x[0]))
                if h["status"] < 500 and not (ajena and n in (80, 443))]
        mudos = {p["puerto"] for p in a.get("puertos_abiertos") or []} & _HTTP_PORTS - set(por_puerto) - {80}
        barrido = a.get("puertos_comprobados") is not False or bool(a.get("barrido_no_procede"))
        return webs, len(webs) == len(por_puerto) and not mudos and barrido

    def _ficheros_expuestos(self, activos: List[Dict]) -> None:
        """/.git/HEAD, /.env y security.txt en UNA web propia por aplicación. Apagado por defecto.

        Son tres peticiones por aplicación a nuestros propios hosts, pero se parecen a
        las de un escáner y harían saltar el WAF: se activa con
        INVENTARIO_FICHEROS_EXPUESTOS=1 cuando interese.
        """
        if os.getenv("INVENTARIO_FICHEROS_EXPUESTOS", "0").strip().lower() not in ("1", "si", "sí", "true"):
            self.cobertura["ficheros"] = estado.consulta(estado.OMITIDO, "INVENTARIO_FICHEROS_EXPUESTOS sin activar")
            return
        por_app: Dict[Tuple, Tuple[Dict, str]] = {}
        entero: Dict[str, bool] = {}        # ¿se miran todas las webs de ese nombre?
        elegibles = 0
        for a in activos:
            if a.get("es_tercero") or not a.get("ips") or not hosting.ip_publica(a["ips"][0]):
                continue
            webs, entero[a["host"]] = self._webs_a_mirar(a)
            for h in webs:
                elegibles += 1
                # Dos portadas iguales son la misma aplicación; dos errores iguales, no
                # necesariamente: muchas API distintas dan el mismo 404 en la raíz.
                clave = (h["url"],) if h["status"] >= 400 else (
                    a["ips"][0], h["status"], h["titulo"], h["redirect"][:40], h.get("longitud"), h.get("server"),
                    h.get("powered_by"), tuple(sorted(c["nombre"] for c in h.get("cookies") or [])))
                primera = por_app.setdefault(clave, (a, _base_web(h["url"])))
                if primera[0] is not a:
                    entero[a["host"]] = False      # se da por equivalente a la de otro nombre
        lista = list(por_app.values())
        if elegibles > len(lista):
            log.info(f"    [i] Ficheros expuestos: {len(lista)} web(s) a probar; otras {elegibles - len(lista)} "
                     "responden igual que una de ellas y se dan por equivalentes")
        sesion = probe_session()
        fallos: List[str] = []

        def _mirar(web: Tuple[Dict, str]):
            # No escribe en el activo: si la fase se agota, este hilo sigue mientras otros lo recorren.
            a, base = web
            res = buscar_ficheros_expuestos(a["host"], 5.0, sesion, fallos, base)
            # La norma exige HTTPS, y basta con uno por nombre.
            return res, leer_security_txt(base, 5.0, sesion) if base == f"https://{a['host']}" else None

        hechos = run_parallel(_mirar, lista, max_workers=5, label="ficheros", timeout=max(60.0, len(lista) * 5.0))
        bien: Dict[int, int] = {}
        for (a, base), r in hechos:
            res, security_txt = r if isinstance(r, tuple) else (None, None)
            if security_txt is not None:
                a["security_txt"] = security_txt
            if isinstance(res, list) and not any(u.startswith(f"{base}/") for u in fallos):
                bien[id(a)] = bien.get(id(a), 0) + 1
            if isinstance(res, list) and res:
                a["ficheros_expuestos"] = list(a.get("ficheros_expuestos") or []) + res
                log.warning(f"    [!] {a['host']}: {', '.join(x['que'] for x in res)}")
        for a in {id(a): a for a, _ in lista}.values():
            # Sin esta marca, un fichero visto otro día no se puede dar por retirado.
            a["ficheros_mirados"] = entero[a["host"]] and bien.get(id(a), 0) == sum(x is a for x, _ in lista)
        self.cobertura["ficheros"] = dict(
            estado.por_cobertura(sum(bien.values()), len(lista), "alguna web no contestó o se agotó el tiempo de la fase"),
            equivalentes=elegibles - len(lista))

    # ---------- 5. CNAMEs colgantes ----------
    def _check_dangling(self, activos: List[Dict]) -> None:
        candidatos = [a for a in activos if a.get("cnames") and not a.get("resuelve")]
        if not candidatos:
            return
        for a, res in run_parallel(lambda x: check_dangling_cname(x["cnames"][0]),
                                   candidatos, max_workers=10, label="dangling"):
            if res is True:
                a["cname_colgante"] = True

    # ---------- orquestación ----------
    def run(self) -> Dict:
        resoluciones = self._resolve_all()
        self._classify_ips(resoluciones)
        self._decidir_alcance(resoluciones)
        self._vista_externa(resoluciones)
        puertos_por_ip = self._scan()

        activos: List[Dict] = []
        for host in self.hosts:
            # Sin resultado no se sabe nada del nombre: no es un NXDOMAIN.
            r = resoluciones.get(host) or {"ips": [], "ipv6": [], "cnames": [], "cadena_cname": [],
                                           "nxdomain": False, "estado_dns": "sin_respuesta"}
            ips = r["ips"] + r["ipv6"]
            at = self._atribuir(r)
            infos, es_tercero = at["infos"], at["es_tercero"]
            proveedor, servicio, region = at["proveedor"], at["servicio"], at["region"]
            # Varios proveedores para el mismo nombre (multi-cloud o migración).
            provs = sorted({i.get("proveedor", "") for i in infos if i.get("proveedor")})

            # ¿Se sirve desde nuestra infraestructura conocida? Si la IP es uno
            # de los balanceadores declarados, se sabe el entorno REAL con
            # certeza (mejor que adivinarlo por el nombre).
            entorno_info = classify_environment(host, self.domain)
            infra_hit = next((self.infra.lookup(ip) for ip in r["ips"] if self.infra.lookup(ip)), None)
            infra_nombre, ip_reconocida = "", False
            if infra_hit:
                ip_reconocida = True
                infra_nombre = infra_hit.get("nombre", "") or infra_hit.get("ip", "")
                ent_infra = (infra_hit.get("entorno") or "").lower()
                entorno_info["entorno_infra"] = ent_infra
                entorno_info["infra"] = infra_nombre
                if ent_infra:
                    entorno_info["supuesto"] = False
                    nombres_ent = {"produccion": "producción", "preproduccion": "preproducción",
                                   "desarrollo": "desarrollo"}
                    if not entorno_info["etiqueta_detectada"]:
                        # El nombre no dice nada: manda la infraestructura.
                        entorno_info["entorno"] = ent_infra
                        entorno_info["etiqueta_detectada"] = f"IP de {infra_nombre}"
                    elif entorno_info["entorno"] != ent_infra:
                        entorno_info["incoherencia"] = (
                            f"el nombre sugiere {nombres_ent.get(entorno_info['entorno'], entorno_info['entorno'])} "
                            f"pero se sirve desde {infra_nombre} ({nombres_ent.get(ent_infra, ent_infra)})")
                    entorno_info["no_productivo"] = (
                        entorno_info["entorno"] in ("desarrollo", "preproduccion")
                        or ent_infra in ("desarrollo", "preproduccion"))
            puertos: List[Dict] = []
            vistos: Set[int] = set()
            for ip in ips:
                for p in puertos_por_ip.get(ip, []):
                    if p["puerto"] not in vistos:
                        vistos.add(p["puerto"])
                        puertos.append(dict(p, ip=ip))
            puertos.sort(key=lambda d: d["puerto"])

            activo = {
                "host": host,
                "es_apex": host == self.domain,
                "ips": r["ips"],
                "ipv6": r["ipv6"],
                "cnames": r["cnames"],
                "cadena_cname": r.get("cadena_cname") or [],
                "cname_colgante": False,
                "cname_reclamable": {},
                "servicio_abandonado": {},
                "resuelve": bool(ips),
                "proveedor": proveedor or "desconocido",
                "servicio_cloud": servicio,
                "region": region,
                "proveedores_todos": provs,
                "asn": infos[0].get("asn", "") if infos else "",
                "as_name": infos[0].get("as_name", "") if infos else "",
                "pais": infos[0].get("pais", "") if infos else "",
                "rdns": infos[0].get("rdns", "") if infos else "",
                "metodo_atribucion": infos[0].get("metodo", "") if infos else ("CNAME" if r["cnames"] else ""),
                "tras_cdn": bool(infos and infos[0].get("es_cdn")),
                "entorno_info": entorno_info,
                "estado_dns": r.get("estado_dns") or (
                    "resuelve" if ips else "nxdomain" if r.get("nxdomain") else "sin_respuesta"),
                "infra_conocida": infra_nombre,
                "ip_reconocida": ip_reconocida,
                "es_tercero": es_tercero,
                "puertos_abiertos": puertos,
                "http": [],
                "tls": {},
                "ficheros_expuestos": [],
                "estado_web": "",
                "estado_web_detalle": "",
                "fuentes": sorted(self.sources.get(host, [])) or (["apex"] if host == self.domain else []),
                "_dominio": self.domain,
            }
            self._anotar_puertos(activo)
            activos.append(activo)

        self._check_dangling(activos)
        for a in activos:
            if a.get("cname_colgante"):
                a["estado_dns"] = "cname_colgante"
        self._http_fingerprint(activos)
        self._default_fingerprints(activos)
        self._check_certs(activos)
        self.tls_extra = self._tls_discovery(puertos_por_ip, activos)
        for a in activos:
            web = classify_web_state(a, self.huellas, self.dominios_propios)
            a["estado_web"], a["estado_web_detalle"] = web["estado"], web["detalle"]
            a["cname_reclamable"] = servicio_reclamable(a)
            a["servicio_abandonado"] = servicio_abandonado(a)
        _ajustar_sitios_unicos(activos, self.huellas, {ip for ip in self.ip_info if self.infra.is_balancer(ip)})
        self._ficheros_expuestos(activos)
        marcar_maquinas_de_produccion(activos)
        for a in activos:
            # Un nombre huérfano en el balanceador sigue sirviendo el comodín:
            # el certificado "está bien" pero no hay nada detrás. Que no se
            # cuente como activo sano.
            a["riesgo"] = evaluar_riesgo(a)
            a.pop("_dominio", None)

        # Orden del listado: primero lo que hay que mirar hoy.
        activos.sort(key=lambda a: (-a["riesgo"]["nivel_num"], not a["resuelve"], a["host"]))
        self.assets = activos
        return {"status": "success", "dominios_propios": list(self.dominios_propios),
                "consulta": self._consulta(), "cobertura": dict(self.cobertura),
                **self._summarize(activos)}

    def _consulta(self) -> Dict:
        """Estado global: «ok» solo si todas las fases pedidas se hicieron enteras."""
        dns = self.cobertura.get("dns") or {}
        if dns.get("estado") == estado.NO_COMPROBADO:
            return dns
        malas = {f: c for f, c in self.cobertura.items()
                 if c.get("estado") in (estado.PARCIAL, estado.NO_COMPROBADO)}
        if not malas:
            return estado.consulta(estado.OK)
        return estado.consulta(estado.PARCIAL, "; ".join(f"{f}: {c.get('motivo') or c['estado']}"
                                                         for f, c in malas.items()))

    # ---------- resumen ----------
    def _summarize(self, activos: List[Dict]) -> Dict:
        por_proveedor: Dict[str, Dict] = {}
        for a in activos:
            prov = a["proveedor"]
            e = por_proveedor.setdefault(prov, {"activos": 0, "hosts": [], "ips": set(),
                                                "paises": set(), "regiones": set()})
            e["activos"] += 1
            e["hosts"].append(a["host"])
            e["ips"].update(a["ips"])
            if a["pais"]:
                e["paises"].add(a["pais"])
            if a["region"]:
                e["regiones"].add(a["region"])
        por_proveedor_out = {
            k: {"activos": v["activos"], "hosts": sorted(v["hosts"])[:200],
                "ips": sorted(v["ips"]), "total_ips": len(v["ips"]),
                "paises": sorted(v["paises"]), "regiones": sorted(v["regiones"])}
            for k, v in sorted(por_proveedor.items(), key=lambda kv: -kv[1]["activos"])
        }
        por_entorno: Dict[str, int] = {}
        for a in activos:
            ent = a["entorno_info"]["entorno"]
            por_entorno[ent] = por_entorno.get(ent, 0) + 1

        expuestos = [a for a in activos if a["puertos_abiertos"]]
        criticos = [a for a in activos if a["riesgo"]["nivel"] == "CRÍTICO"]
        altos = [a for a in activos if a["riesgo"]["nivel"] == "ALTO"]
        no_prod_expuestos = [a for a in activos
                             if a["entorno_info"]["no_productivo"] and a["puertos_abiertos"]]
        colgantes = [a for a in activos if a.get("cname_colgante")]

        puertos_global: Dict[int, int] = {}
        for a in activos:
            for p in a["puertos_abiertos"]:
                puertos_global[p["puerto"]] = puertos_global.get(p["puerto"], 0) + 1

        # Salud del servicio y del certificado: lo que se lleva Sistemas.
        por_estado_web: Dict[str, int] = {}
        for a in activos:
            e = a.get("estado_web") or "desconocido"
            por_estado_web[e] = por_estado_web.get(e, 0) + 1
        huerfanos = [a["host"] for a in activos if a.get("estado_web") == "sin_backend"]
        caidos = [a["host"] for a in activos if a.get("estado_web") == "caido"]
        certs_mal = [{"host": a["host"], "problema": a["tls"]["problema"],
                      "caduca_el": a["tls"].get("caduca_el", ""),
                      "dias_restantes": a["tls"].get("dias_restantes")}
                     for a in activos
                     if (a.get("tls") or {}).get("comprobado") and a["tls"].get("problema")
                     and a.get("estado_web") not in ("sin_backend",)]
        fuera_infra = [a["host"] for a in activos
                       if self.infra and a["resuelve"] and not a.get("ip_reconocida")
                       and not a.get("es_tercero")]
        incoherentes = [{"host": a["host"], "detalle": a["entorno_info"]["incoherencia"]}
                        for a in activos if a["entorno_info"].get("incoherencia")]
        por_infra: Dict[str, int] = {}
        for a in activos:
            if a.get("infra_conocida"):
                por_infra[a["infra_conocida"]] = por_infra.get(a["infra_conocida"], 0) + 1

        return {
            "infra_conocida": self.infra.summary() if self.infra else {},
            "por_infra": dict(sorted(por_infra.items(), key=lambda kv: -kv[1])),
            "por_estado_web": dict(sorted(por_estado_web.items(), key=lambda kv: -kv[1])),
            "huerfanos_balanceador": huerfanos,
            "servicios_caidos": caidos,
            "certificados_con_problemas": certs_mal,
            "fuera_infra_conocida": fuera_infra,
            "entornos_incoherentes": incoherentes,
            "huellas_balanceador": self.huellas,
            "dominio": self.domain,
            "perfil_puertos": self.port_profile,
            "puertos_barridos": len(self.ports) if self.scan_ports else 0,
            # La lista exacta de puertos barridos se guarda para que la
            # comparación con el escaneo anterior sea honesta: cambiar de perfil
            # no debe hacer pasar por "puerto recién abierto" lo que en realidad
            # es "puerto que la semana pasada no se llegó a mirar".
            "puertos_lista": sorted(self.ports) if self.scan_ports else [],
            # Qué IPs se barrieron, cuáles no y por qué, y qué puertos se miraron de
            # más porque otra fuente los había visto abiertos.
            "barrido": {
                "activado": self.scan_ports,
                "ips_barridas": sorted(self.barrido),
                "ips_no_barridas": {ip: self.no_barrer.get(ip) or
                                    ("solo se barre IPv4" if ":" in ip else "sin barrido de puertos")
                                    for ip in sorted(self.ip_info) if ip not in self.barrido},
                "puertos_extra": {ip: d["extra"] for ip, d in self.barrido.items() if d["extra"]},
                "errores": {ip: d["errores"] for ip, d in self.barrido.items() if d["errores"]},
            },
            "internetdb": self.internetdb,
            # Puertos que ven otros y nuestro barrido no confirma: o están filtrados
            # para nosotros, o ya se cerraron. Son para mirarlos, no una certeza.
            "puertos_externos_sin_confirmar": [
                {"ip": ip, "puerto": puerto, "fuentes": fuentes} for ip, puerto, fuentes in sorted(
                    {(p["ip"], p["puerto"], ", ".join(p["fuentes"])) for a in activos
                     for p in a.get("puertos_externos") or [] if not p["confirmado"]})],
            "sin_evaluar": [a["host"] for a in activos if a["riesgo"]["nivel"] == SIN_EVALUAR],
            "certificados": agrupar_certificados(activos),
            "cabeceras_web": resumen_cabeceras(activos),
            "cnames_reclamables": [dict(a["cname_reclamable"], host=a["host"]) for a in activos
                                   if a.get("cname_reclamable")],
            "ficheros_expuestos": [dict(f, host=a["host"]) for a in activos
                                   for f in a.get("ficheros_expuestos") or []],
            "security_txt": [dict(a["security_txt"], host=a["host"]) for a in activos if a.get("security_txt")],
            "activos": activos,
            "total": len(activos),
            "total_resuelven": sum(1 for a in activos if a["resuelve"]),
            "total_ips": len({ip for a in activos for ip in a["ips"] + a["ipv6"]}),
            "por_proveedor": por_proveedor_out,
            "por_entorno": por_entorno,
            "puertos_mas_vistos": dict(sorted(puertos_global.items(), key=lambda kv: -kv[1])),
            "expuestos": len(expuestos),
            "criticos": [a["host"] for a in criticos],
            "altos": [a["host"] for a in altos],
            "no_productivos_expuestos": [a["host"] for a in no_prod_expuestos],
            "cnames_colgantes": [{"host": a["host"], "cname": a["cnames"][0]} for a in colgantes],
            # Candidatos a incorporar al inventario: aparecen en el certificado
            # que sirve alguno de nuestros hosts, pero no los reportó ninguna
            # fuente. En la próxima pasada ya entran como activos.
            "nombres_en_certificados": getattr(self, "tls_extra", []),
            "rangos_cargados": self.ranges.loaded_sources if self.ranges else {},
        }


# ============================================================
# Exportación del listado
# ============================================================
CSV_COLUMNS = [
    "host", "entorno", "resuelve", "estado_dns", "ips", "cname", "proveedor", "servicio_cloud",
    "region", "asn", "as_name", "pais", "rdns", "tras_cdn", "infra_conocida", "puertos_abiertos",
    "servicios", "estado_web", "estado_web_detalle", "tls_ok", "tls_problema", "tls_caduca",
    "tls_emisor", "riesgo", "motivos", "urls_http", "fuentes", "metodo_atribucion",
    "primera_vez", "ultima_vez", "nuevo",
    # Añadidas al final para no mover las columnas de siempre.
    "puertos_comprobados", "puertos_vistos_por_otros", "cve_sin_confirmar", "tls_dias_restantes",
]


def export_csv(inventario: Dict, output_dir: str, domain: str, timestamp: str) -> str:
    """Escribe el listado de activos en CSV (una fila por activo).

    El CSV es el entregable que se comparte fuera de la herramienta: se abre en
    Excel/Sheets, se filtra por proveedor o por entorno y se reparte por equipos.
    """
    slug = domain.replace(".", "_")
    path = os.path.join(output_dir, f"{slug}_inventario_activos_{timestamp}.csv")
    fh = io.StringIO(newline="")
    w = csv.writer(fh, delimiter=";")
    w.writerow(CSV_COLUMNS)
    for a in inventario.get("activos", []):
        puertos = a.get("puertos_abiertos", [])
        tls = a.get("tls") or {}
        w.writerow([
            a["host"],
            a["entorno_info"]["entorno"],
            "sí" if a["resuelve"] else "no",
            a.get("estado_dns", ""),
            " ".join(a["ips"] + a["ipv6"]),
            " ".join(a["cnames"]),
            a["proveedor"],
            a.get("servicio_cloud", ""),
            a.get("region", ""),
            a.get("asn", ""),
            a.get("as_name", ""),
            a.get("pais", ""),
            a.get("rdns", ""),
            "sí" if a.get("tras_cdn") else "no",
            a.get("infra_conocida", ""),
            " ".join(str(p["puerto"]) for p in puertos),
            " | ".join(f"{p['puerto']}:{p['servicio']}" for p in puertos),
            a.get("estado_web", ""),
            a.get("estado_web_detalle", ""),
            ("sí" if tls.get("valido") else "no") if tls.get("comprobado") else "",
            tls.get("problema", ""),
            tls.get("caduca_el", ""),
            tls.get("emisor", ""),
            a["riesgo"]["nivel"],
            " | ".join(a["riesgo"]["motivos"]),
            " ".join(h["url"] for h in a.get("http", [])),
            " ".join(a.get("fuentes", [])),
            a.get("metodo_atribucion", ""),
            a.get("primera_vez", ""),
            a.get("ultima_vez", ""),
            "sí" if a.get("es_nuevo") else "no",
            "sí" if a.get("puertos_comprobados") else f"no ({a.get('barrido_motivo') or 'sin dato'})",
            " | ".join(f"{p['puerto']} ({', '.join(p['fuentes'])})" for p in a.get("puertos_externos") or []
                       if not p.get("confirmado")),
            " ".join(a.get("cve_sin_confirmar") or []),
            "" if tls.get("dias_restantes") is None else tls["dias_restantes"],
        ])
    escribir_atomico(path, fh.getvalue().encode("utf-8"))
    log.info(f"[✓] Listado de activos (CSV): {path}")
    return path


def export_json(inventario: Dict, output_dir: str, domain: str, timestamp: str) -> str:
    slug = domain.replace(".", "_")
    path = os.path.join(output_dir, f"{slug}_inventario_activos_{timestamp}.json")
    escribir_atomico(path, json.dumps(inventario, indent=2, ensure_ascii=False, default=str))
    log.info(f"[✓] Listado de activos (JSON): {path}")
    return path
