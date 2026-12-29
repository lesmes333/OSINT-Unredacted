"""Lectura de los resultados de nmap y clasificación de criticidad por puerto.

Por qué este módulo existe: el barrido propio de `asset_inventory.py` es una
conexión TCP a una lista fija de puertos. Sirve para la pasada semanal, pero no
distingue "cerrado" de "filtrado", no mira UDP y no sabe qué versión corre
detrás. Sin versión no hay CVE, y sin la distinción cerrado/filtrado no se sabe
si una máquina está apagada o hay un cortafuegos delante.

Este módulo lee los XML que deja nmap y devuelve, por IP:
  - los puertos TCP y UDP por separado, con su estado y el motivo del estado
  - el servicio, producto y versión identificados
  - una criticidad por puerto, que mira el número de puerto Y el servicio
    detectado (un Redis en el 16379 no está en ningún catálogo por número)
  - la postura global del host: cuántos puertos quedaron cerrados y cuántos
    filtrados, que es lo que dice si hay cortafuegos

No hace peticiones de red: solo interpreta ficheros.
"""

from __future__ import annotations

import glob
import ipaddress
import os
import re
import time
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional, Tuple

try:
    from .asset_inventory import PORT_CATALOG
    from .utils import get_logger, leer_json
    log = get_logger()
except Exception:  # noqa: BLE001  (uso suelto, fuera del paquete)
    import logging
    from utils import leer_json
    PORT_CATALOG = {}
    log = logging.getLogger("osint")

# ============================================================
# Clasificación de criticidad
# ============================================================
# La criticidad de un puerto abierto a Internet no depende solo del número:
# depende de QUÉ contesta. Por eso se mira primero el servicio identificado por
# nmap y solo después se cae al catálogo por número de puerto.

NIVEL_ORDEN = {"CRÍTICO": 3, "ALTO": 2, "MEDIO": 1, "BAJO": 0}
_MAPA_RIESGO_BASE = {"critico": "CRÍTICO", "alto": "ALTO", "medio": "MEDIO", "bajo": "BAJO"}

# Servicios que nunca deberían estar accesibles desde Internet: dan datos o
# control de la máquina directamente.
_SERVICIOS_CRITICOS = {
    # Bases de datos y almacenes
    "redis": "almacén de datos sin autenticación por defecto",
    "mongodb": "base de datos",
    "mysql": "base de datos", "mariadb": "base de datos",
    "postgresql": "base de datos", "ms-sql-s": "base de datos",
    "oracle-tns": "base de datos", "couchdb": "base de datos",
    "elasticsearch": "índice de datos", "memcached": "caché en memoria",
    "cassandra": "base de datos", "influxdb": "base de datos series temporales",
    "db2": "base de datos",
    # Planos de control de contenedores
    "docker": "API de Docker (control total del host)",
    "kubernetes": "API de Kubernetes", "kubelet": "API de Kubelet",
    "etcd": "almacén de configuración de Kubernetes",
    "zookeeper": "coordinación de clúster",
    # Acceso remoto sin cifrar o de administración total
    "telnet": "acceso remoto SIN cifrar (credenciales en claro)",
    "rsh": "acceso remoto sin cifrar", "exec": "ejecución remota sin cifrar",
    "rlogin": "acceso remoto sin cifrar",
    "ms-wbt-server": "escritorio remoto", "vnc": "escritorio remoto",
    "microsoft-ds": "compartición de ficheros Windows",
    "netbios-ssn": "compartición de ficheros Windows",
    "msrpc": "RPC de Windows", "x11": "servidor gráfico",
    "webmin": "panel de administración del sistema",
    # Protocolos industriales, también en puertos no estándar
    "modbus": "protocolo industrial SIN autenticación en el estándar",
    "mbap": "protocolo industrial Modbus",
    "iso-tsap": "protocolo industrial S7 (Siemens)",
    "dnp": "protocolo industrial DNP3",
    "bacnet": "protocolo industrial BACnet",
    "ethernet-ip": "protocolo industrial EtherNet/IP",
    "fox": "protocolo industrial Niagara Fox",
    # Colas y observabilidad que exponen datos o ejecución
    "kibana": "consola de Elasticsearch",
    "rabbitmq": "gestión de colas de mensajes",
    "consul": "descubrimiento de servicios",
    "epmd": "Erlang Port Mapper (da acceso al nodo)",
    # ZeroMQ: ZMTP 2.0 no tiene autenticación ni cifrado (llegaron en ZMTP 3.0).
    # Un socket abierto es inyección de mensajes en el bus de la aplicación.
    "zmtp": "bus de mensajes ZeroMQ SIN autenticación (inyección de mensajes)",
    "zeromq": "bus de mensajes ZeroMQ SIN autenticación (inyección de mensajes)",
    "amqp": "bus de mensajes AMQP",
    "mqtt": "bus de mensajes MQTT (a menudo sin autenticación)",
    "nats": "bus de mensajes NATS",
}

# Servicios de administración o de entorno de desarrollo: no son ejecución
# directa, pero son la puerta de entrada.
_SERVICIOS_ALTOS = {
    "ftp": "transferencia de ficheros, a menudo sin cifrar",
    "snmp": "gestión de red (comunidad 'public' por defecto)",
    "ldap": "directorio sin cifrar",
    "rsync": "sincronización de ficheros",
    "rpcbind": "mapeador de puertos RPC",
    "grafana": "panel de observabilidad",
    "prometheus": "métricas del sistema",
    "node_exporter": "métricas del sistema",
    "jenkins": "servidor de integración continua",
    "portainer": "gestión de contenedores",
    "minio": "almacenamiento de objetos",
    "sonarqube": "análisis de código",
    "nexus": "repositorio de artefactos",
    "squid-http": "proxy (posible proxy abierto)",
    "http-proxy": "proxy (posible proxy abierto)",
    "tftp": "transferencia de ficheros sin autenticación",
    "netdata": "métricas del sistema",
    "cpanel": "panel de hosting", "whm": "panel de hosting",
    "plesk": "panel de hosting",
    "pptp": "VPN con cifrado obsoleto",
    "upnp": "servicio expuesto usable para amplificación",
    "ssdp": "servicio expuesto usable para amplificación",
    "chargen": "servicio usable para amplificación",
    "daytime": "servicio usable para amplificación",
    "echo": "servicio usable para amplificación",
    "qotd": "servicio usable para amplificación",
}

# Palabras dentro del producto/versión que delatan un servicio aunque nmap le
# ponga un nombre genérico ("http" para un Grafana, por ejemplo).
_PISTAS_PRODUCTO = [
    ("CRÍTICO", ("zeromq", "zmtp", "mosquitto", "redis", "mongodb", "elasticsearch",
                 "memcached", "docker",
                 "kubernetes", "etcd", "kubelet", "couchdb", "modbus",
                 "zookeeper", "webmin", "proxmox")),
    ("ALTO", ("grafana", "kibana", "jenkins", "portainer", "minio", "rabbitmq",
              "prometheus", "node_exporter", "netdata", "sonarqube", "nexus",
              "plesk", "cpanel", "phpmyadmin", "adminer", "gitlab", "harbor",
              "argocd", "vault", "consul", "traefik dashboard")),
]


def criticidad_puerto(puerto: int, proto: str, servicio: str = "",
                      producto: str = "", extrainfo: str = "") -> Tuple[str, str]:
    """Devuelve (nivel, motivo) para un puerto abierto.

    Orden de decisión, de más fiable a menos:
      1. el servicio que nmap ha identificado por su respuesta real
      2. el producto/versión, que a veces delata lo que el nombre genérico oculta
      3. el catálogo por número de puerto de asset_inventory
      4. por descarte, un puerto desconocido abierto es MEDIO: no sabemos qué es,
         y no saberlo ya es motivo para mirarlo.
    """
    serv = (servicio or "").lower()
    prod = f"{producto} {extrainfo}".lower()

    for clave, razon in _SERVICIOS_CRITICOS.items():
        if clave in serv:
            return "CRÍTICO", f"{razon} accesible desde Internet"
    for clave, razon in _SERVICIOS_ALTOS.items():
        if clave in serv:
            return "ALTO", f"{razon} accesible desde Internet"
    for nivel, pistas in _PISTAS_PRODUCTO:
        for pista in pistas:
            if pista in prod:
                return nivel, f"'{pista}' identificado en la versión del servicio"

    # DNS abierto: distinguir el autoritativo legítimo del resolver recursivo,
    # que es el que sirve para amplificar ataques contra terceros.
    if puerto == 53:
        if "recursi" in prod or "dnsmasq" in prod or "unbound" in prod:
            return "ALTO", "resolver DNS recursivo abierto (amplificación contra terceros)"
        return "MEDIO", "servicio DNS expuesto"
    if puerto == 123 and proto == "udp":
        return "MEDIO", "NTP expuesto (revisar monlist/amplificación)"
    if puerto == 161 and proto == "udp":
        return "ALTO", "SNMP expuesto (amplificación y fuga de inventario)"

    # Protocolos industriales en sus puertos estándar. No están en el catálogo de
    # asset_inventory porque ese catálogo es de infraestructura IT, y un puerto
    # OT abierto a Internet es de los hallazgos más graves que puede haber.
    _OT = {502: "Modbus TCP", 102: "S7comm (Siemens)", 20000: "DNP3",
           44818: "EtherNet/IP", 47808: "BACnet", 1911: "Niagara Fox",
           2404: "IEC 60870-5-104", 4840: "OPC UA", 9600: "OMRON FINS"}
    if puerto in _OT:
        return "CRÍTICO", f"{_OT[puerto]} — protocolo industrial expuesto a Internet"

    base = PORT_CATALOG.get(puerto)
    if base:
        nivel = _MAPA_RIESGO_BASE.get(base[1], "MEDIO")
        return nivel, f"{base[0]} expuesto"

    if puerto in (80, 443):
        return "BAJO", "web pública"
    return "MEDIO", "puerto abierto sin servicio identificado"


# ============================================================
# Confirmaciones manuales
# ============================================================
# nmap identifica un servicio por cómo responde a sus sondas. Hay protocolos que
# no encajan en ninguna: no mandan banner y solo contestan si les hablas en su
# idioma. Cuando una sonda hecha a mano confirma qué hay detrás, esa confirmación
# manda sobre la automática — y se anota aquí con su evidencia para que el
# informe no dependa de que alguien lo recuerde.
# Son datos de la organización (IPs propias): viven en `confirmaciones_nmap.json`
# (o la ruta de CONFIRMACIONES_NMAP), que está en .gitignore. Formato en
# confirmaciones_nmap.example.json. Una fila mal escrita se avisa y no anula las demás:
# perderlas en silencio baja a «desconocido» un servicio crítico ya confirmado.
def _cargar_confirmaciones() -> Dict[Tuple[str, str, int], dict]:
    raiz = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ruta = os.getenv("CONFIRMACIONES_NMAP") or os.path.join(raiz, "confirmaciones_nmap.json")
    try:
        filas = leer_json(ruta)
        if not isinstance(filas, list):
            raise ValueError("tiene que ser una lista, entre corchetes, como la del ejemplo")
    except FileNotFoundError:
        if os.getenv("CONFIRMACIONES_NMAP"):
            log.warning("   [!] CONFIRMACIONES_NMAP: no existe %s; no se usa ninguna confirmación", ruta)
        return {}
    except (OSError, ValueError) as e:
        log.warning("   [!] confirmaciones_nmap.json no se puede leer (%s): no se usa ninguna confirmación", e)
        return {}
    out = {}
    for n, f in enumerate(filas, 1):
        try:
            clave = (str(ipaddress.ip_address(f["ip"].strip())), str(f.get("proto") or "tcp").lower(), int(f["puerto"]))
            if clave[1] not in ("tcp", "udp") or not 0 < clave[2] < 65536:
                raise ValueError
        except (ValueError, KeyError, TypeError, AttributeError):
            log.warning("   [!] confirmaciones_nmap.json: la fila %d no se usa: necesita «ip», «puerto» (solo el número) "
                        "y, si no es tcp, «proto»", n)
            continue
        out[clave] = {k: v for k, v in f.items() if k not in ("ip", "proto", "puerto")}
    return out


CONFIRMACIONES: Dict[Tuple[str, str, int], dict] = _cargar_confirmaciones()


# ============================================================
# Lectura de los XML
# ============================================================
def _texto_servicio(nodo_puerto) -> Dict[str, str]:
    s = nodo_puerto.find("service")
    if s is None:
        return {"servicio": "", "producto": "", "version": "", "extrainfo": "",
                "cpe": "", "tunnel": "", "metodo": ""}
    cpes = [c.text or "" for c in s.findall("cpe")]
    # nmap separa el nombre del servicio del túnel que lo envuelve: un HTTPS
    # aparece como name="http" + tunnel="ssl". Mostrarlo solo como "http" en el
    # informe confunde, así que se junta igual que hace el propio nmap.
    nombre = s.get("name", "") or ""
    tunel = s.get("tunnel", "") or ""
    # Solo se antepone si el nombre no dice ya de por sí que va cifrado
    # ("https", "smtps", "imaps"...); si no, saldría un "ssl/https" redundante.
    if tunel and nombre and tunel not in nombre and not nombre.endswith("s"):
        nombre = f"{tunel}/{nombre}"
    return {
        "servicio": nombre,
        "producto": s.get("product", "") or "",
        "version": s.get("version", "") or "",
        "extrainfo": s.get("extrainfo", "") or "",
        "cpe": " ".join(cpes),
        "tunnel": tunel,
        # "probed" = el servicio contestó a una sonda; "table" = nmap solo ha
        # mirado qué nombre le toca a ese número de puerto. Lo segundo no identifica
        # nada (8080 sale siempre como «http-proxy»).
        "metodo": s.get("method", "") or "",
    }


def _scripts(nodo_puerto) -> Dict[str, str]:
    """Salida de los scripts NSE (-sC): banners, cabeceras, títulos, certificados."""
    salida = {}
    for sc in nodo_puerto.findall("script"):
        ident = sc.get("id", "")
        texto = (sc.get("output") or "").strip()
        if ident and texto:
            salida[ident] = texto[:600]
    return salida


def _rangos_sondeados(raiz) -> Dict[str, List[Tuple[int, int]]]:
    """Puertos que miró ese nmap, por protocolo, como rangos (bloque <scaninfo>)."""
    out: Dict[str, List[Tuple[int, int]]] = {"tcp": [], "udp": []}
    for info in raiz.iter("scaninfo"):
        proto = info.get("protocol", "")
        if proto not in out:
            continue
        for trozo in (info.get("services") or "").split(","):
            m = re.fullmatch(r"(\d+)(?:-(\d+))?", trozo.strip())
            if m:
                out[proto].append((int(m.group(1)), int(m.group(2) or m.group(1))))
    return out


def puerto_sondeado(reg: dict, proto: str, puerto: int) -> bool:
    """¿Alguno de los nmap leídos llegó a mirar ese puerto en esa máquina?"""
    return any(a <= puerto <= b for a, b in (reg.get("sondeados") or {}).get(proto, []))


def cuantos_sondeados(reg: dict, proto: str) -> int:
    """Cuántos puertos distintos se miraron (uniendo los rangos de todos los XML)."""
    total, fin = 0, 0
    for a, b in sorted((reg.get("sondeados") or {}).get(proto, [])):
        a = max(a, fin + 1)
        if b >= a:
            total += b - a + 1
            fin = b
    return total


def leer_xml(ruta: str, destino: Dict[str, dict]) -> str:
    """Vuelca un XML de nmap sobre el diccionario acumulador {ip: {...}}.

    Devuelve '' si se leyó bien o el motivo por el que no se ha podido usar: un
    barrido de horas que se pierde por un XML a medias tiene que decirse.
    """
    try:
        raiz = ET.parse(ruta).getroot()
    except Exception as e:  # noqa: BLE001  (un XML a medias no debe tumbar el informe)
        return f"XML ilegible o a medias ({type(e).__name__})"
    if raiz.tag != "nmaprun":
        return "no es una salida de nmap"
    sondeados = _rangos_sondeados(raiz)
    for host in raiz.iter("host"):
        ips = [a.get("addr") for tipo in ("ipv4", "ipv6") for a in host.iter("address") if a.get("addrtype") == tipo]
        if not ips:
            continue
        ip = ips[0]
        reg = destino.setdefault(ip, {"ip": ip, "tcp": {}, "udp": {},
                                      "extraports": {}, "estado_host": "",
                                      "razon_host": "", "escaneos": [],
                                      "sondeados": {"tcp": [], "udp": []}, "a_medias": False})
        est = host.find("status")
        if est is not None and est.get("state"):
            reg["estado_host"] = est.get("state")
            reg["razon_host"] = est.get("reason", "")
        reg["escaneos"].append(os.path.basename(ruta))
        if host.get("timedout") == "true":
            # --host-timeout: nmap abandonó la máquina. «Sin puertos» no significa nada.
            reg["a_medias"] = True
        else:
            for proto, rangos in sondeados.items():
                reg.setdefault("sondeados", {}).setdefault(proto, []).extend(rangos)

        puertos_nodo = host.find("ports")
        if puertos_nodo is None:
            continue
        # extraports: el resumen de los miles de puertos que nmap no lista uno a
        # uno. Aquí está la diferencia entre "cerrado" (la máquina contesta RST:
        # está viva y no hay nada escuchando) y "filtrado" (nadie contesta: hay
        # un cortafuegos delante).
        for ex in puertos_nodo.findall("extraports"):
            estado = ex.get("state", "")
            try:
                cuenta = int(ex.get("count", "0"))
            except ValueError:
                cuenta = 0
            reg["extraports"][estado] = reg["extraports"].get(estado, 0) + cuenta

        for p in puertos_nodo.findall("port"):
            proto = p.get("protocol", "tcp")
            if proto not in ("tcp", "udp"):
                continue
            num = int(p.get("portid", "0"))
            st = p.find("state")
            estado = st.get("state", "") if st is not None else ""
            razon = st.get("reason", "") if st is not None else ""
            info = _texto_servicio(p)
            entrada = reg[proto].get(num, {})
            if entrada.get("estado") == "open" and "filtered" in estado:
                # Que otra pasada se quede sin respuesta no desmiente a la que lo vio abierto.
                continue
            # Un XML posterior (el de identificación de versión) sobrescribe al
            # del barrido: tiene más información sobre el mismo puerto.
            entrada.update({"puerto": num, "proto": proto, "estado": estado,
                            "razon": razon})
            for k, v in info.items():
                if v or k not in entrada:
                    entrada[k] = v
            sc = _scripts(p)
            if sc:
                entrada.setdefault("scripts", {}).update(sc)
            reg[proto][num] = entrada
    return ""


def _orden_xml(ruta: str) -> Tuple[int, int, str]:
    """Orden de lectura de un XML: el que más sabe de un puerto se lee el último.

    Se decide por el CONTENIDO, no por el nombre: primero los barridos amplios,
    después los que identifican versión (-sV) y al final las comprobaciones
    dirigidas (dir_*). A igualdad, del más antiguo al más reciente.
    """
    nivel, inicio = 0, 0
    try:
        raiz = ET.parse(ruta).getroot()
        inicio = int(raiz.get("start") or 0)
        if "-sV" in (raiz.get("args") or "") or "-A" in (raiz.get("args") or "").split():
            nivel = 1
    except Exception:  # noqa: BLE001  (leer_xml dirá por qué no vale)
        pass
    nombre = os.path.basename(ruta)
    if nombre.startswith("ver_"):
        nivel = max(nivel, 1)
    elif nombre.startswith("dir_"):
        nivel = 2
    return nivel, inicio, nombre


def cargar_directorio(directorio: str) -> Dict[str, dict]:
    """Lee todos los XML de nmap de un directorio y los fusiona por IP."""
    return cargar_con_informe(directorio)[0]


def cargar_con_informe(directorio: str) -> Tuple[Dict[str, dict], Dict]:
    """Como cargar_directorio, más un parte de qué ficheros se han usado y cuáles no.

    Antes solo se leían tcp_*, udp_*, ver_* y dir_*: un barrido guardado con otro
    nombre (`nmap -oX grupo1.xml`) se perdía entero y sin aviso.
    """
    destino: Dict[str, dict] = {}
    parte: Dict = {"leidos": [], "descartados": []}
    for ruta in sorted(glob.glob(os.path.join(directorio, "*.xml")), key=_orden_xml):
        motivo = leer_xml(ruta, destino)
        if motivo:
            parte["descartados"].append({"fichero": os.path.basename(ruta), "motivo": motivo})
            log.warning(f"    [!] nmap: {os.path.basename(ruta)} no se ha podido usar: {motivo}")
        else:
            parte["leidos"].append(os.path.basename(ruta))

    # Clasificar cada puerto una vez leído todo.
    for reg in destino.values():
        for proto in ("tcp", "udp"):
            for entrada in reg[proto].values():
                # Un nombre puesto por la tabla de puertos no es una identificación:
                # se clasifica por el número, igual que en el barrido propio.
                supuesto = entrada.get("metodo") == "table" and not entrada.get("producto")
                nivel, motivo = criticidad_puerto(
                    entrada["puerto"], proto, "" if supuesto else entrada.get("servicio", ""),
                    entrada.get("producto", ""), entrada.get("extrainfo", ""))
                entrada["criticidad"] = nivel
                entrada["motivo"] = motivo
                # La confirmación manual es la última palabra.
                conf = CONFIRMACIONES.get((reg["ip"], proto, entrada["puerto"]))
                if conf:
                    entrada.update({k: v for k, v in conf.items() if k != "evidencia"})
                    entrada["confirmado_a_mano"] = conf.get("evidencia", "sí")
        reg["postura"] = describir_postura(reg)
    return destino, parte


def _fecha_directorio(ruta: str) -> Optional[time.struct_time]:
    m = re.fullmatch(r"nmap_(\d{2}-\d{2}-\d{4})", os.path.basename(ruta.rstrip("/")))
    try:
        return time.strptime(m.group(1), "%d-%m-%Y") if m else None
    except ValueError:
        return None


def ultimo_directorio(outputs: str, hasta: str = "") -> Tuple[str, str]:
    """(carpeta, DD-MM-AAAA) del barrido de nmap más reciente que tenga algún XML.

    `hasta`: no mirar los posteriores a esa fecha (para rehacer un informe antiguo).
    """
    tope = time.strptime(hasta, "%d-%m-%Y") if hasta else None
    candidatos = []
    for ruta in glob.glob(os.path.join(outputs, "nmap_*")):
        fecha = _fecha_directorio(ruta)
        if fecha and (tope is None or fecha <= tope) and glob.glob(os.path.join(ruta, "*.xml")):
            candidatos.append((fecha, ruta))
    if not candidatos:
        return "", ""
    fecha, ruta = max(candidatos)
    return ruta, time.strftime("%d-%m-%Y", fecha)


def puertos_ultimo_nmap(outputs: str) -> Tuple[str, Dict[str, Dict[int, dict]]]:
    """(fecha, {ip: {puerto TCP abierto: lo que se sabe de él}}) del último nmap, para
    volver a comprobarlos y ponerles nombre."""
    ruta, fecha = ultimo_directorio(outputs)
    if not ruta:
        return "", {}
    datos = cargar_directorio(ruta)
    return fecha, {ip: {n: p for n, p in sorted(reg["tcp"].items()) if p["estado"] == "open"}
                   for ip, reg in datos.items()}


def identificado(entrada: dict) -> bool:
    """¿El servicio contestó a una sonda de nmap? «tcpwrapped» es que aceptó la conexión
    y la cerró sin decir nada: no identifica qué hay."""
    return (entrada.get("metodo") == "probed"
            and entrada.get("servicio", "") not in ("", "unknown", "tcpwrapped"))


def describir_postura(reg: dict) -> str:
    """Frase corta que resume cómo se comporta el cortafuegos de esa máquina.

    Es la respuesta a "¿está apagada o me están filtrando?": si los puertos no
    abiertos vienen como 'closed', la máquina contesta RST y está viva; si vienen
    como 'filtered', alguien se está comiendo los paquetes.
    """
    ex = reg.get("extraports", {})
    abiertos = sum(1 for p in reg["tcp"].values() if p["estado"] == "open")
    abiertos_udp = sum(1 for p in reg["udp"].values() if p["estado"] == "open")
    # «open|filtered» = no contestó nada. En UDP es lo que dicen tanto un puerto
    # abierto y mudo como un cortafuegos: no se cuenta como abierto.
    dudosos_udp = sum(1 for p in reg["udp"].values() if p["estado"] == "open|filtered")
    cerrados = ex.get("closed", 0)
    filtrados = ex.get("filtered", 0)
    partes = [f"{abiertos} TCP abierto(s)", f"{abiertos_udp} UDP abierto(s)"]
    if dudosos_udp:
        partes.append(f"{dudosos_udp} UDP sin respuesta (abiertos o filtrados, no se sabe)")
    if reg.get("a_medias"):
        partes.append("OJO: nmap abandonó esta máquina por tiempo; el resultado es parcial")
    # El recuento es siempre "de los puertos sondeados": una etapa puede haber
    # mirado los 65535 y otra los 1000 más comunes, así que el número absoluto
    # importa menos que el reparto entre cerrados y filtrados.
    if cerrados and filtrados:
        partes.append(f"del resto sondeado, {cerrados} cerrados y {filtrados} filtrados")
    elif cerrados:
        partes.append(f"el resto sondeado responde RST (cerrado): máquina viva, "
                      f"sin cortafuegos silencioso")
    elif filtrados:
        partes.append("el resto sondeado llega filtrado: cortafuegos descartando en silencio")
    return " · ".join(partes)


def resumen_servicio(entrada: dict) -> str:
    """Texto legible del servicio: producto y versión si los hay."""
    partes = [entrada.get("producto", ""), entrada.get("version", "")]
    texto = " ".join(x for x in partes if x).strip()
    if not texto:
        texto = entrada.get("servicio", "") or "desconocido"
    extra = entrada.get("extrainfo", "")
    if extra:
        texto += f" ({extra})"
    return texto[:120]
