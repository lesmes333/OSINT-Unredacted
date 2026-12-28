"""Catálogo de puertos y deducción del entorno (producción, pruebas) por el nombre."""
import re
from typing import Dict, List, Tuple

from . import ajustes_locales
from .dominios_parecidos import separar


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


# Palabras corrientes que contienen una marca y no hablan de ningún entorno.
_NO_SON_PRUEBAS = ("testimon", "testament", "testigo", "contest", "latest", "protest", "attest", "detest", "greatest",
                   "fastest", "democra", "demogra", "demolic", "demostra", "producto", "product", "reprod")
_RE_NO_SON_PRUEBAS = re.compile("^(?:" + "|".join(sorted(_NO_SON_PRUEBAS, key=len, reverse=True)) + ")+")


_SEGUNDO_NIVEL = {"com", "org", "net", "edu", "gob", "gov", "gub", "go", "nom", "co", "ac", "or", "ne", "mil", "web"}


def _lleva_marca(etiqueta: str, marca: str) -> bool:
    """¿Lleva la marca pegada? Como sufijo vale cualquiera (apidev, k8stest); como prefijo solo las
    de 4+ letras, porque «dev» delante cazaría `device` y «qa» o «stg», casi cualquier cosa.
    De una palabra corriente solo cuenta lo que le sigue: productstest sí, contest no."""
    resto = _RE_NO_SON_PRUEBAS.sub("", etiqueta)
    return resto.endswith(marca) or (len(marca) >= 4 and resto == etiqueta and etiqueta.startswith(marca))


def classify_environment(host: str, domain: str) -> Dict:
    """Deduce el entorno de un host por su nombre y si es infraestructura interna.

    Devuelve {entorno, etiqueta_detectada, es_infra…}. Sin coincidencias se asume
    'produccion' (un nombre sin marcas suele ser público y productivo) y se dice en
    `supuesto`. Un nombre de red interna sin más marcas se queda en "": sin determinar.
    """
    # El dominio raíz no tiene etiqueta propia: `mi-demo.com` o `ejemplo.dev` no son
    # entornos de pruebas porque su nombre o su terminación lo parezcan. Si se analiza
    # un subdominio (staging.ejemplo.com), lo que va delante del raíz sí cuenta.
    raiz = ".".join(separar(domain)).lstrip(".")
    # `separar` no conoce todas las terminaciones: de demo.com.uy saca «com.uy», que no es de nadie.
    if raiz.split(".")[0] not in _SEGUNDO_NIVEL:
        domain = raiz
    sub = "" if host == domain else host[: -(len(domain) + 1)] if host.endswith("." + domain) else host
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
            pegada = marca in _ENV_PEGADAS and any(_lleva_marca(l, marca) for l in labels_base)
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
