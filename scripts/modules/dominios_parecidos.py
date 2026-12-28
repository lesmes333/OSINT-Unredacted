#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Dominios parecidos a los propios que alguien ha registrado (suplantación, phishing).

Genera variantes de cada dominio propio (una letra de menos, repetida o cambiada de
sitio, caracteres que se confunden, teclas vecinas, otra terminación, «-login»,
«pago»…), pregunta al DNS cuáles están registradas y puntúa las que lo están.

OPCIONAL. Lo que sale fuera, de menos a más:
  · Consultas DNS de las variantes a los resolutores de DNS_SERVERS.
  · Con DOMINIOS_PARECIDOS_RDAP=1, la fecha de alta de las registradas, preguntada al
    registro oficial de cada terminación (la lista de registros es la de IANA).
  · Con DOMINIOS_PARECIDOS_WEB=1, una visita a la portada de las registradas. El dueño
    del dominio ve la IP desde la que se le visita.

Un dominio registrado y parecido NO es un ataque: con nombres cortos casi todos son
empresas legítimas. Por eso solo se avisa de lo que CAMBIA: un dominio que en una
pasada anterior estaba libre y ya no lo está, o uno conocido que empieza a tener
servidor de correo. La primera pasada fija la referencia y no avisa de nada. Los ya
mirados se apuntan en dominios_parecidos_revisados.txt (uno por línea).
"""

import datetime as dt
import ipaddress
import json
import os
import random
import re
import string
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Iterable, List, Optional, Set, Tuple

import dns.exception
import dns.resolver
import requests

from . import estado
from .utils import escribir_atomico, get_logger, is_valid_domain

log = get_logger()

FICHERO = "dominios_parecidos.json"
FICHERO_REVISADOS = "dominios_parecidos_revisados.txt"
DIAS_NOVEDAD = 7        # se sigue llamando «nuevo» una semana: el informe de un día suelto se puede no mirar

# De mayor a menor riesgo: si el tiempo o el tope no dan para todas, se quedan fuera
# las últimas. El número es el punto de partida de la puntuación.
RIESGO = {"palabra añadida": 30, "otra terminación": 25, "caracteres parecidos": 35, "guion": 25,
          "letras cambiadas de sitio": 20, "letra repetida": 20, "letra omitida": 15, "tecla vecina": 15}

PALABRAS = ("login", "acceso", "pago", "pagos", "pay", "app", "web", "clientes", "cliente", "soporte", "support",
            "ayuda", "help", "factura", "facturas", "facturacion", "billing", "seguro", "secure", "seguridad",
            "verificar", "verify", "cuenta", "account", "online", "oficial", "portal", "mi", "my", "id", "auth",
            "sso", "correo", "mail", "admin", "empleados", "rrhh", "promo", "tarjeta", "reembolso")

TERMINACIONES = ("com", "es", "net", "org", "io", "co", "app", "eu", "info", "biz", "online", "site", "shop", "store",
                 "xyz", "top", "club", "live", "link", "click", "cloud", "tech", "dev", "pro", "me", "cc", "tv", "us",
                 "uk", "fr", "pt", "it", "de", "cat", "com.es", "co.uk", "com.mx", "com.co", "energy", "support",
                 "help", "email", "digital", "services", "center", "vip", "icu", "sbs", "cfd", "ru", "cn")

# Terminaciones de dos etiquetas. No es la lista pública completa: con otra, pasar el
# dominio base ya separado no hace falta, solo se generan variantes menos útiles.
_COMPUESTAS = {f"{a}.{b}" for a in ("com", "org", "net", "edu", "gob", "gov", "nom", "co")
               for b in ("es", "uk", "mx", "ar", "br", "co", "pt", "pe", "cl", "ve", "ec", "au", "nz", "za", "tr",
                         "pl", "in", "jp", "kr", "il", "cn", "tw", "sg", "my", "ph", "vn")}

_PARECIDOS = {"o": ("0",), "0": ("o",), "l": ("1", "i"), "1": ("l", "i"), "i": ("1", "l", "j"), "m": ("rn", "nn"),
              "rn": ("m",), "nn": ("m",), "w": ("vv",), "vv": ("w",), "d": ("cl",), "cl": ("d",), "e": ("3",),
              "a": ("4",), "s": ("5", "z"), "z": ("s", "2"), "g": ("q", "9"), "q": ("g",), "b": ("6", "8"),
              "u": ("v",), "v": ("u",), "n": ("m", "h"), "h": ("n",), "t": ("7",), "k": ("c",), "c": ("k",)}
_PARECIDOS_IDN = {"a": "аáàä", "c": "сç", "d": "ԁ", "e": "еéèë", "i": "іíìı", "j": "ј", "l": "ӏ", "n": "ñń",
                  "o": "оóòö", "p": "р", "s": "ѕś", "u": "úùü", "x": "х", "y": "уý", "z": "żź"}
_TECLADO = {"q": "wa", "w": "qes", "e": "wrd", "r": "etf", "t": "ryg", "y": "tuh", "u": "yij", "i": "uok", "o": "ipl",
            "p": "ol", "a": "qsz", "s": "awdzx", "d": "sefxc", "f": "drgcv", "g": "fthvb", "h": "gyjbn", "j": "hukmn",
            "k": "jilm", "l": "kop", "z": "asx", "x": "zsdc", "c": "xdfv", "v": "cfgb", "b": "vghn", "n": "bhjm",
            "m": "njk", "1": "2q", "2": "13w", "3": "24e", "4": "35r", "5": "46t", "6": "57y", "7": "68u", "8": "79i",
            "9": "80o", "0": "9p"}

# Aparcamientos de dominios en venta: registrados, pero sin nadie detrás todavía.
_APARCADO = ("sedoparking.com", "parkingcrew.net", "bodis.com", "above.com", "afternic.com", "dan.com", "undeveloped.com",
             "parklogic.com", "hugedomains.com", "ztomy.com", "dsredirection.com")


# ============================================================
# Generación de variantes
# ============================================================
def separar(dominio: str) -> Tuple[str, str]:
    """(nombre, terminación) del dominio registrable: app.acme.com.es → (acme, com.es)."""
    partes = dominio.strip().lower().rstrip(".").split(".")
    n = 2 if len(partes) > 2 and ".".join(partes[-2:]) in _COMPUESTAS else 1
    return (partes[-n - 1] if len(partes) > n else ""), ".".join(partes[-n:])


def _ascii(etiqueta: str) -> Optional[str]:
    """La etiqueta como se registra (punycode si lleva tildes u otros alfabetos)."""
    try:
        a = etiqueta if etiqueta.isascii() else etiqueta.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", a) or (a[2:4] == "--" and not a.startswith("xn--")):
        return None
    return a


def variantes(dominio: str, palabras: Iterable[str] = (), propios: Iterable[str] = ()) -> List[Dict]:
    """[{dominio, unicode, tipo}] sin repetidos, sin los propios y de más a menos riesgo."""
    nombre, fin = separar(dominio)
    if not nombre or not fin:
        return []
    fuera = {".".join(separar(p)) for p in (*propios, dominio)}
    vistas: Set[str] = set()
    out: List[Dict] = []

    def _mete(etiqueta: str, tipo: str, terminacion: str = fin) -> None:
        a = _ascii(etiqueta)
        if not a:
            return
        d = f"{a}.{terminacion}"
        if d in fuera or d in vistas or not is_valid_domain(d):
            return
        vistas.add(d)
        out.append({"dominio": d, "unicode": f"{etiqueta}.{terminacion}", "tipo": tipo})

    for p in dict.fromkeys((*PALABRAS, *(str(x).strip().lower() for x in palabras))):
        if not p or p == nombre:
            continue
        for t in dict.fromkeys((fin, "com")):
            for e in (f"{nombre}-{p}", f"{nombre}{p}", f"{p}-{nombre}", f"{p}{nombre}"):
                _mete(e, "palabra añadida", t)
    for t in TERMINACIONES:
        _mete(nombre, "otra terminación", t)
    # acme.com.es → acmecom.es y acme.es → acmees.com: la terminación metida en el nombre.
    _mete(nombre + fin.replace(".", ""), "otra terminación", "com")
    for de, por in _PARECIDOS.items():
        for x in por:
            for m in re.finditer(f"(?={re.escape(de)})", nombre):
                _mete(nombre[:m.start()] + x + nombre[m.start() + len(de):], "caracteres parecidos")
            if nombre.count(de) > 1:
                _mete(nombre.replace(de, x), "caracteres parecidos")
    for i, c in enumerate(nombre):
        for x in _PARECIDOS_IDN.get(c, ""):
            _mete(nombre[:i] + x + nombre[i + 1:], "caracteres parecidos")
    if all(c in _PARECIDOS_IDN for c in nombre):            # todo el nombre en otro alfabeto
        _mete("".join(_PARECIDOS_IDN[c][0] for c in nombre), "caracteres parecidos")
    for i in range(1, len(nombre)):
        _mete(f"{nombre[:i]}-{nombre[i:]}", "guion")
    if "-" in nombre:
        _mete(nombre.replace("-", ""), "guion")
    for i in range(len(nombre) - 1):
        _mete(nombre[:i] + nombre[i + 1] + nombre[i] + nombre[i + 2:], "letras cambiadas de sitio")
    for i, c in enumerate(nombre):
        _mete(nombre[:i] + c + nombre[i:], "letra repetida")
    if len(nombre) > 3:                                     # de 3 letras saldrían dominios de 2: puro ruido
        for i in range(len(nombre)):
            _mete(nombre[:i] + nombre[i + 1:], "letra omitida")
    for i, c in enumerate(nombre):
        for x in _TECLADO.get(c, ""):
            _mete(nombre[:i] + x + nombre[i + 1:], "tecla vecina")
    return out


# ============================================================
# DNS
# ============================================================
# Estos resolutores contestan «no existe» a los dominios maliciosos, que son justo los
# que se buscan aquí: se cambian por la versión sin filtro del mismo proveedor.
_SIN_FILTRO = {"9.9.9.9": "9.9.9.10", "149.112.112.112": "149.112.112.10", "9.9.9.11": "9.9.9.10",
               "1.1.1.2": "1.1.1.1", "1.1.1.3": "1.1.1.1", "1.0.0.2": "1.0.0.1", "1.0.0.3": "1.0.0.1"}

LIBRE, REGISTRADO, ROTO, SIN_RESPUESTA = "libre", "registrado", "roto", "sin_respuesta"


class _Dns:
    def __init__(self, limite: float):
        crudos = [s.strip() for s in os.getenv("DNS_SERVERS", "1.1.1.1,8.8.8.8,9.9.9.9").split(",") if s.strip()]
        self.servidores = list(dict.fromkeys(_SIN_FILTRO.get(s, s) for s in crudos)) or ["1.1.1.1", "8.8.8.8"]
        self.limite, self._local = limite, threading.local()

    def _resolver(self) -> dns.resolver.Resolver:
        r = getattr(self._local, "r", None)
        if r is None:
            r = self._local.r = dns.resolver.Resolver(configure=False)
            r.nameservers = random.sample(self.servidores, len(self.servidores))
            r.timeout, r.lifetime = 2.0, 5.0
        return r

    def preguntar(self, nombre: str, tipo: str) -> Tuple[str, List[str]]:
        """(estado, valores). Distingue «no existe» de «no se ha podido saber»."""
        peor = SIN_RESPUESTA
        for _ in range(2):
            if time.monotonic() > self.limite:
                return SIN_RESPUESTA, []
            try:
                return REGISTRADO, [r.to_text() for r in self._resolver().resolve(nombre + ".", tipo, search=False)]
            except dns.resolver.NXDOMAIN:
                return LIBRE, []
            except dns.resolver.NoAnswer:             # existe, pero no tiene ese tipo de registro
                return REGISTRADO, []
            except dns.resolver.NoNameservers:        # SERVFAIL: delegación rota o resolutor saturado
                peor = ROTO
            except (dns.exception.DNSException, OSError):
                pass
        return peor, []

    def confirmar_libre(self, nombre: str) -> bool:
        """¿TODOS los servidores (hasta tres) dicen que el nombre no existe? Para dar por
        desaparecido un dominio que ya estaba registrado no basta la respuesta de uno."""
        for servidor in self.servidores[:3]:
            r = dns.resolver.Resolver(configure=False)
            r.nameservers, r.timeout, r.lifetime = [servidor], 2.0, 4.0
            try:
                if time.monotonic() <= self.limite:
                    r.resolve(nombre + ".", "NS", search=False)
                return False
            except dns.resolver.NXDOMAIN:
                continue
            except (dns.exception.DNSException, OSError):
                return False
        return True


def _en_paralelo(func, items: List, hilos: int) -> List:
    """Resultados en orden. Las tareas miran el límite de tiempo: no se abandona ninguna."""
    if not items:
        return []
    with ThreadPoolExecutor(max_workers=max(1, min(hilos, len(items)))) as ex:
        return list(ex.map(func, items))


def _ip_publica(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


# ============================================================
# Fecha de alta (RDAP) y portada: opcionales
# ============================================================
def _servidores_rdap() -> Dict[str, str]:
    """{terminación: URL} del registro oficial, según IANA."""
    r = requests.get("https://data.iana.org/rdap/dns.json", timeout=20)
    r.raise_for_status()
    out = {}
    for tlds, urls in r.json().get("services") or []:
        seguras = [u for u in urls if u.startswith("https://")]
        if seguras:
            out.update({t.lower(): seguras[0].rstrip("/") for t in tlds})
    return out


def _fecha_alta(dominio: str, servidores: Dict[str, str]) -> str:
    """AAAA-MM-DD o "" si el registro no la publica o no contesta."""
    base = servidores.get(dominio.rsplit(".", 1)[-1])
    if not base:
        return ""
    try:
        r = requests.get(f"{base}/domain/{dominio}", timeout=12, headers={"Accept": "application/rdap+json"})
        if r.status_code != 200:
            return ""
        for ev in r.json().get("events") or []:
            if ev.get("eventAction") == "registration":
                return dt.date.fromisoformat(str(ev.get("eventDate"))[:10]).isoformat()
    except (requests.RequestException, ValueError, AttributeError):
        pass
    return ""


def _portada(dominio: str, ips: List[str], marca: str) -> Dict:
    """Pide solo la portada, sin seguir redirecciones y conectando a la IP ya
    comprobada: el dueño del dominio podría apuntarlo a una dirección interna."""
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)      # se conecta por IP a propósito
    publicas = [ip for ip in ips if _ip_publica(ip)]
    if not publicas:
        return {}
    for esquema in ("https", "http"):
        espera = urllib3.Timeout(connect=4, read=5)
        try:
            if esquema == "https":
                pool = urllib3.HTTPSConnectionPool(publicas[0], 443, timeout=espera, retries=False, cert_reqs="CERT_NONE",
                                                   server_hostname=dominio, assert_hostname=False)
            else:
                pool = urllib3.HTTPConnectionPool(publicas[0], 80, timeout=espera, retries=False)
            with pool:
                r = pool.urlopen("GET", "/", redirect=False, preload_content=False,
                                 headers={"Host": dominio, "User-Agent": "Mozilla/5.0", "Accept-Encoding": "identity"})
                datos, limite = b"", time.monotonic() + 10
                while len(datos) < 200_000 and time.monotonic() < limite:
                    trozo = r.read1(16384)
                    if not trozo:
                        break
                    datos += trozo
                r.close()
        except (urllib3.exceptions.HTTPError, OSError, ValueError):
            continue
        html = datos.decode("utf-8", "replace").lower()
        return {"codigo": r.status, "destino": str(r.headers.get("Location") or "")[:200],
                "pide_clave": bool(re.search(r"<input[^>]+type\s*=\s*[\"']?password", html)),
                "nombra_marca": bool(re.search(rf"\b{re.escape(marca)}\b", re.sub(re.escape(dominio), "", html)))}
    return {}


# ============================================================
# Puntuación
# ============================================================
def puntuar(f: Dict, nombre: str, hoy: Optional[dt.date] = None) -> Tuple[int, List[str]]:
    """0-100 y por qué. Es para ordenar qué mirar primero, no una prueba de nada."""
    puntos, motivos = RIESGO.get(f["tipo"], 10), [f["tipo"]]
    if len(nombre) <= 5 and f["tipo"] in ("letra omitida", "tecla vecina", "letras cambiadas de sitio", "letra repetida"):
        puntos -= 10
        motivos.append("nombre corto: la coincidencia puede ser casual")
    if f.get("mx"):
        puntos += 25
        motivos.append("tiene servidor de correo")
    if f.get("ips"):
        puntos += 10
        motivos.append("tiene dirección web")
    if f.get("creado"):
        dias = ((hoy or dt.date.today()) - dt.date.fromisoformat(f["creado"])).days
        if dias <= 30:
            puntos += 30
        elif dias <= 180:
            puntos += 15
        elif dias > 1095:
            puntos -= 15
        motivos.append(f"registrado el {f['creado']}")
    w = f.get("web") or {}
    if w.get("pide_clave"):
        puntos += 25
        motivos.append("la portada pide contraseña")
    if w.get("nombra_marca"):
        puntos += 15
        motivos.append("la portada nombra la marca")
    if f.get("aparcado"):
        puntos -= 20
        motivos.append("aparcado o en venta")
    if f.get("ip_propia"):
        puntos -= 40
        motivos.append("apunta a una IP propia: probablemente es nuestro")
    return max(0, min(100, puntos)), motivos


def prioridad(puntos: int) -> str:
    return "alta" if puntos >= 60 else "media" if puntos >= 35 else "baja"


# ============================================================
# Pasada completa
# ============================================================
def _entero(nombre: str, defecto: int) -> int:
    try:
        return int(os.getenv(nombre, "") or defecto)
    except ValueError:
        return defecto


def activado() -> bool:
    return os.getenv("DOMINIOS_PARECIDOS", "0").strip().lower() in ("1", "si", "sí", "true")


def _revisados(ruta: str = None) -> Set[str]:
    try:
        with open(ruta or FICHERO_REVISADOS, encoding="utf-8") as fh:
            return {l.split("#")[0].strip().lower() for l in fh} - {""}
    except OSError:
        return set()


def _leer_memoria(ruta: str) -> Dict:
    try:
        with open(ruta, encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else {}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        log.warning("[!] Dominios parecidos: la referencia anterior no se puede leer; esta pasada la crea de nuevo")
        return {}


def _reciente(fecha: Optional[str], hoy: str) -> bool:
    if not fecha:
        return False
    return (dt.date.fromisoformat(hoy) - dt.date.fromisoformat(fecha)).days < DIAS_NOVEDAD


def ejecutar(dominio: str, output_dir: str, propios: Iterable[str] = (), ips_propias: Iterable[str] = (),
             palabras: Iterable[str] = (), revisados: Optional[str] = None) -> Dict:
    """Una pasada para un dominio. Añade «consulta» con lo que quedó sin mirar."""
    t0 = time.monotonic()
    base = ".".join(separar(dominio))
    nombre = separar(dominio)[0]
    extra = [p for p in re.split(r"[,;\s]+", os.getenv("DOMINIOS_PARECIDOS_PALABRAS", "")) if p]
    todas = variantes(dominio, (*palabras, *extra), propios)
    tope = max(1, _entero("DOMINIOS_PARECIDOS_MAX", 5000))
    lista, recortadas = todas[:tope], max(0, len(todas) - tope)
    presupuesto = max(10, _entero("DOMINIOS_PARECIDOS_BUDGET_S", 300))
    hilos = max(1, _entero("DOMINIOS_PARECIDOS_HILOS", 20))
    cliente = _Dns(t0 + presupuesto)
    res: Dict = {"status": "error", "dominio": base, "generadas": len(todas), "comprobadas": 0,
                 "registrados": [], "nuevos": [], "reaparecidos": [], "con_correo_nuevo": [], "desaparecidos": [],
                 "primera_pasada": False, "sin_comprobar": 0, "dns_roto": 0}

    # 1) Un nombre al azar en cada terminación: si «existe», esa terminación contesta que
    #    sí a todo y no sirve para saber nada.
    terminaciones = list(dict.fromkeys(v["dominio"].split(".", 1)[1] for v in lista))
    azar = "".join(random.choices(string.ascii_lowercase + string.digits, k=22))
    control = dict(zip(terminaciones, _en_paralelo(lambda t: cliente.preguntar(f"q{azar}.{t}", "NS"), terminaciones, hilos)))
    comodines = {t for t, (e, vals) in control.items() if e == REGISTRADO}
    if control and not any(e == LIBRE for e, _ in control.values()):
        res["message"] = "el DNS no responde o contesta que existe cualquier nombre"
        res["consulta"] = estado.consulta(estado.NO_COMPROBADO, res["message"], 0, len(todas))
        return res

    # 2) ¿Está registrada cada variante? (una consulta NS por nombre)
    utiles = [v for v in lista if v["dominio"].split(".", 1)[1] not in comodines]
    respuestas = _en_paralelo(lambda v: cliente.preguntar(v["dominio"], "NS"), utiles, hilos)
    por_estado: Dict[str, List[Dict]] = {LIBRE: [], REGISTRADO: [], ROTO: [], SIN_RESPUESTA: []}
    for v, (e, ns) in zip(utiles, respuestas):
        por_estado[e].append({**v, "ns": sorted(n.rstrip(".").lower() for n in ns)[:6]})
    # Unas pocas delegaciones rotas son normales (registrados sin uso). Muchas a la vez
    # son el resolutor limitando el ritmo: entonces no se sabe nada de ellas.
    rotas_fiables = len(por_estado[ROTO]) <= max(5, len(utiles) * 0.1)
    res["dns_roto"] = len(por_estado[ROTO])

    # 3) Correo y dirección de las registradas
    propias = set(ips_propias)

    def _detalle(v: Dict) -> Dict:
        e_mx, mx = cliente.preguntar(v["dominio"], "MX")
        ips: List[str] = []
        for tipo in ("A", "AAAA"):
            ips += cliente.preguntar(v["dominio"], tipo)[1]
        destinos = sorted({m.split()[-1].rstrip(".").lower() for m in mx} - {""})       # «MX 0 .» = no admite correo
        return {**v, "mx": destinos[:4] if e_mx == REGISTRADO else None, "ips": sorted(ips)[:6],
                "aparcado": any(f".{n}".endswith(tuple(f".{p}" for p in _APARCADO)) for n in (*v["ns"], *destinos)),
                "ip_propia": bool(propias & set(ips))}

    registrados = _en_paralelo(_detalle, por_estado[REGISTRADO], hilos)

    ruta = os.path.join(output_dir, FICHERO)
    memoria = _leer_memoria(ruta)
    previo = memoria.get(base) if isinstance(memoria.get(base), dict) else {}
    vistos: Dict = dict(previo.get("vistos") or {})
    libres_antes = set(previo.get("libres") or [])
    idos: Dict = dict(previo.get("desaparecidos") or {})
    res["primera_pasada"] = not previo

    # 4) Fecha de alta y portada, si se han pedido. La fecha se recuerda: no cambia.
    avisos: List[str] = []
    orden = sorted(registrados, key=lambda f: -puntuar(f, nombre)[0])
    maximo = max(0, _entero("DOMINIOS_PARECIDOS_DETALLE_MAX", 80))
    for f in registrados:
        f["creado"] = (vistos.get(f["dominio"]) or {}).get("creado", "")
    if os.getenv("DOMINIOS_PARECIDOS_RDAP", "0").strip() == "1":
        faltan = [f for f in orden if not f["creado"]]
        try:
            servidores = _servidores_rdap()
            for f, fecha in zip(faltan[:maximo], _en_paralelo(lambda f: _fecha_alta(f["dominio"], servidores),
                                                              faltan[:maximo], 4)):
                f["creado"] = fecha
            if len(faltan) > maximo:
                avisos.append(f"fecha de alta pedida solo para {maximo} de {len(faltan)}")
        except (requests.RequestException, ValueError) as e:
            avisos.append(f"fechas de alta sin comprobar ({type(e).__name__})")
    if os.getenv("DOMINIOS_PARECIDOS_WEB", "0").strip() == "1":
        con_ip = [f for f in orden if f["ips"] and not f["ip_propia"]]
        for f, web in zip(con_ip[:maximo], _en_paralelo(lambda f: _portada(f["dominio"], f["ips"], nombre),
                                                        con_ip[:maximo], 8)):
            f["web"] = web
        if len(con_ip) > maximo:
            avisos.append(f"portada mirada solo en {maximo} de {len(con_ip)}")

    # 5) Comparación con la pasada anterior
    hoy, mirados = dt.date.today().isoformat(), _revisados(revisados)
    for f in registrados:
        d, antes = f["dominio"], vistos.get(f["dominio"])
        # Vuelve uno que ya se conocía (suspendido unos días, renovado tarde): conserva su
        # ficha y se avisa como lo que es, no como un registro nuevo.
        if antes is None and d in idos:
            antes = {**idos.pop(d), "vuelve_desde": hoy}
        f["puntuacion"], f["motivos"] = puntuar(f, nombre)
        f["prioridad"] = prioridad(f["puntuacion"])
        f["revisado"] = d in mirados
        # «Nuevo» solo si consta que estaba LIBRE. Si aquel día el DNS no contestó, o la
        # variante no se generaba, puede llevar años registrado.
        antes = antes or {"mx": None, "nuevo_desde": hoy if d in libres_antes else ""}
        f["primera_vez"] = antes.get("primera_vez") or hoy
        f["nuevo"] = _reciente(antes.get("nuevo_desde"), hoy)
        f["reaparece"] = not f["nuevo"] and _reciente(antes.get("vuelve_desde"), hoy)
        correo_desde = hoy if f["mx"] and antes.get("mx") is False else antes.get("correo_desde", "")
        correo_nuevo = bool(f["mx"]) and _reciente(correo_desde, hoy)
        if not f["revisado"]:
            if f["nuevo"]:
                res["nuevos"].append(d)
            elif f["reaparece"]:
                res["reaparecidos"].append(d)
            elif correo_nuevo:
                res["con_correo_nuevo"].append(d)
        mx = antes.get("mx") if f["mx"] is None else bool(f["mx"])       # None = no se pudo mirar
        vistos[d] = {"primera_vez": f["primera_vez"], "mx": mx, "creado": f["creado"],
                     "nuevo_desde": antes.get("nuevo_desde", ""), "correo_desde": correo_desde,
                     "vuelve_desde": antes.get("vuelve_desde", "")}
    dudosos = [v for v in por_estado[LIBRE] if v["dominio"] in vistos]
    sin_confirmar = {v["dominio"] for v, ok in zip(dudosos, _en_paralelo(
        lambda v: cliente.confirmar_libre(v["dominio"]), dudosos, hilos)) if not ok}
    por_estado[SIN_RESPUESTA] += [v for v in dudosos if v["dominio"] in sin_confirmar]
    por_estado[LIBRE] = [v for v in por_estado[LIBRE] if v["dominio"] not in sin_confirmar]
    libres_hoy = {v["dominio"] for v in por_estado[LIBRE]}
    res["desaparecidos"] = sorted(d for d in vistos if d in libres_hoy)
    for d in res["desaparecidos"]:
        idos[d] = vistos.pop(d)
    registrados.sort(key=lambda f: (-f["puntuacion"], f["dominio"]))

    # 6) Cobertura: qué parte no se sabe
    sabidas = len(por_estado[LIBRE]) + len(registrados) + (len(por_estado[ROTO]) if rotas_fiables else 0)
    motivos = []
    if por_estado[SIN_RESPUESTA] or not rotas_fiables:
        n = len(por_estado[SIN_RESPUESTA]) + (0 if rotas_fiables else len(por_estado[ROTO]))
        motivos.append(f"{n} sin respuesta del DNS o sin tiempo ({presupuesto} s)")
    if comodines:
        motivos.append(f"terminaciones que contestan a todo: {', '.join(sorted(comodines))}")
    if recortadas:
        motivos.append(f"{recortadas} fuera del tope de {tope}")
    res["consulta"] = estado.por_cobertura(sabidas, len(todas), "; ".join(motivos + avisos))
    res.update(status="success" if sabidas == len(todas) else "partial" if sabidas else "error", comprobadas=sabidas,
               sin_comprobar=len(todas) - sabidas, registrados=registrados, avisos=avisos,
               segundos=round(time.monotonic() - t0, 1))

    if sabidas:
        # Lo que hoy no contestó conserva lo que se sabía de él.
        memoria[base] = {"fecha": hoy, "vistos": vistos, "desaparecidos": idos,
                         "libres": sorted((libres_antes - set(vistos)) | libres_hoy)}
        try:
            escribir_atomico(ruta, json.dumps(memoria, ensure_ascii=False))
        except OSError as e:
            log.warning(f"[!] Dominios parecidos: no se ha podido guardar la referencia ({type(e).__name__}); "
                        f"la próxima pasada repetirá estos avisos")
    return res


# ============================================================
# Presentación
# ============================================================
def a_cambios(res: Dict) -> List[Dict]:
    """Novedades con el mismo formato que cambios_amenazas (para informe y avisos)."""
    por = {f["dominio"]: f for f in res.get("registrados") or []}
    out = []
    for grupo, titulo in (("nuevos", "Alguien ha registrado un dominio parecido a {base}: {d}"),
                          ("reaparecidos", "Vuelve a estar registrado el dominio parecido {d}"),
                          ("con_correo_nuevo", "El dominio parecido {d} tiene ahora servidor de correo")):
        for d in res.get(grupo) or []:
            f = por[d]
            sev = {"alta": "alta", "media": "media"}.get(f["prioridad"], "info")
            if grupo == "con_correo_nuevo" and sev == "info" or grupo == "reaparecidos" and sev == "alta":
                sev = "media"
            out.append({"severidad": sev, "categoria": "Dominios parecidos",
                        "titulo": titulo.format(base=res["dominio"], d=d),
                        "detalle": "Puede ser una empresa legítima. Mirarlo antes de pedir su retirada; si es "
                                   f"inofensivo, apuntarlo en {FICHERO_REVISADOS}.",
                        "evidencia": list(f["motivos"]),
                        "clave": f"dominio_parecido{ {'reaparecidos': '_vuelve', 'con_correo_nuevo': '_correo'}.get(grupo, '')}:{d}",
                        "dominio": res["dominio"]})
    return out


def _mostrar(f: Dict) -> str:
    """El nombre tal como se ve y, si engaña a la vista, también como se registra."""
    return f"`{f['dominio']}`" + (f" (se ve «{f['unicode']}»)" if f["unicode"] != f["dominio"] else "")


def a_markdown(res: Dict, maximo: int = 30) -> str:
    if not res or res.get("status") in (None, "disabled", "skipped"):
        return ""
    out = [f"### Dominios parecidos a {res['dominio']}", ""]
    if res["status"] == "error":
        return "\n".join(out + [f"**Sin comprobar**: {estado.texto(res)}.", ""])
    regs = res["registrados"]
    out.append(f"{res['comprobadas']} de {res['generadas']} variantes comprobadas, {len(regs)} registradas por alguien, "
               f"{len(res['nuevos'])} nueva(s)." + (" Primera pasada: sirve de referencia, aún no puede haber nuevas."
                                                    if res["primera_pasada"] else ""))
    if res["consulta"]["estado"] != estado.OK:
        out.append(f"Cobertura: {estado.texto(res)}.")
    pendientes = [f for f in regs if not f["revisado"]]
    if pendientes:
        out += ["", "| Dominio | Prioridad | Correo | Desde | Por qué |", "|---|---|---|---|---|"]
        for f in pendientes[:maximo]:
            correo = "sin comprobar" if f["mx"] is None else "sí" if f["mx"] else "no"
            out.append(f"| {_mostrar(f)}{' **NUEVO**' if f['nuevo'] else ' **REAPARECE**' if f['reaparece'] else ''} | {f['prioridad'].capitalize()} | {correo} | "
                       f"{f['creado'] or f['primera_vez'] + ' (visto)'} | {'; '.join(f['motivos'])} |")
        if len(pendientes) > maximo:
            out.append(f"\n… y {len(pendientes) - maximo} más en el JSON.")
    out += ["", "*Que un dominio se parezca no prueba nada: con nombres cortos la mayoría son empresas legítimas.*", ""]
    return "\n".join(out)
