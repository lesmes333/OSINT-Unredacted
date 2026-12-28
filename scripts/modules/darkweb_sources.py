#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Fuentes de dark web conocidas para monitorización de exposición.

Implementa búsqueda activa en:
  A) Leak sites de grupos de ransomware (via API ransomware.live + ransomlook)
  B) Foros de credenciales / brechas conocidos (.onion via Tor + clearnet)
  C) Motores de búsqueda Tor (.onion directo)
  D) Servicios de inteligencia de credenciales (APIs gratuitas)
  E) Paste sites y fuentes de filtración pública
  F) Canales Telegram públicos de brechas/leaks

Todos los accesos son pasivos y defensivos: solo se lee contenido público
indexado. No se interactúa con sistemas objetivo ni formularios de login.
"""

import json
import os
import re
import secrets
import threading
import time
import zlib
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import quote_plus, unquote_plus, urlsplit

import requests
from bs4 import BeautifulSoup

from . import estado
from .utils import escribir_atomico, get_logger, ocultar_secretos, run_parallel, run_named_parallel
from .tor_utils import (
    tor_session as _tu_tor_session,
    clearnet_session as _tu_clearnet_session,
    leer_con_tope,
    motivo_de_red,
    onion_valida,
    request_with_retry,
)
from .ioc_extractor import extract_iocs, ocultar_credenciales, recortar_tapado

log = get_logger()

# ── Proxy Tor ─────────────────────────────────────────────────────────────────
TOR_PROXIES = {
    "http":  "socks5h://127.0.0.1:9050",
    "https": "socks5h://127.0.0.1:9050",
}
TOR_UA = "Mozilla/5.0 (Windows NT 10.0; rv:109.0) Gecko/20100101 Firefox/115.0"

# ── Presupuestos de tiempo (segundos) ──────────────────────────────────────────
# Son límites GLOBALES para los barridos en paralelo: al agotarse, se devuelven
# las fuentes que ya respondieron y se abandonan las colgadas (p. ej. un .onion
# caído), de modo que NINGUNA fuente lenta pueda bloquear toda la fase.
# Ajustables sin tocar código mediante variables de entorno.
# Los de cada fuente son menores que el global a propósito: si una fuente llega al
# límite global se pierde ENTERA, también lo que ya había encontrado.
DARKWEB_BUDGET_S    = float(os.getenv("DARKWEB_BUDGET_S", "240"))    # barrido global de fuentes
TOR_ENGINES_BUDGET_S = float(os.getenv("TOR_ENGINES_BUDGET_S", "120"))  # solo motores .onion
LEAKSITES_BUDGET_S  = float(os.getenv("LEAKSITES_BUDGET_S", "200"))  # portadas de leak sites


def _presupuesto(segundos: float) -> float:
    """Tiempo de una fuente, siempre por debajo del límite global del barrido."""
    return max(10.0, min(segundos, DARKWEB_BUDGET_S - 15))


# ── Lo que se consulta una sola vez por ejecución ─────────────────────────────
# Un escaneo mira dos dominios y varias capas: la lista de víctimas, los motores o
# las portadas de los leak sites son los mismos para todos. Pedirlos tres veces
# gastaba tiempo y cuota (ransomware.live admite UNA petición por minuto).
_MEMO: Dict[str, Tuple[float, object]] = {}
_MEMO_CERROJOS: Dict[str, threading.Lock] = {}
_MEMO_CERROJO = threading.Lock()
_MEMO_TTL_S = 2 * 3600


def _una_vez(clave: str, fn: Callable, vale: Callable = lambda r: True):
    """Ejecuta `fn` una vez por proceso y recuerda el resultado si `vale(r)`.
    Quien llega mientras otro hilo lo está pidiendo espera a ese resultado."""
    with _MEMO_CERROJO:
        cerrojo = _MEMO_CERROJOS.setdefault(clave, threading.Lock())
    with cerrojo:
        previo = _MEMO.get(clave)
        if previo and time.monotonic() - previo[0] < _MEMO_TTL_S:
            return previo[1]
        r = fn()
        if vale(r):
            _MEMO[clave] = (time.monotonic(), r)
        return r


def olvidar_memoria() -> None:
    """Olvida lo recordado en este proceso (pruebas, o repetir una pasada)."""
    with _MEMO_CERROJO:
        _MEMO.clear()
    _TOKENS_MOTOR.clear()
    _PASTE_BUSCA.clear()
    _LEAKSITES.olvidar()


def json_publico(url: str, cabeceras: Dict = None, params: Dict = None,
                 timeout: int = 25) -> Tuple[Optional[object], str]:
    """GET de una API JSON. Devuelve (datos, "") o (None, motivo).

    Un 429 o un 5xx se reintenta una vez, respetando Retry-After si es corto.
    Lo que no es un 200 con JSON válido NUNCA se da por «sin resultados»."""
    def _pedir():
        motivo = ""
        for intento in range(2):
            espera = 3.0
            try:
                r = requests.get(url, headers={"User-Agent": TOR_UA, **(cabeceras or {})},
                                 params=params, timeout=timeout)
                if r.status_code == 200:
                    return r.json(), ""
                motivo = f"HTTP {r.status_code}"
                if r.status_code not in (429, 500, 502, 503, 504):
                    break
                pedida = str(r.headers.get("Retry-After") or "")
                if pedida.isdigit():
                    if int(pedida) > 65:
                        break
                    espera = float(pedida) + 1
            except ValueError:
                motivo = "respuesta que no es JSON"
                break
            except Exception as e:  # noqa: BLE001
                motivo = motivo_de_red(e)
            if intento == 0:
                time.sleep(espera)
        log.debug("%s: %s", urlsplit(url).netloc, motivo)
        return None, motivo
    clave = "json|" + url + "|" + json.dumps(params or {}, sort_keys=True)
    return _una_vez(clave, _pedir, vale=lambda t: t[0] is not None)


def _ordenar(nombre: str, elementos: List[str], cache_dir: Optional[str]) -> List[str]:
    """Los que llevan más tiempo sin mirarse, primero (orden recibido si no hay
    módulo de rotación o carpeta donde recordarlo)."""
    try:
        from .rotacion import orden_por_antiguedad
        return list(orden_por_antiguedad(nombre, elementos, cache_dir))
    except ImportError:
        return list(elementos)


def _marcar(nombre: str, elementos: List[str], cache_dir: Optional[str]) -> None:
    try:
        from .rotacion import marcar
        marcar(nombre, elementos, cache_dir)
    except ImportError:
        pass

# ── Keywords de fuga para búsquedas agresivas ─────────────────────────────────
# Se combinan con el dominio objetivo para encontrar hilos/dumps que de otro modo
# no aparecen al buscar el dominio "a secas" (así se indexan realmente las fugas).
LEAK_KEYWORDS = [
    "dump", "leak", "breach", "database", "combolist", "combo",
    "leaked", "stealer", "credentials", "accounts", "fullz",
]

# ── APIs clearnet de threat intelligence (gratuitas sin clave) ────────────────
HUDSON_ROCK     = "https://cavalier.hudsonrock.com/api/json/v2"
# Sin clave solo queda la v1 (abandonada, 100 víctimas). La v2 pide expresamente no
# usarla en empresas; la PRO es gratuita con clave (RANSOMWARE_LIVE_API_KEY).
RANSOMWARE_LIVE = "https://api.ransomware.live/v1"
RANSOMWARE_LIVE_PRO = "https://api-pro.ransomware.live"
RANSOMLOOK      = "https://www.ransomlook.io"
PULSEDIVE_API   = "https://pulsedive.com/api/info.php"

# ── Canales Telegram públicos conocidos por publicar brechas/leaks ────────────
# Acceso vía web: t.me/s/{channel} (solo lectura, sin login)
TELEGRAM_LEAK_CHANNELS = [
    "leakbase",         # Leakbase breach notifications
    "combolistfree",    # Combolists free
    "breachleaks",      # Breach & leaks channel
    "databreachs",      # Data breaches
    "exposeddatabases", # Exposed DB dumps
    "hacknews_en",      # Hack news
    "cybersecurity365", # Cybersecurity alerts
    "DataLeakMonitoring",  # Monitorización de fugas
    "leak_databases",      # Bases de datos filtradas
    "combolist",           # Combolists
    "cloudleak",           # Cloud leaks
    "breached_db",         # DBs de brechas
    "darkfeed_news",       # DarkFeed (ransomware/leaks)
    "ransomwatch",         # Ransomware watch
]

# ── Paste sites clearnet con contenido de brechas ─────────────────────────────
PASTE_SITES_CLEARNET = [
    ("Ghostbin",      "https://ghostbin.co/search?q={q}"),
    ("Pastes.io",     "https://pastes.io/search?q={q}"),
    ("Rentry.co",     "https://rentry.co/search?q={q}"),
    ("paste.ee",      "https://paste.ee/search/{q}"),
    ("Justpaste.it",  "https://justpaste.it/find/{q}"),
]

# DeepPaste, Paste Onion y SecretPaste se quitaron: eran direcciones
# v2 de 16 caracteres, que Tor dejó de resolver en 2021. Se conserva la lista vacía
# para poder añadir sitios .onion vigentes sin tocar nada más.
PASTE_SITES_ONION: List[Tuple[str, str]] = []

# La lista CLEARNET_FORUMS se quitó: repetía foros que ya están en
# darkweb_forums.FORUM_REGISTRY, y tres de los cuatro (Cracked, Nulled y XSS)
# fueron incautados en 2025.


# ─────────────────────────────────────────────────────────────────────────────
# Utilidades comunes
# ─────────────────────────────────────────────────────────────────────────────

def _tor_session(timeout: int = 25) -> requests.Session:
    """
    Sesión Tor con circuito aislado y User-Agent rotativo (delega en tor_utils).
    Se conserva el nombre por compatibilidad con el resto del módulo.
    """
    return _tu_tor_session(timeout=timeout, isolate=True, tor_only_ua=True)


def marca_de(domain: str) -> str:
    """Nombre propio de un dominio: «acme» en acme.com, app.acme.com o acme.co.uk."""
    partes = [p for p in (domain or "").lower().strip().split(".") if p]
    if len(partes) < 2:
        return partes[0] if partes else ""
    if len(partes) >= 3 and partes[-2] in ("com", "co", "org", "net", "gob", "gov", "edu", "ac"):
        return partes[-3]
    return partes[-2]


def _domain_variants(domain: str) -> List[str]:
    """Genera variantes de búsqueda para maximizar cobertura."""
    base = marca_de(domain)
    return list(dict.fromkeys([
        domain,           # example.com
        f"@{domain}",     # @example.com  (dumps de credenciales)
        base,             # example       (menciones sin TLD)
        f"@{base}",       # @example      (user handles)
    ]))


_RE_ES_DOMINIO = re.compile(r"@?(?:[a-z0-9-]+\.)+[a-z]{2,}", re.IGNORECASE)
# «acme.com.br» es otro dominio; «acme.com.gz» es un volcado del nuestro.
_RE_SIGUE_DOMINIO = re.compile(r"\.(?!(?:gz|xz|7z|db|md)\b)[a-z]{2}(?![A-Za-z0-9])", re.IGNORECASE)
# «otra-acme.com» también es otro dominio, salvo que lo de delante sea «dump-», «30K-», «2026-»…
_RE_PREFIJO_FUGA = re.compile(
    r"(?:^|[^a-z0-9])(?:dump|leaks?|leaked|db|database|data|combo|combolist|fullz?|logs?|breach|pass|passwd|passwords?|"
    r"stealer|sql|emails?|correos|credentials|credenciales|\d+[km]|(?:19|20)\d\d)-$", re.IGNORECASE)
# «mail-acme.com» o «es-acme.com» sí pueden ser dominios de otro: solo cuentan como volcado
# si detrás viene su extensión («es-acme.com.txt»). Un país en mayúsculas delante de un
# dominio en minúsculas («combo ES-acme.com») es la forma de titular de esas listas.
_RE_PREFIJO_DUDOSO = re.compile(r"(?:^|[^a-z0-9])(?:mail|users?|usuarios|[a-z]{2})-$", re.IGNORECASE)
_RE_PAIS_DELANTE = re.compile(r"(?:^|[^A-Za-z0-9])[A-Z]{2}-$")
_RE_EXTENSION_VOLCADO = re.compile(r"\.(?:txt|zip|sql|csv|rar|7z|gz|tar|xlsx?|json)(?![a-z0-9])", re.IGNORECASE)
_RE_ES_CORREO = re.compile(r"[a-z0-9._%+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,}", re.IGNORECASE)
# Lo que hay justo delante de un dominio cuando es un campo: principio de una URL o de una
# cadena de conexión (con sus subdominios) o un separador de lista.
_RE_CAMPO_DELANTE = re.compile(r"(?:^|//|[@:;|,])(?:[a-z0-9_-]+\.)*$", re.IGNORECASE)


def _prefijo_de_volcado(texto: str, ini: int, fin: int) -> bool:
    """¿El guion de «algo-acme.com» separa el nombre de un volcado y no el de otro dominio?"""
    antes = texto[max(0, ini - 16):ini]
    if _RE_PREFIJO_FUGA.search(antes) or (_RE_PAIS_DELANTE.search(antes) and texto[ini:fin].islower()):
        return True
    return bool(_RE_PREFIJO_DUDOSO.search(antes) and _RE_EXTENSION_VOLCADO.match(texto, fin))


def _buscar_variante(texto: str, variante: str) -> int:
    """Posición de la primera mención REAL de la variante en el texto, o -1.

    Una coincidencia por subcadena no vale: «acme» puede casar dentro de una
    imagen en base64 («…es1aAcmeTqdhwa…») y dar un CRÍTICO sin haber nada. Se exige que la variante sea una palabra completa
    (sin letras ni dígitos pegados) y que no caiga dentro de un
    bloque largo sin espacios (base64, hashes, JS minificado). Un correo entero, o un
    dominio que es el host de una URL o un campo entre separadores, vale por larga que
    sea la línea: así son los registros de infostealer («URL:usuario:contraseña»).
    """
    if not texto or not variante:
        return -1
    antes = "" if not variante[0].isalnum() else r"(?<![A-Za-z0-9])"   # «@dominio» va tras el usuario
    patron = re.compile(antes + re.escape(variante) + r"(?![A-Za-z0-9])", re.IGNORECASE)
    es_dominio = bool(_RE_ES_DOMINIO.fullmatch(variante))
    es_correo = bool(_RE_ES_CORREO.fullmatch(variante))
    for m in patron.finditer(texto):
        ini, fin = m.start(), m.end()
        if es_dominio:                     # el dominio de otro que contiene el nuestro
            if _RE_SIGUE_DOMINIO.match(texto, fin):
                continue
            if texto[ini - 1:ini] == "-" and not _prefijo_de_volcado(texto, ini, fin):
                continue
        izq = re.search(r"[^\s<>\"']*$", texto[max(0, ini - 200):ini]).group(0)
        der = re.match(r"[^\s<>\"']*", texto[fin:fin + 200]).group(0)
        if len(izq) + len(der) > 80 and not es_correo and not (
                es_dominio and (variante[0] == "@" or _RE_CAMPO_DELANTE.search(izq) or der[:1] in tuple(":;|,"))):
            continue                       # incrustado en un bloque opaco
        return ini
    return -1


def tipo_mencion(texto: str, domain: str) -> str:
    """Cómo se nombra a la empresa en un texto: «dominio», «marca» o "".

    Solo el dominio identifica a la empresa. La marca suelta puede ser otra que se
    llame igual: vale para mirarlo, nunca para dar un CRÍTICO."""
    if _buscar_variante(texto, domain) >= 0:
        return "dominio"
    marca = marca_de(domain)
    return "marca" if len(marca) >= 3 and _buscar_variante(texto, marca) >= 0 else ""


def casar_victima(web: str, titulo: str, descripcion: str, domain: str) -> str:
    """Cómo nombra a la empresa una publicación de un grupo de ransomware:

      · «dominio»  la víctima es la empresa: su web es el dominio, el título lo lleva, o
                   el título es la marca y la descripción dice de qué dominio
      · «mencion»  la víctima es otra y su descripción cita el dominio
      · «marca»    solo coincide el nombre: puede ser otra que se llame igual
    """
    if es_host_propio(web, domain):
        return "dominio"
    tipo = tipo_mencion(titulo, domain)
    if tipo == "dominio":
        return tipo
    if _buscar_variante(descripcion or "", domain) >= 0:
        # Con la web de otro delante, la víctima es ese otro por mucho que se llame parecido.
        return "mencion" if web or tipo != "marca" else "dominio"
    return "marca" if "marca" in (tipo, tipo_mencion(web, domain)) else ""


def es_host_propio(url_o_host: str, domain: str) -> bool:
    """¿El host es el dominio o uno de sus subdominios? («hacme.com» no es «acme.com»)"""
    u = str(url_o_host or "").strip().lower()
    try:
        host = urlsplit(u if "://" in u else "//" + u).hostname or ""
    except ValueError:
        return False
    return host == domain.lower() or host.endswith("." + domain.lower())


_RE_ONION = re.compile(r"[a-z2-7]{56}\.onion", re.IGNORECASE)
# Excavator enseña la dirección recortada («abcdefgh........wxyz.onion») y enlaza por una
# redirección propia cifrada: sin esto, ninguno de sus resultados se reconocía.
_RE_ONION_CORTADA = re.compile(r"\b[a-z2-7]{6,50}(?:\.{3,}|…)[a-z2-7]{4,50}\.onion\b", re.IGNORECASE)


def _solo_en_busqueda(href: str, variante: str) -> bool:
    """True si la variante solo aparece en el href como término de búsqueda
    (enlaces «buscar esto mismo en I2P/otro motor»): eco de la consulta, no mención."""
    from urllib.parse import unquote_plus, urlsplit
    partes = urlsplit(href)
    vl = variante.lower()
    en_ruta = vl in unquote_plus(partes.netloc + partes.path).lower()
    en_query = vl in unquote_plus(partes.query + partes.fragment).lower()
    return en_query and not en_ruta


# ── Vocabulario de fuga multilingüe (EN / ES / RU) ────────────────────────────
# En la dark web los dumps se anuncian en varios idiomas. El ruso es habitual en
# foros de carding/credenciales (XSS, Exploit, etc.); el español aparece en
# canales de Telegram y foros hispanos. Incluir los tres multiplica la cobertura.
BREACH_VOCAB_EN = [
    "leak", "leaked", "dump", "database", "db", "combo", "combolist",
    "breach", "breached", "accounts", "credentials", "passwords",
    "fullz", "stealer", "logs", "cracked", "sql",
]
BREACH_VOCAB_ES = [
    "filtracion", "filtración", "fuga", "fugas", "contraseñas",
    "credenciales", "base de datos", "robados", "vendo", "hackeado",
]
# Ruso (cirílico + transliteración latina que también se usa en foros).
BREACH_VOCAB_RU = [
    "слив",        # sliv      → filtración/leak
    "база",        # baza      → base de datos
    "дамп",        # damp      → dump
    "утечка",      # utechka   → fuga
    "пароли",      # paroli    → contraseñas
    "взлом",       # vzlom     → hackeo
    "логи",        # logi      → logs (stealer)
    "продам",      # prodam    → "vendo"
    "sliv", "baza", "dump", "logi",  # transliteraciones frecuentes
]


def generate_breach_queries(domain: str, max_queries: int = 30) -> List[str]:
    """
    Genera un conjunto amplio de consultas para buscar fugas del dominio en la
    dark web, combinando variaciones del nombre con vocabulario de brecha en
    inglés, español y ruso.

    Estrategia (de mayor a menor precisión, así el recorte por `max_queries`
    conserva siempre lo más relevante):

      1. Variantes "ancla" del nombre:  example.com, www.example.com, @example.com,
         example, y patrones de archivo de dump (example.txt, example.sql, example.zip).
      2. dominio.com + keyword EN:       "example.com" leak / dump / database ...
      3. nombre base + keyword EN:       example leak / dump / combo ...
      4. nombre base + keyword ES:       example filtracion / contraseñas ...
      5. nombre base + keyword RU:       example слив / база / dump ...
      6. Variantes con año:              example 2024 / 2025 / 2026
      7. Variante con guion (si aplica):  exam-ple  (typosquat / separadores)

    :param domain: dominio objetivo (p.ej. 'example.com').
    :param max_queries: tope de consultas devueltas (evita escaneos eternos).
    :return: lista de strings de búsqueda, deduplicada y ordenada por precisión.
    """
    domain = domain.lower().strip()
    base = domain.split(".")[0]                      # 'example'
    tld  = ".".join(domain.split(".")[1:]) or "com"  # 'com'

    queries: List[str] = []

    # 1) Anclas del nombre + patrones típicos de fichero de dump.
    queries += [
        domain,
        f"www.{domain}",
        f"@{domain}",
        base,
        f"{base}.txt", f"{base}.sql", f"{base}.zip", f"{base}.csv",
        f"{domain}.txt", f"{domain}.sql",
    ]

    # 2) dominio completo + vocabulario inglés (entre comillas = frase exacta).
    for kw in BREACH_VOCAB_EN:
        queries.append(f'"{domain}" {kw}')

    # 3) nombre base + vocabulario inglés.
    for kw in BREACH_VOCAB_EN:
        queries.append(f"{base} {kw}")

    # 4) nombre base + vocabulario español.
    for kw in BREACH_VOCAB_ES:
        queries.append(f"{base} {kw}")

    # 5) nombre base + vocabulario ruso (cirílico y transliterado).
    for kw in BREACH_VOCAB_RU:
        queries.append(f"{base} {kw}")

    # 6) Variantes con año (los dumps suelen etiquetarse por año).
    for year in ("2024", "2025", "2026"):
        queries.append(f"{base} {year}")
        queries.append(f'"{domain}" {year}')

    # 7) Variante con guion como separador (algunos índices lo trocean así).
    if len(base) > 4 and "-" not in base:
        mid = len(base) // 2
        queries.append(f"{base[:mid]}-{base[mid:]}")

    # Deduplicar preservando el orden (precisión) y recortar al tope.
    return list(dict.fromkeys(queries))[:max_queries]


def _aggressive_queries(domain: str, max_queries: int = 8) -> List[str]:
    """
    Subconjunto de ALTA SEÑAL para los motores .onion (que no deben recibir las
    ~30 consultas completas). Prioriza el dominio y el dominio+keyword inglesa,
    que es lo que mejor indexan Ahmia/Torch/Haystak, en vez de las anclas de
    nombre de fichero (.txt/.zip) que son ruido para un buscador.
    """
    base = domain.split(".")[0]
    queries = [domain, f"@{domain}", base]
    for kw in ("leak", "dump", "database", "combolist", "breach"):
        queries.append(f'"{domain}" {kw}')
    return list(dict.fromkeys(queries))[:max_queries]


_BLOQUES = ["div", "li", "article", "tr", "p", "span"]


def extracto_seguro(texto: str, variante: str, antes: int = 100, ancho: int = 250) -> Tuple[str, bool]:
    """(recorte alrededor de la mención, ¿lleva contraseña?), con las contraseñas tapadas.

    Se tapa ANTES de recortar: al revés, el corte podía dejar «…me.com:clave» sin el
    principio del correo y la contraseña salía entera."""
    tapado, _ = ocultar_credenciales(re.sub(r"\s+", " ", texto or "").strip())
    pos = _buscar_variante(tapado, variante)
    if pos < 0:
        pos = max(0, tapado.lower().find(variante.lower()))
    ini = 0 if pos + len(variante) <= ancho else max(0, pos - antes)
    return recortar_tapado(tapado, ini, ini + ancho)


def _extract_hits(html: str, variants: List[str], fuente: str,
                  url: str, via_tor: bool = False) -> List[Dict]:
    """Busca variantes en HTML y extrae extractos de contexto.

    De cada mención se guarda solo el bloque más interior que la contiene: antes
    un único hilo salía hasta cinco veces, una por cada <div> que lo envolvía."""
    hits = []
    soup = BeautifulSoup(html, "html.parser")
    for el in soup.find_all(["script", "style"]):
        el.decompose()
    for variant in variants:
        if _buscar_variante(html, variant) < 0:
            continue
        casan = []
        for el in soup.find_all(_BLOQUES):
            text = el.get_text(" ")
            if 20 < len(text.strip()) < 2000 and _buscar_variante(text, variant) >= 0:
                casan.append((el, text))
        ids = {id(el) for el, _ in casan}
        for el, text in casan:
            if any(id(h) in ids for h in el.find_all(_BLOQUES)):
                continue
            extracto, clave = extracto_seguro(text, variant)
            hits.append({
                "fuente":   fuente,
                "variante": variant,
                "url":      url,
                "extracto": extracto,
                "incluye_contrasena": clave,
                "via_tor":  via_tor,
            })
            if len(hits) >= 5:
                return hits
    return hits


# ═══════════════════════════════════════════════════════════════════════════════
# A) LEAK SITES DE RANSOMWARE — acceso directo via Tor + APIs
# ═══════════════════════════════════════════════════════════════════════════════

def get_ransomware_onion_sites() -> List[Dict]:
    """Leak sites .onion disponibles según ransomware.live, los que publican
    víctimas («DLS») primero y después los servidores de ficheros.

    Se usa la dirección exacta donde el grupo publica («slug», p. ej. «/leaks»):
    en muchos la portada está vacía. Los chats de negociación se descartan porque
    no listan víctimas."""
    grupos, motivo = json_publico(f"{RANSOMWARE_LIVE}/groups")
    if not isinstance(grupos, list):
        log.warning("   [!] Lista de leak sites no disponible (%s)", motivo or "formato inesperado")
        return []
    sites, vistos = [], set()
    for group in grupos:
        for loc in group.get("locations") or []:
            fqdn = str(loc.get("fqdn") or "").strip()
            host = fqdn.split("/")[0].lower()
            tipo = str(loc.get("type") or "DLS")
            if not loc.get("available") or not onion_valida(host) or tipo.lower() == "chat":
                continue
            slug = str(loc.get("slug") or "").strip()
            url = slug if urlsplit(slug).hostname == host else f"http://{fqdn}"
            if url.rstrip("/") in vistos:
                continue
            vistos.add(url.rstrip("/"))
            sites.append({"group": group.get("name", ""), "onion": host, "url": url, "type": tipo})
    sites.sort(key=lambda s: s["type"].upper() != "DLS")
    log.info("   [*] %d leak sites .onion activos de ransomware.live", len(sites))
    return sites


_RE_SOBRA_HTML = re.compile(r"(?is)<style\b.*?</style>|<svg\b.*?</svg>|data:[a-z/+.;=-]{0,60}base64,[A-Za-z0-9+/=]{80,}")


def texto_visible(html: str) -> str:
    """Texto de una página sin etiquetas, estilos ni código."""
    sin = re.sub(r"(?is)<(script|style|svg)\b.*?</\1>|<!--.*?-->", " ", html or "")
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", sin)).strip()


class _Leaksites:
    """Páginas de los leak sites, descargadas UNA vez por ejecución y compartidas.

    La lista de vigilancia y cada dominio las recorrían por su cuenta: tres
    descargas de los mismos 80 sitios (de unos 280) y el resto sin mirar nunca.
    Ahora cada consumidor coteja lo que ya hay y añade, mientras le dure el
    presupuesto, los sitios que ÉL lleva más tiempo sin mirar."""

    MAX_BYTES = 3 * 1024 * 1024
    INTENTOS = 2
    CADUCA_S = 2 * 3600      # un proceso que no termina nunca no puede vivir de páginas viejas

    def __init__(self):
        self._cerrojo = threading.Condition()
        self._paginas: Dict[str, Dict] = {}
        self._en_curso: set = set()

    def olvidar(self) -> None:
        with self._cerrojo:
            self._paginas.clear()
            self._en_curso.clear()

    def _descargar(self, sitio: Dict) -> Dict:
        import urllib3
        from .darkweb_forums import _looks_blocked
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        # En un .onion la propia dirección autentica al servidor: su certificado, si
        # lo hay, es casi siempre autofirmado y no aporta nada.
        ts, truncada = _tor_session(timeout=15), False
        try:
            r = ts.get(sitio["url"], timeout=15, stream=True, verify=False)
            if r.status_code not in (200, 206):
                return {"estado": "sin_respuesta", "motivo": f"HTTP {r.status_code}"}
            if isinstance(r, requests.Response):
                truncada = leer_con_tope(r, limite_s=45, max_bytes=self.MAX_BYTES)
            html = _RE_SOBRA_HTML.sub(" ", r.text)
        except Exception as e:  # noqa: BLE001
            log.debug("Leaksite %s: %s", sitio.get("group", "?"), ocultar_secretos(e)[:60])
            return {"estado": "sin_respuesta", "motivo": "no responde"}
        # Una portada que solo carga JavaScript, o un captcha, no es «sin menciones».
        if _looks_blocked(html):
            est = "bloqueada"
        elif len(texto_visible(html)) < 200 and len(html) < 20000:
            est = "vacia"
        else:
            est = "leida"
        return {"estado": est, "motivo": "", "html": zlib.compress(html.encode("utf-8", "replace")),
                "truncada": truncada}

    def recorrer(self, consumidor: str, presupuesto_s: float, cache_dir: str = None,
                 max_sites: int = None, max_workers: int = 12) -> Dict:
        """Devuelve {total, paginas: [{sitio, estado, html}], leidas, sin_respuesta,
        bloqueadas, vacias, truncadas}. `total` son todos los sitios conocidos."""
        sitios = {s["url"]: s for s in get_ransomware_onion_sites()}
        nombre = f"leaksites:{consumidor}"
        orden: List[str] = []
        for publica in (True, False):       # primero los que publican víctimas
            orden += _ordenar(nombre, [u for u, s in sitios.items()
                                       if (s["type"].upper() == "DLS") is publica], cache_dir)
        if max_sites:
            orden = orden[:max_sites]

        fin = time.monotonic() + presupuesto_s

        def _uno(url):
            with self._cerrojo:
                # Si otro consumidor la está descargando se espera a que acabe: saltarla
                # la dejaba fuera del cotejo, y pedirla otra vez sería descargarla dos veces.
                if url in self._en_curso:
                    self._cerrojo.wait_for(lambda: url not in self._en_curso, max(0.0, fin - time.monotonic()))
                    return
                p = self._paginas.get(url) or {}
                if p.get("estado") == "leida" or p.get("intentos", 0) >= self.INTENTOS:
                    return
                self._en_curso.add(url)
            try:
                nueva = self._descargar(sitios[url])
                nueva.update(intentos=p.get("intentos", 0) + 1, t=time.time())
                with self._cerrojo:
                    self._paginas[url] = nueva
            finally:
                with self._cerrojo:
                    self._en_curso.discard(url)
                    self._cerrojo.notify_all()

        with self._cerrojo:
            for u in [u for u, p in self._paginas.items() if time.time() - p.get("t", 0) > self.CADUCA_S]:
                del self._paginas[u]
            intentos = {u: p.get("intentos", 0) for u, p in self._paginas.items()}
        # Los que aún no se han probado hoy, antes que repetir los que no respondían.
        run_parallel(_uno, sorted(orden, key=lambda u: intentos.get(u, 0)), max_workers=max_workers,
                     label="leaksites", timeout=presupuesto_s)
        with self._cerrojo:
            hechas = {u: dict(self._paginas[u]) for u in orden if u in self._paginas}
        # Se apuntan los INTENTADOS, no solo los leídos: un sitio caído durante meses
        # se quedaría siempre el primero y taparía a los demás.
        _marcar(nombre, list(hechas), cache_dir)
        cuenta = {e: sum(1 for p in hechas.values() if p["estado"] == e)
                  for e in ("leida", "sin_respuesta", "bloqueada", "vacia")}
        return {"total": len(sitios), "intentados": len(hechas), "leidas": cuenta["leida"],
                "sin_respuesta": cuenta["sin_respuesta"], "bloqueadas": cuenta["bloqueada"],
                "vacias": cuenta["vacia"], "truncadas": sum(1 for p in hechas.values() if p.get("truncada")),
                "paginas": [{"sitio": sitios[u], "estado": p["estado"],
                             "html": zlib.decompress(p["html"]).decode("utf-8", "replace")}
                            for u, p in hechas.items() if p.get("html")]}


_LEAKSITES = _Leaksites()


def paginas_leaksites(consumidor: str, presupuesto_s: float = LEAKSITES_BUDGET_S,
                      cache_dir: str = None) -> Dict:
    """Páginas de leak sites para cotejarlas con lo que se quiera. `consumidor`
    distingue la rotación de cada uno (un dominio, la lista de vigilancia…)."""
    return _LEAKSITES.recorrer(consumidor, presupuesto_s, cache_dir)


def texto_cobertura_leaksites(rec: Dict) -> str:
    """«140 de 280 leídos; 30 sin respuesta, 4 con captcha, 6 vacíos, 100 pendientes»."""
    partes = [f"{rec[k]} {t}" for k, t in (("sin_respuesta", "sin respuesta"), ("bloqueadas", "con captcha"),
                                           ("vacias", "sin contenido legible"), ("truncadas", "leídos en parte"))
              if rec.get(k)]
    if rec["total"] > rec["intentados"]:
        partes.append(f"{rec['total'] - rec['intentados']} pendientes para el próximo escaneo")
    return f"{rec['leidas']} de {rec['total']} leídos" + ("; " + ", ".join(partes) if partes else "")


def _mencion_en_leaksite(sitio: Dict, html: str, domain: str) -> Optional[Dict]:
    """Mención de la empresa en la página de un leak site, con su contexto."""
    tipo = tipo_mencion(html, domain)
    if not tipo:
        return None
    variante = domain if tipo == "dominio" else marca_de(domain)
    idx = _buscar_variante(html, variante)
    # El recorte puede empezar o acabar en mitad de una etiqueta.
    contexto = re.sub(r"<[^>]*>?|^[^<]*>", " ", html[max(0, idx - 400): idx + 600])
    contexto, clave = extracto_seguro(contexto, variante, antes=80, ancho=200)
    return {
        "grupo":    sitio["group"],
        "onion":    sitio["onion"],
        "variante": variante,
        "coincidencia": tipo,
        "contexto": contexto,
        "incluye_contrasena": clave,
        "fuente":   "ransomware_leaksite_direct",
    }


def search_ransomware_leaksite(site: Dict, domain: str, variants: List[str] = None) -> List[Dict]:
    """Mira UN leak site por Tor. Solo devuelve menciones del dominio, no de la
    marca suelta (`variants` se conserva por compatibilidad)."""
    pagina = _LEAKSITES._descargar(site)
    if not pagina.get("html"):
        return []
    h = _mencion_en_leaksite(site, zlib.decompress(pagina["html"]).decode("utf-8", "replace"), domain)
    return [h] if h and h["coincidencia"] == "dominio" else []


def scan_all_ransomware_leaksites(domain: str, max_sites: int = None,
                                  max_workers: int = 12, cache_dir: str = None,
                                  presupuesto_s: float = None) -> Dict:
    """
    Busca el dominio en los leak sites .onion de grupos de ransomware activos.

    `scanned` son los sitios LEÍDOS de verdad, no los de la lista. En `hits` solo
    van los que nombran el dominio; los que nombran la marca suelta (puede ser un
    homónimo) van aparte, en `a_revisar`, y no suben el nivel.
    """
    rec = _LEAKSITES.recorrer(domain, presupuesto_s or _presupuesto(LEAKSITES_BUDGET_S),
                              cache_dir, max_sites, max_workers)
    if not rec["total"]:
        return {"status": "error", "message": "No se pudo obtener leak sites", "hits": [], "a_revisar": [],
                "scanned": 0, "total": 0,
                "consulta": estado.consulta(estado.NO_COMPROBADO, "no se pudo obtener la lista de leak sites")}
    hits, a_revisar = [], []
    for p in rec["paginas"]:
        h = _mencion_en_leaksite(p["sitio"], p["html"], domain)
        if h:
            (hits if h["coincidencia"] == "dominio" else a_revisar).append(h)
    texto = texto_cobertura_leaksites(rec)
    log.info("   [=] Leak sites: %s | Hits: %d | Posibles homónimos: %d", texto, len(hits), len(a_revisar))
    return {
        "status":  "success" if rec["leidas"] else "error",
        "message": "" if rec["leidas"] else "ningún leak site respondió",
        "scanned": rec["leidas"],
        "total":   rec["total"],
        "hits":    hits,
        "a_revisar": a_revisar,
        "consulta": estado.por_cobertura(rec["leidas"], rec["total"], texto),
    }


RANSOMLOOK_DIAS = int(os.getenv("RANSOMLOOK_DIAS", "365") or 365)


def buscar_ransomlook(domain: str) -> Dict:
    """
    RansomLook: víctimas publicadas en el último año y catálogo de filtraciones.

    Se descarga la lista completa y se coteja AQUÍ: cubre un año (las 100 últimas
    son dos días) y no hace falta enviar el nombre de la empresa a nadie.
    Devuelve {hits, a_revisar, consulta, desde, revisadas}. En `hits`,
    `coincidencia` vale «dominio» (la víctima es la empresa) o «mencion» (la
    descripción de otra víctima lo nombra). Ver `casar_victima`.
    """
    fuentes = (("publicaciones", f"{RANSOMLOOK}/api/posts", {"days": RANSOMLOOK_DIAS}),
               ("recientes", f"{RANSOMLOOK}/api/recent/500", None),       # las únicas con descripción
               ("filtraciones", f"{RANSOMLOOK}/api/leaks/leaks", None))
    hits: Dict[Tuple[str, str], Dict] = {}
    dudas: Dict[Tuple[str, str], Dict] = {}
    fallos, revisadas, fechas = [], 0, []
    for nombre, url, params in fuentes:
        datos, motivo = json_publico(url, params=params, timeout=40)
        lista = datos.get("posts") if isinstance(datos, dict) else datos
        if not isinstance(lista, list):
            fallos.append(f"{nombre}: {motivo or 'formato inesperado'}")
            continue
        revisadas += len(lista)
        for x in lista:
            if not isinstance(x, dict):
                continue
            titulo = str(x.get("post_title") or x.get("name") or "")
            fecha = str(x.get("discovered") or "")[:10]
            if fecha:
                fechas.append(fecha)
            # Muchos grupos titulan con el NOMBRE y ponen el dominio en la descripción o en
            # el enlace (que otras veces es una ruta de su propia .onion: ahí no dice nada).
            enlace = str(x.get("website") or x.get("link") or "")
            tipo = casar_victima(enlace if es_host_propio(enlace, domain) else "", titulo,
                                 str(x.get("description") or ""), domain)
            if not tipo:
                continue
            grupo = "catálogo de filtraciones" if nombre == "filtraciones" else str(x.get("group_name") or "")
            destino = dudas if tipo == "marca" else hits
            destino.setdefault((grupo, titulo.lower()), {
                "grupo": grupo, "victima": titulo, "fecha": fecha, "coincidencia": tipo,
                "url": f"{RANSOMLOOK}/leaks" if nombre == "filtraciones" else f"{RANSOMLOOK}/group/{quote_plus(grupo)}",
                "fuente": "ransomlook"})
    # La misma víctima sale en dos listas y solo una trae la descripción que la identifica.
    dudas = {k: v for k, v in dudas.items() if k not in hits}
    return {"hits": list(hits.values()), "a_revisar": list(dudas.values()), "revisadas": revisadas,
            "desde": min(fechas) if fechas else "",
            "consulta": estado.por_cobertura(len(fuentes) - len(fallos), len(fuentes), "; ".join(fallos))}


def check_ransomlook_victims(domain: str) -> List[Dict]:
    """Víctimas de RansomLook que nombran el dominio (ver `buscar_ransomlook`)."""
    return buscar_ransomlook(domain)["hits"]


# ═══════════════════════════════════════════════════════════════════════════════
# B) MOTORES DE BÚSQUEDA TOR — búsqueda activa .onion
# ═══════════════════════════════════════════════════════════════════════════════

TOR_SEARCH_ENGINES = [
    ("Ahmia",      "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/search/?q={q}"),
    ("OnionLand",  "http://3bbad7fauom4d6sgppalyqddsqbf5u5p56b5k5uk2zxsy3d6ey2jobad.onion/search?q={q}"),
    # Haystak llevaba caído en todos los sondeos de diciembre de 2026.
    ("Haystak",    "http://haystak5njsmn2hqkewecpaxetahtwhsbsa64jom2k22z5afxhnpxfid.onion/?q={q}"),
    ("Torch",      "http://xmh57jrknzkhv6y3ls3ubitzfqnkrwxhopf5aygthi7d6rplyvk3noyd.onion/cgi-bin/omega/omega?P={q}"),
    ("Tor66",      "http://tor66sewebgixwhcqfnp5inzp5x5uohhdy3kvtnyfxc2e5mxiuh34iid.onion/search?q={q}&sorttype=rel"),
    # Añadidos después (lista de buscadores del proyecto Robin, MIT). Solo
    # los 8 que respondieron por Tor. Se corrigieron las rutas de
    # Torch y Torgol (daban 404 o la portada) y se quitó DarkSearch: su dirección
    # tenía 54 caracteres y no puede existir.
    ("Amnesia",    "http://amnesia7u5odx5xbwtpnqk3edybgud5bmiagu75bnqx2crntw5kry7ad.onion/search?query={q}"),
    ("TorNet",     "http://tornetupfu7gcgidt33ftnungxzyfq2pygui5qdoyss34xbgx2qruzid.onion/search?q={q}"),
    ("Torland",    "http://torlbmqwtudkorme6prgfpmsnile7ug2zm4u3ejpcncxuhpu4k2j4kyd.onion/index.php?a=search&q={q}"),
    ("Find Tor",   "http://findtorroveq5wdnipkaojfpqulxnkhblymc7aramjzajcvpptd4rjqd.onion/search?q={q}"),
    ("Excavator",  "http://2fd6cemt4gmccflhm6imvdfvli3nf7zn6rfrwpsy7uhxrgbypvwf5fad.onion/search?query={q}"),
    ("Onionway",   "http://oniwayzz74cv2puhsgx4dpjwieww4wdphsydqvf5q7eyz4myjvyw26ad.onion/search.php?s={q}"),
    ("Torgol",     "http://torgolnpeouim56dykfob6jh5r2ps2j73enc42s2um4ufob3ny4fcdyd.onion/search?q={q}"),
    ("Deep Searches", "http://searchgf7gdtauh7bhnbyed4ivxqmuoat3nm6zfrg3ymkq6mtnpye3ad.onion/search?q={q}"),
]


_TOKENS_MOTOR: Dict[str, str] = {}


def _token_formulario(ts, name: str, url_template: str) -> str:
    """Ahmia exige reenviar un campo oculto aleatorio de su formulario; sin él
    devuelve una página vacía (por eso «Ahmia: 0 resultados» siempre). Se lee
    una vez de la portada y se añade a la consulta. Otros motores: cadena vacía."""
    if name != "Ahmia":
        return ""
    if name not in _TOKENS_MOTOR:
        extra, leido = "", False
        try:
            base = url_template.split("/search")[0] + "/"
            r = ts.get(base, timeout=20)
            leido = r.status_code == 200
            form = BeautifulSoup(r.text, "html.parser").find("form")
            for inp in (form.find_all("input", attrs={"type": "hidden"}) if form else []):
                if inp.get("name"):
                    extra += f"&{quote_plus(inp['name'])}={quote_plus(inp.get('value', ''))}"
        except Exception as e:  # noqa: BLE001
            log.debug("Ahmia token: %s", ocultar_secretos(e)[:60])
        if not leido:
            return ""        # un fallo de red no deja a Ahmia sin campo toda la ejecución
        _TOKENS_MOTOR[name] = extra
    return _TOKENS_MOTOR[name]


def _nombra(el, variante: str) -> bool:
    """¿El elemento nombra la variante? Se mira el texto con y sin espacios entre
    etiquetas: los buscadores resaltan lo buscado («<b>acme</b>.com») y las celdas
    contiguas se pegan («acme.comActivo»)."""
    return _buscar_variante(el.get_text(" "), variante) >= 0 or _buscar_variante(el.get_text(""), variante) >= 0


def _solo_eco(texto: str, variante: str) -> bool:
    """¿La variante solo está en la frase con la que la página repite la consulta
    («Your search for "acme.com" returned 0 results»)?"""
    from .vigilancia import _RE_ECO
    if variante.lower() not in texto.lower():
        return False
    sin = re.sub(_RE_ECO.pattern + r"[\s\W]{0,12}" + re.escape(variante), " ", texto, flags=re.IGNORECASE)
    return variante.lower() not in sin.lower()


def _resultados_de_motor(html: str, name: str, url_template: str,
                         variantes: List[str], query: str) -> List[Dict]:
    """Resultados REALES de la página de un buscador .onion que nombran alguna
    variante. Separada de la petición para poder probarla sin red y para que la
    lista de vigilancia y el pivoting usen el mismo filtro anti-eco que el
    escaneo del dominio."""
    hits: List[Dict] = []
    soup = BeautifulSoup(html, "html.parser")
    for el in soup.find_all(["script", "style", "input", "textarea"]):
        el.decompose()
    # Regla única: una mención es un RESULTADO, es decir, un enlace
    # a un .onion distinto del propio buscador cuyo título o extracto nombra la
    # variante. Todo lo demás es eco de nuestra consulta —la caja de búsqueda,
    # «búsquedas relacionadas», «últimas búsquedas», la paginación, el salto a
    # I2P— y antes salía como hallazgo (hasta 3 falsos por dominio y motor).
    m_host = _RE_ONION.search(url_template)
    host_motor = m_host.group(0).lower() if m_host else ""
    vistos = set()
    for a in soup.find_all("a", href=True):
        destinos = {o.lower() for o in _RE_ONION.findall(unquote_plus(a["href"]))} - {host_motor}
        if not destinos:
            continue
        titulo = re.sub(r"\s+", " ", a.get_text(" ").strip())
        bloque = a.find_parent(["li", "article", "tr", "div", "p"])
        extracto = re.sub(r"\s+", " ", bloque.get_text(" ").strip()) if bloque is not None else ""
        if len(extracto) > 1500:        # contenedor de toda la página, no un resultado
            extracto = titulo
        cabe = bloque is not None and extracto != titulo
        for variant in variantes:
            if not (_nombra(a, variant) or (cabe and _nombra(bloque, variant) and not _solo_eco(extracto, variant))):
                continue
            destino = sorted(destinos)[0]
            if destino in vistos:
                break
            vistos.add(destino)
            recorte, clave = extracto_seguro(extracto or titulo, variant, ancho=200)
            hits.append({
                "motor":    name,
                "variante": variant,
                "query":    query,
                "enlace":   f"http://{destino}",
                "texto":    recorte,
                "incluye_contrasena": clave,
                "fuente":   f"tor_search:{name}",
            })
            break
        if len(hits) >= 5:
            break
    # Motores que enlazan los resultados a través de una redirección propia
    # (OnionLand, Excavator): el .onion de destino solo aparece como texto.
    # Excavator, además, la enseña recortada («abcdefgh........wxyz.onion»).
    if len(hits) < 5:
        for nodo in soup.find_all(string=re.compile(f"{_RE_ONION.pattern}|{_RE_ONION_CORTADA.pattern}", re.IGNORECASE)):
            destinos = ({o.lower() for o in _RE_ONION.findall(str(nodo))}
                        or {o.lower() for o in _RE_ONION_CORTADA.findall(str(nodo))}) - {host_motor}
            bloque = nodo.find_parent(["li", "article", "tr", "div", "p"])
            if not destinos or bloque is None:
                continue
            extracto = re.sub(r"\s+", " ", bloque.get_text(" ").strip())
            # Un bloque grande suele ser la página entera, no un resultado… salvo que solo
            # lleve UN destino: Excavator pone extractos de unos 5.000 caracteres.
            en_bloque = {o.lower() for o in _RE_ONION.findall(extracto) + _RE_ONION_CORTADA.findall(extracto)}
            if len(extracto) > (10000 if len(en_bloque - {host_motor}) == 1 else 1500):
                continue
            destino = sorted(destinos)[0]
            variant = next((v for v in variantes if _nombra(bloque, v) and not _solo_eco(extracto, v)), None)
            if variant is None or destino in vistos:
                continue
            vistos.add(destino)
            recorte, clave = extracto_seguro(extracto, variant, ancho=200)
            hits.append({
                "motor": name, "variante": variant, "query": query,
                "enlace": f"http://{destino}", "texto": recorte, "incluye_contrasena": clave,
                "fuente": f"tor_search:{name}",
            })
            if len(hits) >= 5:
                break
    return hits


_MOTOR_CONTROL = os.getenv("TOR_CONTROL_TERM", "bitcoin")


def motor_comprobado(name: str, url_template: str) -> Tuple[str, str]:
    """¿El buscador de este motor FUNCIONA? Devuelve (estado, motivo).

    Se le pregunta una vez por ejecución por una palabra que está en miles de
    servicios .onion. Que la portada responda no basta: Torch y Torgol contestaban
    y su búsqueda no buscaba, así que su «0 resultados» no decía nada.
    Estados: «ok», «sin_busqueda», «bloqueado» y «sin_respuesta»."""
    def _probar():
        from .darkweb_forums import _looks_blocked
        ts, info = _tor_session(timeout=20), {}
        url = url_template.format(q=quote_plus(_MOTOR_CONTROL)) + _token_formulario(ts, name, url_template)
        r = request_with_retry(ts, url, timeout=20, retries=2, accept_status=(200,), info=info)
        if r is None:
            motivo = info.get("motivo") or "no responde"
            # Un código HTTP es una respuesta: el servicio está vivo, su búsqueda no.
            return ("sin_busqueda" if motivo.startswith("HTTP 4") else "sin_respuesta"), motivo
        if _resultados_de_motor(r.text, name, url_template, [_MOTOR_CONTROL], _MOTOR_CONTROL):
            return "ok", ""
        if _looks_blocked(r.text):
            return "bloqueado", "captcha o anti-bot"
        return "sin_busqueda", "responde, pero no encuentra ni la palabra de control"
    return _una_vez(f"motor|{name}|{url_template}", _probar)


def _search_one_tor_engine(args: tuple) -> Optional[List[Dict]]:
    """
    Busca el dominio en un motor .onion via Tor con queries agresivas y
    reintentos resilientes (circuito nuevo entre fallos). Ejecutable en paralelo.

    Cada query combina el dominio con keywords de fuga (dump/leak/breach…) para
    sacar a la luz dumps y combolists que no aparecen buscando el dominio solo.
    La detección de coincidencias se hace sobre las variantes del dominio, no
    sobre la query completa (que incluye la keyword).

    Devuelve [] si el motor contestó sin resultados y None si NO contestó.
    """
    name, url_template, domain = args[:3]
    max_queries = args[3] if len(args) > 3 else 5
    marcha: Dict = args[4] if len(args) > 4 else {}
    variants = _domain_variants(domain)
    queries  = _aggressive_queries(domain, max_queries=max_queries)
    ts = _tor_session(timeout=15)   # circuito aislado + UA rotativa
    marcha.update({"contestadas": 0, "previstas": len(queries)})

    for query in queries:
        url = url_template.format(q=quote_plus(query)) + _token_formulario(ts, name, url_template)
        info: Dict = {}
        r = request_with_retry(ts, url, timeout=15, retries=1,
                               accept_status=(200,), info=info)
        if r is None:
            marcha["motivo"] = info.get("motivo") or "no responde"
            if not marcha["contestadas"]:
                return None      # no contesta a la primera: insistir solo gasta el tiempo de todos
            continue
        marcha["contestadas"] += 1
        hits = _resultados_de_motor(r.text, name, url_template, variants[:2], query)
        if hits:
            log.info("   [+] Tor search %s: hits con query '%s'", name, query)
            return hits  # con un hit confirmado basta; no machacar el motor
    return []


def buscar_en_motores(domain: str, presupuesto_s: float = None) -> Dict:
    """
    Busca el dominio en todos los motores .onion, en paralelo y UNA vez por
    ejecución (la capa 2, la 5 y la 6 comparten el resultado).

    Devuelve {hits, motores: [{motor, estado, motivo}], consulta}. Un motor solo
    cuenta como consultado si dio resultados o si, además de contestar, supera la
    búsqueda de control (`motor_comprobado`).
    """
    limite = presupuesto_s or _presupuesto(TOR_ENGINES_BUDGET_S)

    def _buscar():
        marcha = {n: {} for n, _ in TOR_SEARCH_ENGINES}

        def _uno(motor):
            n, tmpl = motor
            res = _search_one_tor_engine((n, tmpl, domain, 5, marcha[n]))
            if res:
                return res, "ok", ""
            if res is None:
                return [], "sin_respuesta", marcha[n].get("motivo", "")
            est, motivo = motor_comprobado(n, tmpl)
            if est == "ok" and marcha[n]["contestadas"] < marcha[n]["previstas"]:
                return [], "parcial", f"contestó {marcha[n]['contestadas']} de {marcha[n]['previstas']} búsquedas"
            return [], est, motivo

        hits, motores = [], {}
        for (n, _t), r in run_parallel(_uno, TOR_SEARCH_ENGINES, max_workers=len(TOR_SEARCH_ENGINES),
                                       label="tor_engines", timeout=limite):
            if isinstance(r, tuple):
                hits.extend(r[0])
                motores[n] = {"motor": n, "estado": r[1], "motivo": r[2]}
            else:
                motores[n] = {"motor": n, "estado": "sin_respuesta", "motivo": "error interno"}
        lista = [motores.get(n) or {"motor": n, "estado": "sin_respuesta", "motivo": "tiempo agotado"}
                 for n, _ in TOR_SEARCH_ENGINES]
        bien = [m for m in lista if m["estado"] == "ok"]
        mal = "; ".join(f"{m['motor']}: {m['motivo'] or m['estado']}" for m in lista if m["estado"] != "ok")
        cons = estado.por_cobertura(len(bien), len(lista), mal)
        if not bien and any(m["estado"] == "parcial" for m in lista):
            cons = estado.consulta(estado.PARCIAL, mal, 0, len(lista))
        log.info("   [=] Motores .onion: %d de %d consultados | Hits: %d", len(bien), len(lista), len(hits))
        return {"hits": hits, "motores": lista, "consulta": cons}

    return _una_vez(f"motores|{domain}", _buscar)


def search_tor_engines(domain: str) -> List[Dict]:
    """Menciones del dominio en los motores .onion (ver `buscar_en_motores`)."""
    return buscar_en_motores(domain)["hits"]


# ── Directorios .onion usados como SEMILLA de descubrimiento ──────────────────
# No se buscan menciones del dominio aquí: se crawlea el directorio para sacar
# direcciones .onion nuevas (amplía el universo de servicios Tor conocidos).
ONION_SEED_DIRECTORIES = [
    ("tortaxi", "http://tortaxi2dev6xjwbaydqzla77rrnth7yn2oqzjfmiuwn5h6vsk2a4syd.onion"),
    # The Hidden Wiki: directorio curado clásico con cientos de enlaces .onion.
    # Es una de las mejores fuentes para descubrir direcciones nuevas/actuales.
    ("hiddenwiki", "http://zqktlwiuavvvqqt4ybvgvi7tyo4hjl5xgfuvpdf6otjiycgwqbym2qad.onion/wiki/index.php/Main_Page"),
]

# Los DIRECTORIOS también rotan, así que (igual que con darkweb_onions.json) se
# pueden ampliar/corregir desde un fichero externo gitignored sin tocar código.
# Recomendado añadir ahí dark.fail y Daunt (listas de mirrors verificados con
# PGP, ideales contra la rotación). Formato: {"directories": {"darkfail": "http://…onion"}}
SEEDS_CONFIG_ENV = "DARKWEB_SEEDS_FILE"
SEEDS_CONFIG_DEFAULT = "darkweb_seeds.json"


def _load_seed_directories() -> List[tuple]:
    """Directorios semilla incrustados + los del fichero externo (si existe)."""
    dirs = list(ONION_SEED_DIRECTORIES)
    path = os.getenv(SEEDS_CONFIG_ENV, SEEDS_CONFIG_DEFAULT)
    if not os.path.isfile(path):
        return dirs
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        extra = (data.get("directories") or {}) if isinstance(data, dict) else {}
        conocidos = {n for n, _ in dirs}
        for nombre, url in extra.items():
            if not url or not isinstance(url, str):
                continue
            if ".onion" in url and not onion_valida(url):
                log.warning("   [!] darkweb_seeds.json: la dirección de «%s» no es una .onion v3 válida; "
                            "se descarta", nombre)
                continue
            if nombre in conocidos:  # override de una incrustada
                dirs = [(n, url if n == nombre else u) for n, u in dirs]
            else:
                dirs.append((nombre, url.rstrip("/")))
        log.info("   [*] darkweb_seeds.json cargado: %d directorio(s) extra", len(extra))
    except (OSError, ValueError) as e:
        log.debug("darkweb_seeds config: %s", e)
    return dirs
# .onion v3: 56 chars en base32 (a-z y 2-7) + ".onion".
_RE_ONION_ADDR = re.compile(r"\b([a-z2-7]{56})\.onion", re.IGNORECASE)


def discover_onion_seeds(max_links: int = 60) -> List[Dict]:
    """Semillas .onion de los directorios, una vez por ejecución (no dependen del
    dominio que se analiza). Ver `_descubrir_semillas`."""
    return _una_vez(f"semillas|{max_links}", lambda: _descubrir_semillas(max_links), vale=bool)


def _descubrir_semillas(max_links: int = 60) -> List[Dict]:
    """
    Crawlea directorios .onion (tortaxi…) y extrae enlaces .onion para descubrir
    servicios nuevos. Es un SEEDER, no una búsqueda por dominio: amplía cobertura
    sin generar hits de exposición (no sube el nivel de riesgo).
    """
    seeds: List[Dict] = []
    seen: set = set()
    for nombre, base in _load_seed_directories():
        try:
            sess = _tu_tor_session(timeout=20)
            r = request_with_retry(sess, base, timeout=20, retries=1,
                                   rotate_circuit_on_fail=True, accept_status=(200,))
            if r is None:
                continue
            soup = BeautifulSoup(r.text, "html.parser")
            for a in soup.find_all("a", href=True):
                m = _RE_ONION_ADDR.search(a["href"])
                if not m:
                    continue
                onion = m.group(0).lower()
                if onion in seen or not onion_valida(onion):
                    continue
                seen.add(onion)
                seeds.append({
                    "onion":  onion,
                    "titulo": re.sub(r"\s+", " ", a.get_text(" ", strip=True))[:80],
                    "fuente": f"seed:{nombre}",
                })
                if len(seeds) >= max_links:
                    break
            if len(seeds) >= max_links:
                break
        except Exception as e:  # noqa: BLE001
            log.debug("    [!] discover_onion_seeds %s: %s", nombre, ocultar_secretos(e))
    if seeds:
        log.info("   [+] Semillas .onion descubiertas: %d (vía directorios)", len(seeds))
    return seeds


# ── Salud de los .onion conocidos (rotación / caídas / cambios) ───────────────
def _onion_targets_for_health() -> List[tuple]:
    """
    Lista (servicio, categoría, url_base) de .onion a vigilar:
      · Foros/mercados con .onion verificada por el operador (darkweb_onions.json):
        son los que MÁS rotan, así que avisar de su caída es lo más útil.
      · Motores de búsqueda .onion incrustados (infraestructura propia).
    """
    from urllib.parse import urlparse
    targets: List[tuple] = []
    seen: set = set()

    def _add(label: str, categoria: str, url: str):
        if not url:
            return
        p = urlparse(url if "://" in url else "http://" + url)
        base = f"{p.scheme}://{p.netloc}"
        if ".onion" not in base or base in seen:
            return
        seen.add(base)
        targets.append((label, categoria, base))

    try:
        from .darkweb_forums import load_forum_targets
        for f in load_forum_targets():
            _add(f["name"], "foro/mercado", f.get("onion") or f.get("onion_imposible"))
    except Exception as e:  # noqa: BLE001
        log.debug("    [!] health: load_forum_targets %s", e)

    for name, tmpl in TOR_SEARCH_ENGINES:
        _add(name, "motor de búsqueda", tmpl)

    return targets


def check_onion_health(max_targets: int = 40) -> List[Dict]:
    """Estado de los .onion conocidos, una vez por ejecución (ver `_sondear_onions`)."""
    return _una_vez(f"salud|{max_targets}", lambda: _sondear_onions(max_targets), vale=bool)


def _sondear_onions(max_targets: int = 40) -> List[Dict]:
    """
    Comprueba el estado de los .onion conocidos para AVISAR cuando rotan, cambian
    o caen (las direcciones .onion son muy volátiles: incautaciones, rebrandings,
    mirrors). Clasifica cada servicio:

      · ok      → responde 200 con contenido real.
      · blocked → responde pero con captcha/anti-bot (cambió de comportamiento).
      · down    → no responde (probablemente rotó de dirección o fue incautado).
      · sin_comprobar → no dio tiempo a mirarlo.

    A un buscador se le hace una búsqueda de control en vez de mirar su portada: la
    de Torch respondía («ok», 68 bytes) mientras su búsqueda daba 404.

    Cada entrada incluye un fingerprint ligero (título + tamaño) para que un
    humano detecte cambios de contenido entre escaneos. Es diagnóstico: NO cuenta
    como exposición ni sube el nivel de riesgo.
    """
    targets = _onion_targets_for_health()[:max_targets]
    if not targets:
        return []
    from .darkweb_forums import _looks_blocked

    plantillas = dict(TOR_SEARCH_ENGINES)

    def _probe(t):
        servicio, categoria, base = t
        if not onion_valida(base):
            return {"servicio": servicio, "categoria": categoria, "onion": base,
                    "estado": "down", "titulo": "", "bytes": 0,
                    "nota": "Dirección imposible (no es una .onion v3 válida): corregirla, no ha rotado."}
        if servicio in plantillas:
            est, motivo = motor_comprobado(servicio, plantillas[servicio])
            return {"servicio": servicio, "categoria": categoria, "onion": base, "titulo": "", "bytes": 0,
                    "estado": {"ok": "ok", "sin_respuesta": "down"}.get(est, "blocked"),
                    "nota": {"ok": "Operativo: supera la búsqueda de control.",
                             "sin_respuesta": f"No responde ({motivo})."}.get(
                                 est, f"Responde, pero no se puede buscar en él ({motivo}).")}
        ts = _tor_session(timeout=15)
        r = request_with_retry(ts, base, timeout=15, retries=1,
                               rotate_circuit_on_fail=True, accept_status=(200,))
        if r is None:
            return {"servicio": servicio, "categoria": categoria, "onion": base,
                    "estado": "down", "titulo": "", "bytes": 0,
                    "nota": "No responde: probablemente rotó de dirección o fue incautado."}
        if _looks_blocked(r.text):
            estado = "blocked"
            nota = "Responde con captcha/anti-bot: cambió de comportamiento o exige login."
        else:
            estado, nota = "ok", "Operativo."
        try:
            soup = BeautifulSoup(r.text, "html.parser")
            titulo = (soup.title.get_text(strip=True) if soup.title else "")[:80]
        except Exception:  # noqa: BLE001
            titulo = ""
        return {"servicio": servicio, "categoria": categoria, "onion": base,
                "estado": estado, "titulo": titulo, "bytes": len(r.text or ""),
                "nota": nota}

    resultados: List[Dict] = []
    for _, res in run_parallel(_probe, targets, max_workers=8,
                               label="onion_health", timeout=TOR_ENGINES_BUDGET_S):
        if isinstance(res, dict):
            resultados.append(res)
    vistos = {r["onion"] for r in resultados}
    resultados += [{"servicio": s, "categoria": c, "onion": b, "estado": "sin_comprobar", "titulo": "",
                    "bytes": 0, "nota": "No dio tiempo a comprobarlo en este escaneo."}
                   for s, c, b in targets if b not in vistos]

    caidos = sum(1 for r in resultados if r["estado"] == "down")
    bloqueados = sum(1 for r in resultados if r["estado"] == "blocked")
    if caidos or bloqueados:
        log.info("   [!] Salud .onion: %d caído(s), %d bloqueado(s) de %d vigilados "
                 "→ revisa/actualiza darkweb_onions.json", caidos, bloqueados, len(resultados))
    elif resultados:
        log.info("   [+] Salud .onion: %d servicios operativos", len(resultados))
    return resultados


_RE_PAR_CREDENCIAL = re.compile(r"^([^\s:;|]+)[:;|]\S+$")


def search_terms_in_tor_engines(terms: List[str], max_terms: int = 5, info: Dict = None) -> List[Dict]:
    """
    Búsqueda LITERAL de términos arbitrarios (emails, credenciales, dominios
    relacionados) en los motores .onion. La usa el PIVOTING para relanzar la
    búsqueda con los IOCs descubiertos en la 1ª pasada. Cada (término × motor)
    corre en su propio circuito Tor, en paralelo y con presupuesto de tiempo.

    De un par «usuario:contraseña» solo se busca el usuario: escribir la
    contraseña en un buscador ajeno sería filtrarla nosotros.

    Deja en `info` {contestadas, previstas}: sin eso, una lista vacía no distingue
    «no hay nada» de «no contestó ningún motor».
    """
    limpios: List[str] = []
    for t in terms:
        t = str(t or "").strip()
        m = _RE_PAR_CREDENCIAL.match(t) if "://" not in t else None
        t = m.group(1) if m else t
        if len(t) >= 3 and t not in limpios:
            limpios.append(t)
    hits: List[Dict] = []

    def _one(args):
        term, (name, tmpl) = args
        ts = _tu_tor_session(timeout=15)
        url = tmpl.format(q=quote_plus(term)) + _token_formulario(ts, name, tmpl)
        r = request_with_retry(ts, url, timeout=15, retries=1,
                               rotate_circuit_on_fail=True, accept_status=(200,))
        if r is None:
            return None
        # Mismo filtro que el escaneo del dominio: un resultado, no el eco de la consulta.
        return [{"fuente": f"pivot_tor:{name}", "variante": term, "url": h["enlace"],
                 "extracto": h["texto"], "incluye_contrasena": h["incluye_contrasena"], "via_tor": True}
                for h in _resultados_de_motor(r.text, name, tmpl, [term], term)]

    tareas = [(t, eng) for t in limpios[:max_terms] for eng in TOR_SEARCH_ENGINES]
    contestadas = 0
    for (_t, (name, tmpl)), res in run_parallel(_one, tareas, max_workers=8, label="pivot_tor",
                                                timeout=TOR_ENGINES_BUDGET_S):
        if isinstance(res, list):
            # Un motor que no pasó la búsqueda de control del escaneo contesta, pero no busca.
            control = _MEMO.get(f"motor|{name}|{tmpl}")
            contestadas += bool(res) or not control or control[1][0] == "ok"
            hits.extend(res)
    if info is not None:
        info.update({"contestadas": contestadas, "previstas": len(tareas)})
    if tareas:
        log.info("   [=] Pivoting en motores .onion: contestaron %d de %d búsquedas", contestadas, len(tareas))
    return hits


# ═══════════════════════════════════════════════════════════════════════════════
# C) FOROS DE CREDENCIALES / BRECHAS
# ═══════════════════════════════════════════════════════════════════════════════

def _search_forum_registry(domain: str) -> Dict:
    """
    Busca en el registro data-driven de foros (darkweb_forums.py): DarkForums,
    BreachForums, Dread, Exploit, BHF, DamageLib, mercados de credenciales, etc.

    Las direcciones .onion se toman de darkweb_onions.json (gitignored). Devuelve
    {hits, buscados, sin_endpoint, consulta}. Si el módulo falla, no rompe el escaneo.
    """
    try:
        from .darkweb_forums import search_all_forums
        return search_all_forums(domain)
    except Exception as e:  # noqa: BLE001
        log.debug("forum_registry: %s", ocultar_secretos(e))
        return {"hits": [], "buscados": 0, "sin_endpoint": [],
                "consulta": estado.consulta(estado.NO_COMPROBADO, ocultar_secretos(e)[:80])}


def _hits_de_foro_reales(hits: List[Dict]) -> List[Dict]:
    """Menciones de foro que lo son: palabra completa y no el eco de la búsqueda."""
    from .vigilancia import es_eco
    out = []
    for h in hits:
        termino = str(h.get("termino") or h.get("variante") or "")
        texto = str(h.get("extracto") or "")
        if termino and _buscar_variante(texto, termino) >= 0 and not es_eco(texto, termino):
            out.append(h)
    return out


# ═══════════════════════════════════════════════════════════════════════════════
# D) APIS DE INTELIGENCIA DE CREDENCIALES (clearnet, gratuitas)
# ═══════════════════════════════════════════════════════════════════════════════

def punto_de_acceso(url: str) -> str:
    """Reduce una URL de inicio de sesión a su punto de acceso: host + primer
    tramo de la ruta. Dice POR DÓNDE entran las cuentas robadas (la web, el
    panel, la API de la app móvil…), que es lo que decide quién tiene que actuar."""
    from urllib.parse import urlsplit
    u = str(url or "").strip()
    if u.lower().startswith("android://"):
        return "app Android: " + u.rsplit("@", 1)[-1].strip("/")
    partes = urlsplit(u if "://" in u else "//" + u)
    host = (partes.hostname or "").lower()
    tramos = [t for t in partes.path.split("/") if t]
    if not host:
        return u[:80]
    if tramos and tramos[0].lower() in ("api", "v1", "v2", "v3", "mobile", "auth", "oauth", "admin", "panel"):
        return host + "/" + "/".join(tramos[:2]).lower()
    return host


def agrupar_por_acceso(urls: List[Dict]) -> List[Dict]:
    grupos: Dict[str, Dict] = {}
    for u in urls or []:
        if not isinstance(u, dict):
            continue
        acceso = u.get("acceso") or punto_de_acceso(u.get("url", ""))
        g = grupos.setdefault(acceso, {"acceso": acceso, "ocurrencias": 0, "urls": 0, "tipos": []})
        g["ocurrencias"] += int(u.get("ocurrencias") or 0)
        g["urls"] += 1
        if u.get("tipo") and u["tipo"] not in g["tipos"]:
            g["tipos"].append(u["tipo"])
    return sorted(grupos.values(), key=lambda g: -g["ocurrencias"])


def check_hudson_rock(domain: str) -> Dict:
    """
    Hudson Rock Cavalier — infostealer intelligence gratuita.
    Busca credenciales de empleados/usuarios en bases de datos de infostealers
    (Redline, Vidar, Raccoon, LummaC2, etc.). API pública sin clave.
    """
    # NOTA: el endpoint antiguo `/osint-tools/url/domain` ya no
    # existe (404 HTML) y se interpretaba como "0 comprometidos". El vigente es
    # `/osint-tools/search-by-domain`: devuelve `employees` (equipos infectados
    # con credenciales de URLs corporativas del dominio), `users` (equipos de
    # clientes/usuarios con credenciales guardadas para portales del dominio),
    # `third_parties` y las URLs afectadas con nº de ocurrencias.
    from .personas import turno_hudson
    result = {"status": "error", "employees": 0, "users": 0, "third_parties": 0,
              "urls": [], "stealers": [], "data": {}}
    try:
        for intento in range(2):
            with turno_hudson():        # el mismo turno que las consultas por correo y por usuario
                r = requests.get(
                    f"{HUDSON_ROCK}/osint-tools/search-by-domain",
                    params={"domain": domain},
                    headers={"User-Agent": TOR_UA},
                    timeout=20,
                )
            if intento or r.status_code not in (429, 500, 502, 503, 504):
                break
            pedida = str(r.headers.get("Retry-After") or "")
            time.sleep(min(float(pedida), 30.0) if pedida.isdigit() else 5.0)
        try:
            data = r.json()
        except ValueError:
            data = None
        if r.status_code == 200 and not (isinstance(data, dict) and "users" in data and "employees" in data):
            # Una página de mantenimiento con código 200 no es «0 comprometidos».
            result.update({"status": "respuesta_inesperada", "message": "la respuesta no trae el recuento"})
        elif r.status_code == 200:
            inner = data.get("data") or {}
            urls = []
            for u in (inner.get("all_urls") or []):
                if isinstance(u, dict) and u.get("url"):
                    urls.append({"url": str(u.get("url"))[:200],
                                 "tipo": str(u.get("type", "")),
                                 "ocurrencias": int(u.get("occurrence", 0) or 0)})
            if not urls:
                for key, tipo in (("employees_urls", "Employee"), ("clients_urls", "User")):
                    for u in (inner.get(key) or []):
                        if isinstance(u, dict) and u.get("url"):
                            urls.append({"url": str(u.get("url"))[:200], "tipo": tipo,
                                         "ocurrencias": int(u.get("occurrence", 0) or 0)})
            urls.sort(key=lambda x: -x["ocurrencias"])
            for u in urls:
                u["acceso"] = punto_de_acceso(u["url"])
            result = {
                "status":        "success",
                "employees":     int(data.get("employees", 0) or 0),
                "users":         int(data.get("users", 0) or 0),
                "third_parties": int(data.get("third_parties", 0) or 0),
                "total":         int(data.get("total", 0) or 0),
                "urls":          urls[:30],
                # Todas las URL exactas (el informe enseña 30; la comparación entre
                # escaneos necesita todas) y el recuento por punto de acceso.
                "urls_todas":    urls[:500],
                "por_acceso":    agrupar_por_acceso(urls),
                "stealers":      [],   # el endpoint público no desglosa familias
                "data":          {k: v for k, v in data.items() if k not in ("data", "logo")},
            }
        else:
            # Un dominio limpio contesta 200 con los recuentos a 0. Un 404, en HTML o en JSON
            # («Cannot GET …»), es que la dirección de la API ha vuelto a cambiar.
            result.update({"status": f"http_{r.status_code}", "message": f"HTTP {r.status_code}"})
    except Exception as e:  # noqa: BLE001
        log.debug("Hudson Rock: %s", ocultar_secretos(e)[:80])
        result["message"] = motivo_de_red(e)
    result["consulta"] = (estado.consulta(estado.OK) if result["status"] == "success"
                          else estado.consulta(estado.NO_COMPROBADO, result.get("message") or result["status"]))
    return result


FICHERO_HISTORIAL = ".exposicion_historial.json"
_CERROJO_HISTORIAL = threading.Lock()


def con_ultimo_dato(infostealer: Dict, domain: str, cache_dir: str = None) -> Dict:
    """Recuerda el último recuento bueno de Hudson Rock y, si hoy no ha contestado,
    lo adjunta en `ultimo_dato` {fecha, employees, users}.

    Las cifras de hoy se quedan a 0 (no se inventa un dato), pero el nivel se
    calcula con el último conocido: un corte del servicio no puede leerse como que
    las cuentas robadas han desaparecido. Solo se guardan recuentos."""
    if not cache_dir or not isinstance(infostealer, dict):
        return infostealer
    ruta = os.path.join(cache_dir, FICHERO_HISTORIAL)
    with _CERROJO_HISTORIAL:
        try:
            with open(ruta, encoding="utf-8") as fh:
                datos = json.load(fh)
        except (OSError, ValueError):
            datos = {}
        if not isinstance(datos, dict):
            datos = {}
        hudson = datos.setdefault("hudson_rock", {})
        if infostealer.get("status") == "success":
            hudson[domain] = {"fecha": time.strftime("%Y-%m-%d"),
                              "employees": infostealer.get("employees", 0), "users": infostealer.get("users", 0)}
            try:
                escribir_atomico(ruta, json.dumps(datos, ensure_ascii=False, indent=1))
            except OSError as e:
                log.debug("historial de exposición: %s", e)
        elif isinstance(hudson.get(domain), dict):
            infostealer["ultimo_dato"] = dict(hudson[domain])
    return infostealer


def check_pulsedive(domain: str) -> Dict:
    """
    Pulsedive — threat intelligence gratuita.
    Busca indicadores de riesgo del dominio: feeds de malware, amenazas activas.
    Plan gratuito, sin clave: una petición por segundo.
    """
    result = {"status": "error", "risk": "unknown", "feeds": []}
    motivo = ""
    try:
        for intento in range(2):
            r = requests.get(
                PULSEDIVE_API,
                params={"indicator": domain, "pretty": 1},
                headers={"User-Agent": TOR_UA},
                timeout=15,
            )
            if intento or r.status_code != 429:
                break
            time.sleep(3)
        try:
            data = r.json()
        except ValueError:
            data = {}
        if r.status_code == 200 and isinstance(data, dict) and not data.get("error"):
            result = {
                "status": "success",
                "risk":   data.get("risk", "unknown"),
                "feeds":  [f.get("name", "") for f in (data.get("feeds") or [])[:5] if isinstance(f, dict)],
                "threats": (data.get("threats") or [])[:3],
                "ref":    data.get("indicator", ""),
            }
        elif r.status_code == 404 and "not found" in str((data or {}).get("error", "")).lower():
            # Así contesta cuando no tiene ficha del dominio: es una respuesta, no un
            # fallo (salía «error» en todos los escaneos y nadie lo veía).
            result = {"status": "success", "risk": "unknown", "feeds": [], "threats": [],
                      "message": "Pulsedive no tiene ficha de este dominio"}
        else:
            motivo = f"HTTP {r.status_code}"
    except Exception as e:  # noqa: BLE001
        motivo = motivo_de_red(e)
        log.debug("Pulsedive: %s", motivo)
    if result["status"] != "success":
        result["message"] = motivo
    result["consulta"] = (estado.consulta(estado.OK) if result["status"] == "success"
                          else estado.consulta(estado.NO_COMPROBADO, motivo))
    return result


# ── IntelX ────────────────────────────────────────────────────────────────────
def clase_intelx(cubo: str, medio: int = 0) -> str:
    """Qué es un registro de IntelX, por su cubo («bucket»).

    El campo `media` dice el FORMATO (24 = fichero de texto, 7 = usuario de foro),
    no de dónde sale: clasificando por él, una lista pública de hashes salía como
    «volcado» y la dark web se pedía con un código que significa otra cosa."""
    c = (cubo or "").lower()
    for prefijo, clase in (("leaks.logs", "registro de infostealer"), ("leaks", "volcado"),
                           ("darknet", "dark web"), ("pastes", "paste"), ("dumpster", "volcado"),
                           ("usenet", "usenet"), ("web.public", "web pública"), ("web.gov", "web pública"),
                           ("dns", "dns"), ("whois", "whois"), ("documents", "documento público")):
        if c.startswith(prefijo):
            return clase
    return "paste" if medio == 1 else ("foro" if medio in (3, 4, 5, 6, 7) else "otro")


# Lo que nombra un dominio propio por definición (sus páginas y sus registros).
INTELX_PROPIO = ("web pública", "dns", "whois")


INTELX_MAXIMO = 100


def consultar_intelx(termino: str, clave: str, maximo: int = INTELX_MAXIMO, espera_s: float = 40) -> Dict:
    """
    Una búsqueda de IntelX, leída hasta el final. Devuelve {registros, consulta}.

    Los resultados llegan poco a poco: se sigue leyendo mientras el servicio diga
    que la búsqueda está en curso (status 0 = hay más, 1 = terminada, 3 = aún nada).
    Antes se leía una sola vez a los 3 segundos y lo que no hubiera llegado se perdía.
    """
    def _no(motivo):
        return {"registros": [], "consulta": estado.consulta(estado.NO_COMPROBADO, motivo)}

    if not clave:
        return {"registros": [], "consulta": estado.consulta(estado.NO_CONFIGURADO, "falta INTELX_API_KEY")}
    base = os.getenv("INTELX_BASE", "https://free.intelx.io").rstrip("/")
    cab = {"x-key": clave, "User-Agent": TOR_UA}
    try:
        r = requests.post(f"{base}/intelligent/search", headers=cab, timeout=25,
                          json={"term": termino, "maxresults": maximo, "media": 0, "target": 0, "timeout": 20,
                                "datefrom": "", "dateto": "", "sort": 4, "terminate": [], "sidfilter": []})
        if r.status_code != 200:
            return _no(f"HTTP {r.status_code}" + (" (plan o cuota)" if r.status_code in (401, 402, 403, 429) else ""))
        inicio = r.json()
        sid = inicio.get("id")
        if not sid or inicio.get("status") not in (0, None):
            return _no("IntelX no aceptó la búsqueda" + (" (término no válido)" if inicio.get("status") == 1 else ""))
        registros: Dict[str, Dict] = {}
        fin, motivo, terminada = time.monotonic() + espera_s, "", False
        while time.monotonic() < fin and not terminada:
            time.sleep(3)
            r2 = requests.get(f"{base}/intelligent/search/result", headers=cab, timeout=25,
                              params={"id": sid, "limit": maximo, "offset": 0})
            if r2.status_code != 200:
                motivo = f"HTTP {r2.status_code} al leer los resultados"
                break
            d = r2.json()
            nuevos = d.get("records") or []
            for rec in nuevos:
                ident = str(rec.get("systemid") or rec.get("keyid") or rec.get("name") or "")
                cubo = str(rec.get("bucket") or "")
                registros[ident] = {"nombre": str(rec.get("name") or "")[:160], "fecha": str(rec.get("date") or "")[:10],
                                    "medio": clase_intelx(cubo, rec.get("media") or 0), "cubo": cubo,
                                    "id": str(rec.get("keyid") or rec.get("systemid") or ""), "size": rec.get("size", 0)}
            est = d.get("status")
            if est == 1:
                terminada = True
            elif est not in (0, 3):
                motivo = "IntelX dio la búsqueda por perdida"
                break
        lista = list(registros.values())
        if terminada and len(lista) < maximo:
            cons = estado.consulta(estado.OK, hechas=len(lista))
        elif terminada:
            cons = estado.consulta(estado.PARCIAL, f"solo los {maximo} primeros registros")
        elif lista:
            cons = estado.consulta(estado.PARCIAL, motivo or "la búsqueda no terminó a tiempo")
        else:
            cons = estado.consulta(estado.NO_COMPROBADO, motivo or "la búsqueda no terminó a tiempo")
        return {"registros": lista, "consulta": cons}
    except Exception as e:  # noqa: BLE001
        return _no(motivo_de_red(e))


def intelx_del_dominio(domain: str, clave: str, cache_dir: str = None) -> Dict:
    """La ÚNICA consulta de IntelX del dominio: la comparten las capas 2, 3 y 6
    (antes eran tres, contra el plan gratuito) y, el mismo día, la lista de
    vigilancia a través de su caché."""
    def _pedir():
        from .vigilancia import Cache, intelx_apuntar, intelx_cuota_dia, intelx_gastadas
        if clave and cache_dir:
            ya = Cache(cache_dir).leer("intelx", domain)
            if isinstance(ya, list) and all(isinstance(x, dict) and "cubo" in x for x in ya):
                regs = [{**x, "medio": clase_intelx(x["cubo"])} for x in ya]
                tope = len(ya) >= INTELX_MAXIMO
                return {"registros": regs, "consulta": estado.consulta(
                    estado.PARCIAL if tope else estado.OK,
                    "reutilizado de una consulta de hoy"
                    + (f"; llegó al máximo de {INTELX_MAXIMO} registros y puede haber más" if tope else ""), len(ya))}
        if clave and cache_dir:
            cache = Cache(cache_dir)
            if intelx_gastadas(cache) >= intelx_cuota_dia():
                return {"registros": [], "consulta": estado.consulta(
                    estado.NO_COMPROBADO, "cuota diaria de IntelX agotada; se repone a medianoche UTC")}
            intelx_apuntar(cache)        # gasta de la misma cuota diaria que la vigilancia
        res = consultar_intelx(domain, clave)
        # Con el máximo de registros la lectura es PARCIAL, pero repetirla daría lo mismo: al
        # reutilizarla se vuelve a marcar así por su tamaño. La que se cortó no se guarda.
        if cache_dir and (res["consulta"]["estado"] == estado.OK or len(res["registros"]) >= INTELX_MAXIMO):
            c = Cache(cache_dir)
            c.guardar("intelx", domain, res["registros"])
            c.volcar()
        return res
    return _una_vez(f"intelx|{domain}", _pedir)


def check_intelx_domain(domain: str, api_key: str, cache_dir: str = None) -> List[Dict]:
    """
    IntelX: menciones del dominio en volcados, registros de infostealer, dark web,
    pastes y foros archivados. La web pública y los censos de DNS se descartan:
    nombran el dominio porque son sus propias páginas.
    """
    return [{"fuente": f"intelx:{x['medio']}", "nombre": x["nombre"][:80], "fecha": x["fecha"],
             "id": x.get("id", ""), "size": x.get("size", 0), "cubo": x["cubo"]}
            for x in intelx_del_dominio(domain, api_key, cache_dir)["registros"] if x["medio"] not in INTELX_PROPIO]


# ═══════════════════════════════════════════════════════════════════════════════
# E) PASTE SITES Y FUENTES DE FILTRACIÓN
# ═══════════════════════════════════════════════════════════════════════════════

_PASTE_BUSCA: Dict[str, bool] = {}
_PASTE_CONTROL = os.getenv("PASTE_CONTROL_TERM", "gmail.com")


def paste_con_buscador(name: str, url_template: str) -> bool:
    """¿El buscador de este sitio de pastes funciona de verdad?

    Doble control, una vez por ejecución: una palabra que está en miles de
    pastes tiene que dar resultados, y una inventada no puede dar ninguno.
    Varios sitios devuelven la misma página para cualquier consulta, o repiten
    lo buscado: sin este control «0 resultados» parecía «no hay nada» cuando
    en realidad era «no se ha buscado».
    """
    if name in _PASTE_BUSCA:
        return _PASTE_BUSCA[name]
    from .vigilancia import es_eco
    onion = ".onion" in url_template
    ok = False
    try:
        sess = _tor_session(timeout=20) if onion else _tu_clearnet_session()
        falso = secrets.token_hex(6) + ".example"
        paginas = {}
        for q in (_PASTE_CONTROL, falso):
            r = request_with_retry(sess, url_template.format(q=quote_plus(q)), timeout=15, retries=1,
                                   rotate_circuit_on_fail=onion, accept_status=(200,))
            paginas[q] = None if r is None else [h for h in _extract_hits(r.text, [q], name, "", onion)
                                                 if not es_eco(h.get("extracto", ""), q)]
        ok = bool(paginas[_PASTE_CONTROL]) and paginas[falso] == []
    except Exception as e:  # noqa: BLE001
        log.debug("control de paste %s: %s", name, ocultar_secretos(e))
    _PASTE_BUSCA[name] = ok
    return ok


def search_paste_sites(domain: str, use_tor: bool = False, info: Dict = None) -> List[Dict]:
    """Busca el dominio en paste sites (clearnet + .onion si use_tor=True).
    Deja en `info["consulta"]` en cuántos se ha podido buscar de verdad."""
    hits = []
    variants = _domain_variants(domain)

    def _check(entry):
        name, url_template = entry
        is_onion = ".onion" in url_template
        if not paste_con_buscador(name, url_template):
            return None
        contesto = False
        for variant in variants[:2]:
            url = url_template.format(q=quote_plus(variant))
            sess = _tor_session(timeout=20) if is_onion else _tu_clearnet_session()
            r = request_with_retry(sess, url, timeout=15, retries=1,
                                   rotate_circuit_on_fail=is_onion,
                                   accept_status=(200,))
            if r is None:
                continue
            contesto = True
            # Que el dominio esté en la página no es un paste: el buscador repite
            # la consulta («Resultados para X»). Solo cuenta un resultado con
            # texto propio alrededor del dominio.
            from .vigilancia import es_eco
            reales = [h for h in _extract_hits(r.text, [variant], name, url, is_onion)
                      if not es_eco(h.get("extracto", ""), variant)]
            if reales:
                return reales[:3]
        return [] if contesto else None

    sources = PASTE_SITES_CLEARNET + (PASTE_SITES_ONION if use_tor else [])
    bien = 0
    for _, result in run_parallel(_check, sources, max_workers=5,
                                  label="paste_sites", timeout=_presupuesto(120)):
        if isinstance(result, list):
            bien += 1
            hits.extend(result)
    if info is not None:
        info["consulta"] = estado.por_cobertura(
            bien, len(sources), "" if bien == len(sources) else
            f"{len(sources) - bien} de {len(sources)} sitios no responden o su buscador no funciona")
    return hits


# ═══════════════════════════════════════════════════════════════════════════════
# F) CANALES TELEGRAM PÚBLICOS DE LEAKS/BRECHAS
# ═══════════════════════════════════════════════════════════════════════════════

def _telegram_channels() -> List[str]:
    """
    Lista de canales a vigilar: los conocidos + los definidos por el operador en
    la variable de entorno TELEGRAM_CHANNELS (separados por comas/espacios).
    Acepta '@canal', 'canal' o 't.me/canal'.
    """
    extra_raw = os.getenv("TELEGRAM_CHANNELS", "")
    extra = []
    for tok in re.split(r"[,;\s]+", extra_raw):
        tok = tok.strip()
        tok = re.sub(r"^(https?://)?t\.me/(s/)?", "", tok)  # t.me/s/x, https://t.me/x → x
        tok = tok.lstrip("@").strip("/")
        if tok:
            extra.append(tok)
    return list(dict.fromkeys(TELEGRAM_LEAK_CHANNELS + extra))


def _parse_telegram_messages(html: str, channel: str) -> List[Dict]:
    """
    Extrae los mensajes individuales de la vista web de un canal (t.me/s/{channel}).

    Cada mensaje en esa vista es un <div class="tgme_widget_message"> con su texto
    en <div class="tgme_widget_message_text">, su permalink en el enlace de fecha
    y la fecha en <time datetime=...>. Devuelve [{text, link, fecha}].
    """
    soup = BeautifulSoup(html, "html.parser")
    mensajes: List[Dict] = []
    for wrap in soup.select("div.tgme_widget_message"):
        text_el = wrap.select_one("div.tgme_widget_message_text")
        if not text_el:
            continue
        text = text_el.get_text(" ", strip=True)
        if not text:
            continue
        date_el = wrap.select_one("a.tgme_widget_message_date")
        link = date_el.get("href", "") if date_el else f"https://t.me/s/{channel}"
        time_el = wrap.select_one("time[datetime]")
        fecha = (time_el.get("datetime", "")[:10] if time_el else "")
        mensajes.append({"text": text, "link": link, "fecha": fecha})
    return mensajes


def search_telegram_leak_channels(domain: str, max_msgs_per_channel: int = 6,
                                  use_browser: bool = False, info: Dict = None) -> List[Dict]:
    """
    Busca menciones del dominio en canales públicos de Telegram de leaks/brechas
    y extrae los IOCs de CADA mensaje coincidente.

    Para cada canal usa el buscador nativo de la vista web (t.me/s/{channel}?q=)
    con varios términos (dominio y dominio+keyword), parsea los mensajes que
    realmente mencionan el dominio, los deduplica por permalink y les aplica el
    extractor de IOCs. Acceso 100% público, sin autenticación.

    Los canales se toman de TELEGRAM_LEAK_CHANNELS + la variable de entorno
    TELEGRAM_CHANNELS (ver _telegram_channels). En `info["consulta"]` queda en
    cuántos canales se ha podido leer: un canal borrado o sin vista pública
    responde 200 con una ficha vacía, y eso no es «sin menciones».
    """
    hits = []
    leidos: set = set()
    variants = _domain_variants(domain)
    channels = _telegram_channels()

    def _check_channel(channel):
        channel_hits: List[Dict] = []
        seen_links: set = set()
        sess = _tu_clearnet_session()
        # Histórico del canal con el buscador nativo (?q=), no solo lo reciente.
        search_terms = [domain, f"{domain} leak", f"{domain} dump"]
        for term in search_terms:
            if len(channel_hits) >= max_msgs_per_channel:
                break
            url = f"https://t.me/s/{channel}?q={quote_plus(term)}"
            r = request_with_retry(sess, url, timeout=15, retries=1,
                                   rotate_circuit_on_fail=False,
                                   accept_status=(200,))
            html_text = r.text if r is not None else None
            parsed = _parse_telegram_messages(html_text, channel) if html_text else []
            if parsed or "tgme_channel_history" in (html_text or ""):
                leidos.add(channel)
            # Respaldo con Firefox: si requests falló o la vista web no devolvió
            # mensajes (a veces Telegram los carga por JS), renderizamos con el
            # navegador. Solo si --browser está activo (clearnet, sin Tor).
            if use_browser and not parsed:
                from .browser_fetch import get_fetcher
                rendered = get_fetcher(use_tor=False).fetch(url)
                if rendered:
                    parsed = _parse_telegram_messages(rendered, channel)
                    if parsed:
                        leidos.add(channel)
            if channel not in leidos and term == search_terms[0]:
                break                # no hay canal que leer: los otros términos darían igual
            for msg in parsed:
                matched = next((v for v in variants[:3] if _buscar_variante(msg["text"], v) >= 0), None)
                if not matched:
                    continue
                if msg["link"] in seen_links:
                    continue
                seen_links.add(msg["link"])
                # Las contraseñas se tapan ANTES de recortar (un corte a mitad las dejaba a
                # la vista) y las credenciales sueltas no se guardan: el informe se reparte.
                extracto = re.sub(r"\s+", " ", ocultar_credenciales(msg["text"])[0]).strip()[:400]
                iocs = {k: sorted(v) for k, v in extract_iocs(msg["text"], domain).items()
                        if v and k != "credenciales"}
                channel_hits.append({
                    "fuente":   f"telegram/{channel}",
                    "canal":    channel,
                    "variante": matched,
                    "query":    term,
                    "url":      msg["link"],
                    "fecha":    msg["fecha"],
                    "extracto": extracto,
                    "iocs":     iocs,
                    "via_tor":  False,
                })
                if len(channel_hits) >= max_msgs_per_channel:
                    break
        return channel_hits

    for _, result in run_parallel(_check_channel, channels,
                                   max_workers=6, label="telegram", timeout=_presupuesto(DARKWEB_BUDGET_S)):
        if isinstance(result, list):
            hits.extend(result)
    if info is not None:
        info["consulta"] = estado.por_cobertura(
            len(leidos), len(channels), "" if len(leidos) == len(channels) else
            f"{len(channels) - len(leidos)} de {len(channels)} canales sin vista pública o sin respuesta")

    if hits:
        log.info("   [+] Telegram: %d mensajes con menciones en %d canales",
                 len(hits), len(channels))
    return hits


def search_telegram(domain: str, use_browser: bool = False) -> Dict:
    """
    Fachada de Telegram: si la API de cliente (MTProto/Telethon) está configurada
    y con sesión iniciada, la usa (más cobertura: histórico completo + descubrir
    canales nuevos). Si no, cae a la vista web pública (t.me/s/), sin login.

    Devuelve SIEMPRE un dict con la misma forma para que el orquestador lo trate
    igual venga de donde venga:
        {"hits": [...], "channels_discovered": [...], "mode": "mtproto"|"web",
         "consulta": {...}}
    """
    motivo = ""
    try:
        from .telegram_mtproto import is_configured, session_exists, run_telegram_mtproto
        if is_configured() and session_exists():
            res = run_telegram_mtproto(domain)
            # Si la sesión era válida (status 'ok'), nos fiamos de MTProto aunque
            # venga vacío: ya cubre los canales curados + descubrimiento, así que
            # relanzar la vía web sería red redundante. Solo caemos a la vía web si
            # la sesión falló (needs_setup/error/no_config).
            if res.get("status") in (None, "ok"):
                return {
                    "hits": [{**h, "extracto": ocultar_credenciales(h.get("extracto", ""))[0],
                              "iocs": {k: v for k, v in (h.get("iocs") or {}).items() if k != "credenciales"}}
                             for h in res.get("hits") or []],
                    "channels_discovered": res.get("channels_discovered", []),
                    "mode": "mtproto",
                    "consulta": estado.leer({"status": "ok", **res}),
                }
            motivo = f"la sesión de Telegram falló ({ocultar_secretos(res.get('error') or res.get('status'))[:60]})"
    except Exception as e:  # noqa: BLE001
        motivo = "la sesión de Telegram falló"
        log.debug("   [·] Telegram MTProto no disponible (%s); uso vista web.", ocultar_secretos(e))

    info: Dict = {}
    hits = search_telegram_leak_channels(domain, use_browser=use_browser, info=info)
    cons = info.get("consulta") or estado.consulta(estado.NO_COMPROBADO, "sin datos")
    if motivo:      # se esperaba el historial completo y solo se ha visto la web
        cons = {**cons, "estado": estado.PARCIAL if cons["estado"] == estado.OK else cons["estado"],
                "motivo": "; ".join(x for x in (motivo, cons.get("motivo")) if x)}
    return {"hits": hits, "channels_discovered": [], "mode": "web", "consulta": cons}


# ═══════════════════════════════════════════════════════════════════════════════
# ORQUESTADOR PRINCIPAL
# ═══════════════════════════════════════════════════════════════════════════════

_NIVELES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")

# Fuentes que por sí solas pueden dar un CRÍTICO y contestan enteras o fallan: sin
# ellas un nivel bajo no está demostrado. Los leak sites van aparte: siempre hay
# muchos caídos, y sus víctimas las recoge también RansomLook.
_DECIDEN_NIVEL = ("ransomlook", "hudson_rock")


def pulsedive_con_riesgo(p: Dict) -> bool:
    """¿Pulsedive da un riesgo CONOCIDO? Un corte del servicio no es un riesgo."""
    return str((p or {}).get("risk") or "").lower() in ("low", "medium", "high", "critical")


def run_full_darkweb_scan(domain: str, intelx_key: str = "",
                           use_tor: bool = True,
                           scan_leaksites: bool = True,
                           use_browser: bool = False,
                           cache_dir: str = None, hudson: Dict = None) -> Dict:
    """
    Orquesta todas las fuentes de dark web disponibles y devuelve un
    resumen consolidado con nivel de riesgo.

    Fuentes cubiertas:
      · Leak sites de grupos de ransomware (vía Tor), por rotación
      · RansomLook (víctimas del último año y catálogo de filtraciones)
      · El registro de foros (darkweb_forums.py)
      · Motores .onion (TOR_SEARCH_ENGINES)
      · Hudson Rock (equipos infectados por infostealer, gratis, sin clave)
      · Pulsedive (reputación del dominio, gratis)
      · Paste sites
      · Canales de Telegram
      · IntelX (si hay clave)

    `cobertura` dice, fuente por fuente, si se ha podido consultar. `a_revisar`
    son menciones de la marca suelta: pueden ser de otra empresa que se llame
    igual, así que se enseñan aparte y no suben el nivel. `hudson`: la respuesta de Hudson
    Rock conseguida al empezar el lote; con ella no se gasta otra consulta de su cuota.
    """
    summary: Dict = {
        "domain":             domain,
        "leaksites_hits":     [],
        "leaksites_scanned":  0,
        "leaksites_total":    0,
        "ransomlook_hits":    [],
        "forum_hits":         [],
        "tor_search_hits":    [],
        "tor_engines":        [],
        "infostealer":        {},
        "pulsedive":          {},
        "paste_hits":         [],
        "telegram_hits":      [],
        "telegram_channels_discovered": [],
        "telegram_mode":      "",
        "intelx_hits":        [],
        "onion_seeds":        [],
        "onion_health":       [],
        "a_revisar":          [],
        "nivel_riesgo":       "LOW",
        "total_hits":         0,
        "fuentes_activas":    [],
    }

    log.info("   [*] Lanzando todas las fuentes dark web en paralelo...")

    pastes_info: Dict = {}
    # Construir tareas paralelas (todas independientes)
    tasks: dict = {
        "ransomlook": lambda: buscar_ransomlook(domain),
        "forum_registry": lambda: _search_forum_registry(domain),
        "hudson_rock": lambda: dict(hudson) if hudson and estado.comprobado(hudson) else check_hudson_rock(domain),
        "pulsedive": lambda: check_pulsedive(domain),
        "paste_sites": lambda: search_paste_sites(domain, use_tor=use_tor, info=pastes_info),
        "telegram": lambda: search_telegram(domain, use_browser=use_browser),
    }
    if use_tor and scan_leaksites:
        tasks["leaksites"] = lambda: scan_all_ransomware_leaksites(domain, cache_dir=cache_dir)
    if use_tor:
        tasks["tor_engines"] = lambda: buscar_en_motores(domain)
        tasks["onion_seeds"] = lambda: discover_onion_seeds()
        tasks["onion_health"] = lambda: check_onion_health()
    if intelx_key:
        tasks["intelx"] = lambda: {"hits": check_intelx_domain(domain, intelx_key, cache_dir),
                                   "consulta": intelx_del_dominio(domain, intelx_key, cache_dir)["consulta"]}

    par = run_named_parallel(tasks, max_workers=len(tasks), timeout=DARKWEB_BUDGET_S)

    def _dic(nombre: str) -> Dict:
        r = par.get(nombre)
        return r if isinstance(r, dict) else {}

    def _hits(nombre: str) -> List[Dict]:
        """Lista de hallazgos de una fuente, también si se quedó sin tiempo."""
        r = par.get(nombre)
        lista = r.get("hits") if isinstance(r, dict) else r
        return [h for h in lista if isinstance(h, dict)] if isinstance(lista, list) else []

    cobertura: Dict[str, Dict] = {}
    sin_tor = estado.consulta(estado.NO_COMPROBADO, "Tor no está activo")

    # Leak sites de ransomware
    ls = _dic("leaksites")
    summary["leaksites_hits"]    = _hits("leaksites")
    summary["leaksites_scanned"] = ls.get("scanned", 0)
    summary["leaksites_total"]   = ls.get("total", 0)
    summary["a_revisar"] += [{"tipo": "leak site", **h} for h in ls.get("a_revisar") or []]
    cobertura["leaksites"] = estado.leer(ls) if "leaksites" in tasks else sin_tor
    if summary["leaksites_hits"]:
        summary["fuentes_activas"].append(
            f"ransomware_leaksites ({len(summary['leaksites_hits'])} hits)")

    # RansomLook
    rl = _dic("ransomlook")
    summary["ransomlook_hits"] = _hits("ransomlook")
    summary["a_revisar"] += [{"tipo": "víctima de ransomware", **h} for h in rl.get("a_revisar") or []]
    cobertura["ransomlook"] = estado.leer(rl)
    if summary["ransomlook_hits"]:
        summary["fuentes_activas"].append(f"ransomlook ({len(summary['ransomlook_hits'])} víctimas)")

    # Motores .onion
    te = _dic("tor_engines")
    summary["tor_search_hits"] = _hits("tor_engines")
    summary["tor_engines"] = te.get("motores") or []
    cobertura["tor_engines"] = estado.leer(te) if use_tor else sin_tor
    if summary["tor_search_hits"]:
        summary["fuentes_activas"].append(f"tor_search ({len(summary['tor_search_hits'])} resultados)")

    # Semillas .onion descubiertas (tortaxi…) — discovery, NO cuentan como exposición.
    seeds = par.get("onion_seeds") or []
    summary["onion_seeds"] = seeds if isinstance(seeds, list) else []
    if summary["onion_seeds"]:
        summary["fuentes_activas"].append(f"onion_seeds ({len(summary['onion_seeds'])} .onion)")

    # Salud de los .onion conocidos (rotación/caídas) — diagnóstico, NO exposición.
    health = par.get("onion_health") or []
    summary["onion_health"] = health if isinstance(health, list) else []
    summary["onion_health_caidos"] = sum(
        1 for h in summary["onion_health"] if isinstance(h, dict) and h.get("estado") == "down")
    summary["onion_health_bloqueados"] = sum(
        1 for h in summary["onion_health"] if isinstance(h, dict) and h.get("estado") == "blocked")
    if summary["onion_health"]:
        summary["fuentes_activas"].append(
            f"onion_health ({len(summary['onion_health'])} vigilados, "
            f"{summary['onion_health_caidos']} caídos)")

    # Foros (registro data-driven)
    fr = _dic("forum_registry")
    for h in _hits_de_foro_reales(_hits("forum_registry")):
        # El informe lee «fuente» y «variante»; el registro escribe «foro» y «termino».
        h.setdefault("fuente", h.get("foro", ""))
        h.setdefault("variante", h.get("termino", ""))
        if "." in str(h["variante"]):
            summary["forum_hits"].append(h)
        else:
            summary["a_revisar"].append({"tipo": "foro", "coincidencia": "marca", **h})
    # Foros del registro que necesitan una .onion en darkweb_onions.json para activarse.
    summary["forums_sin_endpoint"] = fr.get("sin_endpoint") or []
    # Cuáles buscaron de verdad y por qué no los demás: «0 menciones» solo vale para los primeros.
    summary["foros_respondieron"] = fr.get("respondieron") or []
    summary["foros_sin_respuesta"] = fr.get("sin_respuesta") or {}
    if isinstance(fr.get("consulta"), dict):
        cobertura["foros"] = estado.leer(fr)
    elif fr.get("status") == "success" and fr.get("buscados"):
        previstos = fr["buscados"] + len(summary["forums_sin_endpoint"])
        # Sin saber cuáles contestaron no se puede dar por mirado ninguno.
        cobertura["foros"] = estado.consulta(
            estado.PARCIAL if summary["forum_hits"] else estado.NO_COMPROBADO, f"{len(summary['forums_sin_endpoint'])} foros sin dirección configurada; "
            "de los demás no consta cuáles contestaron",
            len({h["fuente"] for h in _hits_de_foro_reales(_hits("forum_registry"))}), previstos)
    else:
        cobertura["foros"] = estado.consulta(estado.NO_COMPROBADO, fr.get("message") or "ningún foro consultado")
    if summary["forum_hits"]:
        summary["fuentes_activas"].append(f"foros ({len(summary['forum_hits'])} hits)")

    # Hudson Rock. Con el límite por minuto agotado al principio de la fase, al final
    # suele contestar: un segundo intento evita un escaneo entero sin este dato.
    if (_dic("hudson_rock").get("status") or "error") != "success":
        par["hudson_rock"] = check_hudson_rock(domain)
    summary["infostealer"] = con_ultimo_dato(_dic("hudson_rock"), domain, cache_dir)
    cobertura["hudson_rock"] = estado.leer(summary["infostealer"])
    if summary["infostealer"].get("employees", 0) > 0 or summary["infostealer"].get("users", 0) > 0:
        summary["fuentes_activas"].append(
            f"hudson_rock ({summary['infostealer'].get('employees',0)} emp, "
            f"{summary['infostealer'].get('users',0)} usr)")

    # Pulsedive
    summary["pulsedive"] = _dic("pulsedive")
    cobertura["pulsedive"] = estado.leer(summary["pulsedive"])
    if pulsedive_con_riesgo(summary["pulsedive"]):
        summary["fuentes_activas"].append(f"pulsedive (riesgo: {summary['pulsedive'].get('risk')})")

    # Paste sites
    summary["paste_hits"] = _hits("paste_sites")
    cobertura["paste_sites"] = pastes_info.get("consulta") or estado.leer(_dic("paste_sites"))
    if summary["paste_hits"]:
        summary["fuentes_activas"].append(f"paste_sites ({len(summary['paste_hits'])} hits)")

    # Telegram (MTProto si está configurado; si no, vista web).
    tg = _dic("telegram")
    summary["telegram_hits"] = _hits("telegram")
    disc = tg.get("channels_discovered", [])
    summary["telegram_channels_discovered"] = disc if isinstance(disc, list) else []
    summary["telegram_mode"] = tg.get("mode", "")
    cobertura["telegram"] = estado.leer(tg)
    if summary["telegram_hits"]:
        summary["fuentes_activas"].append(f"telegram ({len(summary['telegram_hits'])} menciones)")
    if summary["telegram_channels_discovered"]:
        summary["fuentes_activas"].append(
            f"telegram_descubiertos ({len(summary['telegram_channels_discovered'])} canales)")

    # IntelX
    if intelx_key:
        summary["intelx_hits"] = _hits("intelx")
        cobertura["intelx"] = estado.leer(_dic("intelx"))
        if summary["intelx_hits"]:
            summary["fuentes_activas"].append(f"intelx ({len(summary['intelx_hits'])} registros)")
    else:
        cobertura["intelx"] = estado.consulta(estado.NO_CONFIGURADO, "falta INTELX_API_KEY")

    # Calcular nivel de riesgo
    total = (len(summary["leaksites_hits"])
             + len(summary["ransomlook_hits"])
             + len(summary["forum_hits"])
             + len(summary["tor_search_hits"])
             + len(summary["paste_hits"])
             + len(summary["telegram_hits"])
             + len(summary["intelx_hits"]))
    summary["total_hits"] = total

    # Si hoy Hudson Rock no contesta, cuenta su último dato bueno: bajar de CRÍTICO a
    # BAJO por un 429 sería anunciar una mejora que no ha ocurrido.
    hr = summary["infostealer"]
    previo = hr.get("ultimo_dato") or {}
    employees = hr.get("employees", 0) or previo.get("employees", 0)
    hr_users  = hr.get("users", 0) or previo.get("users", 0)
    # Que un grupo publique el dominio como víctima es crítico; que la descripción de
    # OTRA víctima lo nombre, o que esté en un catálogo sin fecha, es alto.
    victima = [h for h in summary["ransomlook_hits"]
               if h.get("coincidencia") == "dominio" and "catálogo" not in str(h.get("grupo"))]
    if summary["leaksites_hits"] or victima or employees > 0:
        summary["nivel_riesgo"] = "CRITICAL"
    elif summary["ransomlook_hits"] or summary["forum_hits"] or summary["tor_search_hits"] or hr_users > 0:
        # Usuarios/clientes con credenciales de nuestros portales robadas por
        # infostealer = riesgo de toma de cuenta (account takeover) → HIGH.
        summary["nivel_riesgo"] = "HIGH"
    elif (total - len(summary["telegram_hits"]) > 0
          or any("." in str(h.get("variante") or "") for h in summary["telegram_hits"])
          or pulsedive_con_riesgo(summary["pulsedive"])):
        summary["nivel_riesgo"] = "MEDIUM"

    summary["cobertura"] = cobertura
    summary["nivel_incompleto"] = (any(cobertura[f]["estado"] != estado.OK for f in _DECIDEN_NIVEL)
                                   or cobertura["leaksites"]["estado"] == estado.NO_COMPROBADO)
    # Lo que no está configurado ni suma ni resta: no se ha pedido.
    pedidas = {f: c for f, c in cobertura.items() if c["estado"] != estado.NO_CONFIGURADO}
    pendientes = [f for f, c in pedidas.items() if c["estado"] != estado.OK]
    summary["consulta"] = estado.por_cobertura(
        len(pedidas) - len(pendientes), len(pedidas),
        "sin comprobar del todo: " + ", ".join(pendientes) if pendientes else "")
    if len(pendientes) == len(pedidas) and any(c["estado"] == estado.PARCIAL for c in pedidas.values()):
        summary["consulta"]["estado"] = estado.PARCIAL
    return summary
