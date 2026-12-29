#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Registro data-driven de foros y mercados de la dark web para monitorización.

Por qué data-driven y no direcciones .onion hardcodeadas:
  Los foros de leaks cambian de dirección .onion con MUCHA frecuencia (incautaciones,
  rebrandings, mirrors). Hardcodear una dirección que mañana estará caída solo
  genera timeouts silenciosos y una falsa sensación de cobertura. Por eso:

    · Los METADATOS estables (nombre, idioma, tipo, mirror clearnet, search path)
      viven aquí, en FORUM_REGISTRY.
    · Las DIRECCIONES .onion (volátiles) se cargan desde un archivo externo
      editable —darkweb_onions.json— que el operador rellena con las direcciones
      verificadas actuales. Ese archivo está en .gitignore: nunca se sube.
    · Para los foros sin dirección conocida, se descubren menciones vía los
      motores .onion (Ahmia/Torch) buscando "<dominio>" + nombre del foro.

Todo el acceso es pasivo: solo búsquedas GET de lectura sobre contenido público.
No se interactúa con logins ni formularios.
"""

import html as html_mod
import json
import os
import re
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

import urllib3
from bs4 import BeautifulSoup
from requests.adapters import HTTPAdapter

from . import estado, pista_contrasena
from .utils import get_logger
from .tor_utils import clearnet_session, onion_valida, request_with_retry, tor_session
from .ioc_extractor import extract_iocs

log = get_logger()

# Archivo externo (gitignored) con direcciones .onion verificadas y actuales.
# Se puede sobreescribir su ruta con la variable de entorno DARKWEB_ONIONS_FILE.
ONIONS_CONFIG_ENV = "DARKWEB_ONIONS_FILE"
ONIONS_CONFIG_DEFAULT = "darkweb_onions.json"


# ─────────────────────────────────────────────────────────────────────────────
# REGISTRO DE FOROS / MERCADOS  (metadatos estables, NO direcciones volátiles)
# ─────────────────────────────────────────────────────────────────────────────
# Campos:
#   key            identificador interno (se usa para casar con darkweb_onions.json)
#   name           nombre legible
#   lang           idioma principal (en/ru/es/mixto)
#   content        qué tipo de leaks/contenido predomina
#   clearnet       URL de mirror clearnet con búsqueda, o "" si no hay/known-stable
#   search_path    plantilla de búsqueda ({q} = término), relativa al host
#   method         "search"   → tiene endpoint de búsqueda (clearnet u .onion)
#                  "discover" → solo se busca por menciones en motores .onion
#   requires_login si la búsqueda real necesita cuenta (afecta la fiabilidad)
#   cloudflare     si suele tener challenge JS (un GET simple puede fallar)
#   incautado      año y mes en que la policía se quedó con su dominio clearnet
#
# Las direcciones .onion NO van aquí: se inyectan desde darkweb_onions.json.
# Dominios en manos de la policía: responden (o no) pero ya no son el foro, y
# contarlos como «foro consultado» es cobertura falsa. Cracked y Nulled cayeron en
# la operación Talent (enero de 2025); XSS.is, en julio de 2025. Si reaparecen con
# otra dirección, se pone en darkweb_onions.json.
DOMINIOS_INCAUTADOS = ("cracked.io", "nulled.to", "xss.is")

FORUM_REGISTRY: List[Dict] = [
    {
        "key": "darkforums", "name": "DarkForums", "lang": "en",
        "content": "Leaks masivos, databases, stealer logs",
        "clearnet": "", "search_path": "/search?q={q}",
        "method": "search", "requires_login": True, "cloudflare": True,
    },
    {
        "key": "dread", "name": "Dread", "lang": "en",
        "content": "Discusiones estilo Reddit, leaks, market intel",
        "clearnet": "", "search_path": "/search?q={q}",
        "method": "discover", "requires_login": False, "cloudflare": False,
    },
    {
        "key": "dkforest", "name": "Dark Forest (dkforest)", "lang": "en",
        "content": "Foro/comunidad Tor: leaks, hacking, market intel",
        "clearnet": "", "search_path": "/search?q={q}",
        "method": "search", "requires_login": False, "cloudflare": False,
    },
    {
        "key": "pitchprash", "name": "Pitch (foro)", "lang": "en",
        "content": "Foro Tor de hacking/leaks",
        "clearnet": "",
        # Sin «s=posts» devuelve el formulario relleno y ni un resultado, los haya o no.
        "search_path": "/search?q={q}&s=posts",
        "method": "search", "requires_login": False, "cloudflare": False,
    },
    {
        "key": "germania", "name": "Germania", "lang": "de/en",
        "content": "Mercado/foro germano: datos, fraude, credenciales",
        "clearnet": "", "search_path": "/search?q={q}",
        "method": "discover", "requires_login": True, "cloudflare": False,
    },
    {
        "key": "xss", "name": "XSS.is", "lang": "ru/en",
        "content": "Exploits, accesos iniciales, leaks",
        "clearnet": "", "incautado": "2025-07", "search_path": "/search/?q={q}",
        "method": "search", "requires_login": True, "cloudflare": True,
    },
    {
        "key": "exploit", "name": "Exploit.in", "lang": "ru",
        "content": "Exploits, accesos, leaks antiguos",
        "clearnet": "https://exploit.in", "search_path": "/search?q={q}",
        "method": "search", "requires_login": True, "cloudflare": True,
    },
    {
        "key": "breachforums", "name": "BreachForums", "lang": "en",
        "content": "Grandes dumps y reventa de bases",
        "clearnet": "https://breachforums.st", "search_path": "/search?q={q}&action=results",
        "method": "search", "requires_login": False, "cloudflare": True,
    },
    {
        "key": "bhf", "name": "BHF (BlackHatForums)", "lang": "ru",
        "content": "Cybercrime general",
        "clearnet": "", "search_path": "/search?q={q}",
        "method": "search", "requires_login": True, "cloudflare": True,
    },
    {
        "key": "damagelib", "name": "DamageLib", "lang": "en/ru",
        "content": "Malware, exploits, leaks (ex-mods de XSS)",
        "clearnet": "", "search_path": "/search?q={q}",
        "method": "discover", "requires_login": True, "cloudflare": False,
    },
    {
        "key": "cracked", "name": "Cracked.io", "lang": "en",
        "content": "Cracking, leaks, tools",
        "clearnet": "", "incautado": "2025-01", "search_path": "/search?q={q}",
        "method": "search", "requires_login": False, "cloudflare": True,
    },
    {
        "key": "nulled", "name": "Nulled.to", "lang": "en",
        "content": "Cracking, leaks, tools",
        "clearnet": "", "incautado": "2025-01",
        "search_path": "/search/index.php?app=core&module=search&do=search&keywords={q}",
        "method": "search", "requires_login": False, "cloudflare": True,
    },
    # ── Mercados de credenciales (orientados a venta; solo descubrimiento) ──────
    {
        "key": "russianmarket", "name": "Russian Market", "lang": "ru/en",
        "content": "Venta de logs/credenciales/stealer",
        "clearnet": "", "search_path": "/search?q={q}",
        "method": "discover", "requires_login": True, "cloudflare": False,
    },
    {
        "key": "briansclub", "name": "Brian's Club", "lang": "en",
        "content": "Venta de tarjetas (carding)",
        "clearnet": "", "search_path": "/search?q={q}",
        "method": "discover", "requires_login": True, "cloudflare": False,
    },
    {
        "key": "styx", "name": "STYX Market", "lang": "en/ru",
        "content": "Fraude financiero, credenciales",
        "clearnet": "", "search_path": "/search?q={q}",
        "method": "discover", "requires_login": True, "cloudflare": False,
    },
    {
        "key": "abacus", "name": "Abacus Market", "lang": "en",
        "content": "Marketplace general (incl. datos)",
        "clearnet": "", "search_path": "/search?q={q}",
        "method": "discover", "requires_login": True, "cloudflare": False,
    },
]


def load_forum_targets() -> List[Dict]:
    """
    Devuelve el registro de foros con las direcciones .onion inyectadas desde el
    archivo externo darkweb_onions.json (si existe).

    Formato esperado del JSON (todas las claves opcionales):
        {
          "darkforums": {"onion": "http://xxxx.onion", "clearnet": "https://..."},
          "dread":      {"onion": "http://yyyy.onion"},
          ...
        }
    El override puede aportar tanto la .onion (lo habitual) como corregir/añadir
    la URL clearnet. Las claves deben coincidir con el campo "key" del registro.

    Una .onion que no puede existir (errata, v2) no se consulta: queda en
    «onion_imposible» para decir por qué ese foro no se ha mirado.
    """
    overrides = _read_onions_config()
    targets: List[Dict] = []
    for forum in FORUM_REGISTRY:
        item = dict(forum)
        ov = overrides.get(forum["key"])
        ov = ov if isinstance(ov, dict) else {}
        onion, clearnet = (str(ov.get(k) or "").strip().rstrip("/") for k in ("onion", "clearnet"))
        if onion and (not isinstance(ov["onion"], str) or (".onion" in onion.lower() and not onion_valida(onion))):
            log.warning("   [!] %s: %s no es una dirección .onion v3 posible; no se consulta. Corrígela en darkweb_onions.json.",
                        item["name"], onion[:80])
            item["onion_imposible"], onion = onion, ""
        if onion:
            item["onion"] = onion
        if clearnet and not isinstance(ov["clearnet"], str):
            log.warning("   [!] %s: la dirección «clearnet» de darkweb_onions.json no es un texto; se ignora.", item["name"])
        elif clearnet:
            item["clearnet"] = clearnet
        if _incautado(item["clearnet"]):
            log.warning("   [!] %s: %s está incautado; no se consulta. Quítalo de darkweb_onions.json.",
                        item["name"], item["clearnet"])
            item["clearnet"] = ""
        item.setdefault("onion", "")
        targets.append(item)
    return targets


def _incautado(url: str) -> bool:
    host = (urlsplit(url if "://" in (url or "") else "//" + (url or "")).hostname or "").lower()
    return any(host == d or host.endswith("." + d) for d in DOMINIOS_INCAUTADOS)


def _read_onions_config() -> Dict[str, Dict]:
    """Lee darkweb_onions.json (o el indicado por DARKWEB_ONIONS_FILE). Tolerante a fallos."""
    path = os.getenv(ONIONS_CONFIG_ENV, ONIONS_CONFIG_DEFAULT)
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            n = sum(1 for v in data.values() if isinstance(v, dict) and v.get("onion"))
            log.info("   [*] darkweb_onions.json cargado: %d direcciones .onion", n)
            return data
    except (OSError, ValueError) as e:
        # Un fichero estropeado deja sin foros .onion todo el escaneo: que se vea.
        log.warning("   [!] %s ilegible (%s): no se consultará ningún foro .onion.", path, e)
    return {}


def _domain_search_terms(domain: str) -> List[str]:
    """Términos a buscar dentro de un foro. El nombre a secas (sin la extensión)
    no se busca: casi siempre es una palabra corriente o la marca de otro."""
    return [domain, f"@{domain}"]


# ─────────────────────────────────────────────────────────────────────────────
# Qué clase de página ha contestado
# ─────────────────────────────────────────────────────────────────────────────
# Un foro puede contestar HTTP 200 sin haber buscado nada: con un captcha, con la
# pantalla de «inicia sesión» o con su portada. Ninguno de los tres es un «no hay
# menciones», y hasta ahora los tres se contaban así.

# Texto VISIBLE típico de páginas anti-bot / captcha / límite de peticiones.
_BLOCK_SIGNS = (
    "just a moment", "verify you are human", "verify humanity", "checking your browser", "attention required",
    "i am not a robot", "are you human", "ddos-guard",
)
# Palabras que también salen en los títulos de los hilos de un foro de hacking
# («captcha solver», «cloudflare bypass»): solo delatan un bloqueo si la página es corta.
_BLOCK_SIGNS_CORTA = ("captcha", "cloudflare", "rate limit", "rate-limited", "too many requests", "access denied")
_PAGINA_CORTA = 1500
# «C A P T C H A»: hay foros que separan las letras.
_RE_CAPTCHA_SEPARADO = re.compile(r"\bc\s?a\s?p\s?t\s?c\s?h\s?a\b")
# El foro ya no está en esa dirección y lo dice en una página fija.
_RE_MUDANZA = re.compile(r"(?i)\b(?:has|have|we(?:'ve|’ve)?)\s+(?:permanently\s+)?(?:moved|migrated)\b|\bnew\s+(?:onion\s+)?address\b")
_RE_INCAUTADO = re.compile(r"(?i)\b(?:has|have)\s+been\s+seized\b|\bseized\s+by\b")
# «ejemplo.com · 27 posts»: el título de la búsqueda, con el recuento.
# Sin «hits» ni «messages»: «ejemplo.com 120 hits» es como se anuncia un lote de cuentas robadas.
_RECUENTO = r"[\W_]{0,12}(\d[\d.,]*)\s+(?:results?|posts?|threads?|topics?|matches)\b"
_LIMITE_SIGNS = ("rate limit", "rate-limited", "too many requests")
# Marcas del código de un reto que no siempre se ven en el texto.
_RETO_HTML = ("cf-chl-", "challenge-platform", "/cdn-cgi/challenge", "ddos-guard/js-challenge")
# Cloudflare mete este guion en páginas NORMALES (mide visitantes, no los para).
_RE_CF_NORMAL = re.compile(r"/cdn-cgi/challenge-platform/[\w/.-]*scripts/jsd/")
# Un campo de captcha puede ser del formulario de acceso de la cabecera: solo delata un
# bloqueo si la página no tiene nada más.
_CAPTCHA_HTML = ("name=\"captcha\"", "id=\"captcha\"")
_SESION_SIGNS = (
    "you must be logged in", "you must log in", "you need to log in", "please log in", "please login",
    "login required", "log in or register to", "you must be registered", "you do not have permission",
    "debes iniciar sesión", "необходимо авторизоваться", "вы должны войти", "для просмотра необходимо",
    "bitte melde dich an", "anmeldung erforderlich",
)
# Frase con la que la página se niega («You must be logged in to search X»), hasta su final.
_RE_AVISO = re.compile("(?i)(?:" + "|".join(map(re.escape, _SESION_SIGNS + _BLOCK_SIGNS + _BLOCK_SIGNS_CORTA)) + r")[^.!?]{0,60}")
_SIN_RESULTADOS = re.compile(
    r"(?i)(no\s+(?:results|matches|posts|threads)|nothing\s+(?:was\s+)?found|(?<!\d)0\s+results|did\s+not\s+match|"
    r"returned\s+no|sin\s+resultados|no\s+se\s+(?:ha\s+)?encontr|ничего\s+не\s+найдено|не\s+дал\s+результатов|"
    r"keine\s+(?:ergebnisse|treffer))")


MUDADO = "anuncia que se ha mudado a otra dirección (comprobar que el anuncio es suyo y actualizar darkweb_onions.json)"
INCAUTADO = "dominio incautado por la policía"
IMPOSIBLE = "dirección imposible (corregirla en darkweb_onions.json)"
SIN_VER = "resultados que no enseñan el término: hay que mirarlo a mano"


def _texto_visible(html: str) -> str:
    """Texto que vería una persona. Sin esto, cargar una biblioteca desde
    «cdnjs.cloudflare.com» hacía pasar por bloqueada una página normal."""
    sin = re.sub(r"(?is)<(script|style|noscript|template)\b.*?</\1\s*>|<!--.*?-->", " ", html or "")
    return re.sub(r"\s+", " ", html_mod.unescape(re.sub(r"(?s)<[^>]+>", " ", sin))).strip()


def _looks_blocked(html: str) -> bool:
    """Heurística: ¿la respuesta es una página de bloqueo/captcha en vez de contenido?"""
    if not html:
        return True
    visible = _texto_visible(html).lower()
    if any(s in visible[:3000] for s in _BLOCK_SIGNS):
        return True
    codigo = _RE_CF_NORMAL.sub(" ", html[:20000].lower())
    if len(visible) < _PAGINA_CORTA and (any(s in visible for s in _BLOCK_SIGNS_CORTA)
                                         or _RE_CAPTCHA_SEPARADO.search(visible)
                                         or any(s in codigo for s in _CAPTCHA_HTML)):
        return True
    return any(s in codigo for s in _RETO_HTML)


def _es_acceso(url: str) -> bool:
    """¿La dirección en la que ha acabado la búsqueda es la pantalla de acceso?"""
    return bool(re.search(r"(?i)/(?:log[-_]?in|sign[-_]?in|member\.php\?action=login)\b", str(url or "").split("?q=")[0]))


def _es_reto(url: str) -> bool:
    """¿Ha acabado en la página que comprueba si quien pregunta es una persona?"""
    return bool(re.search(r"(?i)/(?:challenge|captcha)\b", urlsplit(str(url or "")).path))


def _que_impide_buscar(html: str, url: str, termino: str) -> str:
    """"" si la página es de verdad la respuesta a la búsqueda; si no, el motivo.

    Se exige una prueba de que buscó: que el texto a la vista repita el término (en
    un resultado, en el título…) o diga que no hay resultados. Sin ninguna de las dos
    cosas puede ser la portada o un error con HTTP 200. Que el cuadro de búsqueda
    salga relleno NO es prueba: hay foros que devuelven así el formulario, sin buscar.
    """
    if _es_reto(url) or _looks_blocked(html):
        visible = _texto_visible(html)[:3000].lower()
        return "límite de peticiones" if any(s in visible for s in _LIMITE_SIGNS) else "captcha o protección anti-bot"
    visible = _texto_visible(html)
    bajo = visible.lower()
    if _es_acceso(url) or any(s in bajo[:6000] for s in _SESION_SIGNS):
        return "exige iniciar sesión"
    if re.search(r"\b404\b.{0,40}not found|page not found|p[áa]gina no encontrada", bajo[:1500]):
        return "la dirección de búsqueda no existe (404)"
    if termino.lower() in bajo or _SIN_RESULTADOS.search(visible):
        return ""
    if _RE_INCAUTADO.search(visible[:_PAGINA_CORTA]):
        return INCAUTADO
    if _RE_MUDANZA.search(visible[:_PAGINA_CORTA]):
        return MUDADO
    campos = BeautifulSoup(html, "html.parser").find_all("input")
    if len(visible) < _PAGINA_CORTA and any(str(i.get("type") or "").lower() == "password" for i in campos):
        return "exige iniciar sesión"
    if any(termino.lower() == str(i.get("value") or "").strip().lower() for i in campos):
        return "devuelve el formulario relleno, sin resultados ni aviso de que no los haya"
    return "la página no parece una respuesta a la búsqueda"


# ─────────────────────────────────────────────────────────────────────────────
# Extracción de menciones
# ─────────────────────────────────────────────────────────────────────────────
def _limpio(texto: str) -> str:
    return re.sub(r"\s+", " ", texto).strip()


def _elementos_minimos(el, bajo: str) -> List:
    """Los elementos más internos cuyo texto contiene el término."""
    minimos, por_mirar = [], [el]
    while por_mirar:            # sin recursión: una página con mil etiquetas anidadas la agotaba
        el = por_mirar.pop()
        dentro = [h for h in el.find_all(True, recursive=False) if bajo in h.get_text().lower()]
        if dentro:
            por_mirar += reversed(dentro)
        else:
            minimos.append(el)
    return minimos


# Etiquetas que van dentro de una frase.
_EN_LINEA = ("a", "abbr", "b", "cite", "code", "em", "font", "i", "mark", "q", "s", "small", "span", "strong", "sub", "sup", "tt", "u")


def _con_contexto(el):
    """El recuadro del resultado: se sube mientras el texto sea demasiado corto
    para entenderse solo y el padre no sea ya media página.

    Un trozo de frase no es un recuadro: con la mención resaltada («ana<b>@ejemplo.com</b>»)
    en un mensaje largo se quedaba en el resalte, parecía el eco de la búsqueda y se perdía."""
    while el.name in _EN_LINEA and el.parent is not None and el.parent.name not in ("[document]", "html", "body"):
        el = el.parent
    while len(_limpio(el.get_text(" "))) < 60:
        padre = el.parent
        if padre is None or padre.name in ("[document]", "html") or len(_limpio(padre.get_text(" "))) > 700:
            break
        el = padre
    return el


def _es_titulo(texto: str, termino: str) -> bool:
    """¿El término solo está en el título de la búsqueda («ejemplo.com · 0 posts»)?"""
    return termino.lower() not in re.sub(re.escape(termino) + _RECUENTO, " ", texto, flags=re.IGNORECASE).lower()


def _resultados_sin_ver(html: str, termino: str) -> str:
    """Motivo si el foro cuenta resultados pero ninguno enseña el término (mensajes
    recortados con un «read more»). Darlo por buscado sería un «0 menciones» falso."""
    visible = _texto_visible(html)
    m = re.search(re.escape(termino) + _RECUENTO, visible, re.IGNORECASE)
    if m and int(re.sub(r"\D", "", m.group(1))) and _es_titulo(visible, termino):
        return f"cuenta {m.group(1)} {SIN_VER}"
    return ""


def _extract_forum_hits(html: str, terms: List[str], forum: Dict,
                        url: str, via_tor: bool, domain: str) -> List[Dict]:
    """Menciones reales de los términos en la página, una por resultado.

    Una mención vale si el término aparece como palabra completa en el texto y no
    es el foro repitiendo la búsqueda («Resultados para X»). El extracto se centra
    en la mención: recortado desde el principio podía quedarse sin ella. Se devuelven todas,
    hasta TOPE_LECTURA por término: la que lleva contraseña puede ser la última.
    """
    from .menciones import TOPE_LECTURA, _buscar_variante, abrir_pagina, extracto_seguro, quitar_resalte
    from .vigilancia import es_eco

    hits: List[Dict] = []
    soup = abrir_pagina(html)
    for el in soup(["head", "script", "style", "noscript", "template", "option", "button"]):
        el.decompose()
    quitar_resalte(soup, terms)
    for term in terms:
        if term.lower() not in soup.get_text().lower():
            continue
        vistos, n = set(), 0
        for minimo in _elementos_minimos(soup, term.lower()):
            bloque = _con_contexto(minimo)
            if id(bloque) in vistos:
                continue
            vistos.add(id(bloque))
            # Sin separador por si el término va partido entre etiquetas (<b>ejemplo</b>.com).
            texto, pos = "", -1
            for separador in (" ", ""):
                texto = _limpio(bloque.get_text(separador))
                pos = _buscar_variante(texto, term)
                if pos >= 0:
                    break
            if pos < 0:
                continue
            original = texto[max(0, pos - 120): pos + 180].strip()
            if es_eco(original, term) or _es_titulo(original, term):
                continue
            extracto, clave = extracto_seguro(texto, term, antes=120, ancho=300)
            hits.append(pista_contrasena.anotar({
                "foro":     forum["name"],
                "idioma":   forum.get("lang", ""),
                "termino":  term,
                "url":      url,
                "extracto": extracto,
                "incluye_contrasena": clave,
                "via_tor":  via_tor,
                # Cada hit pasa por el extractor de IOCs, que tampoco guarda contraseñas.
                # Del extracto ya tapado: el corte del original separa la contraseña de su correo.
                "iocs":     {k: sorted(v) for k, v in
                             extract_iocs(extracto, domain).items() if v},
            }, texto, domain))
            n += 1
            if n >= TOPE_LECTURA:
                break
    return hits


# ─────────────────────────────────────────────────────────────────────────────
# Consulta
# ─────────────────────────────────────────────────────────────────────────────
def _acceso(forum: Dict) -> tuple:
    """(dirección base, por Tor) o ("", False) si el foro no tiene por dónde consultarse."""
    if forum.get("onion"):              # .onion (Tor) tiene prioridad sobre clearnet
        return forum["onion"], True
    if forum.get("clearnet") and forum.get("method") == "search":
        return forum["clearnet"], False
    return "", False


def con_direccion_imposible(targets: List[Dict]) -> List[Dict]:
    """Foros que se quedan sin mirar porque su .onion de darkweb_onions.json está mal escrita."""
    return [f for f in targets if f.get("onion_imposible") and not _acceso(f)[0]]


def accesibles(targets: List[Dict] = None, tor: bool = True) -> List[Dict]:
    """Foros con una dirección por la que se puede buscar."""
    out = []
    for f in (targets if targets is not None else load_forum_targets()):
        base, via_tor = _acceso(f)
        if base and (tor or not via_tor):
            out.append(f)
    return out


def _leer_busqueda(r, url: str, term: str, forum: Dict, via_tor: bool, domain: str) -> Tuple[List[Dict], str]:
    """(menciones, motivo por el que no se ha podido buscar) de una respuesta.

    Las menciones mandan: muchos foros enseñan los resultados a cualquiera y, en la misma
    página, un «regístrate para responder» o un formulario de acceso con captcha. Solo no
    valen si están en la propia frase con la que la página se niega."""
    from .vigilancia import es_eco
    if r is None:
        return [], "no responde"
    final = getattr(r, "url", "") or url
    hits, motivo = _extract_forum_hits(r.text, [term], forum, url, via_tor, domain), _que_impide_buscar(r.text, final, term)
    if motivo and _es_acceso(final):
        return [], motivo
    if motivo:
        sin_aviso = [(h, _RE_AVISO.sub(" ", h["extracto"])) for h in hits]
        hits = [h for h, t in sin_aviso if term.lower() in t.lower() and not es_eco(t, term)]
    return hits, "" if hits else motivo or _resultados_sin_ver(r.text, term)


class _TlsOnion(HTTPAdapter):
    """Acepta el certificado autofirmado de un .onion v3, y solo el de un .onion v3.

    La dirección es la clave pública del servicio: Tor ya ha comprobado que contesta su
    dueño, y ninguna autoridad firma casi nunca esos certificados. Se decide en cada salto:
    si redirige a la web abierta, allí se verifica como siempre."""

    def send(self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None):
        if onion_valida(urlsplit(request.url).hostname):
            verify = False
        return super().send(request, stream=stream, timeout=timeout, verify=verify, cert=cert, proxies=proxies)


def _sesion_onion():
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    s = tor_session(timeout=25)
    s.mount("https://", _TlsOnion())
    return s


def _espera_pedida(r) -> float:
    """Segundos que pide una página de espera («Loading», «Bitte warten») antes de volver a
    cargarla, o 0 si no lo es. Es lo que hace solo cualquier navegador; si detrás hay un
    captcha, ahí se queda."""
    if r is None or len(_texto_visible(r.text)) >= _PAGINA_CORTA:
        return 0.0
    valor = str((getattr(r, "headers", None) or {}).get("Refresh") or "")
    if not valor:
        meta = BeautifulSoup(r.text, "html.parser").find("meta", attrs={"http-equiv": re.compile("(?i)^refresh$")})
        valor = str(meta.get("content") or "") if meta else ""
    m = re.match(r"\s*(\d+(?:\.\d+)?)\s*(?:[;,]\s*(?:url\s*=\s*)?[\"']?([^\"']*))?", valor, re.IGNORECASE)
    if not m or not 0 < float(m.group(1)) <= 20:
        return 0.0
    aqui = getattr(r, "url", "") or ""
    if m.group(2) and urlsplit(urljoin(aqui, m.group(2).strip())).hostname != urlsplit(aqui).hostname:
        return 0.0
    return float(m.group(1)) + 1


def consultar_foro(forum: Dict, domain: str, terms: List[str], presupuesto_s: float = 180.0,
                   retries: int = 2) -> Dict:
    """Busca cada término en un foro y dice de cuáles hubo respuesta.

    Devuelve {"hits", "contestados": [términos], "pendientes": {término: motivo},
    "consulta", "sin_listar": menciones sin contraseña que no caben}. Si el foro está caído, exige sesión o pone un captcha se deja en
    el primer término: insistir con los demás solo gasta el tiempo de los otros.
    """
    from urllib.parse import quote_plus
    from .menciones import TOPE_LECTURA, primero_las_claves
    base_url, via_tor = _acceso(forum)
    sin_leer = ""
    hits: List[Dict] = []
    contestados: List[str] = []
    pendientes: Dict[str, str] = {}
    if not base_url:
        return {"hits": [], "contestados": [], "pendientes": {t: "sin dirección" for t in terms},
                "consulta": estado.consulta(estado.NO_CONFIGURADO, "sin dirección en darkweb_onions.json")}
    sess = _sesion_onion() if via_tor else clearnet_session()
    limite = time.monotonic() + presupuesto_s
    corte = ""

    def _pedir(url: str, term: str, intentos: int) -> Tuple[List[Dict], str]:
        info: Dict = {}
        r = request_with_retry(sess, url, timeout=25, retries=intentos, rotate_circuit_on_fail=via_tor,
                               accept_status=(200,), info=info)
        espera = _espera_pedida(r)
        if espera and _que_impide_buscar(r.text, getattr(r, "url", "") or url, term):
            time.sleep(espera)
            r = request_with_retry(sess, url, timeout=25, retries=1, rotate_circuit_on_fail=False,
                                   accept_status=(200,), info=info)
        nuevos, motivo = _leer_busqueda(r, url, term, forum, via_tor, domain)
        return nuevos, f"no responde ({info['motivo']})" if r is None and info.get("motivo") else motivo

    for term in terms:
        if not corte and time.monotonic() > limite:
            corte = "se agotó el tiempo"
        if corte:
            pendientes[term] = corte
            continue
        url = base_url + forum["search_path"].format(q=quote_plus(term))
        nuevos, motivo = _pedir(url, term, retries)
        if via_tor and motivo == "límite de peticiones":
            # El límite va por circuito: con otro nuevo se puede volver a probar una vez.
            sess = _sesion_onion()
            time.sleep(3)
            nuevos, motivo = _pedir(url, term, 1)
        if motivo:
            if not motivo.endswith(SIN_VER):        # eso es de este término, no del foro
                corte = motivo
            pendientes[term] = motivo
            continue
        contestados.append(term)
        if len(nuevos) >= TOPE_LECTURA:
            sin_leer = f"la página trae más de {TOPE_LECTURA} menciones y no se han leído todas"
        if nuevos:
            log.info("   [+] %s: %d menciones de %s", forum["name"], len(nuevos), term)
            hits.extend(nuevos)
    unicos, vistos = [], set()
    for h in hits:                      # «@ejemplo.com» y «ejemplo.com» encuentran lo mismo
        if h["extracto"] not in vistos:
            vistos.add(h["extracto"])
            unicos.append(h)
    listados = primero_las_claves(unicos)
    consulta = estado.por_cobertura(len(contestados), len(terms), corte or next(iter(pendientes.values()), ""))
    if sin_leer and consulta["estado"] == estado.OK:
        consulta = {**consulta, "estado": estado.PARCIAL, "motivo": sin_leer}
    return {"hits": listados, "contestados": contestados, "pendientes": pendientes, "sin_listar": len(unicos) - len(listados),
            "consulta": consulta}


def search_forum(forum: Dict, domain: str, terms: Optional[List[str]] = None) -> Optional[List[Dict]]:
    """
    Busca uno o varios términos en un foro concreto del registro.

    Devuelve la lista de menciones ([] = buscó y no hay) o **None si no se pudo
    buscar** (caído, captcha, exige sesión, sin dirección): quien llama no debe
    contarlo como «sin resultados» ni guardarlo en caché.

    Prioriza la dirección .onion (si está configurada en darkweb_onions.json);
    si no, usa el mirror clearnet. Los foros method="discover" sin .onion
    configurada se cubren por descubrimiento en motores .onion.

    :param terms: términos a buscar. Si es None, se usan las variantes del dominio.
    """
    r = consultar_foro(forum, domain, terms if terms else _domain_search_terms(domain))
    if r["pendientes"] and not r["hits"]:
        return None
    return r["hits"]


def probar_foros(foros: List[Dict], timeout: float = 90.0) -> Dict[str, Dict]:
    """Prueba de vida y de eco en UNA consulta por foro, todos a la vez: se busca
    una palabra inventada.

    Devuelve {nombre: {"responde": bool, "motivo": str, "eco": bool}}. `eco` es
    True si el foro «encuentra» la palabra inventada: lo que diga hay que
    revisarlo a mano. Un foro que no responde aquí no merece la lista entera.
    """
    import secrets
    from .utils import run_parallel

    def _probar(f):
        nonce = "zq" + secrets.token_hex(6)
        r = consultar_foro(f, "", [nonce], presupuesto_s=timeout, retries=1)
        return {"responde": bool(r["contestados"]), "motivo": r["pendientes"].get(nonce, ""), "eco": bool(r["hits"])}

    out = {f["name"]: {"responde": False, "motivo": "no responde", "eco": False} for f in foros}
    for f, res in run_parallel(_probar, foros, max_workers=max(1, len(foros)), label="foros_control", timeout=timeout):
        if isinstance(res, dict):
            out[f["name"]] = res
    return out


def search_all_forums(domain: str, max_workers: int = 8,
                      terms: Optional[List[str]] = None) -> Dict:
    """
    Busca el dominio (o `terms` arbitrarios, para pivoting) en todos los foros
    del registro que tengan endpoint accesible (.onion configurada o mirror
    clearnet con búsqueda).

    Devuelve {hits, buscados, sin_endpoint, respondieron, sin_respuesta, consulta}:
    `buscados` son los foros a los que se preguntó, `respondieron` los que de verdad
    buscaron y `sin_respuesta` {foro: motivo} el resto. `sin_endpoint` lista los
    foros que requieren una dirección .onion en darkweb_onions.json para activarse.
    """
    from .utils import run_parallel
    from .vigilancia import _num

    targets = load_forum_targets()
    con_acceso = accesibles(targets)
    imposibles = [f["name"] for f in con_direccion_imposible(targets)]
    sin_endpoint = [f["name"] for f in targets if f not in con_acceso and f["name"] not in imposibles]
    a_buscar = list(terms) if terms else _domain_search_terms(domain)

    log.info("   [*] Foros con endpoint accesible: %d | pendientes de .onion: %d",
             len(con_acceso), len(sin_endpoint))

    all_hits: List[Dict] = []
    respondieron: List[str] = []
    sin_respuesta = {**{f["name"]: "se agotó el tiempo" for f in con_acceso}, **{n: IMPOSIBLE for n in imposibles}}
    contestadas = 0
    presupuesto = _num("FOROS_BUDGET_S", 240)
    sin_listar: Dict[str, int] = {}
    for f, res in run_parallel(lambda f: consultar_foro(f, domain, a_buscar, presupuesto_s=presupuesto * 0.6),
                               con_acceso, max_workers=max_workers, label="forums", timeout=presupuesto):
        if not isinstance(res, dict):
            sin_respuesta[f["name"]] = f"error ({type(res).__name__})"
            continue
        all_hits.extend(res["hits"])
        if res.get("sin_listar"):
            sin_listar[f["name"]] = res["sin_listar"]
            log.info("   [·] %s: %d menciones más, sin contraseña, que no se listan", f["name"], res["sin_listar"])
        contestadas += len(res["contestados"])
        if res["contestados"]:
            respondieron.append(f["name"])
        if res["pendientes"]:
            sin_respuesta[f["name"]] = next(iter(res["pendientes"].values())) \
                + (f" ({len(res['pendientes'])} de {len(a_buscar)} términos)" if res["contestados"] else "")
        else:
            sin_respuesta.pop(f["name"], None)

    motivo = "; ".join(f"{n}: {m}" for n, m in sin_respuesta.items())
    if con_acceso or imposibles:
        consulta = estado.por_cobertura(contestadas, (len(con_acceso) + len(imposibles)) * len(a_buscar), motivo)
    else:
        consulta = estado.consulta(estado.NO_CONFIGURADO, "ningún foro con dirección (rellenar darkweb_onions.json)")
    if sin_respuesta:
        log.info("   [!] Foros: buscaron %d de %d · sin comprobar: %s", len(respondieron), len(con_acceso), motivo)
    return {
        "status":        "success",
        "hits":          all_hits,
        "buscados":      len(con_acceso),
        "respondieron":  respondieron,
        "sin_respuesta": sin_respuesta,
        "sin_listar":    sin_listar,
        "sin_endpoint":  sin_endpoint,
        "consulta":      consulta,
    }
