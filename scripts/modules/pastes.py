"""Sitios donde se pega texto suelto, a veces con datos robados.

Casi ninguno deja buscar: Pastebin lo cobra, y Ghostbin, Pastes.io, Rentry, paste.ee y
JustPaste.it no tienen buscador (contestan 404 o la portada a cualquier consulta), así que
se quitaron. Los pastes archivados o ya borrados se cubren con IntelX, y los de Pastebin con
su cuenta Pro.

GitHub Gist sí busca, por texto y sin clave, pero su robots.txt pide que los programas no usen
el buscador («Disallow: /*?q=*») y la API no tiene otro. Por eso va apagado: lo enciende quien
lo decida, con PASTES_GIST=1.

Para añadir otro sitio basta con su dirección de búsqueda en SITIOS; solo cuenta si pasa el
control de `con_buscador`.
"""
import os
import re
import secrets
import threading
import time
from typing import Dict, List, NamedTuple, Optional, Tuple
from urllib.parse import quote_plus

from bs4 import BeautifulSoup

from . import estado, pista_contrasena
from .menciones import _buscar_variante, _domain_variants, _extract_hits, extracto_seguro, primero_las_claves, quitar_resalte
from .tor_utils import clearnet_session, request_with_retry, tor_session
from .utils import get_logger, ocultar_secretos, run_parallel

log = get_logger()

GIST = "https://gist.github.com"
SITIO_GIST = ("GitHub Gist", GIST + "/search?q=%22{q}%22")
SITIOS: List[Tuple[str, str]] = []
SITIOS_ONION: List[Tuple[str, str]] = []

CONTROL = os.getenv("PASTE_CONTROL_TERM", "gmail.com")
PAGINAS = 3             # de 10 resultados cada una, por relevancia: es el orden que enseña el trozo que coincide
SIN_SITIOS = "ningún sitio de pastes activado (PASTES_GIST=1 enciende GitHub Gist)"
PAUSA_S = 1.5           # entre peticiones al mismo sitio: sin clave, GitHub corta a quien va deprisa

_BUSCA: Dict[str, bool] = {}
_CERROJO = threading.Lock()
_ULTIMA: Dict[str, float] = {}
_RE_GIST = re.compile(r"^/[\w-]+/[0-9a-f]{20,40}$")
_RE_TOTAL = re.compile(r"([\d,.]+)\s+gist results?")


class Resultado(NamedTuple):
    hits: List[Dict]
    total: int          # los que dice tener el sitio (si no lo dice, los leídos)
    vistos: int = 0     # aquellos en los que se ha podido leer el trozo que coincide


def sitios(tor: bool = False) -> List[Tuple[str, str]]:
    """Los que se consultan en esta ejecución."""
    gist = [SITIO_GIST] if os.getenv("PASTES_GIST", "").strip().lower() in ("1", "true", "si", "sí", "yes") else []
    return SITIOS + gist + (SITIOS_ONION if tor else [])


def _pedir(nombre: str, url: str):
    """La respuesta, o None. Espacia las peticiones a cada sitio."""
    onion = ".onion" in url
    if url.startswith(GIST):
        with _CERROJO:
            espera = _ULTIMA.get(nombre, 0) + PAUSA_S - time.monotonic()
            if espera > 0:
                time.sleep(espera)
            _ULTIMA[nombre] = time.monotonic()
    sesion = tor_session(timeout=20, isolate=True, tor_only_ua=True) if onion else clearnet_session()
    return request_with_retry(sesion, url, timeout=15, retries=1, rotate_circuit_on_fail=onion, accept_status=(200,))


def leer_gist(html: str, termino: str, nombre: str = "GitHub Gist") -> Optional[Resultado]:
    """Los gists de una página de resultados. None si no es una página de resultados: ni trae
    gists ni dice que no los haya (un bloqueo o un cambio de diseño no es un cero)."""
    sopa = BeautifulSoup(html, "html.parser")
    quitar_resalte(sopa, [termino])
    bloques, texto = sopa.select("div.gist-snippet"), " ".join(sopa.get_text(" ").split())
    if not bloques:
        return Resultado([], 0) if re.search(r"find any gists matching", texto) else None
    hits, vistos = [], 0
    for b in bloques:
        enlace = next((a["href"] for a in b.find_all("a", href=True) if _RE_GIST.match(a["href"])), "")
        lineas = " ".join(td.get_text() for td in b.select("td.blob-code")) or b.get_text(" ")
        titulo = b.select_one("strong.css-truncate-target")
        descripcion = b.select_one("span.f6.color-fg-muted")
        contenido = " ".join(x.get_text(" ") for x in (titulo, descripcion) if x) + " " + lineas
        vistos += termino.lower() in contenido.lower()
        if not enlace or _buscar_variante(contenido, termino) < 0:
            continue            # otro dominio que contiene el buscado, o no sale en el trozo que enseña
        extracto, clave = extracto_seguro(contenido, termino)
        fecha = b.find("relative-time")
        hits.append(pista_contrasena.anotar(
            {"fuente": nombre, "variante": termino, "url": GIST + enlace, "extracto": extracto,
             "fecha": str(fecha.get("datetime") or "")[:10] if fecha else "",
             "incluye_contrasena": clave, "via_tor": False},
            "\n".join(td.get_text().strip("\n") for td in b.select("td.blob-code"))))        # cada celda es una línea entera
    m = _RE_TOTAL.search(texto)
    return Resultado(hits, max(len(bloques), int(re.sub(r"\D", "", m.group(1))) if m else 0), vistos)


def buscar(nombre: str, plantilla: str, termino: str, paginas: int = PAGINAS) -> Optional[Resultado]:
    """Lo que ese sitio tiene de `termino`, o None si no contestó."""
    url = plantilla.format(q=quote_plus(termino))
    r = _pedir(nombre, url)
    if r is None:
        return None
    if not plantilla.startswith(GIST):
        from .vigilancia import es_eco
        # Que el término esté en la página no es un paste: el buscador repite la consulta
        # («Resultados para X»). Solo cuenta un resultado con texto propio alrededor.
        hits = [h for h in _extract_hits(r.text, [termino], nombre, url, ".onion" in url)
                if not es_eco(h.get("extracto", ""), termino)]
        return Resultado(hits, len(hits), len(hits))
    res = leer_gist(r.text, termino, nombre)
    for n in range(2, paginas + 1):
        if res is None or res.total <= (n - 1) * 10:
            break
        r = _pedir(nombre, f"{url}&p={n}")
        otra = leer_gist(r.text, termino, nombre) if r is not None else None
        if otra is None:
            break
        res = Resultado(res.hits + otra.hits, max(res.total, otra.total), res.vistos + otra.vistos)
    return res


def con_buscador(nombre: str, plantilla: str) -> bool:
    """¿El buscador de este sitio funciona de verdad?

    Doble control, una vez por ejecución: una palabra que está en miles de pastes tiene que
    dar resultados, y una inventada no puede dar ninguno. Varios sitios devuelven la misma
    página para cualquier consulta: sin este control «0 resultados» parecería «no hay nada»
    cuando en realidad es «no se ha buscado».
    """
    if nombre in _BUSCA:
        return _BUSCA[nombre]
    ok = False
    try:
        comun = buscar(nombre, plantilla, CONTROL, 1)
        falso = buscar(nombre, plantilla, secrets.token_hex(6) + ".example", 1) if comun and comun.hits else None
        ok = falso is not None and not falso.hits
    except Exception as e:  # noqa: BLE001
        log.debug("control de paste %s: %s", nombre, ocultar_secretos(e))
    _BUSCA[nombre] = ok
    return ok


def buscar_dominio(domain: str, use_tor: bool = False, info: Dict = None, presupuesto: float = 120) -> List[Dict]:
    """El dominio en todos los sitios. Deja en `info["consulta"]` en cuántos se ha buscado de verdad."""
    hits: List[Dict] = []
    lista = sitios(use_tor)
    if not lista:
        if info is not None:
            info["consulta"] = estado.consulta(estado.NO_CONFIGURADO, SIN_SITIOS)
        return hits
    sin_leer: List[str] = []

    def _uno(sitio):
        nombre, plantilla = sitio
        if not con_buscador(nombre, plantilla):
            return None
        # La segunda variante es el nombre sin la terminación: en un buscador general da ruido.
        variantes = [domain] if plantilla.startswith(GIST) else _domain_variants(domain)[:2]
        contesto = None
        for v in variantes:
            res = buscar(nombre, plantilla, v)
            contesto = contesto or res
            if res and res.hits:
                return res
        return contesto

    bien = 0
    for (nombre, plantilla), res in run_parallel(_uno, lista, max_workers=5, label="paste_sites", timeout=presupuesto):
        if isinstance(res, Resultado):
            bien += 1
            hits += res.hits if plantilla.startswith(GIST) else primero_las_claves(res.hits)
            if res.total > res.vistos:
                sin_leer.append(f"{nombre}: dice tener {res.total} y se ha podido leer el texto de {res.vistos}")
    if info is not None:
        con = estado.por_cobertura(bien, len(lista), "" if bien == len(lista) else
                                   f"{len(lista) - bien} de {len(lista)} sitios no responden o su buscador no funciona")
        if sin_leer and con["estado"] == estado.OK:
            con = estado.consulta(estado.PARCIAL, "; ".join(sin_leer), con["hechas"], con["previstas"])
        info["consulta"] = con
    return hits


def con_credenciales(hits) -> List[Dict]:
    """Los que llevan una contraseña junto al dominio. Que un gist lo nombre a secas no es una
    fuga y no sube el nivel de riesgo."""
    return [h for h in hits or [] if isinstance(h, dict) and h.get("incluye_contrasena")]
