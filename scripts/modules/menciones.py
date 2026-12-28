"""Encontrar un dominio en un texto ajeno y recortar lo que lo rodea sin enseñar contraseñas."""
import re
from typing import Dict, List, Tuple
from urllib.parse import urlsplit
from bs4 import BeautifulSoup

from .ioc_extractor import ocultar_credenciales, recortar_tapado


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
