"""Encontrar un dominio en un texto ajeno y recortar lo que lo rodea sin enseñar contraseñas."""
import re
import unicodedata
from typing import Dict, List, Tuple
from urllib.parse import urlsplit
from bs4 import BeautifulSoup, NavigableString, Tag

from . import pista_contrasena
from .ioc_extractor import CLAVE_OCULTA, ocultar_credenciales, recortar_tapado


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


# Letras que, pegadas a un término, lo hacen parte de otra palabra: también las que llevan tilde
# («mart» no está en «Martínez»). Las de un alfabeto sin espacios no: «数据库acme.com» sí es una mención.
_LETRAS = "A-Za-z0-9\u00c0-\u00d6\u00d8-\u00f6\u00f8-\u024f\u0300-\u036f\u1e00-\u1eff"
_LETRAS_NO_LATINAS = "\u0370-\u03ff\u0400-\u052f"          # griego y cirílico: solo si el término las usa


def _prefijo_de_volcado(texto: str, ini: int, fin: int) -> bool:
    """¿El guion de «algo-acme.com» separa el nombre de un volcado y no el de otro dominio?"""
    antes = texto[max(0, ini - 16):ini]
    if _RE_PREFIJO_FUGA.search(antes) or (_RE_PAIS_DELANTE.search(antes) and texto[ini:fin].islower()):
        return True
    return bool(_RE_PREFIJO_DUDOSO.search(antes) and _RE_EXTENSION_VOLCADO.match(texto, fin))


def _buscar_variante(texto: str, variante: str, desde: int = 0, hasta: int = None) -> int:
    """Posición de la primera mención REAL de la variante en el texto (o en ese tramo), o -1.

    Una coincidencia por subcadena no vale: «acme» puede casar dentro de una
    imagen en base64 («…es1aAcmeTqdhwa…») y dar un CRÍTICO sin haber nada. Se exige que la variante sea una palabra completa
    (sin letras ni dígitos pegados) y que no caiga dentro de un
    bloque largo sin espacios (base64, hashes, JS minificado). Un correo entero, o un
    dominio que es el host de una URL o un campo entre separadores, vale por larga que
    sea la línea: así son los registros de infostealer («URL:usuario:contraseña»).
    """
    if not texto or not variante:
        return -1
    letras = _LETRAS + ("" if variante.isascii() else _LETRAS_NO_LATINAS)
    antes = "" if not variante[0].isalnum() else f"(?<![{letras}])"   # «@dominio» va tras el usuario
    patron = re.compile(f"{antes}{re.escape(variante)}(?![{letras}])", re.IGNORECASE)
    es_dominio = bool(_RE_ES_DOMINIO.fullmatch(variante))
    es_correo = bool(_RE_ES_CORREO.fullmatch(variante))
    hasta = len(texto) if hasta is None else hasta
    for m in patron.finditer(texto, desde, hasta + 1):      # uno más: ver qué letra sigue a la última
        ini, fin = m.start(), m.end()
        if fin > hasta:
            break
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


def _sin_tildes(texto: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKD", texto or "") if not unicodedata.combining(c))


def _nombra_la_marca(titulo: str, domain: str) -> bool:
    """¿El título es el nombre del dominio como lo escribe una persona? «Cerámicas Pérez» para
    ceramicas-perez.com y ceramicasperez.com: con tildes y con las palabras separadas."""
    marca = marca_de(domain)
    try:
        marca = marca.encode("ascii").decode("idna")         # «xn--…»: el nombre con sus letras
    except UnicodeError:
        pass
    marca = _sin_tildes(marca).lower()
    junta = marca.replace("-", "")
    if len(junta) < 3:
        return False
    # En un nombre corto, partirlo por cualquier letra casaría con otras palabras («mar t…»).
    partes = junta if len(junta) >= 8 else [p for p in marca.split("-") if p]
    return bool(re.search(r"(?<![a-z0-9])" + r"[-\s]?".join(map(re.escape, partes)) + r"(?![a-z0-9])", _sin_tildes(titulo).lower()))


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
    if not tipo and _nombra_la_marca(titulo, domain):
        tipo = "marca"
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


_RESALTE = ["mark", "em", "b", "strong", "i", "u", "font", "span"]


def quitar_resalte(soup, terminos: List[str] = None) -> None:
    """Deshace las etiquetas con las que un sitio resalta lo buscado, antes de sacar el texto.

    `get_text(" ")` pone un espacio en cada etiqueta: «ana@<mark>ejemplo.com</mark>:clave» quedaba
    «ana@ ejemplo.com :clave», nadie lo reconocía como credencial y la contraseña salía a la vista.
    Con `terminos`, solo las que envuelven lo buscado o un trozo suyo. Dos etiquetas seguidas
    con letras a los dos lados son dos campos («<span>ana</span><span>clave</span>»): no se juntan."""
    bajos = [t.lower() for t in terminos or []]

    def _es_resalte(el) -> bool:
        texto = el.get_text().strip().lower()
        if not texto or (bajos and not any(texto in t or (t in texto and not re.search(r"\s", texto)) for t in bajos)):
            return False
        antes, despues = el.previous_sibling, el.next_sibling
        if any(t in texto for t in bajos) and (isinstance(antes, str) and antes[-1:].isalnum() and texto[0].isalnum()
                                               or isinstance(despues, str) and despues[:1].isalnum() and texto[-1].isalnum()):
            return False        # el dominio entero pegado a otra palabra: en la página los separa el estilo
        return not (isinstance(antes, Tag) and antes.get_text()[-1:].isalnum() and texto[0].isalnum()
                    or isinstance(despues, Tag) and despues.get_text()[:1].isalnum() and texto[-1].isalnum())

    # Lo que resalta es poco profundo. Mirar el texto de miles de etiquetas anidadas tardaría minutos.
    alto: Dict[int, int] = {}
    for e in reversed(soup.find_all(True)):
        alto[id(e.parent)] = max(alto.get(id(e.parent), 0), alto.get(id(e), 0) + 1)
    resaltes = [e for e in soup.find_all(_RESALTE) if alto.get(id(e), 0) <= 5 and _es_resalte(e)]
    for el in resaltes:
        el.unwrap()
    # Unir los textos vecinos sin `smooth()`, que es recursivo y se cae con mil etiquetas sin cerrar.
    for t in soup.find_all(string=True) if resaltes else ():
        antes = t.previous_sibling
        if type(t) is NavigableString and type(antes) is NavigableString:
            antes.extract()
            t.replace_with(NavigableString(antes + t))


_BLOQUES = ["div", "li", "article", "tr", "p", "span"]


def extracto_seguro(texto: str, variante: str, antes: int = 100, ancho: int = 250) -> Tuple[str, bool]:
    """(recorte alrededor de la mención, ¿lleva contraseña?), con las contraseñas tapadas.

    Se tapa ANTES de recortar: al revés, el corte podía dejar «…me.com:clave» sin el
    principio del correo y la contraseña salía entera."""
    # Primero con sus saltos y tabuladores, que son los que separan las columnas de un volcado.
    tapado, _ = ocultar_credenciales(re.sub(r"\s+", " ", ocultar_credenciales(texto or "")[0]).strip())

    def _recorte(desde: int) -> Tuple[str, bool]:
        ini = 0 if desde + len(variante) <= ancho else max(0, desde - antes)
        return recortar_tapado(tapado, ini, ini + ancho)

    pos = _buscar_variante(tapado, variante)
    primero = _recorte(pos if pos >= 0 else max(0, tapado.lower().find(variante.lower())))
    # La primera mención puede ser charla y la credencial ir más abajo, en el mismo mensaje.
    # Se busca alrededor de cada contraseña: recorrer todas las menciones de una lista larga tardaba medio minuto.
    for m in re.finditer(CLAVE_OCULTA, tapado) if pos >= 0 and not primero[1] else ():
        otra, hasta = max(pos, m.start() - ancho + antes), m.end() + antes
        while (otra := _buscar_variante(tapado, variante, otra + 1, hasta)) >= 0:
            if (mejor := _recorte(otra))[1]:
                return mejor
    return primero


TOPE_LECTURA = 200      # menciones que se leen de una página; más es una página hecha para colgar el programa
TOPE_LISTA = 25         # las que se guardan, sin contar las que llevan contraseña


def primero_las_claves(hits: List[Dict], tope: int = TOPE_LISTA) -> List[Dict]:
    """Los resultados que se guardan: todos los que llevan contraseña y, si caben, los demás."""
    con = [h for h in hits if h.get("incluye_contrasena")]
    return con + [h for h in hits if not h.get("incluye_contrasena")][:max(0, tope - len(con))]


# HTML permite no cerrar estas etiquetas: la siguiente las cierra. {etiqueta: (a cuáles cierra, dónde deja de mirar)}
_CIERRA = {"li": ({"li"}, {"ul", "ol", "menu"}), "dt": ({"dt", "dd"}, {"dl"}), "dd": ({"dt", "dd"}, {"dl"}),
           "td": ({"td", "th"}, {"tr", "table"}), "th": ({"td", "th"}, {"tr", "table"}), "tr": ({"tr"}, {"table"})}
_CIERRAN_P = {"p", "div", "ul", "ol", "menu", "dl", "table", "li", "dt", "dd", "article", "section", "blockquote", "pre", "form", "hr",
              "h1", "h2", "h3", "h4", "h5", "h6"}
_CON_CIERRE = set(_CIERRA) | {"p"} | {x for _, donde in _CIERRA.values() for x in donde}
_RE_ETIQUETA = re.compile(r"<(/?)([a-z][a-z0-9]*)(?=[\s/>])[^<>]*>", re.IGNORECASE)


def abrir_pagina(html: str) -> BeautifulSoup:
    """La página con sus <li>, <p>, <td>… cerrados donde los cierra un navegador.

    `html.parser` no lo hace: en una lista sin cerrar cada elemento contenía a todos los siguientes,
    solo se guardaba la última mención y una contraseña publicada más arriba se perdía."""
    abiertas: List[str] = []

    def _cerrar(cuales, tope) -> str:
        for i in range(len(abiertas) - 1, -1, -1):
            if abiertas[i] in cuales:
                nombre = abiertas[i]
                del abiertas[i:]
                return f"</{nombre}>"
            if abiertas[i] in tope:
                break
        return ""

    def _una(m) -> str:
        nombre = m[2].lower()
        if m[1]:
            if nombre in _CON_CIERRE and nombre in abiertas:
                del abiertas[len(abiertas) - 1 - abiertas[::-1].index(nombre):]
            return m[0]
        antes = _cerrar({"p"}, _CON_CIERRE - {"p"}) if nombre in _CIERRAN_P else ""
        if nombre in _CIERRA:
            antes += _cerrar(*_CIERRA[nombre])
        if nombre in _CON_CIERRE:
            abiertas.append(nombre)
        return antes + m[0]

    return BeautifulSoup(_RE_ETIQUETA.sub(_una, html or ""), "html.parser")


def _texto_de_bloque(el, tope: int = 2000) -> str:
    """Texto del bloque, o vacío si pasa de `tope`. Deja de leer en cuanto se sabe: con miles
    de etiquetas anidadas, leerlas enteras cada vez tardaba minutos."""
    trozos, largo = [], 0
    for t in el.strings:
        trozos.append(t)
        largo += len(t.strip())
        if largo >= tope or len(trozos) > tope:
            return ""
    return " ".join(trozos)


def _extract_hits(html: str, variants: List[str], fuente: str,
                  url: str, via_tor: bool = False) -> List[Dict]:
    """Busca variantes en HTML y extrae extractos de contexto.

    De cada mención se guarda solo el bloque más interior que la contiene: antes
    un único hilo salía hasta cinco veces, una por cada <div> que lo envolvía."""
    hits, vistos = [], set()
    soup = abrir_pagina(html)
    for el in soup.find_all(["script", "style"]):
        el.decompose()
    quitar_resalte(soup, variants)
    todo = soup.get_text(" ")
    for variant in variants:
        if _buscar_variante(todo, variant) < 0:
            continue
        casan = []
        for el in soup.find_all(_BLOQUES):
            text = _texto_de_bloque(el)
            if 20 < len(text.strip()) < 2000 and _buscar_variante(text, variant) >= 0:
                casan.append((el, text))
        ids = {id(el) for el, _ in casan}
        for el, text in casan:
            if id(el) in vistos or any(id(h) in ids for h in el.find_all(_BLOQUES)):
                continue
            vistos.add(id(el))
            extracto, clave = extracto_seguro(text, variant)
            hits.append(pista_contrasena.anotar({
                "fuente":   fuente,
                "variante": variant,
                "url":      url,
                "extracto": extracto,
                "incluye_contrasena": clave,
                "via_tor":  via_tor,
            }, text))
            if len(hits) >= TOPE_LECTURA:
                return primero_las_claves(hits)
    return primero_las_claves(hits)
