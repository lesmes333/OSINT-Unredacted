"""Qué es cada coincidencia de la lista de vigilancia: cuánto vale, si habla de nosotros y si ya se revisó."""
import re
from typing import Dict, List, Optional, Tuple

from . import ajustes_locales


# Cómo se ofrece en el sector de cada organización lo que se roba (ajustes_locales.json).
_RE_PROPIO = "".join(r"\s+".join(map(re.escape, p.split())) + "|" for p in ajustes_locales.lista("contexto_fraude"))

# Términos genéricos del fraude con cuentas (relleno de credenciales): con ellos
# se DESCUBREN canales de Telegram; no se buscan como coincidencia.
TERMINOS_FRAUDE = [
    "checker", "combolist", "combo", "config", "OpenBullet", "SilverBullet",
    "logs", *ajustes_locales.lista("busquedas_fraude"),
]

# Palabras que convierten una mención del nombre de la empresa en algo que mirar.
# Un nombre de marca o un dominio aparecen en miles de sitios legítimos; solo
# cuentan como coincidencia verificada si el texto habla de cuentas o de ataque.
_RE_FRAUDE = re.compile(
    r"(?i)\b(checkers?|combo(?:list)?s?|configs?|openbullet|silverbullet|\.loli|\.svb|\.anom|crack(?:ed|ing)?|"
    r"brute(?:force)?|stealer|logs?|dump(?:ed)?|leak(?:ed|s)?|breach|hits?|proxies|proxyless|capture|accounts?|accs?|"
    r"cuentas?|filtrad[oa]s?|credenciales|credentials|passwords?|contrase[nñ]as?|vendo|se\s+vende|sell(?:ing)?|"
    r"for\s+sale|" + _RE_PROPIO + r"carding|fullz|бесплатн\w*|аккаунт\w*|чекер\w*|брут\w*)\b")

# Vocabulario que casi solo se usa hablando de fraude con cuentas. «password»,
# «dump» o «logs» salen en cualquier README; «combolist» u «OpenBullet», no.
_RE_FRAUDE_FUERTE = re.compile(
    r"(?i)\b(checkers?|combo(?:list)?s?|openbullet|silverbullet|\.loli|\.svb|\.anom|crack(?:ed|ing)?|"
    r"brute(?:force)?|stealer|proxyless|carding|fullz|se\s+vende|for\s+sale|" + _RE_PROPIO +
    r"чекер\w*|брут\w*)\b")

# Capas donde casi todo lo publicado es legítimo (código abierto, páginas
# analizadas por terceros): ahí una palabra suelta no basta como contexto.
CAPAS_LEGITIMAS = ("github", "urlscan")


# ============================================================
# Verificación y saneado
# ============================================================
def aparece(texto: str, termino: str) -> bool:
    """¿El término está en el texto como palabra completa y fuera de un bloque opaco?"""
    from .darkweb_sources import _buscar_variante
    return _buscar_variante(texto or "", termino) >= 0


# ============================================================
# Grado de confianza y resumen
# ============================================================
def _independiente(fuente: str) -> str:
    """Varias caras de la misma fuente cuentan como UNA al calcular el grado: el código
    y los repositorios de GitHub, los cubos de IntelX, o los buscadores .onion, que
    indexan las mismas páginas."""
    f = (fuente or "").lower()
    for base in ("github", "intelx", "tor_search"):
        if f.startswith(base + ":"):
            return base
    return fuente


def graduar(hits: List[Dict]) -> List[Dict]:
    """Pone el grado A-D a cada coincidencia y devuelve el resumen por término.

    Usa la misma escala que el grafo de entidades: el grado depende de cuántas
    fuentes INDEPENDIENTES nombran el término y de su fiabilidad. Una
    coincidencia no verificada (eco posible, contenido no leído) no pasa de D
    y no ayuda a subir el grado de las demás.
    """
    from .entities import confidence_grade, source_tier
    por_termino: Dict[str, List[Dict]] = {}
    for h in hits:
        por_termino.setdefault(h["termino"].lower(), []).append(h)
    resumen = []
    for grupo in por_termino.values():
        buenas = [h for h in grupo if h.get("verificado")]
        fuentes = sorted({_independiente(h["fuente"]) for h in buenas})
        conjunto = confidence_grade([(f, source_tier(f)) for f in fuentes]) if fuentes else "D"
        for h in grupo:
            if not h.get("verificado"):
                h["grado"] = "D"
            else:
                propio = confidence_grade([(h["fuente"], source_tier(h["fuente"]))])
                h["grado"] = min(propio, conjunto)      # «A» < «B»: el conjunto solo puede mejorar
        fechas = sorted(h["fecha"] for h in grupo if h.get("fecha"))
        resumen.append({"termino": grupo[0]["termino"], "tipo": grupo[0]["tipo"], "coincidencias": len(grupo),
                        "verificadas": len(buenas), "fuentes": sorted({h["fuente"] for h in grupo}),
                        "grado": conjunto if buenas else "D",
                        "primera_fecha": fechas[0] if fechas else "", "ultima_fecha": fechas[-1] if fechas else "",
                        "incluye_contrasena": any(h.get("incluye_contrasena") for h in grupo)})
    resumen.sort(key=lambda r: (r["grado"], -r["verificadas"], r["termino"].lower()))
    return resumen


def en_unicode(dominio: str) -> str:
    """«españa-gas.es» a partir de «xn--espaa-gas-o6a.es»: como lo escribe la gente."""
    try:
        import idna
        return idna.decode(dominio)
    except (ImportError, UnicodeError):
        return dominio


def es_amplio(item: Dict, propios: List[str]) -> bool:
    """¿El elemento es un nombre que aparece legítimamente por todas partes? Un
    dominio propio, o el nombre de la marca a secas (la primera etiqueta de un
    dominio propio). «AcmeChecker» no lo es; «acme» y «acme.com» sí."""
    v = item["valor"].lower()
    if item["tipo"] == "dominio":
        return True
    if item["tipo"] != "termino":
        return False
    dominios = [p.lower() for p in propios if "." in p and "@" not in p]
    dominios += [en_unicode(d) for d in dominios if "xn--" in d]
    return v in _marca(dominios) or any(v == d or d.endswith("." + v) for d in dominios)


def _marca(propios: List[str]) -> set:
    """El nombre a secas de cada dominio: «acme» para acme.com, app.acme.com y acme.co.uk."""
    out = set()
    for p in propios:
        partes = p.lower().split(".") if "." in p and "@" not in p else []
        if len(partes) >= 3 and partes[-2] in ("co", "com", "org", "net", "gov", "gob", "edu", "ac") and len(partes[-1]) == 2:
            partes = partes[:-1]
        if len(partes) >= 2:
            out.add(partes[-2])
    return out


def es_compuesto(item: Dict, propios: List[str]) -> bool:
    """¿El término es «marca + palabra genérica de fraude» («acme config»)? En un
    canal de fraude esa pareja ya es el hallazgo; en código abierto la escribe
    cualquier proyecto que se llame igual que la marca."""
    if item["tipo"] != "termino":
        return False
    palabras = item["valor"].lower().split()
    marcas = _marca(propios)
    resto = [w for w in palabras if w not in marcas]
    return len(palabras) >= 2 and len(resto) < len(palabras) and all(_RE_FRAUDE.fullmatch(w) for w in resto)


def _contexto_de_fraude(resto: str, estricta: bool, propias: set = frozenset()) -> bool:
    """¿El texto (sin el término) habla de cuentas o de ataque? En una capa
    legítima hace falta vocabulario inequívoco o dos palabras distintas."""
    palabras = {re.sub(r"s$", "", m.group(0).lower()) for m in _RE_FRAUDE.finditer(resto)}
    palabras -= {re.sub(r"s$", "", w) for w in propias}
    if not estricta:
        return bool(palabras)
    return bool(_RE_FRAUDE_FUERTE.search(resto)) or len(palabras) >= 2


def exigir_contexto(hits: List[Dict], items: List[Dict], propios: List[str]) -> List[Dict]:
    """Las menciones de un nombre amplio sin credenciales ni vocabulario de fraude
    se quedan en pista sin verificar: no son un hallazgo hasta que alguien las lea.
    En las capas legítimas (código abierto) la regla también alcanza a los
    términos «marca + palabra genérica» y pide más que una palabra suelta."""
    amplios = {i["valor"].lower() for i in items if es_amplio(i, propios)}
    compuestos = {i["valor"].lower() for i in items if es_compuesto(i, propios)}
    for h in hits:
        t = h["termino"].lower()
        estricta = h["capa"] in CAPAS_LEGITIMAS
        if h["capa"] in ("infostealers", "leaksites") or not h.get("verificado"):
            continue
        if t not in amplios and not (estricta and t in compuestos):
            continue
        resto = re.sub(re.escape(h["termino"]), " ", h.get("extracto", ""), flags=re.IGNORECASE)
        propias = set(t.split()) if t in compuestos else set()
        if h.get("incluye_contrasena") or _contexto_de_fraude(resto, estricta, propias):
            continue
        h["verificado"] = False
        h["nota"] = "; ".join(x for x in (h.get("nota", ""), "mención del nombre sin contexto de cuentas ni de ataque") if x)
    return hits


CLASES = ("propia", "pista", "mencion", "actor")


def clase_de(h: Dict, propios: List[str] = None, contexto: Dict[str, List[str]] = None) -> str:
    """De qué habla una coincidencia, para no mezclar lo que hay que leer con el ruido:

        propia    verificada y sobre nosotros
        pista     sin verificar, pero con motivo para abrirla
        mencion   el nombre sale sin nada que lo relacione con nosotros ni con un ataque
        actor     sobre los atacantes (sus IP y huellas citadas en listas públicas)
    """
    if h.get("tipo") in ("ip", "ja3"):
        return "actor"
    if h.get("verificado"):
        return "propia"
    if h.get("incluye_contrasena"):
        return "pista"
    if h.get("capa") == "intelx":
        # La web pública nombra a cualquiera; un fichero filtrado o una web .onion, no.
        return "mencion" if h.get("fuente") == "intelx:web" else "pista"
    if "sin contexto" not in h.get("nota", ""):
        return "pista"
    termino, texto = h.get("termino", "").lower(), h.get("extracto", "")
    exigidas = (contexto or {}).get(termino)
    if exigidas:
        return "pista" if any(aparece(texto, w) for w in exigidas) else "mencion"
    # Sin lista de contexto propia: basta con que salga también uno de nuestros dominios.
    # En código abierto no, porque los dominios de cualquiera salen en listas y ejemplos.
    otros = [p for p in propios or [] if "." in p and p.lower() != termino]
    return "pista" if h.get("capa") != "github" and any(aparece(texto, p) for p in otros) else "mencion"


def aplicar_contexto(hits: List[Dict], contexto: Dict[str, List[str]]) -> List[Dict]:
    """`contexto_obligatorio` de la lista: sin una de esas palabras al lado, la
    coincidencia no se da por buena (salvo que lleve contraseñas)."""
    for h in hits:
        palabras = (contexto or {}).get(h.get("termino", "").lower())
        if (not palabras or h.get("incluye_contrasena") or h.get("capa") == "infostealers"
                or any(aparece(h.get("extracto", ""), w) for w in palabras)):
            continue
        h["verificado"] = False
        if "sin contexto" not in h.get("nota", ""):
            h["nota"] = "; ".join(x for x in (h.get("nota", ""), "sin contexto: falta una de las palabras exigidas en la lista") if x)
    return hits


def _regla_que_casa(h: Dict, reglas: List[Dict]) -> Optional[Dict]:
    for r in reglas or []:
        if r.get("termino") and r["termino"] != h.get("termino", "").lower():
            continue
        por, v = r["por"], r["valor"]
        url = str(h.get("url") or "").lower()
        # Una regla escrita con el identificador antiguo de IntelX vale para lo que había al escribirla.
        antigua = h.get("id_previo") == v and (not r.get("fecha") or str(h.get("fecha") or "") <= r["fecha"])
        if por == "id" and (h.get("id") == v or antigua) or por == "url" and url.rstrip("/") == v.rstrip("/"):
            return r
        # Una regla ancha no puede callar una filtración: solo «id» o la URL exacta.
        if h.get("incluye_contrasena") or h.get("capa") in ("infostealers", "leaksites"):
            continue
        if por == "url" and url.startswith(v if v.endswith("/") else v + "/"):
            return r
        if por == "canal" and (h.get("fuente", "").lower() == f"telegram/{v}" or re.match(r"https?://t\.me/(s/)?" + re.escape(v) + r"(/|$)", url)):
            return r
        if por == "patron" and aparece(h.get("extracto", ""), v):
            return r
    return None


def separar_revisadas(hits: List[Dict], reglas: List[Dict]) -> Tuple[List[Dict], List[Dict]]:
    """(las que siguen contando, las que alguien ya revisó y descartó)."""
    quedan, revisadas = [], []
    for h in hits:
        r = _regla_que_casa(h, reglas)
        if r is None:
            quedan.append(h)
        else:
            revisadas.append({**h, "descartada_por": {k: r.get(k, "") for k in ("por", "valor", "motivo", "fecha")}})
    return quedan, revisadas


def _dedup(hits: List[Dict]) -> List[Dict]:
    """Una por identificador; si dos lo comparten, la que lleva contraseña y, si las dos, la que da una pista."""
    por_id: Dict[str, Dict] = {}
    for h in hits:
        ya = por_id.get(h["id"])
        if ya is None or (bool(h.get("incluye_contrasena")), "pista_contrasena" in h) > (bool(ya.get("incluye_contrasena")), "pista_contrasena" in ya):
            por_id[h["id"]] = h
    return list(por_id.values())
