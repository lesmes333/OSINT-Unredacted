#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Una pista de cada contraseña filtrada de una cuenta NUESTRA: «Ve••••••6 (9 caracteres)».

Todo texto se guarda con sus contraseñas tapadas. Con eso se sabe que hubo una fuga, pero
no si la contraseña es la que se usa hoy. La pista deja que el dueño de la cuenta la
reconozca sin que el informe la enseñe. Nadie tiene que probarla entrando en la cuenta.

Está apagada: se enciende con «pista_contrasena» en `ajustes_locales.json`. Va en un campo
aparte del hallazgo (`CAMPO`), calculada al tapar el texto, que es cuando todavía se ve la
contraseña.

No se intenta adivinar de quién es la contraseña de un texto cualquiera: «clave correo clave
correo» y «correo clave correo clave» se leen igual, y el error enseña la contraseña de otra
persona. Solo se leen los formatos en los que el dueño no admite duda (`_registros`).
"""

import functools
import itertools
import json
import re
import unicodedata
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional, Tuple

from . import ajustes_locales
from .informe_bloques import md
from .ioc_extractor import _DOMINIO, _es_marcador, CLAVE_OCULTA, TEXTO_OCULTO

CAMPO = "pista_contrasena"
CONSEJO = ("No pruebes la contraseña entrando en la cuenta. Pregunta a su dueño si la reconoce o mira si la cambió "
           "después de la filtración. Ante la duda, que la cambie.")
CORREO_AJENO = "un correo de otro dominio"
_TOPE = 5                       # pistas por hallazgo
_LEIDO = 2_000_000              # caracteres de un texto que se miran

_propios: frozenset = frozenset()


def activada() -> bool:
    return ajustes_locales.interruptor(CAMPO)


def registrar(dominios: Iterable[str]) -> None:
    """Los dominios de la organización y los vigilados. Un correo vigilado puede ser el de un
    atacante: no cuenta, ni él ni su dominio."""
    global _propios
    _propios |= {d for d in (str(x or "").strip().lower().rstrip(".") for x in dominios or []) if "." in d and "@" not in d}


def _nuestro(nombre: str, propios: Iterable[str]) -> bool:
    n = nombre.lower().rstrip(".")
    return any(n == p or n.endswith("." + p) for p in propios)


# ============================================================
# La pista de una contraseña
# ============================================================
_CIERRES = {'"': '"', "'": "'", "`": "`", "*": "*", "(": ")", "[": "]", "<": ">", "{": "}"}
_RE_HUELLA = re.compile(r"(?i)(?:0x)?(?:[0-9a-f]{16}|[0-9a-f]{32,})|\$\w{1,10}\$.*|[a-z]\w{2,20}\$[^$]{0,30}\$.{10,}")
_RE_VARIOS_CAMPOS = re.compile(r"[,;|:~\t]|--|=>|\\t|\w@[\w\-]+\.\w")


def _a_la_vista(n: int) -> Tuple[int, int]:
    """Cuántas letras se ven delante y detrás. Nunca más de un tercio: con ocho, la última ya se pasaría."""
    return (2, 1) if n >= 9 else (2, 0) if n == 8 else (1, 0) if n >= 3 else (0, 0)


def mascara(clave: str, a_medias: bool = False) -> str:
    """«Ve••••••6 (9 caracteres)», o "" si no es seguro que eso sea una contraseña entera.
    `a_medias`: la fuente las manda ya tapadas («a****z»), y así salen si no enseñan más de un tercio.
    En un texto cualquiera no se sabe si los asteriscos tapan o son la contraseña: sin pista."""
    c = "".join(x for x in unicodedata.normalize("NFC", str(clave or "")) if unicodedata.category(x) != "Cf").strip()
    if CLAVE_OCULTA in c or TEXTO_OCULTO in c:
        return ""
    if m := re.fullmatch(r"([\"'])([^\"']+)\1[\])}]{1,3}", c):      # «"clave"}»: a veces se tapa con el cierre del JSON
        c = m.group(2)
    elif len(c) >= 2 and _CIERRES.get(c[0]) == c[-1] and c.strip("*"):
        c = c[1:-1]
    n = len(c)
    delante, detras = _a_la_vista(n)
    if c and c.count("*") * 2 >= n:
        if not a_medias or n > 128 or n == c.count("*") or re.search(r"\s", c):
            return ""
        return c if (n - c.count("*")) * 3 <= n else c[:delante] + "*" * (n - delante - detras) + c[n - detras:]
    if not c or len(c) > 128 or _RE_HUELLA.fullmatch(c) or _RE_VARIOS_CAMPOS.search(c) \
            or c[0] in _CIERRES or c[0] == "…" or c[-1] in ".…)]}>`*\"'«»":      # no se sabe si el signo es suyo o del texto
        return ""
    ver = [x if unicodedata.category(x)[0] in "LNPS" else "•" for x in c]
    return "".join(ver[:delante] + ["•"] * (n - delante - detras) + ver[n - detras:]) + (f" ({n} caracteres)" if n > 1 else " (1 carácter)")


# ============================================================
# De quién es
# ============================================================
_RE_CORREO = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9_%+]|[.\-](?![.\-])){0,63}@" + _DOMINIO)


def _servidor(url: str) -> str:
    """El servidor de una dirección, o "" si no es seguro: en «https://ejemplo.com----clave» no acaba donde parece
    y «https://ejemplo.com@malo.example» no es de ejemplo.com."""
    host = re.sub(r":\d{1,5}$", "", re.split(r"[/?#\\]", re.sub(r"^\w+://", "", url))[0]).lower()
    return host if re.fullmatch(_DOMINIO + r"|(?:\d{1,3}\.){3}\d{1,3}", host) else ""


def _pagina(url: str) -> str:
    """La dirección para enseñarla: sin protocolo ni parámetros, que pueden llevar un secreto. Si la ruta lleva algo
    que pueda ser otro campo de la lista («/login----clave», «/login,clave»), solo el servidor."""
    if url.lower().startswith("android://"):
        app = re.sub(r"^android://", "", url, flags=re.I).rsplit("@", 1)[-1].strip("/")
        return "app " + app if re.fullmatch(r"[A-Za-z]\w*(?:\.\w+)+", app) else ""
    servidor = _servidor(url)
    m = re.match(r"(?:\w+://)?[^/?#\\:]*(?P<puerto>:\d{2,5})?(?P<ruta>/[^?#]*)", url)
    if not servidor or not m:                           # «ejemplo.com:20611», sin nada más, puede no ser un puerto
        return servidor
    ruta = m.group("ruta").rstrip("/.,")
    return servidor + (m.group("puerto") or "") + (ruta if re.fullmatch(r"(?:([./_\-])(?!\1)|\w)*", ruta) else "")


def _cuenta(quien: str, url: str, propios: Iterable[str]) -> Optional[str]:
    """Cómo se nombra la cuenta, o None si no es nuestra."""
    correo = bool(_RE_CORREO.fullmatch(quien))
    if correo and _nuestro(quien.rsplit("@", 1)[1], propios):
        return quien.lower()
    if not url or not _nuestro(_servidor(url), propios) or not correo and not re.fullmatch(r"[\w.+\\\-]+", quien):
        return None                         # «Verano@2061» o «ana:clave» no son el nombre de una cuenta
    return CORREO_AJENO if correo else quien


def _ficha(quien: str, url: str, clave: str, propios: Iterable[str], a_medias: bool = False) -> Optional[Dict]:
    """{cuenta, pagina, pista}, o None. Todas las pistas salen de aquí: ninguna si no es de una cuenta nuestra o si
    la contraseña se lee en la cuenta o en la página."""
    cuenta, pista = _cuenta(quien, url, propios), mascara(clave, a_medias)
    pagina = _pagina(url) if url else ""
    entera = clave.strip(" \t\"'`*()[]<>{}").lower()
    if not cuenta or not pista or entera in cuenta.lower() or entera in pagina.lower():
        return None
    return {"cuenta": cuenta, "pagina": pagina[:120], "pista": pista}


# ============================================================
# Los formatos en los que se sabe de quién es
# ============================================================
_WEB = r"(?:https?|android)://[^\s:;|,<>\"']{3,512}(?::\d{2,5}(?:/[^\s:;|,<>\"']{0,512})?)?"
_SECRETO = r"[^\s:;|,…]{1,128}"
# La línea entera es «correo:clave», «dirección:correo:clave» o «correo:clave:dirección», con un solo separador.
_RE_LINEA = re.compile("(?:(?P<antes>" + _WEB + r")(?P<s0>[:;|]| \| ))?(?P<quien>" + _RE_CORREO.pattern + r")(?P<s1>[:;|]| \| )(?P<clave>" + _SECRETO
                       + r")(?:(?P<s2>[:;|]| \| )(?P<detras>" + _WEB + "))?")
# «https://ana:clave@panel.ejemplo.com/x», sola en su línea.
_RE_EN_WEB = re.compile(r"[a-z][a-z0-9+.\-]{1,20}://(?P<quien>[\w.\-]{1,64}):(?P<clave>[^\s:/@]{1,128})@(?P<web>" + _DOMINIO + r"(?::\d{2,5})?(?:/[^\s@]{0,512})?)", re.I)
# Una ficha: cada línea, un campo con su nombre.
_CUENTAS = r"(?:user|username|user[ _]name|usuario|login|e-?mail|email address|correo|correo electrónico|cuenta|account)"
_CLAVES = r"(?:password|passwd|pass|pwd|contraseña|contrasena|clave)"
_WEBS = r"(?:url|host|hostname|web|website|site|sitio|domain|dominio)"
_RE_CAMPO = re.compile(r"[ \t]{0,8}(?:(?P<cuenta>" + _CUENTAS + ")|(?P<clave>" + _CLAVES + ")|(?P<web>" + _WEBS + r"))[ \t]{0,20}[:=][ \t]*(?P<valor>.*)", re.I)
# «Usuario de la base: root», «Contraseña antigua: x»: hay más de una cuenta o más de una contraseña.
_RE_CAMPO_PARECIDO = re.compile("(?:" + "|".join(("user", "usuario", "login", "mail", "correo", "cuenta", "account", "pass", "pwd", "clave", "contrase")) + r")[^:=]{0,40}[:=]", re.I)
_RE_HUECO = re.compile(r"(?i)unknown|n/?a|not[ _]?(?:found|set|saved)|desconocid[ao]|vac[ií][ao]|\W+")
# Dentro del valor de un campo empieza otro («sirenita Source: x»), o viene codificado («Verano%0D»).
_RE_NO_ACABA = re.compile(r"\w\s*[:=](?:\s|$)|%[0-9A-Fa-f]{2}|…")
# Detrás del correo, sin etiqueta ni página, también puede ir un nombre, una IP, una fecha o un teléfono.
_RE_OTRO_DATO = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}|\d{1,4}([-/.])(?:\d{1,2}|[A-Za-z]{3,10})\1\d{1,4}(?:T.*)?|[\d+().\-]+|(?:[a-z0-9\-]+\.)+[a-z]{2,24}")
# «enviada por SMS», «Verano206 - Premium»: una nota, no la contraseña, o la contraseña y algo más.
_RE_NOTA = re.compile(r"\D*\s\D*|.*\s[-–—|/]\s.*")


def _es_clave(valor: str) -> bool:
    return bool(valor) and not (_es_marcador(valor) or _RE_HUECO.fullmatch(valor) or _RE_NO_ACABA.search(valor) or _RE_NOTA.fullmatch(valor) or _RE_OTRO_DATO.fullmatch(valor) and not valor.isdigit())


def _de_linea(linea: str) -> Optional[Tuple[str, str, str]]:
    m = _RE_EN_WEB.fullmatch(linea)
    if m:
        # «https://panel.ejemplo.com:ana@ejemplo.com» es una página y un correo.
        return (m.group("quien"), m.group("web"), m.group("clave")) if "." not in m.group("quien") and m.group("quien").lower() != "localhost" and re.search(r"\d", m.group("clave")) else None
    m = _RE_LINEA.fullmatch(linea)
    if not m or m.group("antes") and m.group("detras") or len({m.group(s) for s in ("s0", "s1", "s2")} - {None}) != 1:
        return None
    web, clave = m.group("antes") or m.group("detras") or "", m.group("clave")
    if not web and not re.search(r"\d.*[^\W\d]|[^\W\d].*\d", clave):
        return None                                     # «correo:nombre», «correo:teléfono»
    return m.group("quien"), web, clave


def _de_ficha(lineas: List[str]) -> Optional[Tuple[str, str, str]]:
    """Un bloque de líneas «campo: valor» con una sola cuenta y, después, una sola contraseña. Ningún otro correo."""
    campos = [(next(g for g in ("cuenta", "clave", "web") if m.group(g)), m.group("valor").strip()) for m in map(_RE_CAMPO.fullmatch, lineas) if m]
    de = {g: [v for c, v in campos if c == g] for g in ("cuenta", "clave", "web")}
    if any("…" in x or _RE_CAMPO_PARECIDO.search(x) for x in lineas if not _RE_CAMPO.fullmatch(x)):
        return None
    if len(de["cuenta"]) != 1 or len(de["clave"]) != 1 or len(de["web"]) > 1 or sum(x.count("@") for x in lineas) > sum(v.count("@") for _, v in campos):
        return None
    return de["cuenta"][0], (de["web"] or [""])[0], de["clave"][0]


def _sin_repetidos(pares: List[Tuple[str, Any]]) -> Dict:
    if len({k for k, _ in pares}) != len(pares):
        raise ValueError("campo repetido")              # pueden ser dos personas
    return dict(pares)


def _de_objeto(x: Any) -> Optional[Tuple[str, str, str]]:
    """{"email": …, "password": …, "url": …}: una cuenta y una contraseña en el mismo objeto."""
    def _valores(patron: str) -> List[str]:
        return list(dict.fromkeys(v.strip() for k, v in x.items() if isinstance(v, str) and v.strip() and re.fullmatch(patron, str(k), re.I)))
    if not isinstance(x, dict):
        return None
    cuentas, claves, webs = _valores(_CUENTAS), _valores(r"(?:\w+_)?" + _CLAVES), _valores("url") or _valores(_WEBS)
    if len({v.lower() for k, v in x.items() if isinstance(v, str) and re.search(r"(?i)mail|correo|user|login|account|cuenta", str(k)) and _RE_CORREO.fullmatch(v.strip())}) > 1:
        return None
    correos = [c for c in cuentas if "@" in c]
    if len(correos or cuentas) != 1 or len(cuentas) - len(correos) > 1 or len(claves) != 1:
        return None                                     # dos personas, o dos contraseñas
    return (correos or cuentas)[0], webs[0] if len(webs) == 1 else "", claves[0]


@functools.lru_cache(maxsize=4)                         # un mismo volcado da varios hallazgos seguidos
def _registros(texto: str) -> Tuple[Tuple[str, str, str], ...]:
    """[(cuenta, dirección, contraseña)] de lo que está escrito en un formato que no admite duda."""
    out: List[Optional[Tuple[str, str, str]]] = []
    lineas = re.split(r"\r\n|\r|\n", texto[:_LEIDO].lstrip("\ufeff"))
    if len(texto) >= 4000 and lineas[-1]:
        lineas.pop()                                    # un mensaje largo se parte por cualquier sitio, también en mitad de una contraseña
    fichas, bloque, orden = [], [], []
    for linea in [*lineas, ""]:
        if len(linea) <= 2000:
            out.append(_de_linea(linea.strip()))
        if re.search(r"[^\W_]", linea):
            bloque.append(linea[:2000])
            continue
        if bloque:
            orden.append(["cuenta" if m.group("cuenta") else "clave" for m in map(_RE_CAMPO.fullmatch, bloque) if m and not m.group("web")])
            fichas.append(_de_ficha(bloque))
        bloque = []
    # Si la contraseña va delante de la cuenta y hay líneas en blanco por medio, cada bloque junta a dos personas. Se nota
    # en que alguno no es «una cuenta y su contraseña»; con uno así, o con el texto cortado, no vale ninguno.
    if all(o in ([], ["cuenta", "clave"]) for o in orden) and not re.match(r"\s*…", texto) and not re.search(r"…\s*\Z", texto[-50:]):
        out += fichas
    for m in re.finditer(r"\{[^{}…]{10,4000}\}", texto[:_LEIDO]):
        try:
            out.append(_de_objeto(json.loads(m.group(0), object_pairs_hook=_sin_repetidos)))
        except ValueError:
            continue
    return tuple(dict.fromkeys(r for r in out if r and _es_clave(r[2])))


def sacar(texto: str, extracto: str, propios: Iterable[str] = ()) -> List[Dict]:
    """[{cuenta, pagina, pista}] de las cuentas nuestras que se ven en `extracto`, si lleva una contraseña
    tapada. `texto` es el original del que salió."""
    if not activada() or CLAVE_OCULTA not in (extracto or "") or not isinstance(texto, str) or CLAVE_OCULTA in texto or TEXTO_OCULTO in texto:
        return []
    nuestros = _propios | {p.lower() for p in propios if p and "." in p and "@" not in p}
    todas = (_ficha(quien, web, clave, nuestros) for quien, web, clave in _registros(texto))
    fichas = list({tuple(f.values()): f for f in todas if f}.values())
    bajo, ajenos = extracto.lower(), _ajenos(fichas)
    return list(itertools.islice((f for f in fichas if _se_ve(f, bajo, ajenos)), _TOPE))


def _ajenos(fichas: List[Dict]) -> Counter:
    """Cuántas pistas de correos ajenos hay en cada servidor."""
    return Counter(_servidor(f["pagina"]) for f in fichas if f["cuenta"] == CORREO_AJENO)


def _se_ve(p: Dict, extracto: str, ajenos: Counter) -> bool:
    """¿El extracto enseña esa cuenta? Si no es un correo nuestro, se reconoce por la página, y con varias no se sabe."""
    def _sale(que: str) -> bool:                        # entera: «ana@…» también está dentro de «mariana@…»
        return bool(re.search(r"(?:(?<![\w.%+@\-])|(?<=>@))" + re.escape(que) + r"(?![\w\-@]|\.\w)", extracto))
    if "@" in p["cuenta"]:
        return _sale(p["cuenta"].lower())
    servidor = _servidor(p["pagina"])
    if p["cuenta"] == CORREO_AJENO:
        return ajenos[servidor] == 1 and _sale(servidor)
    return _sale(servidor) and _sale(p["cuenta"].lower())


def anotar(hit: Dict, texto: str, *propios: str, campo: str = "extracto") -> Dict:
    """El mismo hallazgo, con su pista si la hay. Apagada la opción no se toca."""
    pistas = sacar(texto, hit.get(campo) or "", propios)
    if pistas:
        hit[CAMPO] = pistas
    return hit


def fragmento(texto: str) -> str:
    """Un trozo de un fichero ajeno, con «…» pegado donde puede haberse cortado una palabra: en cada punta que no sea
    un salto de línea y en las uniones (« … »)."""
    t = re.sub(r"(?<!\n) … ", "… … ", texto)
    t = re.sub(r" … (?!\n)", " … …", t)
    return "…" * (not t.startswith("\n")) + t + "…" * (not t.endswith("\n"))


def heredar(nuevo: Dict, viejo: Dict, cuenta: str = "") -> Dict:
    """Pasa la pista a un hallazgo hecho a partir de otro ya tapado, si su extracto sigue
    enseñando esa cuenta o esa página. Con `cuenta`, solo las suyas."""
    extracto = str(nuevo.get("extracto") or nuevo.get("detalle") or "").lower()
    if activada() and (cuenta or CLAVE_OCULTA in extracto):
        pistas = [p for p in de(viejo) if (p["cuenta"] == cuenta.lower() if cuenta else _se_ve(p, extracto, _ajenos(de(viejo))))]
        if pistas:
            nuevo[CAMPO] = pistas
    return nuevo


def de_pares(correo: str, lineas: List[str]) -> List[Dict]:
    """Las pistas de unas líneas «correo:contraseña» que ya se sabe que son de ese correo."""
    if not activada():
        return []
    fichas = [_ficha(correo, "", linea[len(correo) + 1:], _propios) for linea in lineas if not _es_marcador(linea[len(correo) + 1:])]
    return [f for i, f in enumerate(fichas) if f and f not in fichas[:i]][:_TOPE]


def _de_la_alarma(texto: str, activos: Any) -> str:
    """El correo dueño de la contraseña de una alarma, o "". Con varios correos o varias contraseñas no se sabe,
    ni si el del texto («a****a@ejemplo.com») no puede ser el del activo afectado."""
    correos = re.findall(r"(?i)\bemail\s*:\s*(\S*)", texto)
    if len(correos) != 1 or len(re.findall(r"(?i)\bpasswords?\s*:", texto)) != 1 or not re.search(r"(?is)\bemail\s*:.*\bpasswords?\s*:", texto) \
            or re.search(r"(?i)\b(?:user(?:[ _]?name)?|login|account)\s*:", texto):
        return ""
    suyo = correos[0].lower().rstrip(".,;")
    afectados = {str(a.get("value")).lower() for a in (activos if isinstance(activos, list) else []) if isinstance(a, dict) and "@" in str(a.get("value"))}
    if not afectados:
        return suyo
    trozos = [re.escape(t) for t in re.split(r"\*+", suyo)]
    uno = afectados.pop()
    return uno if not afectados and len(trozos) <= 4 and re.fullmatch(".+".join(trozos), uno) else ""


def de_registro(limpio: Any, original: Any) -> Any:
    """`anotar` para un registro con la contraseña en su propio campo o en el texto de una alarma (SOCRadar)."""
    if not activada() or not isinstance(limpio, dict) or not isinstance(original, dict):
        return limpio

    quien, url, clave = _de_objeto(original) or ("", "", "")
    alarma = str(original.get("alarm_text") or "")
    if not clave and (m := re.search(r"(?i)\bpasswords?\s*:\s*(\S+)(?=\s+(?-i:[A-Z][A-Za-z]+):\s|\s*$)", alarma)):
        clave, quien, url = m.group(1), _de_la_alarma(alarma, original.get("alarm_related_assets")), ""
    ficha = _ficha(quien, url, clave, _propios, a_medias=True) if quien and clave and not _es_marcador(clave) and not _RE_HUECO.fullmatch(clave) else None
    pistas = [ficha] if ficha else []
    for k, v in limpio.items():
        if not pistas and k != "alarm_text" and isinstance(v, str) and isinstance(original.get(k), str):
            pistas = sacar(original[k], v)
    if pistas:
        limpio[CAMPO] = pistas
    return limpio


# ============================================================
# Enseñarla
# ============================================================
def de(hit: Any) -> List[Dict]:
    """Las pistas de un hallazgo, también si viene de un fichero de otro día. Ninguna si la opción está apagada."""
    v = hit.get(CAMPO) if isinstance(hit, dict) and activada() else None
    return [{k: str(p.get(k) or "") for k in ("cuenta", "pagina", "pista")} for p in (v if isinstance(v, list) else [])
            if isinstance(p, dict) and p.get("pista")]


def en_texto(hit: Any) -> str:
    """«Pista de la contraseña: ana@ejemplo.com en panel.ejemplo.com/login, Ve••••••6 (9 caracteres)», o ""."""
    pistas = de(hit)
    return "Pista de la contraseña: " + "; ".join(
        p["cuenta"] + (f" en {p['pagina']}" if p["pagina"] else "") + f", {p['pista']}" for p in pistas) if pistas else ""


def en_md(hit: Any) -> str:
    """`en_texto` para una celda o una línea de Markdown."""
    return md(en_texto(hit)).replace("|", "/")


def recoger(datos: Any) -> List[Dict]:
    """Todas las pistas de unos informes, sin repetir: {cuenta, pagina, pista, fuentes, fecha}."""
    juntas: Dict[Tuple, Dict] = {}

    def _mirar(x: Any) -> None:
        if isinstance(x, dict):
            for p in de(x):
                fila = juntas.setdefault((p["cuenta"], p["pagina"], p["pista"]), {**p, "fuentes": [], "fecha": ""})
                fuente = str(x.get("grupo") or x.get("fuente") or x.get("foro") or "SOCRadar")
                if fuente not in fila["fuentes"]:
                    fila["fuentes"].append(fuente)
                fecha = next((str(x[k])[:10] for k in ("fecha", "log_date", "date") if x.get(k)), "")
                fila["fecha"] = max(fila["fecha"], fecha)
            for k, v in x.items():
                if k != CAMPO:
                    _mirar(v)
        elif isinstance(x, (list, tuple)):
            for v in x:
                _mirar(v)
    if activada():
        _mirar(datos)
    return sorted(juntas.values(), key=lambda f: (f["cuenta"], f["pagina"], f["pista"]))


def quitar_si_apagada(datos: Any) -> Any:
    """Lo guardado con la opción encendida no se arrastra después de apagarla. Mira también dentro."""
    pendientes = [] if activada() else [datos]
    while pendientes:
        x = pendientes.pop()
        if isinstance(x, dict):
            x.pop(CAMPO, None)
        pendientes += [v for v in (x.values() if isinstance(x, dict) else x) if isinstance(v, (dict, list))]
    return datos
