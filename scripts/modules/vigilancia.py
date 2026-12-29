#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Lista de vigilancia: buscar lo que nos interesa HOY, no solo el dominio.

El escaneo normal busca el dominio. En un incidente lo que hay que buscar es
otra cosa: el nombre de la herramienta que nos ataca, una huella, las IP de
los actores, el correo de una cuenta fraudulenta. Este módulo lee una lista
(`vigilancia.json`, fuera del repositorio) y busca cada elemento en todas las
capas de exposición que ya tiene la herramienta:

    buscadores .onion · foros (darkweb_onions.json) · pastes · GitHub ·
    IntelX · urlscan · leak sites de ransomware · Telegram

Tres reglas, las mismas que en el resto de la detección:

  1. Una coincidencia solo vale si el término aparece como PALABRA COMPLETA en
     el texto recuperado y no es el eco de nuestra propia búsqueda. Las fuentes
     que se leen como HTML pasan además una PRUEBA DE CONTROL: se les pregunta
     por una palabra inventada; si «la encuentran», devuelven eco y lo que
     digan se marca como no verificado.
  2. De un volcado solo se guarda lo nuestro. Las contraseñas se enmascaran y
     los correos ajenos se sustituyen; cuando hay contraseña de por medio el
     informe no enseña la dirección del volcado, solo «incluye contraseña: sí».
  3. Lo que se buscó y no dio nada también es un resultado: cada fuente deja
     constancia de qué términos buscó, cuáles no llegó a buscar y por qué.

No prueba ninguna credencial contra ningún sistema, no se registra en ningún
sitio y Telegram se lee siempre sin unirse (salvo que el operador lo active).
"""

import difflib
import hashlib
import html as html_mod
import ipaddress
import json
import math
import os
import re
import threading
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import quote_plus

import requests

from . import estado, pastes, pista_contrasena
from .ioc_extractor import (
    CLAVE_OCULTA, RE_CORREO, TEXTO_OCULTO, _clave_suelta, _sin_disfraz, extract_iocs, ocultar_credenciales,
)
from .utils import get_logger, is_valid_domain, leer_dominio, motivo_de_red, ocultar_secretos, run_parallel
from .vigilancia_cache import (  # noqa: F401 (también se usan desde aquí)
    Cache,
)
from .vigilancia_ip import (  # noqa: F401 (también se usan desde aquí)
    HUDSON, UA, _hudson, comprobar_ja3, enriquecer_ip, enriquecer_ips, herramientas_ja3, redes_comunes, resumen_ip,
    texto_ja3,
)
from .vigilancia_clases import (  # noqa: F401 (también se usan desde aquí)
    CLASES, TERMINOS_FRAUDE, _RE_FRAUDE, _RE_FRAUDE_FUERTE, _dedup, _marca, aparece, aplicar_contexto, clase_de,
    en_unicode, es_amplio, es_compuesto, exigir_contexto, graduar, separar_revisadas,
)
from .vigilancia_texto import (  # noqa: F401 (también se usan desde aquí)
    _md, a_html, a_markdown, donde, por_clase, sin_resultado, texto_denuncias,
)

log = get_logger()

ARCHIVO_ENV = "VIGILANCIA_FILE"
ARCHIVO_DEFECTO = "vigilancia.json"

# Orden = prioridad: si se acaba el tiempo de una fuente, lo primero ya se buscó.
TIPOS = ("terminos", "ja3", "correos", "usuarios", "dominios", "ips")
_SINGULAR = {"terminos": "termino", "ja3": "ja3", "correos": "correo",
             "usuarios": "usuario", "dominios": "dominio", "ips": "ip"}
_CLAVES = TIPOS + ("nombre", "desde", "contexto", "contexto_obligatorio", "descartar")


def _num(nombre: str, defecto: float) -> float:
    """Número de una variable de entorno; vacía o mal escrita = valor por defecto."""
    try:
        n = float(os.getenv(nombre, "").strip() or defecto)
        if math.isfinite(n):
            return n
    except ValueError:
        pass
    log.warning("   [!] %s no es un número: se usa %s", nombre, defecto)
    return float(defecto)


# ============================================================
# Lista
# ============================================================
def ruta_lista(ruta: str = None) -> str:
    return ruta or os.getenv(ARCHIVO_ENV, ARCHIVO_DEFECTO)


def cargar(ruta: str = None) -> Dict:
    """Lee la lista de vigilancia. Devuelve {} si no existe y {"ilegible": motivo} si no se entiende.

    Formato (todas las claves opcionales, ver `vigilancia.example.json`):
        {"nombre": "…", "desde": "AAAA-MM-DD",
         "terminos": [], "correos": [], "usuarios": [], "ips": [], "ja3": [], "dominios": [],
         "contexto_obligatorio": {"acme": ["acme.com", "cuenta"]},
         "descartar": [{"canal": "acme_cocinas", "motivo": "tienda homónima", "fecha": "AAAA-MM-DD"}]}

    `contexto_obligatorio`: para un término que también es una palabra corriente, al
    menos una de esas palabras tiene que salir junto a él; si no, es una mención suelta.
    `descartar`: coincidencias que alguien ya revisó. Cada regla lleva UNO de «id»,
    «url», «canal» o «patron», y opcionalmente «termino», «motivo» y «fecha». Lo
    descartado no desaparece: se cuenta aparte («revisadas»). Si un día trae
    contraseñas, solo una regla por «id» o «url» exacta lo sigue callando.
    """
    ruta = ruta_lista(ruta)
    if not os.path.isfile(ruta):
        return {}
    try:
        with open(ruta, encoding="utf-8-sig") as fh:
            crudo = json.load(fh)
        if not isinstance(crudo, dict):
            raise ValueError("tiene que ser un objeto JSON, como vigilancia.example.json")
    except (OSError, ValueError) as e:
        log.warning("   [!] Lista de vigilancia %s ilegible: %s", ruta, e)
        return {"ilegible": f"{ruta}: {ocultar_secretos(e)[:120]}"}      # no es lo mismo que no tener lista
    return normalizar(crudo)


_RE_SKYPE = re.compile(r"(?i)(?:8:)?live:[a-z0-9._\-]+")     # «live:.cid.…»: un usuario, no «usuario:contraseña»


def _clave_desconocida(clave: str) -> str:
    """Lo que se dice de una clave que no existe («correo», «términos»): lo que hay en ella no se busca."""
    igual = "".join(c for c in unicodedata.normalize("NFKD", clave.strip().lower()) if not unicodedata.combining(c))
    parecida = difflib.get_close_matches(igual, _CLAVES, 1, 0.7)
    return (f"la clave «{ocultar_credenciales(clave)[0][:60]}» no existe, y lo que contiene no se busca"
            + (f"; ¿es «{parecida[0]}»?" if parecida else f" (valen: {', '.join(_CLAVES)})"))


def _como_lista(valor) -> Optional[List]:
    """Un solo elemento escrito sin corchetes vale como lista de uno; None si es otra cosa."""
    if valor is None or isinstance(valor, list):
        return valor or []
    return [valor] if isinstance(valor, (str, int, float)) else None


def normalizar(crudo: Dict) -> Dict:
    """Limpia la lista: quita vacíos y repetidos, valida IP, correos y JA3."""
    if not isinstance(crudo, dict):
        return {}
    lista: Dict = {"nombre": str(crudo.get("nombre") or "").strip(),
                   "desde": str(crudo.get("desde") or "").strip(),
                   # Texto libre escrito por una persona: se copia tal cual al informe del incidente.
                   "contexto": " ".join(str(crudo.get("contexto") or "").split()),
                   "descartados": [], "descartar": [], "contexto_obligatorio": {}}
    lista["descartados"] += [_clave_desconocida(str(k)) for k in crudo if str(k) not in _CLAVES and not str(k).startswith("_")]
    reglas = crudo.get("descartar")
    for regla in [reglas] if isinstance(reglas, dict) else _como_lista(reglas) or []:
        r = _regla_descarte(regla)
        if r:
            lista["descartar"].append(r)
        else:
            lista["descartados"].append(f"descartar: {str(regla)[:80]}")
    contexto = crudo.get("contexto_obligatorio")
    if contexto and not isinstance(contexto, dict):
        lista["descartados"].append('contexto_obligatorio: tiene que ser {"término": ["palabra", …]}')
    for termino, palabras in (contexto.items() if isinstance(contexto, dict) else ()):
        limpias = [" ".join(str(w).split()) for w in _como_lista(palabras) or [] if str(w).strip()]
        if limpias:
            lista["contexto_obligatorio"][" ".join(str(termino).lower().split())] = limpias
        else:
            lista["descartados"].append(f"contexto_obligatorio: {termino}")
    for tipo in TIPOS:
        vistos, limpios, valores = set(), [], _como_lista(crudo.get(tipo))
        if valores is None:
            lista["descartados"].append(f"{tipo}: tiene que ser una lista entre corchetes")
        for v in valores or []:
            if isinstance(v, (dict, list)):
                lista["descartados"].append(f"{tipo}: {ocultar_credenciales(str(v))[0][:80]}")
                continue
            v = " ".join(str(v or "").split())
            if not v or v.startswith("#") or v.lower() in vistos:
                continue
            ok = True
            tapado = ocultar_credenciales(v)[0]
            if tipo == "ips":
                try:
                    ipaddress.ip_address(v)
                except ValueError:
                    ok = False
            elif (CLAVE_OCULTA in tapado or TEXTO_OCULTO in tapado) and not (tipo == "usuarios" and _RE_SKYPE.fullmatch(v)):      # un «correo:contraseña» se mandaría a buscar tal cual
                lista["descartados"].append(f"{tipo}: {tapado} (parece llevar una contraseña)")
                continue
            elif tipo == "correos":
                v = _sin_disfraz(v).lower()
                ok = bool(RE_CORREO.fullmatch(v))
            elif tipo == "ja3":
                v = v.lower()
                ok = bool(re.fullmatch(r"[0-9a-f]{32}", v))
            elif tipo == "dominios":
                v = leer_dominio(v.lstrip("@"))
                ok = is_valid_domain(v)
            elif len(v) < 3:
                ok = False      # dos letras casan con cualquier cosa
            if not ok:
                lista["descartados"].append(f"{tipo}: {tapado}")
                continue
            if v.lower() in vistos:
                continue
            vistos.add(v.lower())
            limpios.append(v)
        lista[tipo] = limpios
    # Un dominio con ñ o tilde se guarda como «xn--…», que es lo que entienden el DNS y las bases
    # de datos; en un foro o en Telegram la gente lo escribe con sus letras, y así se busca también.
    for d in lista["dominios"]:
        natural = en_unicode(d) if "xn--" in d else d
        if natural != d and natural.lower() not in {t.lower() for t in lista["terminos"]}:
            lista["terminos"].append(natural)
    return lista


def _regla_descarte(regla) -> Optional[Dict]:
    """Valida una regla de «descartar»; None si no dice con claridad qué descarta."""
    if isinstance(regla, str):
        regla = {"id": regla} if re.fullmatch(r"[0-9a-f]{16}", regla.strip()) else {}
    if not isinstance(regla, dict):
        return None
    claves = [k for k in ("id", "url", "canal", "patron") if str(regla.get(k) or "").strip()]
    if len(claves) != 1:
        return None
    k, v = claves[0], " ".join(str(regla[claves[0]]).split()).lower()
    if k == "canal":
        v = re.sub(r"^(https?://)?t\.me/(s/)?", "", v).strip("@/")
    if not v or (k == "patron" and len(v) < 4) or (k == "url" and not re.match(r"https?://[^/]+", v)):
        return None
    return {"por": k, "valor": v, "termino": str(regla.get("termino") or "").strip().lower(),
            "motivo": str(regla.get("motivo") or "").strip()[:200], "fecha": str(regla.get("fecha") or "").strip()[:10]}


def elementos(lista: Dict, tipos: Tuple[str, ...] = TIPOS) -> List[Dict]:
    """Lista plana [{valor, tipo}] en orden de prioridad."""
    out, vistos = [], set()
    for tipo in tipos:
        for v in (lista or {}).get(tipo) or []:
            if v.lower() not in vistos:
                vistos.add(v.lower())
                out.append({"valor": v, "tipo": _SINGULAR[tipo]})
    return out


def vacia(lista: Dict) -> bool:
    return not elementos(lista)


_NEGATIVA = (r"no\s+(?:results|matches|posts|threads)|nothing\s+(?:was\s+)?found|not\s+found|(?<![\d.,])0\s+(?:results|resultados)|"
             r"did\s+not\s+match|returned\s+no|sin\s+resultados|no\s+se\s+(?:ha\s+|han\s+)?encontr|ничего\s+не\s+найдено|"
             r"не\s+дал\s+результатов|keine\s+(?:ergebnisse|treffer)")
_RE_ECO = re.compile(
    r"(?i)(search(ed)?\s+(results?\s+)?for|results?\s+for|resultados?\s+(de|para)|buscando|you\s+searched|your\s+search|"
    r"результаты\s+поиска|" + _NEGATIVA + ")")


_RE_SIN_RESULTADOS = re.compile("(?i)(" + _NEGATIVA + ")")
# Lo que un buscador cuenta de sí mismo («0.02 seconds», «in 2,345,678 posts», «404»): no son cifras de un volcado.
_RE_CONTADORES = re.compile(
    r"(?i)(?<![\w$€.,])(?!0\s+(?:results|resultados)\b)(?:\d[\d.,]*\s*(?:s|ms|secs?|seconds?|segundos?|posts?|threads?|topics?|"
    r"temas?|foros?|forums?|hilos?|results?|resultados?|engines?|days?|pages?|p[áa]ginas?)|404)\b")


# Quien vende algo («25 days old, not found on other forums, 500$») tampoco habla de la búsqueda.
_RE_VENDE = re.compile(r"(?i)[$€]|\b(?:price|selling|vendo)\b|not\s+found\s+(?:else|any(?:where|\s+other)|(?:on|in)\s+(?:any\s+)?other)")


def es_eco(extracto: str, termino: str) -> bool:
    """True si el extracto es la página repitiendo lo que buscamos: «Resultados
    para X», «No se encontró X», o un texto que no contiene nada más que X."""
    t = re.escape(termino)
    eco, negativa = (rx.pattern.removeprefix("(?i)") for rx in (_RE_ECO, _RE_SIN_RESULTADOS))
    frase = rf"(?P<frase>{eco}[\s\W]{{0,12}})?"
    for m in re.finditer(frase + t + r"(?P<sep>[:;|~#]|-{2,})(?P<detras>[^\s:;|]{4,})", extracto or "", re.IGNORECASE):
        # «correo:contraseña»: aunque no haya nada más escrito, es justo lo que se busca. Pero en
        # «Resultados para X|Buscador» o «No results for X;lang=es» lo de detrás es de la página.
        # Y sin frase, «Foro|ejemplo.com|Buscar» es un menú, pero «ana@ejemplo.com|sirenita» no.
        detras, sep = m.group("detras"), m.group("sep")
        volcado = sep == ":" or sep.startswith("---") or (sep in ";|" and "@" in extracto[max(0, m.start() - 1):m.start("sep")])
        if (volcado and not m.group("frase")) or (_clave_suelta(detras)[0] and not re.match(r"[a-z_]+=", detras, re.IGNORECASE)):
            return False
    resto = re.sub(t, " ", extracto or "", flags=re.IGNORECASE)
    resto = re.sub(r"[\W_]+", " ", resto).strip()
    if len(resto) < 12:
        return True
    # «Search results for “X” · 2 services found · [anuncios]»: el texto es largo,
    # pero el término solo está en la frase que repite la consulta.
    sin_frase = re.sub(eco + r"[\s\W]{0,12}" + t, " ", extracto or "", flags=re.IGNORECASE)
    if not re.search(t, sin_frase, flags=re.IGNORECASE):
        return True
    # «X — no results»: una negativa corta lo es aunque el término vaya delante, si no hay cifras por medio:
    # «cuentas de X, 5400 líneas, 2FA not found en la mitad» no habla de la búsqueda.
    limpio = extracto or ""
    if not _RE_VENDE.search(limpio):
        limpio = _RE_CONTADORES.sub(" ", limpio)
    return (len(resto) < 160 and bool(re.search(rf"{t}[^\d$€]{{0,60}}(?:{negativa})|(?:{negativa})[^\d$€]{{0,60}}{t}", limpio, re.IGNORECASE))
            and not ocultar_credenciales(extracto)[1])


def sanear(texto: str, propios: List[str], ancho: int = 300, centro: str = "") -> Tuple[str, bool]:
    """Devuelve (extracto publicable, incluye_contraseña).

    Enmascara las contraseñas (nunca se guardan), sustituye los correos que no
    son nuestros y recorta alrededor de `centro` (el término hallado) o, si no se
    indica, de la primera aparición de algo nuestro.
    `propios`: términos y dominios vigilados; un correo se conserva si es uno de
    ellos o pertenece a uno de esos dominios.

    Se tapa ANTES de recortar: al revés, el corte podía dejar «@ejemplo.com:clave»
    sin el principio del correo y la contraseña salía entera.
    """
    from .darkweb_sources import _buscar_variante
    texto = texto or ""
    bajos = [p.lower() for p in propios if p]

    def _posicion(t: str) -> int:
        pos = _buscar_variante(t, centro) if centro else -1
        if pos < 0:
            bajo = t.lower()
            pos = min((bajo.find(p) for p in bajos if p in bajo), default=0)
        return pos

    def _es_nuestro(correo: str) -> bool:
        c = correo.lower()
        return c in bajos or any(c.endswith("@" + p) or c.endswith("." + p) for p in bajos if "." in p)

    margen, pos = 300, _posicion(texto)
    ini = max(0, pos - ancho // 3 - margen)
    trozo = texto[ini: pos + ancho + margen]
    if ini:                 # puede empezar a mitad de palabra: esa palabra no se enseña
        trozo = re.sub(r"^\S{1,%d}(?=\s)" % margen, "", trozo)
    trozo, _ = ocultar_credenciales(trozo)
    trozo = RE_CORREO.sub(lambda m: m.group(0) if _es_nuestro(m.group(0)) else "<otro correo>", trozo)
    trozo = re.sub(r"\s+", " ", trozo).strip()
    ini = max(0, _posicion(trozo) - ancho // 3)
    fin = ini + ancho
    hay_clave = False
    for m in re.finditer("|".join((CLAVE_OCULTA, TEXTO_OCULTO, "<otro correo>")), trozo):
        if m.start() < fin and m.end() > ini:       # ni media marca ni una contraseña callada
            ini, fin = min(ini, m.start()), max(fin, m.end())
            hay_clave = hay_clave or m.group(0) == CLAVE_OCULTA
    return trozo[ini:fin].strip(), hay_clave


def huella(hit: Dict) -> str:
    """Identificador estable de una coincidencia (para saber si ya se vio)."""
    base = f"{hit.get('termino', '').lower()}|{hit.get('fuente', '')}|{hit.get('url') or hit.get('extracto', '')[:120]}"
    if hit.get("capa") == "foros" and hit.get("incluye_contrasena"):
        # La url es la de la búsqueda, la misma para todos sus resultados: sin el texto, la credencial
        # se confundía con la mención inocente de encima. Solo lo pegado a cada contraseña: las visitas
        # y «hace 2 días» cambian a diario.
        base += "|" + "|".join(sorted(set(re.findall(
            r"(?:\S+\s+)?(?:[:;|,/=>-]+\s*)?" + re.escape(CLAVE_OCULTA) + r"|\S+" + re.escape(CLAVE_OCULTA),
            hit.get("extracto", "").lower()))))
    elif hit.get("capa") == "intelx" and not hit.get("url") and hit.get("fecha"):
        base += f"|{hit['fecha']}"          # muchos registros se llaman igual («Passwords.txt») o no tienen nombre
    return hashlib.sha1(base.encode("utf-8", "replace")).hexdigest()[:16]


def _iocs_del_extracto(h: Dict) -> Dict:
    """Indicadores de una coincidencia, sacados OTRA VEZ de su extracto ya tapado: los que trae
    guardados pueden ser de una versión que tomaba por dominio una contraseña con esa forma, y de
    aquí salen las búsquedas de la segunda vuelta."""
    return {k: sorted(v) for k, v in extract_iocs(h.get("extracto", "")).items() if v and k != "credenciales"}


def _hit(termino: Dict, capa: str, fuente: str, texto: str, propios: List[str], url: str = "",
         fecha: str = "", verificado: bool = True, nota: str = "", iocs: Dict = None, de: Dict = None) -> Dict:
    """Una coincidencia. `de`: el resultado del que sale `texto`, si ya venía tapado."""
    extracto, clave = sanear(texto, propios + [termino["valor"]], centro=termino["valor"])
    h = {"termino": termino["valor"], "tipo": termino["tipo"], "capa": capa, "fuente": fuente,
         "url": url, "fecha": (fecha or "")[:10], "extracto": extracto,
         "incluye_contrasena": clave, "verificado": bool(verificado), "nota": nota,
         "iocs": {k: v for k, v in (iocs or {}).items()
                  if k in ("onion", "dominios", "ips", "btc", "eth", "xmr", "cve") and v}}
    h["id"] = huella(h)
    if capa == "intelx" and h["fecha"]:
        h["id_previo"] = huella({**h, "fecha": ""})     # con el que se guardó antes de contar la fecha
    return pista_contrasena.heredar(h, de) if de else pista_contrasena.anotar(h, texto)


def _estado(fuente: str, buscados: List[str], pendientes: List[str] = None, estado_: str = "ok",
            motivo: str = "", n: int = 0, detalle: str = "", no_aplica: List[str] = None,
            hechas: int = None, previstas: int = None) -> Dict:
    """Cobertura de una fuente. `hechas`/`previstas` cuentan consultas reales (pareja
    foro-término, sitio…) cuando no coinciden con el número de términos."""
    buscados, pendientes = list(buscados), list(pendientes or [])
    motivo = ocultar_secretos(motivo)
    if estado_ == "omitida":
        consulta = estado.consulta(estado.NO_CONFIGURADO if motivo.startswith(("falta ", "ningún foro")) else estado.NO_COMPROBADO,
                                   motivo, 0, len(pendientes))
    elif estado_ == "error":
        consulta = estado.consulta(estado.NO_COMPROBADO, motivo, hechas or 0,
                                   previstas if previstas is not None else len(pendientes))
    else:
        consulta = estado.por_cobertura(len(buscados) if hechas is None else hechas,
                                        len(buscados) + len(pendientes) if previstas is None else previstas, motivo)
    out = {"fuente": fuente, "estado": estado_, "motivo": motivo, "detalle": detalle,
           "terminos_buscados": buscados, "terminos_pendientes": pendientes,
           "coincidencias": n, "consulta": consulta}
    if no_aplica:
        out["terminos_no_aplicables"] = list(no_aplica)     # la fuente no admite ese tipo de búsqueda
    return out


def _tor_vivo() -> bool:
    import socket
    try:
        with socket.create_connection(("127.0.0.1", 9050), timeout=3):
            return True
    except OSError:
        return False


# ============================================================
# Fuentes
# ============================================================
def _protegida(html: str) -> bool:
    """¿Es una página de «demuestra que eres humano» en vez del contenido pedido?
    Responde 200, así que sin mirarla pasaría por una página sin resultados."""
    from .darkweb_forums import _looks_blocked
    visible = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html or "")).strip()
    return len(visible) < 3000 and _looks_blocked(html)


def _sin_contestar(contestadas: int, pedidas: int) -> str:
    """Un término no está buscado del todo porque conteste UN buscador de trece."""
    return f"contestaron {contestadas} de {pedidas} búsquedas; el resto, sin respuesta o sin tiempo" if contestadas < pedidas else ""


def fuente_buscadores_onion(items: List[Dict], propios: List[str], ctx: Dict) -> Tuple[List[Dict], Dict]:
    nombre = "Buscadores .onion"
    if not ctx.get("tor"):
        return [], _estado(nombre, [], [i["valor"] for i in items], "omitida", "Tor no está en marcha (--tor)")
    from . import darkweb_sources as ds
    from .tor_utils import request_with_retry

    # Qué motores BUSCAN hoy: el mismo control que el escaneo del dominio (una palabra que
    # está en miles de servicios), y compartido con él. Preguntar por una palabra inventada
    # no servía: un motor que solo enseña su portada parecía «sin resultados».
    motores = ds.TOR_SEARCH_ENGINES
    vivos = [m for m, r in run_parallel(lambda m: ds.motor_comprobado(*m), motores, max_workers=len(motores),
                                        label="vig_motores", timeout=90) if isinstance(r, tuple) and r[0] == "ok"]
    previstas = len(items) * len(motores)
    if not vivos:
        return [], _estado(nombre, [], [i["valor"] for i in items], "error",
                           "ningún buscador respondió a la búsqueda de control", hechas=0, previstas=previstas)

    def _uno(tarea):
        item, (name, tmpl) = tarea
        ts = ds._tor_session(timeout=15)
        consulta = f'"{item["valor"]}"' if " " in item["valor"] else item["valor"]
        url = tmpl.format(q=quote_plus(consulta)) + ds._token_formulario(ts, name, tmpl)
        r = request_with_retry(ts, url, timeout=15, retries=1, accept_status=(200,))
        if r is None or _protegida(r.text):
            return None
        return [_hit(item, "buscadores_onion", f"tor_search:{name}", h["texto"], propios, url=h["enlace"], de=h)
                for h in ds._resultados_de_motor(r.text, name, tmpl, [item["valor"]], consulta)
                if not es_eco(h["texto"], item["valor"])]

    tareas = [(i, m) for i in items for m in vivos]
    hits, hechos = [], {}
    for (item, _m), res in run_parallel(_uno, tareas, max_workers=8, label="vig_onion",
                                         timeout=ctx["presupuestos"]["onion"]):
        if isinstance(res, list):
            hechos[item["valor"]] = hechos.get(item["valor"], 0) + 1
            hits.extend(res)
    buscados = [i["valor"] for i in items if hechos.get(i["valor"])]
    pendientes = [i["valor"] for i in items if not hechos.get(i["valor"])]
    motivos = [x for x in (f"{len(motores) - len(vivos)} buscador(es) no funcionan" if len(vivos) < len(motores) else "",
                           _sin_contestar(sum(hechos.values()), len(tareas))) if x]
    est = _estado(nombre, buscados, pendientes, "ok" if not motivos else "parcial", "; ".join(motivos),
                  len(hits), detalle=f"{len(vivos)} de {len(motores)} buscadores respondían: "
                                     + ", ".join(n for n, _ in vivos),
                  hechas=sum(hechos.values()), previstas=previstas)
    est["fuentes_caidas"] = [f"tor_search:{m[0]}" for m in motores if m not in vivos]
    return hits, est


def _probar_foro(foro: Dict) -> str:
    """Prueba de vida y de eco con UNA consulta: "vivo", "eco" (repite la consulta) o el
    motivo por el que no se puede buscar. La hace `darkweb_forums.probar_foros`, con las
    mismas reglas que la búsqueda. Sin esto, un foro caído contaba como «sin menciones»."""
    from . import darkweb_forums as df
    r = df.probar_foros([foro])[foro["name"]]
    return ("eco" if r["eco"] else "vivo") if r["responde"] else (r["motivo"] or "no responde")


def fuente_foros(items: List[Dict], propios: List[str], ctx: Dict) -> Tuple[List[Dict], Dict]:
    nombre = "Foros (darkweb_onions.json)"
    import queue
    from .darkweb_forums import IMPOSIBLE, SIN_VER, accesibles, con_direccion_imposible, consultar_foro, load_forum_targets
    todos = load_forum_targets()
    foros = accesibles(todos, tor=bool(ctx.get("tor")))
    imposibles = [f["name"] for f in con_direccion_imposible(todos)]
    sin = [f["name"] for f in todos if f not in foros and f["name"] not in imposibles]
    if not foros:
        return [], _estado(nombre, [], [i["valor"] for i in items], "omitida",
                           "ningún foro con dirección accesible (rellenar darkweb_onions.json / --tor)",
                           detalle=", ".join(f"{n}: {IMPOSIBLE}" for n in imposibles))

    # Control de todos a la vez (en serie se llevaba un minuto): quién contesta hoy y
    # quién repite la consulta. El que no contesta queda fuera y se dice.
    situacion = {f["name"]: "vivo" for f in foros}
    if ctx.get("control", True):
        situacion = {f["name"]: "no responde" for f in foros}
        for f, res in run_parallel(_probar_foro, foros, max_workers=len(foros), label="vig_foros_control", timeout=120):
            situacion[f["name"]] = res if isinstance(res, str) else "no responde"
    vivos = [f for f in foros if situacion[f["name"]] in ("vivo", "eco")]
    fuera = {**{f["name"]: situacion[f["name"]] for f in foros if f not in vivos}, **{n: IMPOSIBLE for n in imposibles}}
    previstas = len(items) * (len(foros) + len(imposibles))
    nota_sin = f". Sin dirección: {', '.join(sin)}" if sin else ""
    if not vivos:
        return [], _estado(nombre, [], [i["valor"] for i in items], "error", "ningún foro respondió al control",
                           detalle=", ".join(f"{n}: {m}" for n, m in fuera.items()) + nota_sin,
                           hechas=0, previstas=previstas)

    cache: Cache = ctx["cache"]
    fin = time.monotonic() + ctx["presupuestos"]["foros"]
    cerrojo = threading.Lock()
    respuestas: Dict[Tuple[str, str], List[Dict]] = {}
    nuevas: set = set()
    sin_listar: Dict[str, int] = {}             # foro → menciones leídas y no guardadas (sin contraseña)
    recortados: Dict[str, List[str]] = {}       # foro → términos con resultados que no se dejan ver
    seguidos = {f["name"]: 0 for f in vivos}
    colas: Dict[str, "queue.Queue"] = {}
    for f in vivos:
        colas[f["name"]] = queue.Queue()
        pendientes_foro = []
        for i in items:
            ya = cache.leer("foros", f"{f['name']}|{i['valor']}")
            if ya is not None:
                respuestas[(f["name"], i["valor"])] = ya
            else:
                pendientes_foro.append(i)
        # Primero lo que lleva más tiempo sin preguntarse en ESTE foro (en empate, el
        # orden de la lista): un foro lento que no da para todo rota entre escaneos.
        for i in sorted(pendientes_foro, key=lambda i: max(cache.ultimo(x, f"{f['name']}|{i['valor']}")[0]
                                                           for x in ("foros", "foros_recortado"))):
            colas[f["name"]].put(i)

    def _limpio(h: Dict, valor: str) -> Optional[Dict]:
        extracto = h.get("extracto", "")
        cortado = False
        if not aparece(extracto, valor):
            # El extracto viene recortado a 300 caracteres por el principio: la mención
            # puede quedar fuera. Se conserva como pista en vez de perderla.
            if len(extracto) < 290:
                return None
            cortado = True
        elif es_eco(extracto, valor):
            return None
        return pista_contrasena.heredar({"extracto": ocultar_credenciales(extracto)[0], "url": h.get("url", ""),
                                         "cortado": cortado, "iocs": _iocs_del_extracto(h)}, h)

    def _atender(foro):
        """Un hilo dedicado a UN foro: uno lento solo gasta su propio tiempo."""
        cola = colas[foro["name"]]
        while time.monotonic() < fin and seguidos[foro["name"]] < FALLOS_SEGUIDOS:
            try:
                item = cola.get_nowait()
            except queue.Empty:
                return
            try:
                r = consultar_foro(foro, "", [item["valor"]])
            except Exception as e:  # noqa: BLE001
                log.debug("foro %s: %s", foro["name"], ocultar_secretos(e)[:80])
                r = {"hits": [], "pendientes": {item["valor"]: "error"}}
            motivo = r["pendientes"].get(item["valor"], "") if not r["hits"] else ""
            if motivo.endswith(SIN_VER):            # el foro va bien; es ESTE término el que hay que mirar a mano
                seguidos[foro["name"]] = 0
                with cerrojo:
                    recortados.setdefault(foro["name"], []).append(item["valor"])
                cache.guardar("foros_recortado", f"{foro['name']}|{item['valor']}", 1)
                continue
            if motivo:                              # bloqueo o sin respuesta: NO es «sin menciones»
                seguidos[foro["name"]] += 1
                continue
            seguidos[foro["name"]] = 0
            if r.get("sin_listar"):
                with cerrojo:
                    sin_listar[foro["name"]] = sin_listar.get(foro["name"], 0) + r["sin_listar"]
            limpios = [x for x in (_limpio(h, item["valor"]) for h in r["hits"]) if x]
            with cerrojo:
                respuestas[(foro["name"], item["valor"])] = limpios
                nuevas.add((foro["name"], item["valor"]))

    por_foro = max(1, int(_num("VIGILANCIA_FOROS_HILOS", 2)))
    run_parallel(_atender, [f for f in vivos for _ in range(por_foro)], max_workers=len(vivos) * por_foro,
                 label="vig_foros", timeout=ctx["presupuestos"]["foros"] + 5)
    with cerrojo:
        hechas, nuevas = dict(respuestas), set(nuevas)
        recortados = {n: list(v) for n, v in recortados.items()}
    # Un foro que se cae o bloquea a mitad devuelve lo mismo que uno sin menciones: se
    # le vuelve a preguntar al acabar y, si ya no contesta, sus «nada» no se creen.
    caidos_luego = []
    if ctx.get("control", True):
        dudosos = [f for f in vivos if any(k[0] == f["name"] and not hechas[k] for k in nuevas)]
        final = {f["name"]: r for f, r in run_parallel(_probar_foro, dudosos, max_workers=len(dudosos) or 1,
                                                       label="vig_foros_control", timeout=120)}
        caidos_luego = [f["name"] for f in dudosos if final.get(f["name"]) not in ("vivo", "eco")]
        for k in [k for k in nuevas if k[0] in caidos_luego and not hechas[k]]:
            nuevas.discard(k)
            del hechas[k]
    for foro_, valor in nuevas:
        cache.guardar("foros", f"{foro_}|{valor}", hechas[(foro_, valor)])

    hits = []
    for f in vivos:
        for item in items:
            for h in hechas.get((f["name"], item["valor"])) or []:
                eco = situacion[f["name"]] == "eco"
                notas = ["el foro repite la consulta: revisar a mano" if eco else "",
                         "el extracto está recortado y no llega a la mención: abrir la página" if h.get("cortado") else ""]
                hits.append(_hit(item, "foros", f"foro:{f['name']}", h.get("extracto", ""), propios, url=h.get("url", ""),
                                 verificado=not eco and not h.get("cortado"), nota="; ".join(n for n in notas if n),
                                 iocs=_iocs_del_extracto(h), de=h))
    # Un término cuenta como buscado cuando han contestado TODOS los foros vivos.
    buscados = [i["valor"] for i in items if all((f["name"], i["valor"]) in hechas for f in vivos)]
    pendientes = [i["valor"] for i in items if i["valor"] not in buscados]
    contestadas = {f["name"]: sum(1 for i in items if (f["name"], i["valor"]) in hechas) for f in vivos}
    cortados = [n for n, k in seguidos.items() if k >= FALLOS_SEGUIDOS or n in caidos_luego]
    motivos = [x for x in (f"{len(fuera)} foro(s) no contestan" if fuera else "",
                           f"dejaron de contestar a mitad: {', '.join(cortados)}" if cortados else "",
                           "hay resultados recortados que no enseñan el término, mirar a mano: "
                           + "; ".join(f"{n} ({', '.join(v)})" for n, v in recortados.items()) if recortados else "",
                           "se agotó el tiempo" if pendientes and time.monotonic() >= fin else "") if x]
    est = _estado(nombre, buscados, pendientes, "ok" if not pendientes and not fuera else "parcial",
                         "; ".join(motivos), len(hits),
                         detalle="Términos contestados por foro: "
                                 + ", ".join(f"{n} {k}/{len(items)}" for n, k in contestadas.items())
                                 + "".join(f", {n} ({m})" for n, m in fuera.items()) + nota_sin
                                 + "".join(f". {n}: {k} menciones más, sin contraseña, no se listan" for n, k in sin_listar.items()),
                         hechas=sum(contestadas.values()), previstas=previstas)
    est["fuentes_caidas"] = [f"foro:{n}" for n in fuera]
    return hits, est


def fuente_pastes(items: List[Dict], propios: List[str], ctx: Dict) -> Tuple[List[Dict], Dict]:
    nombre = "Sitios de pastes"
    sitios = pastes.sitios(bool(ctx.get("tor")))
    if not sitios:
        return [], _estado(nombre, [], [i["valor"] for i in items], "omitida", pastes.SIN_SITIOS)
    # Solo cuentan los sitios cuyo buscador funciona (control positivo y negativo):
    # los que devuelven la misma página para todo no «buscan sin resultado», no buscan.
    vivos = [s for s, ok in run_parallel(lambda s: pastes.con_buscador(s[0], s[1]), sitios,
                                         max_workers=6, label="vig_pastes_control", timeout=90) if ok is True]
    if not vivos:
        return [], _estado(nombre, [], [i["valor"] for i in items], "error",
                           f"ninguno de los {len(sitios)} sitios de pastes tiene un buscador que funcione "
                           "(control con una palabra común y otra inventada); los pastes archivados se cubren con IntelX",
                           detalle="Sitios probados: " + ", ".join(s[0] for s in sitios))

    def _uno(tarea):
        item, sitio = tarea
        res = pastes.buscar(sitio[0], sitio[1], item["valor"], 1)
        if res is None:
            return None
        if res.total > res.vistos:
            recortados.append(item["valor"])
        return [_hit(item, "pastes", f"paste:{sitio[0]}", h.get("extracto", ""), propios, url=h.get("url", ""),
                     fecha=h.get("fecha", ""), de=h) for h in res.hits]

    hits, hechos, contestadas = [], set(), 0
    recortados: List[str] = []
    for (item, _s), res in run_parallel(_uno, [(i, s) for i in items for s in vivos], max_workers=6,
                                         label="vig_pastes", timeout=ctx["presupuestos"]["pastes"]):
        if isinstance(res, list):
            hechos.add(item["valor"])
            contestadas += 1
            hits.extend(res)
    pendientes = [i["valor"] for i in items if i["valor"] not in hechos]
    motivos = [x for x in (f"{len(sitios) - len(vivos)} sitio(s) sin un buscador que funcione" if len(vivos) < len(sitios) else "",
                           _sin_contestar(contestadas, len(items) * len(vivos))) if x]
    est = _estado(nombre, [i["valor"] for i in items if i["valor"] in hechos], pendientes,
                  "ok" if not motivos else "parcial", "; ".join(motivos),
                  len(hits), detalle=f"{len(vivos)} de {len(sitios)} sitios respondían: "
                                     + ", ".join(s[0] for s in vivos)
                                     + (". " + _aviso_recorte(recortados, "se leen los primeros por relevancia") if recortados else ""),
                  hechas=contestadas, previstas=len(items) * len(sitios))
    est["fuentes_caidas"] = [f"paste:{s[0]}" for s in sitios if s not in vivos]
    return hits, est


def _pedir_con_paciencia(url: str, espera_max: float = 75, intentos: int = 3, **kw) -> requests.Response:
    """GET que respeta el límite de peticiones: ante un 403/429 con plazo de espera
    aguanta ese plazo y repite. La cuota de búsqueda de GitHub es por minuto y la
    comparten la lista de vigilancia y el escaneo de los dominios."""
    for n in range(intentos):
        r = requests.get(url, **kw)
        if r.status_code not in (403, 429) or n == intentos - 1:
            return r
        cab = getattr(r, "headers", None) or {}
        try:
            espera = float(cab.get("Retry-After") or 0)
            if not espera and str(cab.get("X-RateLimit-Remaining", "")) == "0":
                espera = float(cab.get("X-RateLimit-Reset") or 0) - time.time() + 1
        except ValueError:
            espera = 0
        if not 0 < espera <= espera_max:
            return r                # sin plazo o demasiado largo: es la clave o la cuota del día
        time.sleep(espera)
    return r


# Tras tantos fallos seguidos se deja la fuente: está caída, no es un tropiezo.
FALLOS_SEGUIDOS = 3
# Lo más que espera la fuente «github» a que acabe la búsqueda de la organización.
ESPERA_GITHUB_S = 300


def _aviso_recorte(recortados: List[str], que: str) -> str:
    return (f"Hay más resultados de los que se leen en: {', '.join(recortados[:12])}"
            + ("…" if len(recortados) > 12 else "") + f" ({que}). ") if recortados else ""


def fuente_github(items: List[Dict], propios: List[str], ctx: Dict) -> Tuple[List[Dict], Dict]:
    nombre = "GitHub (código y repositorios públicos)"
    token = os.getenv("GITHUB_TOKEN", "")
    if not token:
        return [], _estado(nombre, [], [i["valor"] for i in items], "omitida", "falta GITHUB_TOKEN")
    if ctx.get("github") is not None:
        try:        # la búsqueda de la organización gasta la misma cuota (unas 10 por minuto): primero ella
            ctx["github"].resultado(ESPERA_GITHUB_S)
        except Exception as e:  # noqa: BLE001
            log.debug("búsqueda de la organización en GitHub: %s", ocultar_secretos(e)[:80])
    org = os.getenv("GITHUB_ORG", "").strip().lower()
    cache: Cache = ctx["cache"]
    tope = ctx["topes"]["github"]
    cab = {"Authorization": f"Bearer {token}", "X-GitHub-Api-Version": "2022-11-28",
           "Accept": "application/vnd.github.text-match+json"}

    def _consultar(item: Dict) -> Dict:
        """Todo lo que GitHub da de un término. Lanza si alguna parte no contestó."""
        t = item["valor"]
        crudo: Dict = {"codigo": [], "repos": [], "total": 0, "leidos": 0}
        # Una IP o una huella salen en cientos de listas de bloqueo: con unas pocas basta.
        cuantos = 15 if item["tipo"] in ("ip", "ja3") else 50
        r = _pedir_con_paciencia("https://api.github.com/search/code", headers=cab,
                                 params={"q": f'"{t}"' + (f" -org:{org}" if org else ""), "per_page": cuantos}, timeout=25)
        if r.status_code != 200:
            raise _Rechazo(f"GitHub respondió {r.status_code}", r.status_code in (401, 403, 429))
        d = r.json()
        crudo["total"], crudo["incompleto"] = int(d.get("total_count") or 0), bool(d.get("incomplete_results"))
        for it in d.get("items") or []:
            frag = " … ".join(m.get("fragment", "") for m in it.get("text_matches") or [])
            crudo["codigo"].append(pista_contrasena.anotar(
                {"repo": (it.get("repository") or {}).get("full_name", ""), "ruta": it.get("path", ""),
                 "url": it.get("html_url", ""), "texto": ocultar_credenciales(frag[:1500])[0]},
                pista_contrasena.fragmento(frag[:1500]), campo="texto"))
        crudo["leidos"] = len(crudo["codigo"])
        if item["tipo"] in ("termino", "usuario"):
            r2 = _pedir_con_paciencia("https://api.github.com/search/repositories", headers=cab,
                                      params={"q": f'"{t}" in:name,description,readme', "per_page": 10}, timeout=25)
            if r2.status_code != 200:
                raise _Rechazo(f"GitHub (repositorios) respondió {r2.status_code}", r2.status_code in (401, 403, 429))
            for it in r2.json().get("items") or []:
                crudo["repos"].append({"repo": it.get("full_name", ""), "url": it.get("html_url", ""),
                                       "texto": f"{it.get('full_name', '')} — {it.get('description') or ''}",
                                       "fecha": (it.get("created_at") or "")[:10]})
        return crudo

    crudos, buscados, pendientes, motivo, _g = _consultar_todos("github", items, cache, tope, _consultar,
                                                               ctx.get("pausa_github", 6.5))
    hits, recortados = [], []
    for item in items:
        t = item["valor"]
        crudo = crudos.get(t.lower())
        if crudo is None:
            continue
        if crudo.get("total", 0) > crudo.get("leidos", 0) or crudo.get("incompleto"):
            recortados.append(t)
        for c in crudo.get("codigo") or []:
            if org and c.get("repo", "").lower().startswith(org + "/"):
                continue        # nuestro propio código no es una fuga
            if aparece(c.get("texto", ""), t):
                hits.append(_hit(item, "github", "github:código", c["texto"], propios, url=c.get("url", ""),
                                 nota=f"{c.get('repo')}:{c.get('ruta')}", de=c))
        for c in crudo.get("repos") or []:
            if org and c.get("repo", "").lower().startswith(org + "/"):
                continue
            if aparece(c.get("texto", ""), t):
                hits.append(_hit(item, "github", "github:repositorio", c["texto"], propios, url=c.get("url", ""),
                                 fecha=c.get("fecha", "")))
    return hits, _estado(nombre, buscados, pendientes, "ok" if not pendientes else "parcial", motivo, len(hits),
                         detalle=_aviso_recorte(recortados, "se leen los primeros por relevancia"))


class _Rechazo(Exception):
    """Respuesta de una fuente que no es un resultado. `cortar`: no insistir hoy."""

    def __init__(self, motivo: str, cortar: bool = False):
        super().__init__(motivo)
        self.cortar = cortar


def _consultar_todos(fuente: str, items: List[Dict], cache: "Cache", tope: int, consultar: Callable[[Dict], object],
                     pausa: float) -> Tuple[Dict[str, object], List[str], List[str], str, int]:
    """Bucle común de las API con cuota: caché del día, tope, y ningún fallo se da
    por «sin resultados». Un tropiezo suelto deja pendiente ese término y sigue con
    los demás; un rechazo de la clave o de la cuota, o varios fallos seguidos, corta.
    Devuelve (respuestas por término, buscados, pendientes, motivo, consultas gastadas)."""
    crudos: Dict[str, object] = {}
    buscados, pendientes, motivos, gastadas, seguidos, cortada, por_tope = [], [], [], 0, 0, False, False
    for item in items:
        t = item["valor"]
        crudo = cache.leer(fuente, t)
        if crudo is None:
            if cortada or gastadas >= tope:
                por_tope = por_tope or not cortada
                pendientes.append(t)
                continue
            gastadas += 1
            try:
                crudo = consultar(item)
                seguidos = 0
            except Exception as e:  # noqa: BLE001
                seguidos += 1
                cortada = getattr(e, "cortar", False) or seguidos >= FALLOS_SEGUIDOS
                texto = str(e) if isinstance(e, _Rechazo) else f"error de red: {motivo_de_red(e, 80)}"
                motivos.append(texto)
                pendientes.append(t)
                continue
            finally:
                time.sleep(pausa)
            cache.guardar(fuente, t, crudo)
        crudos[t.lower()] = crudo
        buscados.append(t)
    if por_tope:
        motivos.append(f"tope de {tope} consultas por ejecución")
    return crudos, buscados, pendientes, "; ".join(dict.fromkeys(motivos)), gastadas


# ============================================================
# IntelX
# ============================================================
# IntelX solo admite selectores «fuertes» (documentación oficial de su API): correo,
# dominio, URL, IP, CIDR, teléfono, cartera de Bitcoin, UUID… Un término corriente
# («acme checker») o un alias se rechazan y aun así gastan una consulta de la cuota
# diaria: no se mandan. Un JA3 (32 hexadecimales) lo acepta como UUID.
_RE_SELECTOR = re.compile(
    r"(?i)(?:https?://\S+|(?:\*\.)?(?:[a-z0-9_\-]+\.)+[a-z]{2,24}|[a-z0-9._%+\-]+@(?:[a-z0-9\-]+\.)+[a-z]{2,24}|"
    r"[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})")


_CERROJO_GASTO = threading.Lock()


def intelx_gastadas(cache: "Cache") -> int:
    """Consultas de IntelX hechas hoy (la cuota se repone a medianoche UTC), sumando
    las que haya apuntado otro consumidor en el disco."""
    clave = "intelx_gasto|" + time.strftime("%Y-%m-%d", time.gmtime())
    return max(int((d.get(clave) or {}).get("v") or 0) for d in (cache.datos, cache._de_disco()))


def intelx_cuota_dia() -> int:
    return int(_num("VIGILANCIA_INTELX_DIA", 45))


def intelx_apuntar(cache: "Cache") -> None:
    """Suma una consulta al gasto del día y lo escribe ya: la lista de vigilancia y
    los escaneos de dominio gastan de la misma cuota, a veces a la vez."""
    with _CERROJO_GASTO:
        cache.guardar("intelx_gasto", time.strftime("%Y-%m-%d", time.gmtime()), intelx_gastadas(cache) + 1)
        cache.volcar()


def intelx_admite(valor: str) -> bool:
    """¿IntelX puede buscar esto, o lo rechazaría por genérico?"""
    if _RE_SELECTOR.fullmatch(valor or ""):
        return True
    try:
        ipaddress.ip_network(valor, strict=False)
        return True
    except ValueError:
        return False


def _medio_intelx(cubo: str, media=None) -> str:
    """Qué es un registro, según el CUBO en el que está. El campo «media» solo dice
    el formato (24 = fichero de texto): clasificando por él, cualquier .txt de una web
    pública salía como «volcado»."""
    c = str(cubo or "").lower()
    for prefijo, medio in (("leaks", "volcado"), ("pastes", "paste"), ("darknet", "dark web"), ("web", "web"),
                           ("dns", "dns"), ("whois", "dns"), ("usenet", "usenet"), ("documents", "documento")):
        if c == prefijo or c.startswith(prefijo + "."):
            return medio
    if not c:
        return "paste" if media in (1, 2) else ("foro" if media in (3, 4, 5, 6, 7) else "otro")
    return "otro"


def intelx_consultar(termino: str, limite: int = 100, plazo: float = 30.0) -> Dict:
    """Una búsqueda completa en IntelX. La usan la lista de vigilancia y quien quiera
    preguntar por un dominio suelto.

    Devuelve {"registros": [...], "completa": bool, "recortado": bool} o lanza
    `_Rechazo`. Lee resultados HASTA que el servicio dice que ha terminado: con una
    sola lectura a los pocos segundos, «todavía no hay» parecía «no hay».
    """
    clave = os.getenv("INTELX_API_KEY", "")
    if not clave:
        raise _Rechazo("falta INTELX_API_KEY", True)
    base = os.getenv("INTELX_BASE", "https://free.intelx.io").rstrip("/")
    cab = {"x-key": clave, "User-Agent": UA}
    sid = ""
    for intento in range(3):
        r = requests.post(f"{base}/intelligent/search", headers=cab,
                          json={"term": termino, "maxresults": limite, "media": 0, "target": 0, "timeout": 20,
                                "datefrom": "", "dateto": "", "sort": 4, "terminate": [], "sidfilter": []}, timeout=25)
        if r.status_code == 402:
            raise _Rechazo("IntelX: cuota diaria agotada (HTTP 402); se repone a medianoche UTC", True)
        if r.status_code in (401, 403, 429):
            raise _Rechazo(f"IntelX respondió {r.status_code} (clave, plan o límite)", True)
        if r.status_code != 200:
            raise _Rechazo(f"IntelX respondió {r.status_code}")
        d = r.json()
        if d.get("softselectorwarning") or d.get("status") == 1:
            raise _Rechazo("IntelX no admite este término (demasiado genérico)")
        if d.get("status") == 2:                # demasiadas búsquedas a la vez con esta clave
            time.sleep(5)
            continue
        sid = str(d.get("id") or "")
        break
    if not sid:
        raise _Rechazo("IntelX no aceptó la búsqueda (demasiadas a la vez)")

    registros: List[Dict] = []
    fin, terminada, vistos = time.monotonic() + plazo, False, set()
    while len(registros) < limite:
        time.sleep(2)
        r = requests.get(f"{base}/intelligent/search/result", headers=cab,
                         params={"id": sid, "limit": limite - len(registros)}, timeout=25)
        if r.status_code != 200:
            raise _Rechazo(f"IntelX respondió {r.status_code} al leer los resultados", r.status_code in (401, 402, 403, 429))
        d = r.json()
        for rec in d.get("records") or []:
            ident = rec.get("systemid") or (rec.get("name"), rec.get("date"), rec.get("bucket"))
            if ident in vistos:
                continue
            vistos.add(ident)
            cubo = str(rec.get("bucket") or "")
            registros.append({"nombre": str(rec.get("name") or "")[:160], "fecha": str(rec.get("date") or "")[:10],
                              "medio": _medio_intelx(cubo, rec.get("media")), "cubo": cubo})
        # 0 = hay resultados, puede haber más · 1 = no hay más · 2 = búsqueda desconocida · 3 = aún nada
        situacion = d.get("status")
        if situacion == 1:
            terminada = True
            break
        if situacion not in (0, 3):
            raise _Rechazo(f"IntelX perdió la búsqueda (estado {situacion})")
        if time.monotonic() >= fin:
            break
    if not terminada:
        try:            # liberar la búsqueda: hay un máximo de búsquedas abiertas por clave
            requests.get(f"{base}/intelligent/search/terminate", headers=cab, params={"id": sid}, timeout=10)
        except Exception:  # noqa: BLE001
            pass
    recortado = len(registros) >= limite
    if not terminada and not registros:
        raise _Rechazo("IntelX no terminó la búsqueda a tiempo")
    return {"registros": registros, "completa": terminada or recortado, "recortado": recortado}


def _orden_intelx(items: List[Dict], propios: List[str], cache: "Cache") -> List[Dict]:
    """Los dominios propios SIEMPRE primero (que nuestro acceso salga en un fichero de
    contraseñas robadas es la señal más valiosa) y detrás el resto, empezando por lo
    que lleva más tiempo sin consultarse: lo que hoy no cabe, mañana va delante."""
    nuestros = {p.lower() for p in propios if "@" not in p}
    rango = {"dominio": 0, "correo": 1, "ip": 2, "termino": 3, "usuario": 4, "ja3": 5}
    return sorted(items, key=lambda i: (0 if i["tipo"] == "dominio" and i["valor"].lower() in nuestros else 1,
                                        cache.ultimo("intelx", i["valor"])[0], rango.get(i["tipo"], 9)))


def _intelx_ya_vistos(cache: "Cache", dominio: str, registros: List[Dict], entera: bool,
                      grabar: bool = True) -> List[Dict]:
    """Registros de un dominio propio vistos otros días que hoy no salen en la respuesta.

    IntelX solo enseña los más recientes: cuando la respuesta llega recortada, un fichero de
    contraseñas antiguo deja de salir porque lo empujan otros nuevos, no porque ya no exista.
    Igual si la búsqueda se quedó a medias o hoy no se ha podido hacer (`grabar` falso). Si la
    respuesta llega entera, IntelX ha quitado lo que falta: de los volcados se conserva un año, porque
    que ya no se enseñe el fichero no devuelve las contraseñas robadas."""
    def _clave(r):
        return (r.get("nombre"), r.get("cubo"), r.get("fecha"))
    hoy = time.strftime("%Y-%m-%d")
    actuales = {_clave(r) for r in registros}
    guardados = cache.ultimo("intelx_visto", dominio)[1]
    guardados = guardados if isinstance(guardados, list) else []
    faltan = [r for r in guardados if isinstance(r, dict) and _clave(r) not in actuales]
    if entera:
        hace_un_ano = time.strftime("%Y-%m-%d", time.localtime(time.time() - 365 * 86400))
        faltan = [{**r, "retirado": True} for r in faltan
                  if _medio_intelx(r.get("cubo", "")) == "volcado" and str(r.get("visto") or "") >= hace_un_ano]
    if grabar:
        cache.guardar("intelx_visto", dominio, ([{**r, "visto": hoy} for r in registros] + faltan)[:3000])
    return faltan


def fuente_intelx(items: List[Dict], propios: List[str], ctx: Dict) -> Tuple[List[Dict], Dict]:
    nombre = "IntelX (pastes, foros y dark web archivados)"
    if not os.getenv("INTELX_API_KEY", ""):
        return [], _estado(nombre, [], [i["valor"] for i in items], "omitida", "falta INTELX_API_KEY")
    cache: Cache = ctx["cache"]
    no_aplica = [i["valor"] for i in items if not intelx_admite(i["valor"])]
    utiles = _orden_intelx([i for i in items if intelx_admite(i["valor"])], propios, cache)
    # Cuota del día (se repone a medianoche UTC): se cuenta entre ejecuciones y se
    # guarda sitio para los dominios propios que hoy no se hayan mirado todavía.
    gastadas_hoy = intelx_gastadas(cache)
    aqui = {i["valor"].lower() for i in items}
    reserva = sum(1 for p in {p.lower() for p in propios if "@" not in p and "." in p}
                  if p not in aqui and cache.leer("intelx", p) is None)
    libres = int(ctx["topes"].get("intelx_dia", 45)) - gastadas_hoy
    tope = max(0, min(ctx["topes"]["intelx"], libres - min(reserva, 10)))
    limite = int(ctx["topes"].get("intelx_resultados", 100))
    a_medias: List[str] = []
    parciales: Dict[str, List[Dict]] = {}

    def _consultar(item: Dict) -> List[Dict]:
        # El escaneo de un dominio puede haber preguntado esto mismo hace un momento.
        ya = cache._de_disco().get(f"intelx|{item['valor'].lower()}")
        if cache.vigente(ya) and isinstance(ya.get("v"), list):
            return ya["v"]
        intelx_apuntar(cache)
        r = intelx_consultar(item["valor"], limite)
        if not r["completa"]:
            parciales[item["valor"].lower()] = r["registros"]
            raise _Rechazo("IntelX no terminó alguna búsqueda a tiempo: se enseña lo que llegó")
        return r["registros"]

    crudos, buscados, pendientes, motivo, _g = _consultar_todos("intelx", utiles, cache, tope, _consultar,
                                                               ctx.get("pausa_intelx", 1.0))
    if f"tope de {tope} consultas" in motivo and tope < ctx["topes"]["intelx"]:
        motivo = motivo.replace(f"tope de {tope} consultas por ejecución",
                                f"quedaban {tope} consultas de la cuota diaria")

    nuestros = {p.lower() for p in propios}
    hits, recortados, conservados, fechas, de_antes = [], [], [], {}, {}
    for item in utiles:
        t = item["valor"]
        registros, fecha_previa = crudos.get(t.lower()), ""
        if registros is None and t.lower() in parciales:
            registros = parciales[t.lower()]
            a_medias.append(t)
        elif registros is None:
            cuando, registros = cache.ultimo("intelx", t)
            if cuando:
                fecha_previa = time.strftime("%Y-%m-%d", time.localtime(cuando))
                fechas[t] = fecha_previa
                conservados.append(t)
        elif len(registros) >= limite:
            recortados.append(t)
        if registros is not None and item["tipo"] == "dominio" and t.lower() in nuestros:
            entera = t.lower() in crudos and t not in recortados
            viejos = _intelx_ya_vistos(cache, t, registros, entera, grabar=not fecha_previa)
            if viejos:
                de_antes[t] = len(viejos)
                registros = registros + viejos
        for rec in registros or []:
            medio = _medio_intelx(rec.get("cubo", "")) if rec.get("cubo") else rec.get("medio", "otro")
            # La web pública y los censos de DNS nombran un dominio propio por
            # definición (son nuestras páginas y nuestros registros): no es una pista.
            if item["tipo"] == "dominio" and medio in ("web", "dns"):
                continue
            # IntelX indexa el CONTENIDO: el término puede no estar en el nombre del
            # documento. Sin leer el contenido (de pago) la coincidencia vale como
            # pista, no como hecho: va sin verificar salvo que el nombre lo contenga.
            ok = aparece(rec.get("nombre", ""), t)
            texto = f"{medio}: {rec.get('nombre')} ({rec.get('cubo')})"
            nota = "" if ok else "IntelX dice que el contenido lo menciona; no se ha podido leer"
            if rec.get("visto"):
                nota = "; ".join(x for x in (nota, f"visto el {rec['visto']}; " + (
                    "IntelX ya no lo enseña" if rec.get("retirado") else "hoy no cabe en la respuesta de IntelX")) if x)
            if fecha_previa:
                nota = "; ".join(x for x in (nota, f"sin volver a comprobar desde el {fecha_previa}") if x)
            h = _hit(item, "intelx", f"intelx:{medio}", texto if ok else f"{texto} {t}", propios,
                     fecha=rec.get("fecha", ""), verificado=ok, nota=nota)
            if fecha_previa:
                h["previa"], h["fecha_consulta"] = True, fecha_previa
            elif rec.get("visto"):
                h["previa"], h["fecha_consulta"] = True, rec["visto"]
            hits.append(h)
    detalle = _aviso_recorte(recortados, f"se leen los {limite} más recientes")
    if de_antes:
        detalle += ("Se conservan los de otros días que hoy ya no salen en la respuesta: "
                    + ", ".join(f"{t} ({n})" for t, n in de_antes.items()) + ". ")
    if conservados:
        detalle += ("De lo que hoy no se ha podido consultar se conserva lo último que se supo: "
                    + ", ".join(f"{t} ({fechas[t]})" for t in conservados) + ". ")
    if no_aplica:
        detalle += "IntelX no busca términos genéricos ni alias (solo correos, dominios, IP y otros identificadores). "
    est = _estado(nombre, buscados, pendientes, "ok" if not pendientes else ("parcial" if buscados else "error"),
                  motivo, len(hits), detalle=detalle, no_aplica=no_aplica)
    est["ultima_consulta"] = fechas
    return hits, est


def _es_propio(host: str, propios: List[str]) -> bool:
    h = (host or "").lower()
    return any(h == p or h.endswith("." + p) for p in (x.lower() for x in propios) if "." in p and "@" not in p)


def fuente_urlscan(items: List[Dict], propios: List[str], ctx: Dict) -> Tuple[List[Dict], Dict]:
    nombre = "urlscan.io (páginas analizadas por terceros)"
    clave = os.getenv("URLSCAN_API_KEY", "")
    if not clave:
        return [], _estado(nombre, [], [i["valor"] for i in items], "omitida", "falta URLSCAN_API_KEY")
    contexto = ctx.get("contexto") or {}
    # urlscan no indexa correos ni huellas TLS de cliente
    no_aplica = [i["valor"] for i in items if i["tipo"] in ("correo", "ja3")]
    utiles = [i for i in items if i["tipo"] not in ("correo", "ja3")]

    def _consultar(item: Dict) -> Dict:
        t = item["valor"].replace('"', "")
        if item["tipo"] == "ip":
            q = f'page.ip:"{t}"'
        elif item["tipo"] == "dominio":
            # Un dominio propio ya lo cubre el escaneo normal; aquí interesa quien lo SUPLANTA
            # o lo nombra desde fuera: páginas de otros dominios que lo llevan en la URL o el título.
            q = f'(page.title:"{t}" OR task.url:"{t}") AND NOT page.domain:{t}'
        else:
            q = f'page.title:"{t}" OR task.url:"{t}" OR page.domain:"{t}"'
        # Un término que también es una palabra corriente se filtra después por su
        # contexto: se leen más para que lo ajeno no tape lo nuestro.
        cuantos = 100 if item["valor"].lower() in contexto else 20
        r = requests.get("https://urlscan.io/api/v1/search/", headers={"API-Key": clave, "User-Agent": UA},
                         params={"q": q, "size": cuantos}, timeout=25)
        if r.status_code != 200:
            raise _Rechazo(f"urlscan respondió {r.status_code}", r.status_code in (401, 403, 429))
        d, filas = r.json(), []
        for res in d.get("results") or []:
            pag, tarea = res.get("page") or {}, res.get("task") or {}
            filas.append({"url": str(tarea.get("url") or "")[:300], "titulo": str(pag.get("title") or "")[:200],
                          "dominio": pag.get("domain", ""), "ip": pag.get("ip", ""),
                          "pais": pag.get("country", ""), "fecha": str(tarea.get("time") or "")[:10],
                          "informe": f"https://urlscan.io/result/{res.get('_id', '')}/"})
        return {"filas": filas, "total": int(d.get("total") or len(filas))}

    crudos, buscados, pendientes, motivo, _g = _consultar_todos("urlscan", utiles, ctx["cache"], ctx["topes"]["urlscan"],
                                                               _consultar, ctx.get("pausa_urlscan", 1.2))
    hits, recortados = [], []
    for item in utiles:
        t = item["valor"]
        crudo = crudos.get(t.lower())
        if crudo is None:
            continue
        filas = crudo.get("filas") or [] if isinstance(crudo, dict) else crudo      # caché de una versión anterior: lista
        if isinstance(crudo, dict) and crudo.get("total", 0) > len(filas):
            recortados.append(f"{t} ({len(filas)} de {crudo['total']})")
        for c in filas:
            if item["tipo"] != "ip" and _es_propio(c.get("dominio", ""), propios):
                continue                # nuestra propia página no es una pista
            texto = f"{c.get('titulo')} — {c.get('url')} (IP {c.get('ip')}, {c.get('pais')})"
            if item["tipo"] == "ip":
                ok = c.get("ip") == t
            else:
                ok = aparece(texto, t)
            if ok:
                hits.append(_hit(item, "urlscan", "urlscan", texto, propios, url=c.get("informe", ""),
                                 fecha=c.get("fecha", ""), iocs={"dominios": [c["dominio"]] if c.get("dominio") else []}))
    return hits, _estado(nombre, buscados, pendientes, "ok" if not pendientes else "parcial", motivo, len(hits),
                         detalle=_aviso_recorte(recortados, "se leen los más recientes"), no_aplica=no_aplica)


# ============================================================
# Leak sites
# ============================================================
def fuente_leaksites(items: List[Dict], propios: List[str], ctx: Dict) -> Tuple[List[Dict], Dict]:
    nombre = "Leak sites de ransomware"
    if not ctx.get("tor"):
        return [], _estado(nombre, [], [i["valor"] for i in items], "omitida", "Tor no está en marcha (--tor)")
    from . import darkweb_sources as ds
    # Un correo o una IP no salen en la portada de un leak site: se buscan nombres.
    utiles = [i for i in items if i["tipo"] in ("termino", "dominio", "usuario")]
    no_aplica = [i["valor"] for i in items if i not in utiles]
    if not utiles:
        return [], _estado(nombre, [], [], no_aplica=no_aplica)
    # Las páginas las descarga `darkweb_sources` UNA vez por ejecución y las comparte
    # con los escaneos de dominio. Van primero los sitios que esta lista lleva más
    # tiempo sin mirar: si el presupuesto no llega, la próxima pasada sigue por el resto.
    ruta = getattr(ctx["cache"], "ruta", "")
    rec = ds.paginas_leaksites("vigilancia", ctx["presupuestos"]["leaksites"], os.path.dirname(ruta) if ruta else None)
    valores = [i["valor"] for i in utiles]
    if not rec["total"]:
        return [], _estado(nombre, [], valores, "error", "no se pudo obtener la lista de sitios", no_aplica=no_aplica)
    hits: List[Dict] = []
    for p in rec["paginas"]:
        if p["estado"] == "bloqueada":
            continue
        # «Mu&ntilde;oz», «T&amp;M»: sin traducirlos, esos nombres no se encontraban nunca.
        sitio, texto = p["sitio"], re.sub(r"\s+", " ", html_mod.unescape(re.sub(r"<[^>]+>", " ", p["html"])))
        hits += [_hit(i, "leaksites", f"leaksite:{sitio['group']}", texto, propios, url=sitio["url"])
                 for i in utiles if aparece(texto, i["valor"])]
    leidos, sin_mirar = rec["leidas"], rec["total"] - rec["intentados"]
    fallidos = rec["intentados"] - leidos
    motivos = [x for x in (f"{sin_mirar} sitio(s) sin mirar por tiempo (irán los primeros la próxima vez)" if sin_mirar else "",
                           f"{fallidos} no respondieron, están protegidos o no se pudieron leer" if fallidos else "") if x]
    est = _estado(nombre, valores if leidos else [], [] if leidos else valores,
                  ("parcial" if motivos else "ok") if leidos else "error",
                  "; ".join(motivos) if leidos else "ningún sitio respondió", len(hits),
                  detalle=f"sitios: {ds.texto_cobertura_leaksites(rec)}; solo la página donde publica cada uno",
                  no_aplica=no_aplica, hechas=leidos, previstas=rec["total"])
    # Cada pasada mira unos sitios distintos: lo hallado en los que hoy no tocaban sigue valiendo.
    est["fuentes_leidas"] = sorted({f"leaksite:{p['sitio']['group']}" for p in rec["paginas"] if p["estado"] != "bloqueada"})
    return hits, est


def fuente_telegram(items: List[Dict], propios: List[str], ctx: Dict) -> Tuple[List[Dict], Dict]:
    nombre = "Telegram (solo lectura)"
    # Los dominios propios van primero: una mención suya es siempre asunto nuestro. Después,
    # lo que un vendedor escribiría; las IP y las huellas, al final: si el tiempo no llega,
    # lo que queda sin buscar en el historial es lo menos probable.
    orden = {"termino": 0, "correo": 1, "usuario": 2, "dominio": 3, "ja3": 4, "ip": 5}
    cache: Cache = ctx["cache"]
    # Dentro de las IP y las huellas, primero las que llevan más tiempo sin terminar el
    # historial: antes eran siempre las mismas las que se quedaban fuera.
    items = sorted(items, key=lambda i: (-1 if i["tipo"] == "dominio" and _es_propio(i["valor"], propios) else orden.get(i["tipo"], 9),
                                         cache.ultimo("telegram_termino", i["valor"])[0] if i["tipo"] in ("ip", "ja3") else 0))
    terminos = [i["valor"] for i in items]
    por_valor = {i["valor"].lower(): i for i in items}
    siembra = [i["valor"] for i in items if i["tipo"] in ("termino", "usuario")] + list(ctx.get("siembra") or [])
    hits: List[Dict] = []
    fallo_cliente = ""
    try:
        from . import telegram_mtproto as tg
        if tg.is_configured() and tg.session_exists():
            # La pasada completa de Telegram tarda un cuarto de hora: si ya se hizo
            # entera hace poco con los mismos términos, se reutiliza.
            clave_tg = hashlib.sha1("\n".join(sorted(t.lower() for t in terminos)).encode()).hexdigest()
            horas = _num("VIGILANCIA_TELEGRAM_CACHE_H", 6) if os.getenv("VIGILANCIA_TELEGRAM_CACHE_H", "6") != "0" else 0
            previo = cache.datos.get(f"telegram|{clave_tg}") if horas > 0 else None
            reutilizado = ""
            if previo and cache.vigente(previo, horas * 3600):
                res = previo["v"]
                reutilizado = time.strftime("%H:%M", time.localtime(previo["t"]))
            else:
                res = tg.run_telegram_mtproto("", terms=terminos, discovery_extra=siembra,
                                              budget_s=ctx["presupuestos"]["telegram"])
                for h in res.get("hits") or []:         # antes de guardar nada: fuera contraseñas
                    h["extracto"] = ocultar_credenciales(h.get("extracto", ""))[0]
                    h["iocs"] = _iocs_del_extracto(h)
                for t in res.get("terminos_completados") or []:
                    cache.guardar("telegram_termino", t, 1)
                if (res.get("status") in (None, "ok") and horas > 0
                        and not [t for t in terminos if t not in (res.get("terminos_completados") or [])]):
                    try:
                        guardable = json.loads(json.dumps({k: res.get(k) for k in (
                            "status", "hits", "nombres_coincidentes", "terminos_completados", "recientes",
                            "channels_scanned", "canales", "channels_discovered", "consulta", "terminos_solo_recientes",
                            "canales_solo_recientes", "canales_sin_leer", "historial", "historial_recortado",
                            "descubrimiento", "esperas")},
                            default=str))
                        cache.guardar("telegram", clave_tg, guardable)
                    except (TypeError, ValueError) as e:
                        log.debug("caché de Telegram: %s", e)
            if res.get("status") in (None, "ok"):
                for h in res.get("hits") or []:
                    item = por_valor.get(str(h.get("variante", "")).lower())
                    if item:
                        hits.append(_hit(item, "telegram", h.get("fuente", "telegram"), h.get("extracto", ""), propios,
                                         url=h.get("url", ""), fecha=h.get("fecha", ""), iocs=_iocs_del_extracto(h), de=h))
                for n in res.get("nombres_coincidentes") or []:
                    item = por_valor.get(str(n.get("termino", "")).lower())
                    if item:
                        # «juanp» dentro de «juanpablo_news» es casualidad: se anota, pero no alarma.
                        dudoso = {"verificado": False} if tg._canal_dudoso(f"{n['canal']} {n.get('titulo') or ''}", item["valor"]) else {}
                        hits.append(_hit(item, "telegram", f"telegram/{n['canal']}",
                                         f"{n.get('tipo', 'canal')} de Telegram llamado «{n.get('titulo') or n['canal']}» "
                                         f"(@{n['canal']}, {n.get('participantes') or '?'} miembros): el nombre contiene "
                                         f"{item['valor']}", propios, url=f"https://t.me/{n['canal']}",
                                         nota="coincidencia por NOMBRE del canal, no por un mensaje", **dudoso))
                hechos = res.get("terminos_completados") or []
                pend = [t for t in terminos if t not in hechos]
                rec = res.get("recientes") or {}
                # «25 de 40»: los que no se pudieron abrir también cuentan.
                leidos = f"{rec.get('canales', 0)} de {rec.get('previstos') or rec.get('canales', 0)} canal(es)"
                recientes = (f"Mensajes recientes: los últimos {rec.get('limite')} de {leidos} "
                             f"({rec.get('mensajes', 0)} mensajes; todos cubiertos desde {rec.get('desde') or '?'}) cotejados "
                             f"con TODOS los términos. " if rec.get("canales") else "")
                # A una IP o una huella le basta lo reciente: nadie las escribe en un canal
                # meses antes de usarlas, y su historial no debe dejar la fuente «a medias».
                tecnicos = {i["valor"] for i in items if i["tipo"] in ("ip", "ja3")}
                solo_tecnicos = bool(pend) and set(pend) <= tecnicos & set(res.get("terminos_solo_recientes") or [])
                if solo_tecnicos:
                    recientes += f"Solo en mensajes recientes (historial aún sin recorrer): {len(pend)} IP o huella(s). "
                    hechos, pend = list(terminos), []
                solo = res.get("canales_solo_recientes") or []
                if solo:
                    recientes += f"{len(solo)} canal(es) de nombre parecido, leídos solo en lo reciente: {', '.join(solo)}. "
                sin_abrir = res.get("canales_sin_leer") or []
                if sin_abrir:
                    recientes += f"Sin abrir {len(sin_abrir)}: {', '.join(sin_abrir[:20])}{'…' if len(sin_abrir) > 20 else ''}. "
                sin_descubrir = (res.get("descubrimiento") or {}).get("sin_hacer")
                if sin_descubrir:
                    recientes += f"{sin_descubrir} búsqueda(s) de canales nuevos sin hacer hoy. "
                esp = res.get("esperas") or {}
                if esp.get("veces"):
                    recientes += (f"Telegram pidió esperar {esp['veces']} vez/veces (la mayor, {esp['mayor_s']} s) para "
                                  f"{', '.join(esp.get('operaciones') or [])}; se esperó {esp.get('esperados_s', 0)} s. ")
                est = _estado(nombre, hechos, pend, "ok" if not pend else "parcial",
                              "" if not pend else (f"historial sin terminar para {len(pend)} término(s) (tiempo o espera pedida "
                                                   "por Telegram)" + (f"; sí se miraron en los mensajes recientes de {leidos}"
                                                                      if rec.get("canales") else "")), len(hits),
                              detalle=(f"Resultado de la pasada de las {reutilizado}, reutilizado (VIGILANCIA_TELEGRAM_CACHE_H). "
                                       if reutilizado else "") + recientes + f"API de cliente, sin unirse. {res.get('channels_scanned', 0)} canal(es) leídos: "
                                      + ", ".join((res.get("canales") or [])[:60])
                                      + f". Canales descubiertos en esta pasada: {len(res.get('channels_discovered') or [])}")
                if pend and rec.get("canales"):
                    # Siguen pendientes (falta su historial), pero no son «sin buscar».
                    est["terminos_recientes"] = list(pend)
                est["canales_descubiertos"] = res.get("channels_discovered") or []
                if isinstance(res.get("consulta"), dict) and res["consulta"].get("estado") and not solo_tecnicos:
                    # Cuenta canales e historial, no solo términos. Si lo único pendiente es el historial
                    # de IP o huellas no se copia: diría «en parte» de algo que se da por comprobado.
                    est["consulta"] = res["consulta"]
                if not res.get("channels_scanned"):
                    est["estado"], est["motivo"] = "error", "no se pudo leer ningún canal"
                    est["consulta"] = estado.consulta(estado.NO_COMPROBADO, est["motivo"], 0, len(terminos))
                    est["terminos_buscados"], est["terminos_pendientes"] = [], list(terminos)
                return hits, est
            fallo_cliente = f"la API de cliente falló ({ocultar_secretos(res.get('error') or res.get('status'))[:80]})"
    except Exception as e:  # noqa: BLE001
        fallo_cliente = f"la API de cliente falló ({motivo_de_red(e, 80)})"
        hits = []
    if fallo_cliente:
        log.warning("   [!] Telegram: %s; se usa la vista web pública, que cubre mucho menos", fallo_cliente)

    # Sin sesión de cliente: vista web pública de los canales conocidos.
    from . import darkweb_sources as ds
    from .tor_utils import request_with_retry, clearnet_session
    canales = ds._telegram_channels()

    def _uno(tarea):
        item, canal = tarea
        r = request_with_retry(clearnet_session(), f"https://t.me/s/{canal}?q={quote_plus(item['valor'])}",
                               timeout=15, retries=1, rotate_circuit_on_fail=False, accept_status=(200,))
        # Un canal sin vista pública redirige a su ficha: ahí no hay mensajes que leer.
        if r is None:
            return None
        if "/s/" not in str(getattr(r, "url", "/s/")):
            return "sin vista"
        return [_hit(item, "telegram", f"telegram/{canal}", m["text"], propios, url=m["link"], fecha=m["fecha"])
                for m in ds._parse_telegram_messages(r.text, canal) if aparece(m["text"], item["valor"])]

    hechos, contestadas, previstas, sin_vista = set(), 0, len(items) * len(canales), set()
    for (item, canal), res in run_parallel(_uno, [(i, c) for i in items for c in canales], max_workers=6,
                                         label="vig_telegram", timeout=ctx["presupuestos"]["telegram"]):
        if res == "sin vista":
            sin_vista.add(canal)
        elif isinstance(res, list):
            hechos.add(item["valor"])
            contestadas += 1
            hits.extend(res)
    pend = [t for t in terminos if t not in hechos]
    # Un canal sin vista pública no se lee ni hoy ni mañana: se dice, pero no deja la fuente a medias cada día.
    cerrados = f"{len(sin_vista)} canal(es) sin vista pública" if sin_vista else ""
    motivo = "; ".join(x for x in (fallo_cliente, _sin_contestar(contestadas, len(items) * (len(canales) - len(sin_vista)))) if x)
    est = _estado(nombre, [t for t in terminos if t in hechos], pend,
                  "error" if not hechos else "parcial" if motivo else "ok", motivo or ("" if hechos else cerrados), len(hits),
                  detalle=f"vista web pública (sin sesión de cliente), {len(canales)} canales conocidos"
                          + (f", {cerrados}: {', '.join(sorted(sin_vista))}" if cerrados else "") + "; no descubre canales nuevos",
                  hechas=min(contestadas, max(0, previstas - 1)) if fallo_cliente else contestadas, previstas=previstas)
    est["consulta"]["motivo"] = "; ".join(x for x in (motivo, cerrados) if x)
    return hits, est


def fuente_infostealers(items: List[Dict], propios: List[str], ctx: Dict) -> Tuple[List[Dict], Dict]:
    """¿El correo o el nombre de usuario vigilado sale en el registro de un equipo
    infectado? Aplicado a un atacante, dice si ÉL también está infectado (pasa)."""
    nombre = "Infostealers (Hudson Rock, por correo y por usuario)"
    utiles = [i for i in items if i["tipo"] == "correo" or (i["tipo"] == "usuario" and " " not in i["valor"])]
    tope, cache = ctx["topes"].get("hudson", 25), ctx["cache"]
    # Si no caben todos, primero los que llevan más tiempo sin mirarse.
    utiles.sort(key=lambda i: cache.ultimo("hudson_termino", i["valor"])[0])
    hits, buscados, pendientes = [], [], []
    for item in utiles[:tope]:
        ruta, params = (("search-by-email", {"email": item["valor"]}) if item["tipo"] == "correo"
                        else ("search-by-username", {"username": item["valor"]}))
        equipos = _hudson(ruta, params, ctx["cache"])
        if equipos is None:
            pendientes.append(item["valor"])
            continue
        cache.guardar("hudson_termino", item["valor"], 1)
        buscados.append(item["valor"])
        for e in equipos:
            texto = (f"{item['valor']} figura en el registro de un equipo infectado el {e['fecha'] or '?'}"
                     f" ({e['sistema'] or 'sistema desconocido'}"
                     + (f", malware {e['malware']}" if e.get("malware") else "") + ")")
            h = _hit(item, "infostealers", "hudson_rock", texto, propios, fecha=e["fecha"])
            h["incluye_contrasena"] = True      # un registro de infostealer siempre lleva las credenciales guardadas
            h["id"] = huella(h)
            hits.append(h)
    motivos = ["el servicio no contestó a alguna consulta"] if pendientes else []
    if len(utiles) > tope:
        pendientes += [i["valor"] for i in utiles[tope:]]
        motivos.append(f"tope de {tope} consultas por ejecución")
    return hits, _estado(nombre, buscados, pendientes, "ok" if not pendientes else ("parcial" if buscados else "error"),
                         "; ".join(motivos), len(hits), no_aplica=[i["valor"] for i in items if i not in utiles])


FUENTES: Dict[str, Callable] = {
    "infostealers": fuente_infostealers,
    "telegram": fuente_telegram,
    "buscadores_onion": fuente_buscadores_onion,
    "foros": fuente_foros,
    "pastes": fuente_pastes,
    "github": fuente_github,
    "intelx": fuente_intelx,
    "urlscan": fuente_urlscan,
    "leaksites": fuente_leaksites,
}


# ============================================================
# Orquestación
# ============================================================
def _presupuestos(rapido: bool) -> Dict[str, float]:
    f = 0.5 if rapido else 1.0
    return {"onion": _num("VIGILANCIA_ONION_BUDGET_S", 300) * f, "foros": _num("VIGILANCIA_FOROS_BUDGET_S", 240) * f,
            "pastes": _num("VIGILANCIA_PASTES_BUDGET_S", 120) * f, "leaksites": _num("VIGILANCIA_LEAKSITES_BUDGET_S", 300) * f,
            "telegram": _num("VIGILANCIA_TELEGRAM_BUDGET_S", 600) * f}


def consulta_fuente(c: Dict) -> Dict:
    """Estado de una fila de la cobertura. Los JSON antiguos no traen «consulta»: se
    deduce de cuántos términos se buscaron y cuántos quedaron pendientes."""
    if isinstance(c.get("consulta"), dict):
        return estado.leer(c)
    motivo = c.get("motivo", "")
    buscados, pendientes = len(c.get("terminos_buscados") or []), len(c.get("terminos_pendientes") or [])
    if c.get("estado") == "omitida":
        return estado.consulta(estado.OMITIDO, motivo)
    if c.get("estado") == "ok" and not pendientes:
        return estado.consulta(estado.OK)
    return estado.por_cobertura(buscados, max(buscados + pendientes, 1), motivo)


def consulta_global(cobertura: List[Dict]) -> Dict:
    """Estado de la pasada entera: cuántas de las fuentes que se podían consultar
    contestaron del todo, y cuáles no."""
    cs = [(c.get("fuente", ""), consulta_fuente(c)) for c in cobertura]
    cuentan = [(f, c) for f, c in cs if c["estado"] in (estado.OK, estado.PARCIAL, estado.NO_COMPROBADO)]
    if not cuentan:
        return estado.consulta(estado.NO_COMPROBADO, "no se consultó ninguna fuente", 0, len(cs))
    bien = sum(1 for _f, c in cuentan if c["estado"] == estado.OK)
    motivo = "; ".join(f"{f}: {estado.TEXTO[c['estado']]}" for f, c in cuentan if c["estado"] != estado.OK)
    if bien == 0 and any(c["estado"] == estado.PARCIAL for _f, c in cuentan):
        return estado.consulta(estado.PARCIAL, motivo, 0, len(cuentan))
    return estado.por_cobertura(bien, len(cuentan), motivo)


def buscar(items: List[Dict], propios: List[str] = None, usar_tor: bool = True, fuentes: List[str] = None,
           cache: Cache = None, siembra: List[str] = None, rapido: bool = False,
           contexto: Dict[str, List[str]] = None, descartar: List[Dict] = None, github=None) -> Dict:
    """Busca una lista de elementos [{valor, tipo}] en las fuentes indicadas
    (todas por defecto). `github`: ver `ejecutar`. Devuelve {"coincidencias", "cobertura", "resumen",
    "revisadas", "consulta"}."""
    cache = cache or Cache()
    ctx = {"tor": bool(usar_tor) and _tor_vivo(), "cache": cache, "siembra": siembra or [], "github": github,
           "presupuestos": _presupuestos(rapido), "contexto": contexto or {},
           "topes": {"github": int(_num("VIGILANCIA_GITHUB_MAX", 25)),
                     "intelx": int(_num("VIGILANCIA_INTELX_MAX", 30)),
                     "intelx_dia": intelx_cuota_dia(),
                     "intelx_resultados": int(_num("VIGILANCIA_INTELX_RESULTADOS", 100)),
                     "urlscan": int(_num("VIGILANCIA_URLSCAN_MAX", 40)),
                     "hudson": int(_num("VIGILANCIA_HUDSON_MAX", 25))}}
    propios = list(propios or [])
    pista_contrasena.registrar(propios)
    hits: List[Dict] = []
    cobertura: List[Dict] = []
    nombres = [n for n in (fuentes or list(FUENTES)) if FUENTES.get(n) is not None] if items else []

    def _una(nombre: str):
        t0 = time.time()
        try:
            h, est = FUENTES[nombre](items, propios, ctx)
        except Exception as e:  # noqa: BLE001
            h, est = [], _estado(nombre, [], [i["valor"] for i in items], "error", motivo_de_red(e, 120))
        if est["estado"] == "omitida" and not usar_tor and "Tor" in est["motivo"]:
            est["consulta"] = estado.consulta(estado.OMITIDO, "no se pidió usar Tor")
        est["segundos"] = round(time.time() - t0, 1)
        est["clave"] = nombre
        vistos = len(est.get("terminos_recientes") or [])
        log.info("   [vigilancia] %-18s %-8s %3d coincidencia(s) · %d buscado(s), %d pendiente(s)%s · %ss",
                 nombre, est["estado"], len(h), len(est["terminos_buscados"]), len(est["terminos_pendientes"]),
                 f" ({vistos} sí en mensajes recientes)" if vistos else "", est["segundos"])
        cache.volcar()          # lo ya consultado no se pierde aunque la pasada se interrumpa
        return h, est

    # Las fuentes son independientes (cada una con su cuota, su caché y su
    # presupuesto): en paralelo la pasada dura lo que la más lenta, no la suma.
    # El límite global evita que una sola conexión colgada retenga el escaneo.
    hilos = max(1, min(int(_num("VIGILANCIA_HILOS", 4)), len(nombres) or 1))
    if github is not None and "github" in nombres:
        hilos += 1              # la que espera a GitHub no le quita el sitio a las demás
    limite = _num("VIGILANCIA_LIMITE_S", 2700)
    resultados = {n: r for n, r in run_parallel(_una, nombres, max_workers=hilos, label="vigilancia", timeout=limite)}
    for nombre in nombres:              # en el orden de FUENTES, no en el de llegada
        r = resultados.get(nombre)
        if not isinstance(r, tuple):
            est = _estado(nombre, [], [i["valor"] for i in items], "error", f"no terminó en {limite:.0f} s")
            est.update({"clave": nombre, "segundos": limite})
            r = ([], est)
        hits.extend(r[0])
        cobertura.append(r[1])
    cache.volcar()
    hits = exigir_contexto(hits, items, propios)
    hits, revisadas = separar_revisadas(_dedup(aplicar_contexto(hits, contexto)), descartar)
    for h in hits:
        h["clase"] = clase_de(h, propios, contexto)
    return {"coincidencias": hits, "cobertura": cobertura, "resumen": graduar(hits), "revisadas": revisadas,
            "consulta": consulta_global(cobertura)}


def semillas_pivot(resultado: Dict, lista: Dict, max_por_tipo: int = 3) -> List[Dict]:
    """Qué buscar en una segunda vuelta: los .onion, dominios y canales que han
    salido junto a algo vigilado, y los nombres de máquina de las IP de los actores."""
    from .pivot import es_dominio_comun
    ya = {e["valor"].lower() for e in elementos(lista)}
    propios = [d.lower() for d in lista.get("dominios") or []]
    onions, dominios = [], []
    for h in resultado.get("coincidencias") or []:
        if not h.get("verificado"):
            continue
        for o in (h.get("iocs") or {}).get("onion") or []:
            onions.append(o.lower())
        for d in (h.get("iocs") or {}).get("dominios") or []:
            d = d.lower()
            if not any(d == p or d.endswith("." + p) for p in propios) and not es_dominio_comun(d):
                dominios.append(d)
    for f in ((resultado.get("ips") or {}).get("fichas") or {}).values():
        dominios += [n.lower() for n in (f.get("resumen") or {}).get("nombres") or []]
    out = []
    for tipo, vals in (("dominio", onions), ("dominio", dominios)):
        n = 0
        for v in dict.fromkeys(vals):
            if v in ya or n >= max_por_tipo:
                continue
            ya.add(v)
            out.append({"valor": v, "tipo": tipo})
            n += 1
    return out


def ejecutar(lista: Dict, usar_tor: bool = True, cache_dir: str = None, pivot: bool = False,
             fuentes: List[str] = None, rapido: bool = False, extra: List[Dict] = None,
             previo: Dict = None, github=None) -> Dict:
    """Ejecuta la lista de vigilancia completa. `extra`: elementos añadidos sobre
    la marcha (los correos de una comprobación, por ejemplo). Con `fuentes` y
    `previo` solo se consultan esas fuentes y el resto se toma de la pasada anterior.
    `github`: búsqueda de la organización en marcha (`github_org.en_segundo_plano`), aunque no
    haya terminado; solo la fuente «github», que comparte su cuota, espera a su `resultado()`."""
    if vacia(lista) and not extra:
        return {"status": "sin_lista"}
    t0 = time.time()
    cache = Cache(cache_dir)
    items = elementos(lista) + list(extra or [])
    propios = list(lista.get("dominios") or []) + list(lista.get("correos") or [])
    contexto, reglas = lista.get("contexto_obligatorio") or {}, lista.get("descartar") or []
    # Las fichas de IP, las huellas y el rastro de identidades preguntan a otros
    # servicios: van a la vez que la búsqueda en vez de esperar a que acabe.
    aparte: Dict[str, Callable] = {}
    if lista.get("ips"):
        aparte["ips"] = lambda: enriquecer_ips(lista["ips"], cache)
    if lista.get("ja3"):
        aparte["ja3"] = lambda: comprobar_ja3(lista["ja3"], cache)
    if (lista.get("correos") or lista.get("usuarios")) and os.getenv("VIGILANCIA_IDENTIDAD", "1") not in ("0", "false", "no"):
        def _identidades():
            from . import identidad
            return identidad.investigar(lista.get("correos"), lista.get("usuarios"), cache)
        aparte["identidades"] = _identidades
    with ThreadPoolExecutor(max_workers=max(1, len(aparte)), thread_name_prefix="vig_aparte") as ex:
        futuros = {k: ex.submit(f) for k, f in aparte.items()}
        res = buscar(items, propios, usar_tor, fuentes, cache, siembra=TERMINOS_FRAUDE, rapido=rapido,
                     contexto=contexto, descartar=reglas, github=github)
    hechas: Dict[str, Dict] = {}
    vacias = {"ips": {"fichas": {}}, "ja3": {}, "identidades": {"identidades": []}}
    for k, fut in futuros.items():
        try:
            hechas[k] = fut.result()
        except Exception as e:  # noqa: BLE001
            motivo = motivo_de_red(e, 120)
            log.warning("   [!] Vigilancia (%s): %s", k, motivo)
            hechas[k] = {**vacias[k], "consulta": estado.consulta(estado.NO_COMPROBADO, motivo)}
    res.update({"status": "ok", "nombre": lista.get("nombre", ""), "desde": lista.get("desde", ""),
                "contexto": lista.get("contexto", ""),
                "fecha": time.strftime("%Y-%m-%d %H:%M:%S"), "elementos": items,
                "descartados": lista.get("descartados") or []})
    res.update(hechas)
    if lista.get("ja3"):
        comunes = {h: herramientas_ja3(h, res["coincidencias"]) for h in lista["ja3"]}
        res["ja3"]["herramientas_comunes"] = {h: v for h, v in comunes.items() if v}
    if pivot:
        semillas = semillas_pivot(res, lista, int(_num("PIVOT_MAX_PER_TYPE", 3)))
        res["pivot"] = {"semillas": [s["valor"] for s in semillas], "coincidencias": [], "cobertura": []}
        if semillas:
            p = buscar(semillas, propios, usar_tor, [f for f in ("buscadores_onion", "foros", "telegram", "urlscan")
                                                     if not fuentes or f in fuentes], cache, rapido=True,
                       contexto=contexto, descartar=reglas)
            for h in p["coincidencias"]:
                h["pivot"] = True
            res["pivot"].update({"coincidencias": p["coincidencias"], "cobertura": p["cobertura"]})
    cache.volcar()
    if fuentes and previo:
        res = fusionar(previo, res, fuentes, items, propios, contexto, reglas)
    res["segundos"] = round(time.time() - t0, 1)
    return res


# ============================================================
# Pasadas parciales: relanzar solo una fuente
# ============================================================
def ultimo_resultado(output_dir: str, fecha: str = None) -> Dict:
    """El resultado más reciente de la carpeta vigilancia_<fecha> (hoy por defecto)."""
    carpeta = os.path.join(output_dir, f"vigilancia_{fecha or time.strftime('%d-%m-%Y')}")
    try:
        nombres = sorted(n for n in os.listdir(carpeta) if n.startswith("vigilancia_") and n.endswith(".json"))
    except OSError:
        return {}
    for n in reversed(nombres):
        try:
            with open(os.path.join(carpeta, n), encoding="utf-8") as fh:
                r = json.load(fh)
            if isinstance(r, dict) and r.get("status") == "ok":
                return pista_contrasena.quitar_si_apagada(r)
        except (OSError, ValueError):
            continue
    return {}


def fuentes_incompletas(resultado: Dict) -> List[str]:
    """Fuentes de una pasada que no terminaron: con error, a medias u omitidas
    por algo que puede haber cambiado (Tor apagado, cuota)."""
    return [c["clave"] for c in (resultado or {}).get("cobertura") or []
            if c.get("clave") in FUENTES and (c.get("estado") != "ok" or c.get("terminos_pendientes"))]


def validar_fuentes(texto: str) -> Tuple[List[str], List[str]]:
    """«foros, telegram» → (["foros", "telegram"], desconocidas)."""
    pedidas = [f.strip().lower() for f in (texto or "").split(",") if f.strip()]
    return [f for f in pedidas if f in FUENTES], [f for f in pedidas if f not in FUENTES]


def fusionar(previo: Dict, parcial: Dict, fuentes: List[str], items: List[Dict], propios: List[str],
             contexto: Dict[str, List[str]] = None, reglas: List[Dict] = None) -> Dict:
    """Mete en `previo` lo que una pasada parcial ha traído de `fuentes`: de los
    términos que esas fuentes han contestado vale lo nuevo; de lo demás (otras
    fuentes, términos que siguen pendientes, una fuente que ha vuelto a fallar) se
    conserva lo que había, pasado por las reglas de la lista de HOY. Los grados se
    recalculan con el conjunto."""
    if not previo or previo.get("status") != "ok":
        return parcial
    valores = {i["valor"].lower() for i in items}
    nuevas = {c.get("clave"): c for c in parcial.get("cobertura") or []}
    sin_contestar = {k: {t.lower() for t in c.get("terminos_pendientes") or []} for k, c in nuevas.items()}

    def _vale(h: Dict) -> bool:
        t, capa = h.get("termino", "").lower(), h.get("capa")
        if t not in valores:
            return False
        c = nuevas.get(capa)
        return (capa not in fuentes or c is None or c.get("estado") in ("error", "omitida")
                or t in sin_contestar[capa] or h.get("fuente") in (c.get("fuentes_caidas") or [])
                or "fuentes_leidas" in c and h.get("fuente") not in c["fuentes_leidas"])

    ya = {h["id"] for h in parcial.get("coincidencias") or []} | {h["id"] for h in parcial.get("revisadas") or []}
    viejas = [dict(h) for h in previo.get("coincidencias") or [] if _vale(h) and h.get("id") not in ya]
    viejas, apartadas = separar_revisadas(aplicar_contexto(viejas, contexto), reglas)
    hits = pista_contrasena.quitar_si_apagada(_dedup(exigir_contexto(list(parcial.get("coincidencias") or []) + viejas, items, propios)))
    for h in hits:
        h["clase"] = clase_de(h, propios, contexto)
    cobertura, vistas = [], set()
    for c in previo.get("cobertura") or []:
        n = nuevas.get(c.get("clave"))
        # Si el reintento no contestó nada, sigue valiendo la cobertura que ya había.
        cobertura.append(c if n is None or (n.get("estado") in ("error", "omitida") and c.get("terminos_buscados")) else n)
        vistas.add(c.get("clave"))
    cobertura += [c for k, c in nuevas.items() if k not in vistas]
    orden = list(FUENTES)
    cobertura.sort(key=lambda c: orden.index(c["clave"]) if c.get("clave") in orden else len(orden))
    out = dict(parcial)
    revisadas = pista_contrasena.quitar_si_apagada(
        _dedup(list(parcial.get("revisadas") or []) + [h for h in previo.get("revisadas") or [] if _vale(h)] + apartadas))
    out.update({"coincidencias": hits, "cobertura": cobertura, "resumen": graduar(hits), "revisadas": revisadas,
                "consulta": consulta_global(cobertura),
                "parcial": {"fuentes": list(fuentes), "sobre": previo.get("fecha", "")}})
    if not (parcial.get("pivot") or {}).get("semillas") and previo.get("pivot"):
        del_pivot = pista_contrasena.quitar_si_apagada([dict(h) for h in previo["pivot"].get("coincidencias") or []])
        out["pivot"] = {**previo["pivot"], "coincidencias": separar_revisadas(aplicar_contexto(del_pivot, contexto), reglas)[0]}
    return out


# ============================================================
# Memoria (intel.db) y grafo
# ============================================================
_TIPO_ENTIDAD = {"termino": "termino", "correo": "email", "usuario": "usuario", "ip": "ip",
                 "ja3": "ja3", "dominio": "dominio"}


def volcar_en_grafo(g, resultado: Dict, con_coincidencias: bool = False) -> None:
    """Añade al grafo de entidades lo vigilado que HA APARECIDO, con sus fuentes
    (de ahí sale el grado), y las IP de actores con lo que se sabe de ellas."""
    if not isinstance(resultado, dict) or resultado.get("status") != "ok":
        return
    raiz = g.add("vigilancia", resultado.get("nombre") or "lista de vigilancia", "input", "trusted")
    for h in list(resultado.get("coincidencias") or []) + list((resultado.get("pivot") or {}).get("coincidencias") or []):
        fuente = h["fuente"]        # sin «pivot:»: el mismo foro preguntado dos veces no son dos fuentes
        tier = "" if h.get("verificado") else "unknown"
        k = g.add(_TIPO_ENTIDAD.get(h["tipo"], "termino"), h["termino"], fuente, tier,
                  attrs={"vigilado": True, "incluye_contrasena": bool(h.get("incluye_contrasena"))})
        g.relate(raiz, "vigila", k, "vigilancia")
        g.add_iocs(h.get("iocs") or {}, fuente, link_to=k, rel="aparece_con")
        if con_coincidencias:
            g.add("coincidencia", f"{h['termino']} @ {h['fuente']} #{h['id']}", fuente, tier,
                  attrs={"fecha": h.get("fecha", ""), "id_previo": h.get("id_previo", "")})
    for ip, f in ((resultado.get("ips") or {}).get("fichas") or {}).items():
        r = f.get("resumen") or {}
        k = ("", "")
        for fuente in f.get("fuentes") or []:
            k = g.add("ip", ip, f"ip_actor:{fuente}", "trusted",
                      attrs={"actor": True, "pais": r.get("pais", ""), "operador": r.get("operador", ""),
                             "tipo_red": r.get("tipo", ""), "denuncias": r.get("denuncias", 0)})
        if k[1]:
            g.relate(raiz, "vigila", k, "vigilancia")
            for n in r.get("nombres") or []:
                g.relate(k, "resuelve_a", g.add("dominio", n, "ip_actor:Shodan InternetDB", "trusted"), "internetdb")


def anotar(resultado: Dict, output_dir: str, run_ts: str = None) -> Dict:
    """Lo mismo que `registrar` sin dejar nada en la base: para montar el informe y
    registrar cuando esté escrito. Si la pasada muere antes, lo nuevo lo sigue siendo."""
    return _volcar(resultado, output_dir, run_ts, False)


def registrar(resultado: Dict, output_dir: str, run_ts: str = None) -> Dict:
    """Guarda cada coincidencia en intel.db y anota en ella la primera vez que se
    vio y si es nueva. Es lo que permite a la comprobación diaria avisar solo de
    lo que no estaba ayer. «Nueva» = vista por primera vez HOY: una segunda pasada
    del mismo día no la convierte en conocida.

    Deja en `resultado["registro"]` si se pudo guardar: sin memoria no se sabe qué
    es nuevo, y callarlo se leería como «no hay nada nuevo»."""
    return _volcar(resultado, output_dir, run_ts, True)


def _volcar(resultado: Dict, output_dir: str, run_ts: Optional[str], grabar: bool) -> Dict:
    if not isinstance(resultado, dict) or resultado.get("status") != "ok":
        return resultado
    run_ts = run_ts or time.strftime("%Y-%m-%d %H:%M:%S")
    todas = list(resultado.get("coincidencias") or []) + list((resultado.get("pivot") or {}).get("coincidencias") or [])
    motivo = ""
    try:
        from .entities import EntityGraph
        from .intel_store import persist_and_enrich
        # El almacén devuelve el grafo tal cual cuando no puede escribir (p. ej. otro
        # hilo tiene la base ocupada): se reintenta y, si no, se dice.
        for intento in range(3):
            g = EntityGraph()
            volcar_en_grafo(g, resultado, con_coincidencias=True)
            grafo = persist_and_enrich(g.export(), output_dir, run_ts, grabar)
            vistas = {e["value"].rsplit("#", 1)[-1]: e for e in grafo.get("entities") or [] if e.get("type") == "coincidencia"}
            if all("is_new" in (vistas.get(h["id"]) or {}) for h in todas):
                break
            time.sleep(1 + intento)
        else:
            motivo = "la base de datos no aceptó la escritura"
        nuevas, por_termino = 0, {}
        for h in todas:
            e = vistas.get(h["id"]) or {}
            if "is_new" in e:
                h["primera_vez"] = e.get("first_seen", "")
                h["ultima_vez"] = e.get("last_seen", "")
                h["nueva"] = bool(e.get("is_new")) or str(h["primera_vez"])[:10] == run_ts[:10]
                if h["nueva"]:
                    nuevas += 1
                    por_termino[h["termino"].lower()] = por_termino.get(h["termino"].lower(), 0) + 1
        if not motivo:
            resultado["nuevas"] = nuevas
            for r in resultado.get("resumen") or []:
                r["nuevas"] = por_termino.get(r["termino"].lower(), 0)
    except Exception as e:  # noqa: BLE001
        motivo = motivo_de_red(e, 120)
    resultado["registro"] = {"estado": "error" if motivo else "ok", "motivo": motivo}
    if motivo:
        log.warning("   [!] Vigilancia: no se pudo guardar en intel.db (%s); no se sabe qué coincidencias son nuevas", motivo)
    return resultado


