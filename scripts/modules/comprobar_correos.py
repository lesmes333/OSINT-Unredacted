#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Comprobación de una lista de correos: ¿cuáles estaban ya comprometidos y desde cuándo?

Las fuentes gratuitas no dicen QUÉ clientes tienen robadas sus credenciales:
por dominio solo dan cuántos son. Pero si la lista la ponemos nosotros (las
cuentas afectadas por un incidente, una muestra de clientes, la plantilla), sí
se puede comprobar una a una. Este módulo no descubre a nadie: comprueba a
quien se le pasa.

Por cada correo se consulta, de más a menos grave:

  1. Infostealer    — su equipo está o estuvo infectado (consulta gratuita por correo).
  2. Credencial publicada — el correo aparece en una fuente que incluye contraseñas
                      (recopilaciones públicas, brechas con contraseña, listas en
                      Telegram, foros o pastes).
  3. Brecha de un tercero — el correo aparece en una brecha sin contraseña conocida.

Y cada hallazgo se sitúa respecto a una FECHA DE CORTE (la del incidente): si es
anterior, la credencial ya estaba en circulación cuando ocurrió.

Lo que este módulo no hace nunca: guardar una contraseña, dar la dirección de un
volcado ni probar una credencial contra ningún sistema. De las fuentes que
devuelven contraseñas se conserva un único dato: «incluye contraseña: sí».
"""

import csv
import datetime as dt
import io
import json
import os
import re
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from urllib.parse import quote

import requests

from .utils import celda_csv, escribir_atomico, get_logger, motivo_de_red, ocultar_secretos
from . import estado, pista_contrasena, rotacion, vigilancia as vig
from .ioc_extractor import RE_CORREO
from .personas import espera_429

log = get_logger()

XON = "https://api.xposedornot.com/v1"
LEAKCHECK_PUBLICA = "https://leakcheck.io/api/public"
COMB = "https://api.proxynova.com/comb"
HIBP = "https://haveibeenpwned.com/api/v3"

# Segundos que deben pasar para que merezca la pena repetir lo que quedó pendiente.
REINTENTO_TRAS_S = 180

GRAVEDAD = {"infostealer": 0, "credencial_publicada": 1, "brecha": 2}
NOMBRE_TIPO = {"infostealer": "equipo infectado (infostealer)",
               "credencial_publicada": "credencial publicada (con contraseña)",
               "brecha": "brecha de un tercero (sin contraseña conocida)"}


# ============================================================
# Entrada
# ============================================================
COLUMNAS = ("grupo", "nombre", "nombre_en_panel", "id_usuario", "id_cliente", "alta", "fecha_alta")


COLUMNAS_CORREO = ("correo", "email", "e-mail", "mail", "correo electrónico", "correo electronico")


def leer_fichero(ruta: str) -> List[Dict]:
    """Lee los correos de un CSV (`;` o `,`, con o sin cabecera) o de un fichero
    de texto con uno o varios por línea. Con cabecera manda la columna llamada «correo» (o
    «email»…): las otras pueden llevar el de un gestor. De las demás columnas solo se queda las de COLUMNAS: las otras
    pueden traer contraseñas y acabarían en el informe."""
    with open(ruta, "rb") as fh:
        crudo = fh.read()
    # Excel guarda en UTF-8, en UTF-16 («texto Unicode») o en la página de Windows.
    if crudo[:2] in (b"\xff\xfe", b"\xfe\xff"):
        texto = crudo.decode("utf-16", "replace")
    else:
        try:
            texto = crudo.decode("utf-8-sig")
        except UnicodeDecodeError:
            texto = crudo.decode("cp1252", "replace")
    lineas = [l for l in texto.splitlines() if l.strip() and not l.lstrip().startswith("#")]
    if not lineas:
        return []
    sep = max(";,\t", key=lambda s: lineas[0].count(s))
    filas = list(csv.reader(lineas, delimiter=sep)) if lineas[0].count(sep) else [
        [c.strip().strip("\"'") for c in re.split(r"[;,\t]", l)] for l in lineas]
    cabecera = None
    # Una primera fila con arroba es un correo mal escrito, no una cabecera: si no, desaparecía sin avisar.
    if not any("@" in c for c in filas[0]):
        cabecera = [c.strip().lower() for c in filas[0]]
        filas = filas[1:]
    columna = next((i for i, c in enumerate(cabecera or []) if c in COLUMNAS_CORREO), None)
    out, vistos, sin_correo, repetidos, con_varios = [], set(), 0, 0, 0
    for f in filas:
        celdas = [c.strip() for c in f]
        if columna is not None:         # si su celda está mal, no se comprueba el de otra columna en su lugar
            correos = [c.lower() for c in celdas[columna:columna + 1] if RE_CORREO.fullmatch(c)]
        else:
            correos = [c.lower() for c in celdas if RE_CORREO.fullmatch(c)]
            if len(correos) > 1 and (cabecera or len(correos) < sum(1 for c in celdas if c)):
                con_varios += 1         # hay más datos en la fila: no se sabe de quién es cada uno
                correos = correos[:1]
        if not correos:
            sin_correo += 1
        for correo in correos:
            if correo in vistos:
                repetidos += 1
                continue
            vistos.add(correo)
            fila = {"correo": correo}
            for nombre, valor in zip(cabecera or [], celdas):
                if nombre in COLUMNAS and valor.lower() != correo:
                    fila[nombre] = valor
            out.append(fila)
    if sin_correo:
        log.warning("   [!] Lista de correos: %d fila(s) sin un correo válido; NO se comprueban.", sin_correo)
    if con_varios:
        log.warning("   [!] Lista de correos: %d fila(s) con más de un correo; solo se comprueba el primero. "
                    "Pon una cabecera con una columna llamada «correo».", con_varios)
    if repetidos:
        log.warning("   [!] Lista de correos: %d correo(s) repetidos; se comprueban una vez.", repetidos)
    return out


def parsear_fecha(texto: str) -> Optional[dt.date]:
    """Acepta DD/MM/AAAA, DD-MM-AAAA y AAAA-MM-DD."""
    texto = (texto or "").strip()
    for fmt in ("%d/%m/%Y", "%d-%m-%Y", "%Y-%m-%d"):
        try:
            return dt.datetime.strptime(texto, fmt).date()
        except ValueError:
            continue
    return None


def relacion_con_corte(fecha: str, corte: Optional[dt.date]) -> str:
    """«anterior», «posterior», «mismo periodo (sin precisar)» o «sin fecha».

    Muchas fuentes solo dan el año o el mes. Si con lo que dan no se puede saber
    a qué lado del corte cae, se dice así en vez de suponerlo.
    """
    if corte is None:
        return ""
    m = re.match(r"^(\d{4})(?:-(\d{2}))?(?:-(\d{2}))?", fecha or "")
    if not m:
        return "sin fecha"
    a, mes, dia = int(m.group(1)), m.group(2), m.group(3)
    if a != corte.year:
        return "anterior" if a < corte.year else "posterior"
    if not mes:
        return "mismo periodo (sin precisar)"
    if int(mes) != corte.month:
        return "anterior" if int(mes) < corte.month else "posterior"
    if not dia or int(dia) == corte.day:        # del día del corte no se sabe la hora
        return "mismo periodo (sin precisar)"
    return "anterior" if int(dia) < corte.day else "posterior"


# ============================================================
# Fuentes por correo
# ============================================================
def _hallazgo(tipo: str, fuente: str, fecha: str = "", detalle: str = "", clave: bool = False,
              grado: str = "B", prueba: str = "", como: str = "") -> Dict:
    """Un hallazgo con su origen: `prueba` es la dirección donde cualquiera puede
    repetir la consulta y ver el dato; `como` explica qué es esa fuente y qué
    demuestra (y qué no). Nunca se enlaza un volcado ni nada que enseñe contraseñas."""
    return {"tipo": tipo, "fuente": fuente, "fecha": (fecha or "")[:10], "detalle": detalle,
            "incluye_contrasena": bool(clave), "grado": grado, "prueba": prueba, "como": como}


COMO = {
    "hudson": "Hudson Rock indexa los registros que los infostealers envían a sus operadores. Que un correo aparezca "
              "significa que estaba guardado en un equipo infectado y que todas las contraseñas guardadas en ese "
              "navegador fueron robadas en esa fecha. La consulta gratuita no dice cuáles; las contraseñas salen enmascaradas.",
    "leakcheck": "LeakCheck agrega bases de datos filtradas. La consulta pública dice en qué filtraciones aparece el "
                 "correo y qué campos contienen; no devuelve la contraseña.",
    "xon": "XposedOrNot cruza el correo con su catálogo de brechas públicas; la fecha y los datos expuestos son los "
           "del catálogo de la brecha, no del registro concreto.",
    "comb": "Recopilación pública de pares correo:contraseña de brechas anteriores a 2021. No se enlaza la consulta "
            "porque su respuesta contiene contraseñas (también de terceros).",
    "hibp": "Have I Been Pwned: brechas verificadas en las que aparece el correo.",
}


class _SinRespuesta(Exception):
    """El servicio no ha contestado a ESE correo. `cortar`: no seguir preguntando."""

    def __init__(self, motivo: str, cortar: bool = False, cuenta: bool = True):
        super().__init__(motivo)
        self.motivo, self.cortar, self.cuenta = motivo, cortar, cuenta


def _json(r) -> Dict:
    """JSON de una respuesta 200; una página de error o de bloqueo no lo es."""
    if r.status_code != 200:
        raise _SinRespuesta(f"HTTP {r.status_code}", cortar=r.status_code in (401, 403))
    try:
        d = r.json()
    except ValueError:
        raise _SinRespuesta("respuesta ilegible") from None
    if not isinstance(d, dict):
        raise _SinRespuesta("respuesta con un formato inesperado")
    return d


def _pedir_429(pedir: Callable, defecto: float, tope: float):
    """Hace la petición y, si el servicio pide calma (429), espera lo que diga y
    repite UNA vez. Si insiste, se corta: el resto queda «sin comprobar»."""
    r = pedir()
    if r.status_code == 429:
        time.sleep(espera_429(r, defecto, tope))
        r = pedir()
        if r.status_code == 429:
            raise _SinRespuesta("límite del servicio (HTTP 429)", cortar=True)
    return r


def _recorrer(fuente: str, correos: List[str], cache: vig.Cache, tope: int, pedir: Callable, pausa: float,
              nota: Dict = None, presupuesto_s: float = 900) -> Tuple[Dict, List[str]]:
    """Pregunta por cada correo que no esté ya en la caché del día.

    Devuelve ({correo: respuesta}, [sin comprobar]). `pedir(correo)` devuelve el
    dato o lanza `_SinRespuesta`. Primero van los nunca comprobados y luego los
    más antiguos: con una cuota corta no son siempre los mismos los que faltan.
    Tres fallos seguidos cortan la fuente (está caída) en vez de esperar por todos.
    """
    datos, pendientes = {}, []
    for c in correos:
        d = cache.leer(fuente, c)
        if d is None:
            pendientes.append(c)
        else:
            datos[c] = d
    cache_dir = os.path.dirname(cache.ruta) or None if cache.ruta else None
    nombre = {"xon": rotacion.XPOSEDORNOT}.get(fuente, fuente)
    sin, motivo, cortado, seguidos, gastadas, contestados = set(), "", False, 0, 0, []
    limite = time.monotonic() + presupuesto_s
    for c in rotacion.orden_por_antiguedad(nombre, pendientes, cache_dir):
        if not cortado and gastadas >= tope:
            cortado, motivo = True, motivo or f"tope de {tope} consultas por pasada (CORREOS_MAX)"
        if not cortado and time.monotonic() > limite:
            cortado, motivo = True, "se agotó el tiempo"
        if cortado:
            sin.add(c)
            continue
        gastadas += 1
        try:
            datos[c] = pedir(c)
        except Exception as e:  # noqa: BLE001
            causa = e if isinstance(e, _SinRespuesta) else _SinRespuesta(f"error de red ({type(e).__name__})")
            log.debug("%s: %s", fuente, ocultar_secretos(e)[:120])
            sin.add(c)
            seguidos += 1 if causa.cuenta else 0
            cortado = causa.cortar or seguidos >= 3
            motivo = causa.motivo if cortado or not motivo else motivo
            continue
        seguidos = 0
        contestados.append(c)
        cache.guardar(fuente, c, datos[c])
        time.sleep(pausa)
    rotacion.marcar(nombre, contestados, cache_dir)
    if nota is not None and sin:
        nota["motivo"] = motivo
    return datos, [c for c in correos if c in sin]


def catalogo_xon(cache: vig.Cache) -> Dict[str, Dict]:
    """Catálogo público de brechas (una sola petición, se recuerda): da la fecha
    de cada brecha y si expuso contraseñas. {} si no se pudo leer; un catálogo
    vacío no se recuerda, para volver a intentarlo."""
    cat = cache.leer("xon", "catalogo")
    if cat:
        return cat
    cat = {}
    try:
        r = _pedir_429(lambda: requests.get(f"{XON}/breaches", headers={"User-Agent": vig.UA}, timeout=30), 3, 15)
        for b in _json(r).get("exposedBreaches") or []:
            datos = b.get("exposedData") or []
            datos = datos if isinstance(datos, list) else str(datos).split(";")
            cat[str(b.get("breachID", "")).lower()] = {
                "fecha": str(b.get("breachedDate") or "")[:10],
                "con_clave": any("password" in str(d).lower() for d in datos),
                "riesgo": str(b.get("passwordRisk") or ""), "dominio": str(b.get("domain") or "")}
        if cat:
            cache.guardar("xon", "catalogo", cat)
    except Exception as e:  # noqa: BLE001
        log.debug("XposedOrNot catálogo: %s", ocultar_secretos(e)[:120])
    if not cat:
        log.warning("   [!] XposedOrNot: catálogo de brechas no disponible; las brechas saldrán sin fecha y sin saber "
                    "si expusieron contraseñas.")
    return cat


def _xon_correo(c: str) -> List[str]:
    """Nombres de las brechas de un correo ([] = el servicio dice que no está)."""
    r = _pedir_429(lambda: requests.get(f"{XON}/check-email/{quote(c, safe='@+')}", headers={"User-Agent": vig.UA}, timeout=12),
                   3, 15)
    if r.status_code == 404:
        try:
            d = r.json()
        except ValueError:
            d = None
        if not isinstance(d, dict) or not (d.get("Error") or d.get("error")):
            raise _SinRespuesta("HTTP 404")         # esa dirección de la API ya no existe
    else:
        d = _json(r)
    if isinstance(d.get("breaches"), list):
        nombres: List[str] = []
        for g in d["breaches"]:
            nombres.extend(g if isinstance(g, list) else [g])
        return [str(n) for n in nombres if n]
    # El «no encontrado» llega con HTTP 200 o 404 y {"Error": "Not found"}; cualquier otra
    # cosa sin la lista de brechas no es una respuesta.
    if str(d.get("Error") or d.get("error") or "").strip().lower() == "not found":
        return []
    raise _SinRespuesta("respuesta con un formato inesperado")


def brechas_xon(correos: List[str], cache_dir: str = None, tope: int = 25, nota: Dict = None,
                cache: vig.Cache = None) -> List[Dict]:
    """XposedOrNot por correo, para el escaneo del dominio: una fila por correo con
    la misma forma que usa la capa de brechas ({email, found, breaches,
    no_comprobado}). Comparte caché del día, cuota y rotación con
    `--emails`. Se puede repetir más tarde: solo pregunta por los pendientes."""
    propia = cache is None
    cache = cache if cache is not None else vig.Cache(cache_dir)
    correos = list(dict.fromkeys(c.strip().lower() for c in correos if c and "@" in c))
    nota = nota if nota is not None else {}
    datos, sin = _recorrer("xon", correos, cache, tope, _xon_correo, 1.2, nota)
    if propia:
        cache.volcar()
    ultima = rotacion.ultima_comprobacion(rotacion.XPOSEDORNOT, sin, cache_dir) if sin else {}
    filas = []
    for c in correos:
        if c in datos:
            filas.append({"email": c, "found": bool(datos[c]), "breaches": list(datos[c])})
        else:
            filas.append({"email": c, "found": False, "breaches": [], "no_comprobado": True,
                          "error": nota.get("motivo") or "el servicio no respondió",
                          "ultima_comprobacion": ultima.get(c, "")})
    return filas


def fuente_xon(correos: List[str], cache: vig.Cache, tope: int,
               nota: Dict = None) -> Tuple[Dict[str, List[Dict]], List[str]]:
    """XposedOrNot por correo. Tiene cuota (25 por hora y 100 al día): lo ya
    consultado hoy sale de la caché y, en cuanto el servicio corta, el resto queda
    como «sin comprobar»."""
    datos, sin = _recorrer("xon", correos, cache, tope, _xon_correo, 1.2, nota)
    cat = catalogo_xon(cache) if any(datos.values()) else {}
    out = {}
    for c, nombres in datos.items():
        out[c] = []
        for n in nombres:
            info = cat.get(str(n).lower())
            con_clave = bool((info or {}).get("con_clave"))
            info = info or {}
            extra = ("; expuso contraseñas"
                     + (f" ({info['riesgo']})" if info.get("riesgo") not in (None, "", "unknown") else "")
                     if con_clave else "" if info else "; no se sabe si expuso contraseñas (sin ficha en el catálogo)")
            out[c].append(_hallazgo("credencial_publicada" if con_clave else "brecha", "XposedOrNot",
                                    info.get("fecha", ""), f"brecha «{n}»"
                                    + (f" ({info['dominio']})" if info.get("dominio") else "") + extra, con_clave,
                                    prueba=f"{XON}/check-email/{quote(c, safe='@+')}", como=COMO["xon"]))
    return out, sin


def _leakcheck_correo(c: str) -> Dict:
    r = _pedir_429(lambda: requests.get(LEAKCHECK_PUBLICA, params={"check": c}, headers={"User-Agent": vig.UA},
                                        timeout=20), 3, 15)
    d = _json(r)
    # «No encontrado» y cualquier error llegan los dos con HTTP 200 y success=false:
    # solo el primero es un «limpio».
    if not d.get("success"):
        error = str(d.get("error") or "").strip()
        if error.lower() != "not found":
            raise _SinRespuesta(f"el servicio responde «{error[:60] or 'sin detalle'}»",
                                cortar="limit" in error.lower(), cuenta=False)
    return {"found": int(d.get("found") or 0), "fields": d.get("fields") or [],
            "sources": [{"name": s.get("name", ""), "date": s.get("date", "")}
                        for s in d.get("sources") or [] if isinstance(s, dict)]}


def fuente_leakcheck(correos: List[str], cache: vig.Cache, tope: int,
                     nota: Dict = None) -> Tuple[Dict[str, List[Dict]], List[str]]:
    """Consulta pública de LeakCheck (sin clave): en qué fuentes aparece el correo
    y con qué fecha. No devuelve contraseñas; dice si alguna fuente las tiene."""
    datos, sin = _recorrer("leakcheck", correos, cache, tope, _leakcheck_correo, 1.5, nota)
    out = {}
    for c, d in datos.items():
        con_clave = "password" in [str(f).lower() for f in d.get("fields") or []]
        fuentes = d.get("sources") or []
        # `fields` es la suma de TODOS los registros: con varias filtraciones no se
        # sabe en cuál de ellas está la contraseña, y así se dice.
        sin_precisar = con_clave and len(fuentes) > 1
        out[c] = []
        for s in fuentes:
            stealer = "stealer" in str(s.get("name", "")).lower()
            h = _hallazgo("credencial_publicada" if con_clave else "brecha", "LeakCheck", s.get("date", ""),
                          f"filtración «{s.get('name')}»" + (" (registros de infostealers)" if stealer else "")
                          + (("; alguno de los registros de este correo incluye contraseña, sin decir en cuál de las "
                              f"{len(fuentes)} filtraciones" if sin_precisar
                              else "; los registros de este correo incluyen contraseña") if con_clave else "")
                          + f". Campos expuestos del correo: {', '.join(map(str, d.get('fields') or [])) or 's/d'}; "
                            f"{d.get('found', 0)} registro(s) en total",
                          con_clave, prueba=f"{LEAKCHECK_PUBLICA}?check={quote(c)}", como=COMO["leakcheck"])
            if sin_precisar:
                h["clave_sin_precisar"] = True
            if stealer:         # es un equipo infectado aunque la fuente no dé la fecha
                h["tipo"], h["fecha_de_carga"] = "infostealer", True
            out[c].append(h)
        if d.get("found") and not out[c]:
            out[c] = [_hallazgo("credencial_publicada" if con_clave else "brecha", "LeakCheck", "",
                                f"{d['found']} registro(s) sin fuente detallada", con_clave,
                                prueba=f"{LEAKCHECK_PUBLICA}?check={quote(c)}", como=COMO["leakcheck"])]
    return out, sin


def _comb_correo(c: str) -> Any:
    """Cuántos pares hay con ese correo; con la pista encendida, {n, pista_contrasena}."""
    r = _pedir_429(lambda: requests.get(COMB, params={"query": c, "start": 0, "limit": 100},
                                        headers={"User-Agent": vig.UA}, timeout=20), 5, 20)
    lineas = _json(r).get("lines")
    if not isinstance(lineas, list):
        raise _SinRespuesta("respuesta con un formato inesperado")
    suyas = [str(linea) for linea in lineas if str(linea).lower().startswith((c + ":", c + ";"))]
    n = len(suyas)
    if not n and len(lineas) >= 100:
        # Cien líneas parecidas de otras personas y ninguna suya: la nuestra pudo
        # quedar fuera del recorte.
        raise _SinRespuesta("demasiados resultados parecidos: no se puede descartar", cuenta=False)
    pistas = pista_contrasena.de_pares(c, suyas)
    return {"n": n, pista_contrasena.CAMPO: pistas} if pistas else n


def fuente_comb(correos: List[str], cache: vig.Cache, tope: int,
                nota: Dict = None) -> Tuple[Dict[str, List[Dict]], List[str]]:
    """Recopilación pública de 2021 («COMB»): pares correo:contraseña de brechas
    antiguas. El servicio devuelve líneas parecidas de OTRAS personas: se
    descartan en el acto y de la nuestra solo se anota que existe."""
    datos, sin = _recorrer("comb", correos, cache, tope, _comb_correo, 1.0, nota)
    out: Dict[str, List[Dict]] = {}
    for c, d in datos.items():
        n = d.get("n") if isinstance(d, dict) else d
        out[c] = [pista_contrasena.heredar(
            _hallazgo("credencial_publicada", "Recopilación pública de 2021", "2021-02",
                      f"{n} par(es) correo:contraseña con este correo", True, como=COMO["comb"]), d, c)] if n else []
    return out, sin


def _hibp_get(ruta: str, params: Dict = None):
    """Petición autenticada a HIBP. El plan básico son 10 por minuto: si el
    servicio pide esperar (Retry-After), se espera lo que diga."""
    return _pedir_429(lambda: requests.get(
        f"{HIBP}/{ruta}", params=params, timeout=20,
        headers={"hibp-api-key": os.getenv("HIBP_API_KEY", ""), "user-agent": "osint-unredacted"}), 7, 65)


def _ficha_hibp(b: Dict) -> Dict:
    return {"n": b.get("Name", ""), "f": b.get("BreachDate", ""), "k": "Passwords" in (b.get("DataClasses") or []),
            # Ni una lista de spam ni una brecha que el propio HIBP marca como falsa
            # dicen que las credenciales de esa persona estén comprometidas.
            "spam": bool(b.get("IsSpamList")), "falsa": bool(b.get("IsFabricated")),
            "verificada": b.get("IsVerified", True) is not False, "stealer": bool(b.get("IsStealerLog"))}


def _hibp_correo(c: str) -> List[Dict]:
    r = _hibp_get(f"breachedaccount/{quote(c)}", {"truncateResponse": "false"})
    if r.status_code == 404:
        return []
    if r.status_code != 200:
        raise _SinRespuesta({401: "clave de HIBP no válida", 403: "HIBP deniega el acceso"}.get(
            r.status_code, f"HTTP {r.status_code}"), cortar=r.status_code in (401, 403))
    try:
        return [_ficha_hibp(b) for b in r.json() if isinstance(b, dict)]
    except (ValueError, TypeError):
        raise _SinRespuesta("respuesta ilegible") from None


def _hibp_catalogo(cache: vig.Cache) -> Dict[str, Dict]:
    """Catálogo público de brechas de HIBP (no necesita clave)."""
    cat = cache.leer("hibp_dominio", "catalogo")
    if cat:
        return cat
    r = _hibp_get("breaches")
    if r.status_code != 200:
        raise _SinRespuesta(f"catálogo de HIBP: HTTP {r.status_code}")
    cat = {b["Name"]: _ficha_hibp(b) for b in r.json() if isinstance(b, dict) and b.get("Name")}
    if not cat:
        raise _SinRespuesta("catálogo de HIBP vacío")
    cache.guardar("hibp_dominio", "catalogo", cat)
    return cat


def hibp_dominio(dominio: str, cache: vig.Cache) -> Optional[Dict[str, List[Dict]]]:
    """Todos los correos filtrados de un dominio propio en UNA consulta:
    {correo: [fichas]}, también los que nadie conocía. None si no se pudo (el
    dominio no está verificado en HIBP o el plan no lo cubre).

    Exige HIBP_API_KEY de un plan Core o superior y el dominio verificado en su
    panel. Es la misma empresa a la que ya se le envían los correos uno a uno.
    """
    dominio = dominio.strip().lower()
    ya = cache.leer("hibp_dominio", dominio)
    if ya is not None:
        return ya
    try:
        r = _hibp_get(f"breachedDomain/{quote(dominio)}")
        if r.status_code == 404:
            out: Dict[str, List[Dict]] = {}
        elif r.status_code == 200:
            crudo = _json(r)
            cat = _hibp_catalogo(cache) if crudo else {}
            desconocida = {"f": "", "k": False, "spam": False, "falsa": False, "verificada": True, "stealer": False}
            out = {f"{alias}@{dominio}".lower(): [cat.get(n) or {**desconocida, "n": n} for n in nombres]
                   for alias, nombres in crudo.items()}
        else:
            log.info("   [correos] HIBP por dominio no disponible (HTTP %s): dominio sin verificar o plan "
                     "insuficiente; se consulta correo a correo.", r.status_code)
            return None
    except Exception as e:  # noqa: BLE001
        log.debug("HIBP por dominio: %s", ocultar_secretos(e)[:120])
        return None
    cache.guardar("hibp_dominio", dominio, out)
    return out


def fuente_hibp(correos: List[str], cache: vig.Cache, tope: int, nota: Dict = None,
                propios: List[str] = None) -> Tuple[Dict[str, List[Dict]], List[str]]:
    """Have I Been Pwned. Los correos de un dominio propio se resuelven con la
    consulta por dominio si está disponible; el resto, uno a uno."""
    if not os.getenv("HIBP_API_KEY", ""):
        if nota is not None:
            nota["motivo"] = "falta HIBP_API_KEY"
        return {}, list(correos)
    datos: Dict[str, List[Dict]] = {}
    for dominio in {c.split("@")[1] for c in correos} & {str(p).lower() for p in propios or []}:
        # Con un plan pequeño, la respuesta puede traer solo las brechas gratuitas: un
        # correo que no sale ahí se pregunta igualmente uno a uno.
        filtrados = hibp_dominio(dominio, cache) or {}
        datos.update({c: filtrados[c] for c in correos if filtrados.get(c)})
    resto, sin = _recorrer("hibp", [c for c in correos if c not in datos], cache, tope, _hibp_correo, 1.6, nota)
    datos.update(resto)
    out = {}
    for c, fichas in datos.items():
        out[c] = []
        for b in fichas:
            if b.get("falsa") or b.get("spam"):
                continue
            avisos = (["; expuso contraseñas"] if b["k"] else []) \
                + (["; procede de registros de infostealers"] if b.get("stealer") else []) \
                + (["; HIBP no la ha podido verificar"] if b.get("verificada") is False else [])
            h = _hallazgo("credencial_publicada" if b["k"] else "brecha", "Have I Been Pwned", b["f"],
                          f"brecha «{b['n']}»" + "".join(avisos), b["k"],
                          "C" if b.get("verificada") is False else "A",
                          prueba=f"https://haveibeenpwned.com/PwnedWebsites#{b['n']}", como=COMO["hibp"])
            if b.get("stealer"):        # sale de un equipo infectado: cambiar la contraseña no basta
                h["tipo"], h["fecha_de_carga"] = "infostealer", True
            out[c].append(h)
    return out, sin


def fuente_infostealer(correos: List[str], cache_dir: str, tope: int,
                       nota: Dict = None) -> Tuple[Dict[str, List[Dict]], List[str]]:
    from .personas import infostealer_por_correo
    r = infostealer_por_correo(correos, max_correos=tope, cache_dir=cache_dir)
    if nota is not None:
        nota["motivo"] = (r.get("consulta") or {}).get("motivo", "")
    out = {c: [] for c in correos if c not in r.get("sin_comprobar", [])}
    from .personas import HUDSON_EMAIL
    for c, equipos in (r.get("infectados") or {}).items():
        out[c] = []
        for e in equipos:
            limpio = lambda v: "" if str(v or "").strip().lower() in ("", "not found") else str(v).strip()  # noqa: E731
            partes = [f"equipo «{limpio(e.get('equipo'))}»" if limpio(e.get("equipo")) else "equipo sin identificar",
                      limpio(e.get("sistema")),
                      f"antivirus: {limpio(e.get('antivirus'))}" if limpio(e.get("antivirus")) else "",
                      f"malware {limpio(e.get('malware'))}" if limpio(e.get("malware")) else "",
                      f"{e.get('servicios_personales') or 0} credencial(es) personales y "
                      f"{e.get('servicios_corporativos') or 0} de empresa guardadas en ese equipo"]
            out[c].append(_hallazgo("infostealer", "Hudson Rock", e.get("fecha", ""), " · ".join(x for x in partes if x),
                                    True, "A", prueba=f"{HUDSON_EMAIL}?email={quote(c)}", como=COMO["hudson"]))
    return out, list(r.get("sin_comprobar") or [])


# ============================================================
# Comprobación
# ============================================================
def clasificar(hallazgos: List[Dict], corte: Optional[dt.date]) -> Dict:
    """Resume los hallazgos de un correo: comprometido, tipo más grave, y si
    había algo en circulación antes del corte."""
    for h in hallazgos:
        h["respecto_al_corte"] = relacion_con_corte(h.get("fecha", ""), corte)
    # LeakCheck dice que ALGÚN registro del correo lleva contraseña, no cuál. Solo se
    # afirma que la contraseña circulaba antes del corte si todos los posibles son anteriores.
    dudosos = [h for h in hallazgos if h.get("clave_sin_precisar")]
    dudosos_antes = bool(dudosos) and all(h["respecto_al_corte"] == "anterior" for h in dudosos)
    hallazgos.sort(key=lambda h: (GRAVEDAD[h["tipo"]], h.get("fecha") or "9999"))
    if not hallazgos:
        return {"comprometido": False, "tipo": "", "antes_del_corte": "", "con_contrasena_antes_del_corte": False,
                "fecha_mas_antigua": "", "fuentes": []}
    rel = [h["respecto_al_corte"] for h in hallazgos]
    if corte is None:
        antes = ""
    elif "anterior" in rel:
        antes = "sí"
    elif all(r == "posterior" for r in rel):
        antes = "no"
    else:
        antes = "no se puede precisar"
    fechas = sorted(h["fecha"] for h in hallazgos if h.get("fecha"))
    return {"comprometido": True, "tipo": hallazgos[0]["tipo"], "antes_del_corte": antes,
            "con_contrasena_antes_del_corte": dudosos_antes or any(
                h["incluye_contrasena"] and not h.get("clave_sin_precisar") and h["respecto_al_corte"] == "anterior"
                for h in hallazgos),
            "fecha_mas_antigua": fechas[0] if fechas else "",
            "fuentes": sorted({h["fuente"] for h in hallazgos})}


def comprobar(filas: List[Dict], corte: Optional[dt.date] = None, cache_dir: str = None,
              usar_tor: bool = True, dark_web: bool = True, tope: int = None, propios: List[str] = None) -> Dict:
    """Comprueba cada correo en todas las fuentes. Devuelve
    {"filas": [...], "cobertura": [...], "sin_comprobar": {fuente: [correos]}}."""
    pista_contrasena.registrar(propios)
    tope = tope or int(vig._num("CORREOS_MAX", 60))
    correos = [f["correo"] for f in filas]
    cache = vig.Cache(cache_dir)
    por_correo: Dict[str, List[Dict]] = {c: [] for c in correos}
    sin_comprobar: Dict[str, List[str]] = {}
    motivos: Dict[str, str] = {}
    consultadas: List[str] = []

    fuentes = [("Hudson Rock (infostealers)", lambda cs, n: fuente_infostealer(cs, cache_dir, min(tope, 80), nota=n)),
               ("XposedOrNot (brechas)", lambda cs, n: fuente_xon(cs, cache, tope, nota=n)),
               ("LeakCheck, consulta pública", lambda cs, n: fuente_leakcheck(cs, cache, tope, nota=n)),
               ("Recopilación pública de 2021", lambda cs, n: fuente_comb(cs, cache, tope, nota=n))]
    sin_configurar = []
    if os.getenv("HIBP_API_KEY"):
        fuentes.append(("Have I Been Pwned", lambda cs, n: fuente_hibp(cs, cache, tope, nota=n, propios=propios)))
    else:
        sin_configurar.append("Have I Been Pwned (HIBP_API_KEY)")

    def _lanzar(nombre: str, fn: Callable, cs: List[str]) -> None:
        nota: Dict = {}
        try:
            res, sin = fn(cs, nota)
        except Exception as e:  # noqa: BLE001
            nota["motivo"] = f"error: {motivo_de_red(e, 100)}"
            res, sin = {}, list(cs)
        sin_comprobar.pop(nombre, None)
        motivos.pop(nombre, None)
        if sin:
            sin_comprobar[nombre] = list(sin)
            motivos[nombre] = nota.get("motivo") or "el servicio no respondió"
        for c, hs in res.items():
            por_correo.setdefault(c, []).extend(hs)
        cache.volcar()
        log.info("   [correos] %-32s %d con hallazgos · %d sin comprobar%s", nombre,
                 sum(1 for hs in res.values() if hs), len(sin), f" ({motivos[nombre]})" if sin else "")

    for nombre, fn in fuentes:
        consultadas.append(nombre)
        _lanzar(nombre, fn, correos)
    fin_primera_vuelta = time.monotonic()

    pistas: Dict[str, List[Dict]] = {}
    # Dark web: cada correo como término literal en Telegram, foros, pastes, buscadores…
    cobertura = []
    if dark_web:
        r = vig.buscar([{"valor": c, "tipo": "correo"} for c in correos], list(propios or []) + correos, usar_tor,
                       ["telegram", "buscadores_onion", "foros", "pastes", "github", "intelx"], cache,
                       siembra=vig.TERMINOS_FRAUDE)
        cobertura = r["cobertura"]
        for h in r["coincidencias"]:
            if not h.get("verificado"):
                # No cuenta como hallazgo, pero tampoco se pierde: alguien tiene que leerla.
                pistas.setdefault(h["termino"].lower(), []).append(pista_contrasena.heredar(
                    {"fuente": h["fuente"], "fecha": h.get("fecha", ""), "donde": vig.donde(h),
                     "extracto": h.get("extracto", "")[:200], "nota": h.get("nota", "")}, h, h["termino"]))
                continue
            if not h.get("incluye_contrasena") and (h.get("capa") != "intelx" or h["fuente"] in ("intelx:web", "intelx:dns")):
                # Un correo sin contraseña al lado es una mención (una firma, un contacto, una
                # oferta de empleo). Solo un volcado archivado en IntelX es ya una filtración.
                publica = h.get("capa") in ("github", "urlscan", "intelx")
                quiza = vig.TEXTO_OCULTO in h.get("extracto", "")
                pistas.setdefault(h["termino"].lower(), []).append(
                    {"fuente": h["fuente"], "fecha": h.get("fecha", ""), "donde": vig.donde(h), "extracto": h.get("extracto", "")[:200],
                     "quiza_clave": quiza,
                     "nota": "junto al correo hay un texto que podría ser su contraseña: hay que leerla" if quiza else
                             "mención pública sin credenciales: no es una filtración" if publica else
                             "mención sin credenciales: hay que leerla, puede ser un contacto o una lista filtrada"})
                continue
            tipo = "credencial_publicada" if h.get("incluye_contrasena") else "brecha"
            por_correo.setdefault(h["termino"].lower(), []).append(pista_contrasena.heredar(
                _hallazgo(tipo, vig.donde(h) if h.get("incluye_contrasena") else h["fuente"], h.get("fecha", ""),
                          h.get("extracto", "")[:200], h.get("incluye_contrasena"), h.get("grado", "C"),
                          prueba="" if h.get("incluye_contrasena") else h.get("url", ""),
                          como="Búsqueda literal del correo; el texto recuperado lo contiene."
                               + (" No se enlaza: el sitio publica contraseñas." if h.get("incluye_contrasena") else "")), h, h["termino"]))
        cache.volcar()

    # Los cortes de estos servicios duran minutos: los pendientes se reintentan una
    # vez al final si la búsqueda en la dark web ha dejado pasar el tiempo.
    if sin_comprobar and time.monotonic() - fin_primera_vuelta >= REINTENTO_TRAS_S:
        for nombre, fn in fuentes:
            if sin_comprobar.get(nombre):
                _lanzar(nombre, fn, sin_comprobar[nombre])

    pendientes_dark = {c["fuente"]: {t.lower() for t in c.get("terminos_pendientes") or []} for c in cobertura}
    if usar_tor:
        # Se pidió mirar la dark web: si no se pudo, sin hallazgos no quiere decir limpio.
        for c in cobertura:
            if c.get("clave") in ("buscadores_onion", "foros") and c.get("estado") in ("error", "omitida") and pendientes_dark[c["fuente"]]:
                sin_comprobar[c["fuente"]] = [x for x in correos if x in pendientes_dark[c["fuente"]]]
                motivos[c["fuente"]] = c.get("motivo") or "no contestó"
    salida = []
    for f in filas:
        hs = por_correo.get(f["correo"], [])
        salida.append({**f, **clasificar(hs, corte), "hallazgos": hs, "pistas": pistas.get(f["correo"], []),
                       "lectura": lectura_del_alta({**f, "hallazgos": hs}),
                       "sin_comprobar_en": [n for n, cs in sin_comprobar.items() if f["correo"] in cs],
                       "dark_web_sin_buscar": [n for n, ts in pendientes_dark.items() if f["correo"] in ts]})
    salida.sort(key=lambda x: (not x["comprometido"], GRAVEDAD.get(x["tipo"], 9), x["correo"]))
    previstas = len(correos) * len(set(sin_comprobar) | {n for n, _ in fuentes})
    faltan = sum(len(cs) for cs in sin_comprobar.values())
    return {"status": "ok", "fecha": time.strftime("%Y-%m-%d %H:%M:%S"),
            "consulta": estado.por_cobertura(previstas - faltan, previstas,
                                             "; ".join(f"{n}: {len(cs)} sin comprobar ({motivos.get(n, '')})"
                                                       for n, cs in sin_comprobar.items())),
            "motivos_sin_comprobar": motivos, "fuentes_sin_configurar": sin_configurar,
            "limpios": sum(1 for x in salida if _veredicto(x) == "no"),
            "sin_concluir": sum(1 for x in salida if _veredicto(x) == "sin concluir"),
            "corte": corte.isoformat() if corte else "", "filas": salida, "fuentes": consultadas,
            "cobertura": cobertura, "sin_comprobar": sin_comprobar,
            "total": len(salida), "comprometidos": sum(1 for x in salida if x["comprometido"]),
            "antes_del_corte": sum(1 for x in salida if x["antes_del_corte"] == "sí")}


# ============================================================
# Salida
# ============================================================
def _contexto(f: Dict) -> str:
    extra = [f"{k}: {v}" for k, v in f.items()
             if k in ("grupo", "nombre", "nombre_en_panel", "id_usuario", "id_cliente", "alta") and v]
    return " · ".join(extra)


def _veredicto(f: Dict) -> str:
    """«sí», «no» o «sin concluir»: no haber encontrado nada solo es un «no» si
    todas las fuentes por correo contestaron."""
    if f.get("comprometido"):
        return "sí"
    return "sin concluir" if f.get("sin_comprobar_en") or any(p.get("quiza_clave") for p in f.get("pistas") or []) else "no"


def clave_antes_del_corte(f: Dict, corte: str) -> str:
    """¿Circulaba ya una contraseña de este correo en la fecha de corte? "" si no hay corte."""
    if not corte:
        return ""
    if f.get("con_contrasena_antes_del_corte"):
        return "sí"
    if any(h.get("incluye_contrasena") and h.get("respecto_al_corte") != "posterior" for h in f.get("hallazgos") or []):
        return "no se puede precisar"
    return _veredicto(f) if not f.get("comprometido") else "sin concluir" if f.get("sin_comprobar_en") else "no"


def _que_clave(h: Dict) -> str:
    if not h.get("incluye_contrasena"):
        return "no"
    return "en algún registro, no se sabe en cuál" if h.get("clave_sin_precisar") else "sí"


def _texto_sin_comprobar(res: Dict, f: Dict) -> str:
    motivos = res.get("motivos_sin_comprobar") or {}
    return ", ".join(n + (f" ({motivos[n]})" if motivos.get(n) else "") for n in f.get("sin_comprobar_en") or [])


def _pista_md(h: Dict) -> str:
    t = pista_contrasena.en_md(h)
    return f". **{t}**" if t else ""


def a_markdown(res: Dict) -> str:
    corte = res.get("corte")
    out = ["# Comprobación de correos", "",
           f"{res['total']} correo(s) comprobados el {res['fecha']}"
           + (f" · fecha de corte **{corte}**" if corte else "") + ".", "",
           f"- Comprometidos: **{res['comprometidos']}** de {res['total']}"]
    if res.get("sin_concluir"):
        out.append(f"- **Sin concluir: {res['sin_concluir']}** (sin hallazgos, pero alguna fuente no contestó: no se "
                   "pueden dar por limpios)")
    if corte:
        out.append(f"- Con algo en circulación **antes** del corte: **{res['antes_del_corte']}**")
    out += [f"- Fuentes consultadas: {', '.join(res.get('fuentes') or [])}"
            + (" + dark web (Telegram, foros, pastes, buscadores .onion, GitHub, IntelX)" if res.get("cobertura") else ""),
            *([f"- Fuentes sin configurar: {', '.join(res['fuentes_sin_configurar'])}"]
              if res.get("fuentes_sin_configurar") else []),
            "", "No se guarda ninguna contraseña ni la dirección de ningún volcado. Ninguna credencial se ha probado "
            "contra ningún sistema.", "",
            "| Correo | Comprometido | Tipo más grave | Antes del corte | Con contraseña antes del corte | Más antiguo | Fuentes | Contexto |",
            "|---|---|---|---|---|---|---|---|"]
    for f in res["filas"]:
        out.append(f"| {f['correo']} | {'**sí**' if f['comprometido'] else _veredicto(f)} | "
                   f"{NOMBRE_TIPO.get(f['tipo'], '—')} | {f.get('antes_del_corte') or '—'} | "
                   f"{clave_antes_del_corte(f, corte) or '—'} | {f.get('fecha_mas_antigua') or '—'} | "
                   f"{', '.join(f.get('fuentes') or []) or '—'} | {_contexto(f)} |")
    out.append("")
    for f in res["filas"]:
        if not f["hallazgos"] and not f.get("sin_comprobar_en") and not f.get("pistas"):
            continue
        out += [f"## {f['correo']}", ""]
        if f["hallazgos"]:
            if f.get("lectura"):
                out += [f"> {f['lectura']}", ""]
            out += ["| Tipo | Fuente | Fecha | Respecto al corte | Incluye contraseña | Grado | Detalle | Prueba |", "|---|---|---|---|---|---|---|---|"]
            for h in f["hallazgos"]:
                prueba = f"[ver en la fuente]({h['prueba']})" if str(h.get("prueba", "")).startswith("http") else "no se enlaza"
                out.append(f"| {NOMBRE_TIPO[h['tipo']]} | {h['fuente']} | {h.get('fecha') or 's/f'} | "
                           f"{h.get('respecto_al_corte') or '—'} | {_que_clave(h)} | "
                           f"{h.get('grado', '')} | {str(h.get('detalle', '')).replace('|', '/')}{_pista_md(h)} | {prueba} |")
            out.append("")
        if f.get("pistas"):
            out += ["Pistas sin verificar (no cuentan como hallazgo; hay que leerlas):", ""]
            out += [f"- {p['fuente']} · {p.get('fecha') or 's/f'} · {p.get('donde', '')} — «{p.get('extracto', '')}»"
                    + (f" ({p['nota']})" if p.get("nota") else "") + _pista_md(p) for p in f["pistas"][:15]]
            out.append("")
        if any(map(pista_contrasena.de, f["hallazgos"] + f.get("pistas", []))):
            out += [f"> {pista_contrasena.CONSEJO}", ""]
        if f.get("sin_comprobar_en"):
            out += [f"Sin comprobar: {_texto_sin_comprobar(res, f)}.", ""]
    if res.get("cobertura"):
        out += ["## Dark web: qué se buscó y dónde", "", "| Fuente | Estado | Correos buscados | Sin buscar | Detalle |", "|---|---|---|---|---|"]
        for c in res["cobertura"]:
            out.append(f"| {c['fuente']} | {c['estado']}{' — ' + c['motivo'] if c.get('motivo') else ''} | "
                       f"{len(c.get('terminos_buscados') or [])} | {len(c.get('terminos_pendientes') or [])} | {c.get('detalle', '')} |")
        out.append("")
    return "\n".join(out)


def escribir(res: Dict, destino: str) -> List[str]:
    """Escribe la comprobación en JSON, Markdown, HTML y CSV. Cada fichero se
    escribe entero o no se toca, y nace con permisos 600: son datos personales."""
    def _csv(filas: List[List]) -> str:
        fh = io.StringIO()
        csv.writer(fh, delimiter=";").writerows([celda_csv(c) for c in f] for f in filas)
        return fh.getvalue()

    resumen = [["correo", "comprometido", "tipo_mas_grave", "antes_del_corte", "con_contrasena_antes_del_corte",
                "fecha_mas_antigua", "fuentes", "sin_comprobar_en", "contexto"]]
    detalle = [["correo", "tipo", "fuente", "fecha", "respecto_al_corte", "incluye_contrasena", "grado", "detalle", "prueba"]]
    for f in res["filas"]:
        resumen.append([f["correo"], _veredicto(f), NOMBRE_TIPO.get(f["tipo"], ""),
                        f.get("antes_del_corte", ""), clave_antes_del_corte(f, res.get("corte", "")),
                        f.get("fecha_mas_antigua", ""), ", ".join(f.get("fuentes") or []),
                        ", ".join(f.get("sin_comprobar_en") or []), _contexto(f)])
        for h in f["hallazgos"]:
            detalle.append([f["correo"], h["tipo"], h["fuente"], h.get("fecha", ""), h.get("respecto_al_corte", ""),
                            _que_clave(h), h.get("grado", ""), h.get("detalle", ""), h.get("prueba", "")])
    rutas = []
    for nombre, contenido in (("comprobacion_correos.json", json.dumps(res, ensure_ascii=False, indent=2)),
                              ("comprobacion_correos.md", a_markdown(res)),
                              ("comprobacion_correos.html", a_html(res)),
                              ("comprobacion_correos.csv", _csv(resumen)),
                              ("comprobacion_correos_detalle.csv", _csv(detalle))):
        ruta = os.path.join(destino, nombre)
        escribir_atomico(ruta, contenido)
        rutas.append(ruta)
    return rutas


def lectura_del_alta(fila: Dict) -> str:
    """Si la lista trae la fecha de alta de la cuenta, qué dicen las fechas de
    infección: un equipo infectado DESPUÉS del alta pudo tener guardada la
    contraseña del servicio; uno infectado ANTES no (ahí solo cabe reutilización).
    La fecha de una recopilación (`fecha_de_carga`) es la de cuando se publicó, no la de la infección."""
    alta = parsear_fecha(str(fila.get("alta") or fila.get("fecha_alta") or ""))
    fechas = sorted(h["fecha"] for h in fila.get("hallazgos") or [] if h["tipo"] == "infostealer"
                    and not h.get("fecha_de_carga") and len(h.get("fecha") or "") == 10)
    if alta is None or not fechas:
        return ""
    despues = [f for f in fechas if f >= alta.isoformat()]
    if despues:
        return (f"Equipo infectado el {despues[0]}, después del alta de la cuenta ({alta.isoformat()}): la contraseña "
                "del servicio pudo estar guardada en ese equipo y salir en ese robo.")
    return (f"La infección conocida ({fechas[-1]}) es anterior al alta de la cuenta ({alta.isoformat()}): la contraseña "
            "del servicio no pudo salir de ese robo; apunta a una contraseña reutilizada.")


def a_html(res: Dict) -> str:
    """El mismo informe con enlaces: cada hallazgo lleva su prueba."""
    from html import escape as e
    corte = res.get("corte")

    def _pista(h: Dict) -> str:
        t = pista_contrasena.en_texto(h)
        return f"<br><b>{e(t)}</b>" if t else ""
    css = ("body{font:14px/1.5 system-ui,sans-serif;max-width:1150px;margin:24px auto;padding:0 16px;color:#1c2128}"
           "table{border-collapse:collapse;width:100%;margin:10px 0 22px}th,td{border:1px solid #d0d7de;padding:6px 9px;"
           "text-align:left;vertical-align:top}th{background:#f6f8fa}h2{margin-top:34px;border-bottom:1px solid #d0d7de}"
           ".si{color:#b42318;font-weight:600}.mu{color:#57606a;font-size:13px}.nota{background:#fff8c5;border:1px solid "
           "#d4a72c;border-radius:6px;padding:8px 12px;margin:10px 0}code{background:#f6f8fa;padding:1px 4px;border-radius:4px}")
    out = [f"<!doctype html><html lang='es'><head><meta charset='utf-8'><title>Comprobación de correos</title>"
           f"<style>{css}</style></head><body><h1>Comprobación de correos</h1>",
           f"<p>{res['total']} correo(s) comprobados el {e(res['fecha'])}"
           + (f" · fecha de corte <b>{e(corte)}</b>" if corte else "") + f" · comprometidos: <b>{res['comprometidos']}</b>"
           + (f" · sin concluir: <b>{res['sin_concluir']}</b>" if res.get("sin_concluir") else "")
           + (f" · con algo en circulación antes del corte: <b>{res['antes_del_corte']}</b>" if corte else "") + "</p>",
           "<p class='mu'>Cada fila lleva su origen y un enlace para repetir la consulta. No se guarda ninguna contraseña "
           "ni se enlaza ningún volcado; ninguna credencial se ha probado contra ningún sistema.</p>",
           "<table><tr><th>Correo</th><th>Comprometido</th><th>Tipo más grave</th><th>Antes del corte</th>"
           "<th>Más antiguo</th><th>Fuentes</th><th>Contexto</th></tr>"]
    for f in res["filas"]:
        out.append(f"<tr><td><a href='#{e(f['correo'])}'>{e(f['correo'])}</a></td>"
                   f"<td class='{'si' if f['comprometido'] else ''}'>{_veredicto(f)}</td>"
                   f"<td>{e(NOMBRE_TIPO.get(f['tipo'], '—'))}</td><td>{e(f.get('antes_del_corte') or '—')}</td>"
                   f"<td>{e(f.get('fecha_mas_antigua') or '—')}</td><td>{e(', '.join(f.get('fuentes') or []) or '—')}</td>"
                   f"<td class='mu'>{e(_contexto(f))}</td></tr>")
    out.append("</table>")
    for f in res["filas"]:
        out.append(f"<h2 id='{e(f['correo'])}'>{e(f['correo'])}</h2><p class='mu'>{e(_contexto(f))}</p>")
        if f.get("lectura"):
            out.append(f"<div class='nota'>{e(f['lectura'])}</div>")
        if f["hallazgos"]:
            out.append("<table><tr><th>Qué</th><th>Fuente</th><th>Fecha</th><th>Respecto al corte</th>"
                       "<th>Incluye contraseña</th><th>Grado</th><th>Prueba y detalle</th></tr>")
            for h in f["hallazgos"]:
                enlace = (f"<a href='{e(h['prueba'])}' rel='noreferrer noopener' target='_blank'>ver el dato en la fuente</a><br>"
                          if str(h.get("prueba", "")).startswith("http") else "")
                out.append(f"<tr><td>{e(NOMBRE_TIPO[h['tipo']])}</td><td>{e(h['fuente'])}</td><td>{e(h.get('fecha') or 's/f')}</td>"
                           f"<td>{e(h.get('respecto_al_corte') or '—')}</td><td>{_que_clave(h)}</td>"
                           f"<td>{e(h.get('grado', ''))}</td><td>{enlace}{e(str(h.get('detalle', '')))}{_pista(h)}"
                           f"<br><span class='mu'>{e(h.get('como', ''))}</span></td></tr>")
            out.append("</table>")
        else:
            out.append("<p>Sin hallazgos en las fuentes que contestaron; faltan otras: no se puede dar por limpio.</p>"
                       if f.get("sin_comprobar_en") else "<p>Sin hallazgos en las fuentes consultadas.</p>")
        if f.get("pistas"):
            out.append("<p><b>Pistas sin verificar</b> (no cuentan como hallazgo):</p><ul>" + "".join(
                f"<li>{e(p['fuente'])} · {e(p.get('fecha') or 's/f')} · "
                + (f"<a href='{e(p['donde'])}' target='_blank' rel='noreferrer noopener'>{e(p['donde'][:80])}</a>"
                   if str(p.get("donde", "")).startswith("http") else e(p.get("donde", "")))
                + f" — «{e(p.get('extracto', ''))}» <span class='mu'>{e(p.get('nota', ''))}</span>{_pista(p)}</li>" for p in f["pistas"][:15]) + "</ul>")
        if any(map(pista_contrasena.de, f["hallazgos"] + f.get("pistas", []))):
            out.append(f"<p class='mu'>{e(pista_contrasena.CONSEJO)}</p>")
        if f.get("sin_comprobar_en"):
            out.append(f"<p class='mu'>Sin comprobar: {e(_texto_sin_comprobar(res, f))}.</p>")
    if res.get("cobertura"):
        out.append("<h2>Dark web: qué se buscó y dónde</h2><table><tr><th>Fuente</th><th>Estado</th><th>Correos buscados</th>"
                   "<th>Sin buscar</th><th>Detalle</th></tr>")
        for c in res["cobertura"]:
            out.append(f"<tr><td>{e(c['fuente'])}</td><td>{e(c['estado'])}{' — ' + e(c['motivo']) if c.get('motivo') else ''}</td>"
                       f"<td>{len(c.get('terminos_buscados') or [])}</td><td>{len(c.get('terminos_pendientes') or [])}</td>"
                       f"<td class='mu'>{e(c.get('detalle', ''))}</td></tr>")
        out.append("</table>")
    out.append("</body></html>")
    return "\n".join(out)


def personas_de_lista(res: Dict) -> List[Dict]:
    """Filas para «Personas a avisar» a partir de una lista comprobada (clientes)."""
    que_hacer = {
        "infostealer": "Forzar el cambio de contraseña y cerrar sus sesiones; avisarle de que revise su equipo: "
                       "mientras siga infectado, la contraseña nueva también se la llevan.",
        "credencial_publicada": "Forzar el cambio de contraseña en el siguiente acceso y cerrar sus sesiones.",
        "brecha": "Recomendarle cambiar la contraseña si la reutiliza; vigilar accesos desde dispositivos nuevos.",
    }
    out = []
    for f in (res or {}).get("filas") or []:
        if not f.get("comprometido"):
            continue
        motivos = [{"tipo": h["tipo"], "fecha": h.get("fecha", ""),
                    "que": {"infostealer": "Su equipo está o estuvo infectado con un infostealer",
                            "credencial_publicada": "Su correo aparece con contraseña en una fuente publicada",
                            "brecha": "Su correo aparece en una brecha de un tercero"}[h["tipo"]],
                    "detalle": f"{h['fuente']}" + (f" · {h['respecto_al_corte']} al corte" if h.get("respecto_al_corte")
                                                   in ("anterior", "posterior") else ""),
                    "que_hacer": que_hacer[h["tipo"]]} for h in f["hallazgos"]]
        # Un motivo por tipo y fuente basta para el aviso: el detalle está en la comprobación.
        vistos, unicos = set(), []
        for m in motivos:
            k = (m["tipo"], m["detalle"])
            if k not in vistos:
                vistos.add(k)
                unicos.append(m)
        out.append({"correo": f["correo"], "nombre": f.get("nombre_en_panel") or f.get("nombre") or "",
                    "grupo": f.get("grupo", ""), "motivos": unicos[:6], "gravedad": GRAVEDAD[f["tipo"]],
                    "antes_del_corte": f.get("antes_del_corte", ""), "origen": "lista comprobada"})
    return out
