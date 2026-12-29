#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Personas a avisar: quién tiene credenciales comprometidas y por qué.

Los hallazgos de credenciales estaban repartidos por el informe (una alarma de
la plataforma externa aquí, una brecha allá) y lo que se necesita para actuar es
UNA lista: a quién hay que escribir hoy, qué le ha pasado y con qué fecha.

Fuentes, de más a menos grave:

  1. Infostealer: el equipo de esa persona está o estuvo infectado (consulta
     gratuita por correo; da fecha, nombre del equipo y familia del malware).
  2. Credencial en una lista publicada (alarma de la plataforma externa).
  3. Correo presente en una brecha de un tercero.

Lo que NO se puede saber con las fuentes gratuitas: QUÉ usuarios de una
aplicación propia tienen robadas las credenciales. La consulta por dominio solo devuelve
cuántos son y en qué URL; identificarlos exige el plan de pago de la fuente o
cruzar con los registros de acceso propios. El informe lo dice tal cual.
"""

import json
import os
import re
import threading
import time
from contextlib import contextmanager
from typing import Any, Dict, List

import requests

from . import estado, rotacion
from .ioc_extractor import CLAVE_OCULTA, RE_CORREO, parece_clave
from .socradar import ALARMA_CERRADA, _tapar_texto
from .utils import escribir_atomico, get_logger, motivo_de_red

log = get_logger()

HUDSON_EMAIL = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email"
_GRAVEDAD = {"infostealer": 0, "credencial_publicada": 1, "brecha": 2}


_BUZONES = ("info", "help", "soporte", "support", "admin", "contacto", "hola", "hello", "rrhh", "ventas", "sales",
            "noreply", "no-reply", "facturacion", "billing", "abuse", "postmaster", "hostmaster", "webmaster", "dmarc",
            "security", "seguridad")


def nombre_de(correo: str) -> str:
    """«nombre.apellido@dominio» → «Nombre Apellido». Es una deducción del correo,
    no un dato: los buzones genéricos (info, soporte…) se devuelven vacíos."""
    local = correo.split("@")[0]
    if local.lower() in _BUZONES:
        return ""
    partes = [p for p in re.split(r"[._-]+", local) if p and not p.isdigit()]
    return " ".join(p.capitalize() for p in partes) if len(partes) >= 2 else ""


def a_medias(texto: str) -> str:
    return f"{texto[0]}***{texto[-1]}" if len(texto) > 2 else "***"


def enmascarar(correo: str) -> str:
    """«luis.gomez@ejemplo.com» → «l***z@ejemplo.com»: quien ya sabe de quién se habla lo
    reconoce, y quien no, no se entera."""
    local, _, dominio = correo.partition("@")
    return f"{a_medias(local)}@{dominio}"


# También con tildes o apóstrofo («josé.o'hara@…») y como va en una dirección web («ana%40…»).
_RE_CORREO_EN_TEXTO = re.compile(r"(?P<local>[\w.%+'’-]{1,128}?)(?P<arroba>@|%40)(?P<dom>[A-Za-z0-9.-]*[A-Za-z0-9])")
_RE_PISTA = re.compile(r"(?: · )?la contraseña empieza por «.*?» y acaba en «.»")
_RE_CONTRASENA = re.compile(rf"(\bPassword: ?)(?:{re.escape(CLAVE_OCULTA)}|\S+)", re.I)
_RE_OTRA_CONTRASENA = re.compile(r"(\b(?:passwords?|contraseñas?)[\"']?\s*[:=]\s*[\"']?)([^\s\"'<(]+)", re.I)


_RE_PREFIJO = re.compile(r"((?:.*%(?:3A|2F|3D|20|22|3C))?['’]*)(.*)", re.I | re.S)     # «mailto%3Aana» → «ana»


def _afectados(threat: Dict) -> set:
    """Correos con algo comprometido, sea cual sea la fuente y su dominio. Aguanta informes
    antiguos o a medias: lo que no se entiende se salta."""
    def _de(x: Any, *claves: str) -> Any:
        for k in claves:
            x = x.get(k) if isinstance(x, dict) else None
        return x

    out = set(_de(threat, "infostealer_correos", "infectados") or {}) if isinstance(
        _de(threat, "infostealer_correos", "infectados"), dict) else set()
    for lista in (threat.get("personas_a_avisar"), _de(threat, "darkweb", "breaches", "results")):
        for f in lista if isinstance(lista, list) else []:
            out |= {f[k] for k in ("correo", "email") if isinstance(f, dict) and isinstance(f.get(k), str)}
    incidentes = _de(threat, "socradar", "incidents", "incidents")
    for i in incidentes if isinstance(incidentes, list) else []:
        activos = _de(i, "alarm_related_assets")
        if "credential" in str(_de(i, "alarm_text")).lower():
            out |= {str(_de(a, "value")) for a in (activos if isinstance(activos, list) else [])}
    return {c.lower() for c in out if "@" in c}


def sin_datos_personales(datos: Any, threat: Dict, dominio: str = "") -> Any:
    """Copia de `datos` para un informe que lee mucha gente: sin contraseñas ni pistas de
    ellas y con los correos de las personas a medias. Quedan enteros los buzones genéricos
    y los correos ajenos (los de un atacante son la pista). El detalle, con nombre y
    apellidos, va solo en el fichero de personas a avisar."""
    afectados = _afectados(threat)

    def _correo(m) -> str:
        prefijo, local = _RE_PREFIJO.match(m.group("local")).groups()
        dom = m.group("dom").lower()
        # Detrás del dominio puede ir pegado algo más: «ana@ejemplo.com.txt», «ana@ejemplo.com-2026».
        propio = dominio and re.search(rf"(?:^|\.){re.escape(dominio.lower())}(?![a-z0-9])", dom) and local.lower() not in _BUZONES
        if not propio and f"{local}@{dom}".lower() not in afectados:
            return m.group(0)
        return prefijo + enmascarar(f"{local}@{m.group('dom')}").replace("@", m.group("arroba"))

    def _limpiar(x: Any) -> Any:
        if isinstance(x, str):
            x = _RE_CORREO_EN_TEXTO.sub(_correo, x) if "@" in x or "%40" in x else x
            if "assword" not in x.lower() and "contraseña" not in x.lower():
                return x
            x = _RE_CONTRASENA.sub(r"\1(oculta)", _RE_PISTA.sub("", x))
            return _RE_OTRA_CONTRASENA.sub(lambda m: m.group(1) + "(oculta)" if parece_clave(m.group(2)) else m.group(0), x)
        if isinstance(x, dict):
            out: Dict = {}
            for k, v in x.items():
                nueva, n = _limpiar(k), 1
                while nueva in out:             # dos personas distintas con las mismas letras no son una
                    n += 1
                    nueva = f"{_limpiar(k)} ({n})"
                # La clave de una alarma puede llevar espacios: se tapa hasta la etiqueta siguiente.
                out[nueva] = _limpiar(_tapar_texto(v) if k == "alarm_text" and isinstance(v, str) else v)
            return out
        return type(x)(map(_limpiar, x)) if isinstance(x, (list, tuple, set)) else x

    return _limpiar(datos)


def correos_conocidos(threat: Dict, dominios: List[str], extra: List[str] = None) -> List[str]:
    """Correos corporativos que la herramienta conoce: los que encuentra Hunter,
    los de la lista manual y los que nombran las alarmas externas."""
    vistos: List[str] = []

    def _add(c):
        c = str(c or "").strip().lower()
        if RE_CORREO.fullmatch(c) and c.split("@")[1] in dominios and c not in vistos:
            vistos.append(c)

    for e in (threat.get("hunter") or {}).get("emails") or []:
        _add(e.get("value") if isinstance(e, dict) else e)
    for c in extra or []:
        _add(c)
    for i in ((threat.get("socradar") or {}).get("incidents") or {}).get("incidents") or []:
        for a in (i.get("alarm_related_assets") or []) if isinstance(i, dict) else []:
            if isinstance(a, dict):
                _add(a.get("value"))
    for r in ((threat.get("darkweb") or {}).get("breaches") or {}).get("results") or []:
        if isinstance(r, dict):
            _add(r.get("email"))
    return vistos


# El servicio gratuito corta a las ~20 consultas seguidas y lo usan dos módulos
# (este y la lista de vigilancia), que pueden coincidir en hilos distintos. Todo
# el que le pregunte pasa por este turno: una consulta cada vez, con su pausa.
_hudson_cerrojo = threading.Lock()
_hudson_ultima = 0.0
_hudson_no_antes = 0.0
_cache_cerrojo = threading.RLock()


@contextmanager
def turno_hudson(pausa: float = 2.0):
    """`with turno_hudson(): requests.get(...)`: espera su turno y respeta la
    pausa desde la última consulta, la hiciera quien la hiciera, y la calma que haya
    pedido el servicio (`aplazar_hudson`)."""
    global _hudson_ultima
    with _hudson_cerrojo:
        falta = max(_hudson_ultima + pausa if _hudson_ultima else 0.0, _hudson_no_antes) - time.monotonic()
        if falta > 0:
            time.sleep(falta)
        try:
            yield
        finally:
            _hudson_ultima = time.monotonic()


def aplazar_hudson(segundos: float) -> None:
    """El servicio ha pedido calma: nadie le pregunta hasta que pase. Si solo esperase quien
    recibe el 429, los demás hilos seguirían gastando y alargando el corte."""
    global _hudson_no_antes
    _hudson_no_antes = max(_hudson_no_antes, time.monotonic() + segundos)


def espera_429(respuesta, defecto: float, tope: float) -> float:
    """Segundos que pide el servicio (cabecera Retry-After), con un tope."""
    try:
        return min(tope, max(1.0, float(respuesta.headers.get("Retry-After"))))
    except (AttributeError, TypeError, ValueError):
        return min(tope, defecto)


def _sin_cache() -> bool:
    """--sin-cache: se vuelve a preguntar todo lo de hoy."""
    return os.getenv("VIGILANCIA_SIN_CACHE", "") in ("1", "true", "si", "sí")


def _cache_leer(ruta: str, ttl_h: float) -> Dict[str, Dict]:
    """{correo: {"t": epoch, "v": [equipos]}} con lo que sigue vigente.

    La caducidad es de CADA correo. Antes mandaba la fecha del fichero, que se
    renueva con cualquier consulta nueva: con pasadas seguidas, un correo mirado
    una vez se daba por comprobado indefinidamente. Lo de otro día no vale para
    hoy, salvo un escaneo que cruza la medianoche (dos horas).
    """
    try:
        with open(ruta, encoding="utf-8") as fh:
            crudo = json.load(fh)
        fecha_fichero = os.path.getmtime(ruta)
    except (OSError, ValueError):
        return {}
    ahora, out = time.time(), {}
    for correo, e in (crudo.items() if isinstance(crudo, dict) else ()):
        if isinstance(e, list):                     # formato antiguo: sin fecha propia
            e = {"t": fecha_fichero, "v": e}
        if not isinstance(e, dict) or not isinstance(e.get("v"), list) or not isinstance(e.get("t"), (int, float)):
            continue
        edad = ahora - e["t"]
        mismo_dia = time.strftime("%Y%m%d", time.localtime(e["t"])) == time.strftime("%Y%m%d", time.localtime(ahora))
        if -60 <= edad < ttl_h * 3600 and (mismo_dia or edad < 7200):
            out[correo] = e
    return out


def _cache_anadir(ruta: str, ttl_h: float, nuevos: Dict[str, Dict]) -> None:
    """Añade a la caché sin pisar lo que haya guardado otra pasada simultánea."""
    if not ruta or not nuevos:
        return
    with _cache_cerrojo:
        datos = _cache_leer(ruta, ttl_h)
        datos.update(nuevos)
        try:
            escribir_atomico(ruta, json.dumps(datos))
        except OSError as e:
            log.debug("caché de infostealers: %s", e)


def _equipos_de(datos) -> List[Dict]:
    """Equipos de una respuesta. Lanza ValueError si no tiene la forma esperada:
    un cambio de formato o una página de error no puede leerse como «limpio»."""
    if not isinstance(datos, dict) or not isinstance(datos.get("stealers"), list):
        raise ValueError("respuesta sin la lista de equipos")
    equipos = []
    for s in datos["stealers"]:
        if not isinstance(s, dict):
            continue
        equipos.append({
            "fecha": str(s.get("date_compromised") or "")[:10],
            "equipo": str(s.get("computer_name") or "")[:60],
            "sistema": str(s.get("operating_system") or "")[:60],
            "malware": str(s.get("stealer_family") or "")[:40],
            "antivirus": ", ".join(str(a) for a in s["antiviruses"])[:80] if isinstance(s.get("antiviruses"), list)
                         else str(s.get("antiviruses") or "")[:80],
            "servicios_corporativos": s.get("total_corporate_services"),
            "servicios_personales": s.get("total_user_services"),
        })
    return equipos


def infostealer_por_correo(correos: List[str], max_correos: int = 80, pausa: float = 2.0,
                           cache_dir: str = None, ttl_h: float = 20, presupuesto_s: float = 600) -> Dict:
    """Consulta gratuita por correo: ¿está asociado a un equipo infectado?

    Devuelve {"consultados": n, "sin_comprobar": [...], "infectados": {correo: [equipos]},
    "consulta": {...}}. No se guardan contraseñas ni usuarios (ni siquiera
    enmascarados): solo lo que hace falta para localizar el equipo y fechar la infección.

    Se puede llamar desde varios hilos y varias veces en el mismo escaneo: con
    `cache_dir`, una segunda llamada con la lista ampliada solo pregunta por los
    correos nuevos y por los que quedaron pendientes. Así cabe lanzarla en
    paralelo con los correos que ya se conocen y repetirla al final con los que
    hayan aparecido.
    """
    correos = list(dict.fromkeys(str(c).strip().lower() for c in correos or [] if str(c or "").strip()))
    out = {"consultados": 0, "sin_comprobar": [], "infectados": {}}
    # El servicio corta a las ~20 consultas seguidas. Lo ya comprobado se recuerda
    # unas horas: el segundo dominio del mismo escaneo no repite las mismas
    # personas y el siguiente escaneo completa las que quedaron pendientes.
    ruta_cache = os.path.join(cache_dir, ".infostealer_correos.json") if cache_dir else ""
    cache = _cache_leer(ruta_cache, ttl_h) if ruta_cache and not _sin_cache() else {}
    pendientes = []
    for correo in correos:
        if correo in cache:
            out["consultados"] += 1
            if cache[correo]["v"]:
                out["infectados"][correo] = cache[correo]["v"]
        else:
            pendientes.append(correo)
    # Los nunca comprobados primero: si el servicio corta, no son siempre los mismos.
    pendientes = rotacion.orden_por_antiguedad(rotacion.HUDSON_CORREO, pendientes, cache_dir)
    sesion = requests.Session()
    sesion.headers["User-Agent"] = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
    nuevos: Dict[str, Dict] = {}
    sin, motivo, cortado, seguidos = set(), "", False, 0
    limite = time.monotonic() + presupuesto_s

    def _pedir(correo: str):
        with turno_hudson(pausa):
            return sesion.get(HUDSON_EMAIL, params={"email": correo}, timeout=20)

    for n, correo in enumerate(pendientes):
        if not cortado and n >= max_correos:
            cortado, motivo = True, motivo or f"tope de {max_correos} correos por pasada"
        if not cortado and time.monotonic() > limite:
            cortado, motivo = True, "se agotó el tiempo"
        if cortado:
            sin.add(correo)
            continue
        try:
            r = _pedir(correo)
            if r.status_code == 429:
                # Un solo reintento, con la espera que pida el servicio (la cumple el turno).
                aplazar_hudson(espera_429(r, 10, 30))
                motivo = "límite del servicio (HTTP 429)"
                cortado = True
                r = _pedir(correo)
                if r.status_code != 429:
                    cortado, motivo = False, ""
                else:
                    aplazar_hudson(espera_429(r, 10, 30))
            if r.status_code != 200:
                raise ValueError(f"HTTP {r.status_code}")
            equipos = _equipos_de(r.json())
        except Exception as e:  # noqa: BLE001
            texto = motivo_de_red(e, 80)
            log.debug("Infostealer por correo: %s", texto)
            sin.add(correo)
            motivo = motivo or f"el servicio no respondió bien ({type(e).__name__ if not isinstance(e, ValueError) else texto})"
            # HTTP 400 es ese correo (dominio que el servicio no admite), no el servicio.
            seguidos += 0 if "HTTP 400" in texto else 1
            cortado = cortado or seguidos >= 3
            continue
        seguidos = 0
        out["consultados"] += 1
        if equipos:
            out["infectados"][correo] = equipos
        nuevos[correo] = {"t": time.time(), "v": equipos}
    out["sin_comprobar"] = [c for c in correos if c in sin]
    if nuevos:
        _cache_anadir(ruta_cache, ttl_h, nuevos)
        rotacion.marcar(rotacion.HUDSON_CORREO, nuevos, cache_dir)
    out["consulta"] = estado.por_cobertura(out["consultados"], len(correos), motivo if sin else "")
    return out


def _tipo_fuente(fuente: str) -> str:
    f = (fuente or "").lower()
    if "t.me/" in f or "telegram" in f:
        return "canal de Telegram de listas de credenciales"
    if f.startswith("http"):
        return "página web de listas de credenciales"
    return "fichero de credenciales publicado en un foro" if f else "no consta"


def personas_a_avisar(threat: Dict) -> List[Dict]:
    """Lista única de personas con credenciales comprometidas. Función pura:
    lee `threat` (incluido `threat['infostealer_correos']` si se consultó)."""
    filas: Dict[str, Dict] = {}

    def _fila(correo: str) -> Dict:
        correo = correo.lower()
        return filas.setdefault(correo, {"correo": correo, "nombre": nombre_de(correo), "motivos": []})

    for correo, equipos in ((threat.get("infostealer_correos") or {}).get("infectados") or {}).items():
        for e in equipos:
            _fila(correo)["motivos"].append({
                "tipo": "infostealer", "fecha": e.get("fecha", ""),
                "que": "Su equipo está o estuvo infectado con un infostealer",
                "detalle": " · ".join(x for x in [
                    f"equipo «{e['equipo']}»" if e.get("equipo") else "",
                    e.get("sistema", ""), f"malware {e['malware']}" if e.get("malware") else "",
                    f"{e['servicios_corporativos']} servicio(s) corporativos" if e.get("servicios_corporativos") else "",
                ] if x),
                "que_hacer": "Reinstalar el equipo y cambiar TODAS las contraseñas guardadas en su navegador; "
                             "cerrar sus sesiones.",
            })

    for i in ((threat.get("socradar") or {}).get("incidents") or {}).get("incidents") or []:
        if not isinstance(i, dict) or str(i.get("status") or "").upper() in ALARMA_CERRADA:
            continue            # cerrada o falso positivo: no se le pide nada a nadie
        texto = " ".join(str(i.get("alarm_text") or "").split())
        if "credential" not in texto.lower():
            continue
        fecha = re.search(r"Date: (\d{4}-\d{2}-\d{2})", texto)
        fuente = re.search(r"Source: (\S+)", texto)
        pista = re.search(r"Password: (\S+)", texto)
        for a in i.get("alarm_related_assets") or []:
            correo = str(a.get("value") or "") if isinstance(a, dict) else ""
            if "@" not in correo:
                continue
            detalle = [f"alarma {i.get('alarm_id')} ({i.get('alarm_risk_level')})",
                       _tipo_fuente(fuente.group(1) if fuente else "")]
            # Un texto ya tapado («<contraseña oculta>») no da ninguna pista.
            p = pista.group(1) if pista and not pista.group(1).startswith("<") else ""
            _fila(correo)["motivos"].append({
                "tipo": "credencial_publicada", "fecha": fecha.group(1) if fecha else str(i.get("date") or "")[:10],
                "que": "Su correo y una contraseña aparecen en una lista publicada",
                "detalle": " · ".join(detalle),
                # Aparte: ayuda a la persona a saber cuál es, y no tiene que salir en ningún otro sitio.
                "pista": f"la contraseña empieza por «{p[0]}» y acaba en «{p[-1]}»" if len(p) >= 2 else "",
                "que_hacer": "Cambiar esa contraseña donde la use, cerrar sesiones y confirmar el doble factor.",
            })

    for r in ((threat.get("darkweb") or {}).get("breaches") or {}).get("results") or []:
        if isinstance(r, dict) and r.get("found") and r.get("email"):
            _fila(r["email"])["motivos"].append({
                "tipo": "brecha", "fecha": "",
                "que": "Su correo aparece en brechas de servicios de terceros",
                "detalle": ", ".join(str(b) for b in (r.get("breaches") or [])[:8])
                           + (f" y {len(r['breaches']) - 8} más" if len(r.get("breaches") or []) > 8 else ""),
                "que_hacer": "Cambiar la contraseña en esos servicios y allí donde la reutilice."
                             + (" Alguna de esas listas sale de equipos infectados: revisar también el suyo."
                                if any("stealer" in str(b).lower() for b in r.get("breaches") or []) else ""),
            })

    for f in filas.values():
        f["motivos"].sort(key=lambda m: (_GRAVEDAD[m["tipo"]], m["fecha"]))
        f["gravedad"] = _GRAVEDAD[f["motivos"][0]["tipo"]]
    return sorted(filas.values(), key=lambda f: (f["gravedad"], f["correo"]))


def clientes_sin_identificar(threat: Dict) -> Dict:
    """Cuentas de clientes robadas de las que solo se conoce el número y la URL."""
    info = (((threat.get("darkweb") or {}).get("dark_sources") or {}).get("infostealer")) or {}
    if info.get("status") != "success" or not info.get("users"):
        return {}
    return {"total": int(info.get("users") or 0),
            "urls": [{"url": u.get("url"), "cuentas": u.get("ocurrencias")} for u in info.get("urls") or []
                     if isinstance(u, dict)]}


MENSAJE_AVISO = """Asunto: Acción necesaria hoy: cambia tu contraseña

Hola {nombre}:

En la revisión de seguridad de esta semana hemos visto que {motivo}.
No significa que hayan entrado en tu cuenta, pero hay que cerrarles la puerta hoy:

  1. Cambia la contraseña de tu cuenta corporativa (y la de cualquier otro sitio
     donde uses la misma o una parecida, también personal).
  2. Comprueba que tienes activada la verificación en dos pasos.
  3. Si ves algo raro (correos que no has enviado, avisos de inicio de sesión que
     no reconoces), dínoslo respondiendo a este mensaje.

Nunca te pediremos la contraseña por correo ni por teléfono.

Gracias,
Seguridad
"""


MENSAJE_CLIENTE = """Asunto: Hemos protegido tu cuenta: tienes que crear una contraseña nueva

Hola:

Hemos detectado que la contraseña de tu cuenta coincide con una que aparece en
filtraciones de otros servicios de Internet (no de los nuestros). Para protegerte
hemos cerrado tus sesiones y la próxima vez que entres te pediremos una
contraseña nueva.

  1. Entra desde la aplicación o la web como siempre y crea una contraseña que
     no uses en ningún otro sitio.
  2. Cámbiala también en los demás servicios donde usaras la anterior.
  3. Revisa tus últimos movimientos; si ves alguno que no reconoces, respóndenos
     a este mensaje.

Nunca te pediremos la contraseña por correo ni por teléfono, y este mensaje no
lleva enlaces: entra tú directamente.

Gracias,
Atención al cliente
"""
