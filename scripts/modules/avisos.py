#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Avisos de novedades por Teams y por correo. APAGADO por defecto.

Se configura en `.env` (detalle en docs/OPERACION.md):

    AVISOS_MODO             vacío = apagado · "prueba" = solo imprime · "enviar"
    AVISOS_TEAMS_WEBHOOK    URL del flujo de Power Automate «cuando se recibe una
                            solicitud de webhook de Teams». Es un secreto: quien la
                            tenga puede publicar en el canal.
    AVISOS_SMTP_HOST, AVISOS_SMTP_PORT (587), AVISOS_SMTP_SEGURIDAD (starttls | ssl),
    AVISOS_SMTP_USER, AVISOS_SMTP_PASSWORD, AVISOS_CORREO_DE, AVISOS_CORREO_PARA
    AVISOS_GRAVEDAD_MIN     critica | alta (defecto) | media
    AVISOS_LATIDO_DIAS      7: sin novedades, un mensaje cada 7 días para saber que
                            la vigilancia sigue viva (0 = nunca)

Qué se manda: gravedad, dominio, título, equipo, plazo y ruta del informe. NUNCA el
detalle ni la evidencia, que llevan correos, contraseñas parciales y textos de
terceros: para eso está el informe. Del título se borran además correos, teléfonos y
claves, y los términos de la lista de vigilancia (pueden ser personas) no se nombran.

Reglas:
  · Un mensaje por pasada con todo agrupado, nunca uno por hallazgo.
  · Cada hecho se avisa una vez por canal. Si cambia (más cuentas, evidencia
    distinta), es un hecho nuevo y se vuelve a avisar.
  · Lo que no se pudo entregar queda pendiente y se reintenta en la pasada
    siguiente: la comparación con el escaneo anterior ya no lo volvería a sacar.
"""

import contextlib
import hashlib
import json
import os
import re
import smtplib
import ssl
import sys
import time
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from typing import Callable, Dict, List, Optional
from urllib.parse import urlsplit

import requests

from .estado import NO_COMPROBADO, PARCIAL, leer as leer_consulta
from .utils import escribir_atomico, get_logger, ocultar_secretos

log = get_logger()

ESTADO = "avisos_estado.json"
GRAVEDADES = ("critica", "alta", "media", "info")
NOMBRE_GRAVEDAD = {"critica": "Crítica", "alta": "Alta", "media": "Media", "info": "Informativa"}
MAX_LINEAS = 20                 # hallazgos por mensaje; el resto se cuenta y va en el informe
MAX_BYTES_TEAMS = 26_000        # el límite de Teams es 28 KB por mensaje
OLVIDO_DIAS = 400               # cuánto se recuerda lo ya avisado
CADUCA_PENDIENTE_DIAS = 30
# Dominios de los flujos de Power Automate. Con cualquier otro no se envía: una URL
# mal copiada mandaría los hallazgos a un desconocido.
_HOSTS_TEAMS = (".logic.azure.com", ".api.powerplatform.com")


# ============================================================
# De un cambio a un aviso que se pueda publicar
# ============================================================
# Con lo que lleve pegado detrás de «:», que en una lista filtrada es la contraseña.
_RE_CORREO = re.compile(r"[\w.+%'-]+(?:@|%40|\s*[\[(]\s*at\s*[\])]\s*)[\w-]+(?:\.[\w-]+)+(?:[:;|]\S+)?", re.I)
_RE_URL_CRED = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/@]+@")
_RE_CLAVE = re.compile(r"(?i)\b(contraseñas?|passwords?|passwd|pwd|clave|pass)\b\s*[:=]\s*\S+")
_RE_TELEFONO = re.compile(r"(?<![\w.:/-])(?:\+|00)\d[\d\s-]{7,14}\d\b|(?<![\w.:/-])[6789]\d{2}[ -]?\d{3}[ -]?\d{3}(?![\w.-])")
_RE_DOCUMENTO = re.compile(r"\b(?:\d{8}-?[A-HJ-NP-TV-Z]|[XYZ]-?\d{7}-?[A-Z])\b")
_RE_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b")


def limpiar(texto: str, maximo: int = 220) -> str:
    """Quita datos personales y claves de un texto, y lo deja en una línea."""
    t = ocultar_secretos(" ".join(str(texto or "").split()))
    t = _RE_URL_CRED.sub(r"\1", t)
    t = _RE_CORREO.sub("[correo]", t)
    t = _RE_CLAVE.sub(r"\1: [oculta]", t)
    t = _RE_IBAN.sub("[cuenta]", t)
    t = _RE_DOCUMENTO.sub("[documento]", t)
    t = _RE_TELEFONO.sub("[teléfono]", t)
    t = "".join(c for c in t if c.isprintable())
    return t if len(t) <= maximo else t[: maximo - 1].rstrip() + "…"


def _sin_valor_anterior(texto: str) -> str:
    """«300 → 305» y «298 → 305» son el mismo hecho: hoy hay 305."""
    t = re.sub(r"\d[\d.,]*\s*%?\s*→\s*", "", str(texto))
    return " ".join(re.sub(r"quedan -?\d+ día", "quedan días", t).lower().split())


def _huellas(c: Dict, dominio: str) -> List[str]:
    """Identidad de cada hecho del cambio, en forma de huella para no guardar su texto.

    La `clave` no basta («menciones_dark» es la misma con otras menciones), así que
    cuenta cada evidencia por separado, y el título si no hay o si lleva una cifra.
    """
    clave = str(c.get("clave") or c.get("categoria") or "")
    # Una IP propia, una alarma o un término vigilado salen igual en todos los dominios.
    ambito = "" if clave.startswith(("vigilancia", "ip_atacante:", "incidente:")) else dominio
    if c.get("cerrado_el"):             # un puerto que se cerró y se ha vuelto a abrir es otro hecho
        ambito += f"|cerrado el {c['cerrado_el']}"
    if clave == "servicios_caidos":     # y una segunda caída: cuenta el último día en que funcionaba
        ambito += f"|bien el {c.get('base', '')}"
    if clave.startswith("cert:"):       # y pasar de «caduca en 21 días» a «caduca en 7»
        ambito += f"|{c.get('plazo', '')}"
    partes = [_sin_valor_anterior(e) for e in c.get("evidencia") or []]
    titulo = str(c.get("titulo") or "")
    if not partes or "→" in titulo:
        partes.append(_sin_valor_anterior(titulo))
    return sorted({hashlib.sha256(f"{ambito}|{clave}|{p}".encode("utf-8", "replace")).hexdigest()[:32]
                   for p in partes})


def _titulo_publicable(c: Dict) -> str:
    clave = str(c.get("clave") or "")
    if clave.startswith("vigilancia"):
        if "antiguas que no constaban" in str(c.get("titulo") or ""):
            return "Un elemento de la lista de vigilancia tiene referencias antiguas que no constaban"
        n = re.search(r"aparece en (\d+) sitio", str(c.get("titulo") or ""))
        return ("Un elemento de la lista de vigilancia aparece en "
                + (f"{n.group(1)} sitio(s) nuevos" if n else "sitios nuevos")
                + (", con contraseñas" if c.get("severidad") == "critica" else ""))
    return limpiar(c.get("titulo") or c.get("resumen") or "Cambio sin título")


# Clave del cambio -> guía de recomendaciones.py, de donde salen equipo y plazo.
_GUIA = {"ip_atacante": "ip_atacante", "infostealer_empleados": "infostealer_empleados",
         "infostealer_usuarios": "infostealer_clientes", "infostealer_urls": "infostealer_clientes",
         "incidente": "incidente_externo", "leaksite": "leaksite", "software": "software_vulnerable",
         "servicios_caidos": "servicio_caido", "cert_caducado": "cert_caducado", "cert": "cert_por_caducar",
         "vigilancia": "vigilancia_hallazgo", "vigilancia_ip": "ip_actores", "menciones_dark": "vigilancia_hallazgo",
         "correos_brecha": "credencial_empleado", "ip_atacante_reenvio": "ip_atacante", "puerto": "puerto_expuesto",
         "dominio_parecido": "dominio_parecido", "dominio_parecido_vuelve": "dominio_parecido",
         "dominio_parecido_correo": "dominio_parecido"}
# Cuando el cambio corre menos prisa que el peor caso de su guía: una brecha de terceros
# sin contraseña a la vista, una mención por verificar o una denuncia repetida.
_PLAZO = {"correos_brecha": "ESTA SEMANA", "menciones_dark": "ESTA SEMANA", "ip_atacante_reenvio": "ESTA SEMANA"}


def _guia(clave: str) -> Dict:
    from . import recomendaciones
    tipo = clave.split(":")[0]
    g = getattr(recomendaciones, "GUIAS", {}).get(_GUIA.get(tipo, ""), {})
    return {**g, "plazo": _PLAZO[tipo]} if g and tipo in _PLAZO else g


def desde_cambios(cambios: List[Dict], dominio: str = "", informe: str = "") -> List[Dict]:
    """Avisos a partir de los `cambios` de cambios_amenazas (o de diario.ejecutar)."""
    out = []
    for c in cambios or []:
        if c.get("severidad") not in GRAVEDADES:            # las «mejora» no se avisan
            continue
        dom = str(c.get("dominio") or dominio)
        g = _guia(str(c.get("clave") or ""))
        out.append({"gravedad": c["severidad"], "dominio": dom, "titulo": _titulo_publicable(c),
                    "equipo": limpiar(c.get("equipo") or g.get("equipo", ""), 60),
                    "plazo": limpiar(c.get("plazo") or g.get("plazo", ""), 40),
                    "informe": informe, "huellas": _huellas(c, dom),
                    # Distingue dos términos vigilados sin nombrarlos.
                    "grupo": hashlib.sha256(str(c.get("clave") or "").encode()).hexdigest()[:16]})
    return out


def _agrupar(avisos: List[Dict]) -> List[Dict]:
    """Lo mismo visto desde dos dominios es una línea con los dos nombres."""
    por: Dict = {}
    for a in avisos:
        k = (a["gravedad"], a["titulo"], a.get("grupo", ""))
        if k not in por:
            por[k] = {**a, "huellas": list(a["huellas"])}
            continue
        ya = por[k]
        ya["huellas"] = sorted(set(ya["huellas"]) | set(a["huellas"]))
        if a["dominio"] and a["dominio"] not in ya["dominio"].split(", "):
            ya["dominio"] = ", ".join(x for x in (ya["dominio"], a["dominio"]) if x)
    return list(por.values())


def sin_comprobar(threat: Dict) -> List[str]:
    """Fuentes que no se consultaron del todo: un mensaje sin novedades que calle
    esto se leería como «todo en orden»."""
    out = []

    def _mirar(nombre, r):
        if isinstance(r, dict) and isinstance(r.get("consulta"), dict):
            if leer_consulta(r)["estado"] in (NO_COMPROBADO, PARCIAL):
                out.append(nombre)

    for nombre, r in (threat or {}).items():
        _mirar(nombre, r)
        if nombre == "darkweb" and isinstance(r, dict):
            for sub, r2 in {**(r.get("dark_sources") or {}), "brechas": r.get("breaches")}.items():
                _mirar(sub, r2)
    return sorted(set(out))


# ============================================================
# Configuración
# ============================================================
def _entero(nombre: str, defecto: int) -> int:
    try:
        return int(os.getenv(nombre, "") or defecto)
    except ValueError:
        return defecto


def configuracion() -> Dict:
    """Modo, canales listos y motivos por los que alguno no lo está."""
    modo = os.getenv("AVISOS_MODO", "").strip().lower()
    errores, canales = [], []
    if modo not in ("", "0", "no", "prueba", "enviar"):
        errores.append("AVISOS_MODO solo admite «prueba» o «enviar»")
    if modo not in ("prueba", "enviar"):
        return {"modo": "apagado", "canales": [], "errores": errores, "minima": "alta"}
    url = os.getenv("AVISOS_TEAMS_WEBHOOK", "").strip()
    if url:
        try:
            u = urlsplit(url)
            valida = u.scheme == "https" and (u.hostname or "").endswith(_HOSTS_TEAMS) and not u.username
        except ValueError:
            valida = False
        if valida:
            canales.append("teams")
        else:
            errores.append("AVISOS_TEAMS_WEBHOOK no es la URL https de un flujo de Power Automate")
    if os.getenv("AVISOS_SMTP_HOST", "").strip():
        faltan = [v for v in ("AVISOS_CORREO_DE", "AVISOS_CORREO_PARA") if not os.getenv(v, "").strip()]
        seguridad = os.getenv("AVISOS_SMTP_SEGURIDAD", "starttls").strip().lower() or "starttls"
        if faltan:
            errores.append(f"correo: falta {' y '.join(faltan)}")
        elif seguridad not in ("starttls", "ssl"):
            errores.append("AVISOS_SMTP_SEGURIDAD solo admite «starttls» o «ssl»: sin cifrar no se envía")
        else:
            canales.append("correo")
    if modo == "enviar" and not canales and not errores:
        errores.append("no hay ningún canal: falta AVISOS_TEAMS_WEBHOOK o AVISOS_SMTP_HOST")
    minima = os.getenv("AVISOS_GRAVEDAD_MIN", "alta").strip().lower().replace("í", "i")
    if minima not in GRAVEDADES:
        errores.append("AVISOS_GRAVEDAD_MIN no es válida; se usa «alta»")
        minima = "alta"
    return {"modo": modo, "canales": canales, "errores": errores, "minima": minima}


# ============================================================
# Estado: qué se ha avisado y qué quedó sin entregar
# ============================================================
@contextlib.contextmanager
def _cerrojo(output_dir: str, espera_s: float = 90):
    """Un proceso cada vez: la pasada diaria y un escaneo pueden coincidir."""
    os.makedirs(output_dir, exist_ok=True)
    try:
        import fcntl
    except ImportError:                       # Windows: sin cerrojo
        yield
        return
    with open(os.path.join(output_dir, ".avisos.lock"), "a") as fh:
        limite = time.monotonic() + espera_s
        while True:
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() > limite:
                    raise TimeoutError("otro proceso está enviando avisos")
                time.sleep(0.5)
        yield                                 # se suelta al cerrar el fichero


def _leer_estado(ruta: str) -> Dict:
    vacio = {"avisado": {}, "pendientes": {}, "ultimo": {}}
    try:
        with open(ruta, encoding="utf-8") as fh:
            d = json.load(fh)
        return {k: (d[k] if isinstance(d.get(k), dict) else {}) for k in vacio}
    except FileNotFoundError:
        return vacio
    except (OSError, ValueError, AttributeError):
        # Mejor repetir un aviso que callarlo: se aparta el fichero dañado y se sigue.
        log.warning("[!] Avisos: el estado estaba dañado; puede repetirse algún aviso")
        with contextlib.suppress(OSError):
            os.replace(ruta, ruta + ".danado")
        return vacio


def _podar(estado: Dict, ahora: float) -> None:
    for canal, h in list(estado["avisado"].items()):
        estado["avisado"][canal] = {k: t for k, t in h.items() if ahora - t < OLVIDO_DIAS * 86400}
    for canal, lista in list(estado["pendientes"].items()):
        estado["pendientes"][canal] = [a for a in lista if ahora - a.get("desde", 0) < CADUCA_PENDIENTE_DIAS * 86400]


# ============================================================
# Mensaje
# ============================================================
def componer(avisos: List[Dict], incompletas: List[str] = (), nota: str = "") -> Dict:
    """{asunto, lineas, cierre}: contenido común a los dos canales."""
    orden = sorted(avisos, key=lambda a: (GRAVEDADES.index(a["gravedad"]), a["dominio"], a["titulo"]))
    lineas = []
    for a in orden[:MAX_LINEAS]:
        extra = " · ".join(x for x in (a["dominio"], a["equipo"], a["plazo"]) if x)
        lineas.append({"gravedad": a["gravedad"], "titulo": a["titulo"], "extra": extra})
    cierre = []
    if len(orden) > MAX_LINEAS:
        cierre.append(f"Hay {len(orden) - MAX_LINEAS} más que no caben aquí: están en el informe.")
    if incompletas:
        cierre.append("Sin comprobar del todo en esta pasada: " + ", ".join(limpiar(x, 40) for x in incompletas[:15])
                      + (f" y {len(incompletas) - 15} más" if len(incompletas) > 15 else "") + ".")
    rutas = list(dict.fromkeys(a["informe"] for a in orden if a["informe"]))
    if rutas:
        cierre.append("Informe: " + "; ".join(rutas[:5]))
    if nota:
        cierre.append(nota)
    if orden:
        peor = NOMBRE_GRAVEDAD[orden[0]["gravedad"]].lower()
        asunto = f"Vigilancia OSINT: {len(orden)} novedad(es), la más grave {peor}"
    else:
        asunto = "Vigilancia OSINT: sin novedades"
    return {"asunto": asunto, "lineas": lineas, "cierre": cierre}


def a_texto(m: Dict) -> str:
    out = [m["asunto"], ""]
    for l in m["lineas"]:
        out.append(f"[{NOMBRE_GRAVEDAD[l['gravedad']]}] {l['titulo']}" + (f" ({l['extra']})" if l["extra"] else ""))
    return "\n".join(out + [""] + m["cierre"]).strip() + "\n"


def a_tarjeta(m: Dict) -> Dict:
    """Adaptive Card 1.2. Los textos van en TextRun, que no interpreta Markdown: un
    título que venga de fuera no puede colar un enlace."""
    color = {"critica": "attention", "alta": "warning", "media": "accent", "info": "default"}

    def _parrafo(*trozos):
        return {"type": "RichTextBlock", "inlines": [{"type": "TextRun", **t} for t in trozos]}

    cuerpo = [_parrafo({"text": m["asunto"], "weight": "bolder", "size": "medium"})]
    for l in m["lineas"]:
        trozos = [{"text": f"{NOMBRE_GRAVEDAD[l['gravedad']]}: ", "weight": "bolder", "color": color[l["gravedad"]]},
                  {"text": l["titulo"]}]
        if l["extra"]:
            trozos.append({"text": f"  {l['extra']}", "isSubtle": True})
        cuerpo.append(_parrafo(*trozos))
    cuerpo += [_parrafo({"text": c, "isSubtle": True, "size": "small"}) for c in m["cierre"]]
    return {"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None,
        "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                    "version": "1.2", "body": cuerpo}}]}


# ============================================================
# Canales. Devuelven "" si se entregó o el motivo del fallo (sin secretos)
# ============================================================
def _enviar_teams(m: Dict) -> str:
    m = {**m, "lineas": list(m["lineas"]), "cierre": list(m["cierre"])}
    quitadas = 0
    while True:
        datos = json.dumps(a_tarjeta(m), ensure_ascii=False).encode("utf-8")
        if len(datos) <= MAX_BYTES_TEAMS or not m["lineas"]:
            break
        m["lineas"].pop()
        quitadas += 1
        if quitadas == 1:
            m["cierre"].insert(0, "El mensaje no cabía entero: el resto está en el informe.")
    try:
        r = requests.post(os.environ["AVISOS_TEAMS_WEBHOOK"].strip(), data=datos, timeout=(10, 30),
                          headers={"Content-Type": "application/json"}, allow_redirects=False)
    except requests.RequestException as e:
        return type(e).__name__               # el texto de la excepción lleva la URL, que es secreta
    # 202 = el flujo lo ha aceptado. Que después lo publique solo se ve en Power Automate.
    return "" if r.status_code in (200, 201, 202, 204) else f"HTTP {r.status_code}"


def _enviar_correo(m: Dict) -> str:
    para = [x.strip() for x in re.split(r"[,;]", os.environ["AVISOS_CORREO_PARA"]) if x.strip()]
    host = os.environ["AVISOS_SMTP_HOST"].strip()
    directo = os.getenv("AVISOS_SMTP_SEGURIDAD", "").strip().lower() == "ssl"
    puerto = _entero("AVISOS_SMTP_PORT", 465 if directo else 587)
    usuario, clave = os.getenv("AVISOS_SMTP_USER", "").strip(), os.getenv("AVISOS_SMTP_PASSWORD", "")
    try:
        msg = EmailMessage()
        msg["Subject"], msg["From"], msg["To"] = m["asunto"], os.environ["AVISOS_CORREO_DE"].strip(), ", ".join(para)
        msg["Date"], msg["Message-ID"] = formatdate(localtime=True), make_msgid(domain="osint.local")
        msg.set_content(a_texto(m))
        tls = ssl.create_default_context()
        if directo:
            cliente = smtplib.SMTP_SSL(host, puerto, timeout=30, context=tls)
        else:
            cliente = smtplib.SMTP(host, puerto, timeout=30)
        with cliente as s:
            if not directo:
                s.starttls(context=tls)       # si el servidor no lo ofrece, lanza: nunca en claro
            if usuario:
                s.login(usuario, clave)
            rechazados = s.send_message(msg)
    except smtplib.SMTPResponseException as e:
        return f"{type(e).__name__} (código {e.smtp_code})"
    except (smtplib.SMTPException, OSError, ValueError) as e:
        return type(e).__name__
    if rechazados:
        # Los demás ya lo tienen: reintentar se lo repetiría. Se deja constancia.
        log.warning(f"[!] Avisos por correo: el servidor rechazó {len(rechazados)} de {len(para)} destinatario(s)")
    return ""


_CANALES: Dict[str, Callable[[Dict], str]] = {"teams": _enviar_teams, "correo": _enviar_correo}


# ============================================================
# Entrada
# ============================================================
def _para_enviar(lista: List[Dict], cfg: Dict) -> List[Dict]:
    tope = GRAVEDADES.index(cfg["minima"])
    return [a for a in lista if GRAVEDADES.index(a["gravedad"]) <= tope]


def _cola(estado: Dict, canal: str, utiles: List[Dict], ahora: float) -> List[Dict]:
    """Lo que falta por avisar en un canal: primero lo pendiente de antes, luego lo nuevo."""
    avisado = estado["avisado"].get(canal, {})
    return [{**a, "desde": a.get("desde", ahora)} for a in _agrupar(estado["pendientes"].get(canal, []) + utiles)
            if any(h not in avisado for h in a["huellas"])]


def apuntar(avisos: List[Dict], output_dir: str) -> None:
    """Deja los avisos como pendientes, sin enviarlos. Se llama ANTES de escribir el
    informe que los cuenta: a partir de ahí la comparación ya no los vuelve a sacar, y si
    la ejecución se corta antes de `notificar`, los manda la siguiente. No lanza nunca."""
    try:
        cfg = configuracion()
        utiles = _para_enviar(avisos, cfg)
        if cfg["modo"] != "enviar" or not cfg["canales"] or not utiles:
            return
        with _cerrojo(output_dir):
            ruta, ahora = os.path.join(output_dir, ESTADO), time.time()
            estado = _leer_estado(ruta)
            for canal in cfg["canales"]:
                estado["pendientes"][canal] = _cola(estado, canal, utiles, ahora)
            escribir_atomico(ruta, json.dumps(estado, ensure_ascii=False))
    except Exception as e:  # noqa: BLE001
        log.warning(f"[!] Avisos: no se han podido dejar pendientes ({type(e).__name__})")


def notificar(avisos: List[Dict], output_dir: str, incompletas: List[str] = (),
              imprimir: Callable[[str], None] = print) -> Dict:
    """Avisa de lo que aún no se ha avisado. No lanza nunca: un fallo de red o de
    configuración no puede tumbar un escaneo ya terminado, pero sí queda dicho.

    Devuelve {status: apagado | prueba | ok | sin_novedades | error, nuevos,
    canales: {canal: "" o motivo del fallo}, errores: [...]}.
    """
    try:
        cfg = configuracion()
        for e in cfg["errores"]:
            log.warning(f"[!] Avisos: {e}")
        if cfg["modo"] == "apagado":
            return {"status": "apagado", "nuevos": 0, "canales": {}, "errores": cfg["errores"]}
        utiles = _para_enviar(avisos, cfg)
        if cfg["modo"] == "enviar" and not cfg["canales"]:
            return {"status": "error", "nuevos": len(utiles), "canales": {}, "errores": cfg["errores"]}
        with _cerrojo(output_dir):
            return _repartir(utiles, output_dir, list(incompletas), cfg, imprimir)
    except Exception as e:  # noqa: BLE001
        motivo = type(e).__name__
        log.warning(f"[!] Avisos: no se han podido enviar ({motivo})")
        return {"status": "error", "nuevos": len(avisos or []), "canales": {}, "errores": [motivo]}


def _repartir(utiles: List[Dict], output_dir: str, incompletas: List[str], cfg: Dict, imprimir) -> Dict:
    ruta, ahora = os.path.join(output_dir, ESTADO), time.time()
    prueba = cfg["modo"] == "prueba"
    estado = _leer_estado(ruta)
    _podar(estado, ahora)
    latido = _entero("AVISOS_LATIDO_DIAS", 7) * 86400
    resultado, nuevos_max, enviados = {}, 0, 0
    for canal in cfg["canales"] or ["consola"]:
        avisado = estado["avisado"].setdefault(canal, {})
        cola = _cola(estado, canal, utiles, ahora)
        nuevos_max = max(nuevos_max, len(cola))
        toca_latido = latido > 0 and ahora - estado["ultimo"].get(canal, 0) >= latido
        if not cola and not toca_latido:
            continue
        mensaje = componer(cola, incompletas,
                           "" if cola else f"Mensaje de control: si pasan más de {latido // 86400} días sin recibir "
                                           f"ninguno, la vigilancia se ha parado.")
        if prueba:
            imprimir(f"--- Aviso de prueba ({canal}), no se envía ---\n{a_texto(mensaje)}")
            continue
        fallo = _CANALES[canal](mensaje)
        resultado[canal] = fallo
        if fallo:
            log.warning(f"[!] Avisos por {canal}: no entregado ({fallo}). Queda pendiente para la próxima pasada.")
            estado["pendientes"][canal] = cola
        else:
            enviados += 1
            avisado.update({h: ahora for a in cola for h in a["huellas"]})
            estado["pendientes"][canal] = []
            estado["ultimo"][canal] = ahora
        # Tras cada canal: si el siguiente se cuelga y matan el proceso, este no se repite.
        escribir_atomico(ruta, json.dumps(estado, ensure_ascii=False))
    if prueba:
        status = "prueba"
    elif any(resultado.values()):
        status = "error"
    else:
        status = "ok" if enviados else "sin_novedades"
    return {"status": status, "nuevos": nuevos_max, "canales": resultado, "errores": cfg["errores"]}


def main(argv: Optional[List[str]] = None) -> int:
    """`python -m scripts.modules.avisos`: enseña la configuración y un mensaje de
    ejemplo. Con --enviar-ejemplo lo manda de verdad a los canales configurados."""
    argv = sys.argv[1:] if argv is None else argv
    try:
        from dotenv import load_dotenv
        load_dotenv()
    except ImportError:
        pass
    cfg = configuracion()
    print(f"Modo: {cfg['modo']} · canales listos: {', '.join(cfg['canales']) or 'ninguno'} · "
          f"gravedad mínima: {cfg['minima']}")
    for e in cfg["errores"]:
        print(f"  [!] {e}")
    ejemplo = componer(desde_cambios([
        {"severidad": "alta", "categoria": "Prueba", "titulo": "Mensaje de prueba, no es un hallazgo real",
         "dominio": "ejemplo.com", "equipo": "Seguridad", "plazo": "ESTA SEMANA"}]), nota="Enviado a mano para "
        "comprobar el canal.")
    if "--enviar-ejemplo" not in argv:
        print("\n" + a_texto(ejemplo))
        return 0
    if cfg["modo"] != "enviar" or not cfg["canales"]:
        print("No se envía: hace falta AVISOS_MODO=enviar y un canal configurado.")
        return 2
    codigo = 0
    for canal in cfg["canales"]:
        fallo = _CANALES[canal](ejemplo)
        print(f"{canal}: {'NO entregado, ' + fallo if fallo else 'entregado'}")
        codigo = codigo or int(bool(fallo))
    return codigo


if __name__ == "__main__":
    sys.exit(main())
