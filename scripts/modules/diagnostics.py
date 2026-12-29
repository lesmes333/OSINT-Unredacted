#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Diagnóstico de salud del escaneo.

Analiza el resultado de las APIs de threat intelligence y el estado de las
herramientas externas (subfinder, Docker, Tor, searchsploit) para informar de:
  - Qué APIs funcionaron, cuáles no tienen clave, cuáles tienen la clave
    caducada/inválida y cuáles han agotado la cuota.
  - Cómo solucionar cada problema (URL para renovar la clave / comando de
    instalación de la herramienta).

El escaneo NUNCA se detiene por estos fallos: simplemente se documentan para
que el usuario los corrija y vuelva a lanzar la herramienta.
"""

import os
import shutil
import socket
import subprocess
from typing import Dict, List

from . import estado as estado_consulta
from .utils import get_logger, ocultar_secretos

log = get_logger()

# Metadatos de cada API: variable(s) de entorno y URL para renovar la clave.
API_META = {
    "virustotal": {"name": "VirusTotal", "env": ["VIRUSTOTAL_API_KEY"], "renew": "https://www.virustotal.com/gui/my-apikey"},
    "shodan": {"name": "Shodan", "env": ["SHODAN_API_KEY"], "renew": "https://account.shodan.io"},
    "censys": {"name": "Censys", "env": ["CENSYS_PAT"], "renew": "https://platform.censys.io"},
    "alienvault": {"name": "AlienVault OTX", "env": ["ALIENVAULT_API_KEY"], "renew": "https://otx.alienvault.com/settings"},
    "ipinfo": {"name": "IPinfo", "env": ["IPINFO_API_KEY"], "renew": "https://ipinfo.io/account/token"},
    "ipdata": {"name": "IPdata", "env": ["IPDATA_API_KEY"], "renew": "https://ipdata.co/sign-up.html"},
    "hunter": {"name": "Hunter.io", "env": ["HUNTER_API_KEY"], "renew": "https://hunter.io/api-keys"},
    "urlscan": {"name": "urlscan.io", "env": ["URLSCAN_API_KEY"], "renew": "https://urlscan.io/user/profile/"},
    "abuseipdb": {"name": "AbuseIPDB", "env": ["ABUSEIPDB_API_KEY"], "renew": "https://www.abuseipdb.com/account/api"},
    "github": {"name": "GitHub", "env": ["GITHUB_TOKEN"], "renew": "https://github.com/settings/tokens"},
    "gitlab": {"name": "GitLab", "env": ["GITLAB_TOKEN"], "renew": "https://gitlab.com/-/profile/personal_access_tokens"},
}

# Fuentes opcionales: solo salen en la tabla si se han usado o han fallado. Sin
# clave no son un problema que arreglar.
API_META_OPCIONAL = {
    "socradar": {"name": "SOCRadar", "env": ["SOCRADAR_API_KEY"], "renew": "https://platform.socradar.com"},
    "netlas": {"name": "Netlas", "env": ["NETLAS_API_KEY"], "renew": "https://app.netlas.io/profile/"},
    "bevigil": {"name": "BeVigil", "env": ["BEVIGIL_API_KEY"], "renew": "https://bevigil.com/osint-api"},
}

# Estados normalizados y su presentación
STATUS_LABEL = {
    "ok": "OK",
    "parcial": "Respuesta incompleta",
    "plan": "El plan no lo permite",
    "timeout": "Sin respuesta a tiempo",
    "no_api_key": "Sin clave",
    "invalid_key": "Clave inválida / caducada",
    "quota_exceeded": "Cuota agotada",
    "error": "Error",
    "skipped": "No se pidió",
}


def _normalize_status(api_result: Dict) -> str:
    """Reduce el resultado de una API a uno de los estados normalizados."""
    if not isinstance(api_result, dict):
        return "error"
    status = api_result.get("status")
    if status in ("ok", "success"):
        # Responder no es haberlo comprobado todo: puede faltar una página o un módulo.
        cobertura = estado_consulta.leer(api_result)["estado"]
        return {estado_consulta.PARCIAL: "parcial", estado_consulta.NO_COMPROBADO: "error"}.get(cobertura, "ok")
    if status in ("no_api_key", "invalid_key"):
        return status
    if status in ("no_credits", "advanced_key_required", "locked"):
        return "plan"
    if status == "timeout":
        return "timeout"
    if status == "error":
        return api_result.get("error_type") or "error"
    return "error"


def analyze_apis(threat_results: Dict) -> List[Dict]:
    """
    Devuelve una lista de diagnósticos por API:
      {key, name, status, label, message, action, env, renew}
    Ordenada para que los problemas accionables aparezcan primero.
    """
    rows = []
    metas = dict(API_META)
    for key, meta in API_META_OPCIONAL.items():
        res = threat_results.get(key)
        if isinstance(res, dict) and res.get("status") not in (None, "", "no_api_key", "skipped"):
            metas[key] = meta
    # En modo ligero no se pregunta a ninguna: sus claves no tienen nada que revisar.
    reputacion = estado_consulta.leer(threat_results.get("apis_de_reputacion"))
    sin_pedir = reputacion if reputacion["estado"] == estado_consulta.OMITIDO else None
    for key, meta in metas.items():
        result = threat_results.get(key, {})
        status = "skipped" if sin_pedir and not result else _normalize_status(result)
        message = ""
        if isinstance(result, dict):
            message = str(result.get("message") or "")
            if status != "ok" and not message:
                message = estado_consulta.leer(result).get("motivo", "")
        message = ocultar_secretos(message)[:300]

        if status == "ok":
            action = ""
        elif status == "skipped":
            message = action = str(sin_pedir.get("motivo") or "")
        elif status == "no_api_key":
            action = f"Añade {'/'.join(meta['env'])} en .env (regístrate en {meta['renew']})"
        elif status == "invalid_key":
            action = f"⚠️ Renueva {'/'.join(meta['env'])} en {meta['renew']} y actualiza .env"
        elif status == "quota_exceeded":
            action = f"Cuota agotada: espera o mejora tu plan en {meta['renew']}"
        elif status == "parcial":
            action = f"Lo hallado vale, pero no es todo: {message or 'respuesta incompleta'}"
        elif status == "plan":
            # Renovar la clave no lo arregla: no se pide.
            action = f"La clave vale, pero el plan contratado no incluye esta consulta ({meta['renew']})"
        elif status == "timeout":
            action = "No respondió a tiempo: vuelve a lanzar el escaneo; sus datos no se han comprobado"
        else:
            action = f"Sin comprobar: {message or 'error sin detalle'}. Si se repite, revisa {'/'.join(meta['env'])} ({meta['renew']})"

        rows.append({
            "key": key,
            "name": meta["name"],
            "status": status,
            "label": STATUS_LABEL.get(status, status),
            "message": message,
            "action": action,
            "env": meta["env"],
            "renew": meta["renew"],
        })

    priority = {"invalid_key": 0, "quota_exceeded": 1, "error": 2, "timeout": 2, "plan": 3, "parcial": 4,
                "no_api_key": 5, "ok": 6}
    rows.sort(key=lambda r: (priority.get(r["status"], 9), r["name"]))
    return rows


# ------------------------------------------------------------
# Herramientas externas
# ------------------------------------------------------------
def _tor_running(host: str = "127.0.0.1", port: int = 9050) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(2)
            return s.connect_ex((host, port)) == 0
    except Exception:  # noqa: BLE001
        return False


def _docker_running() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=8).returncode == 0
    except Exception:  # noqa: BLE001
        return False


def analyze_tools() -> List[Dict]:
    """
    Comprueba la disponibilidad de las herramientas externas opcionales y
    devuelve su estado + cómo instalarlas/activarlas. Ninguna es obligatoria.
    """
    subfinder = shutil.which("subfinder") is not None
    searchsploit = shutil.which("searchsploit") is not None
    docker = _docker_running()
    tor = _tor_running()

    filas = [
        {
            "tool": "Subfinder", "ok": subfinder, "impact": "Más subdominios",
            "fix": "brew install subfinder  |  Linux: docs/GUIA.md, «Herramientas externas»",
        },
        {
            "tool": "Docker", "ok": docker, "impact": "Fingerprinting (Wappalyzer)",
            "fix": "Instala/arranca Docker Desktop · https://www.docker.com/",
        },
        {
            "tool": "searchsploit", "ok": searchsploit, "impact": "Exploits (Exploit-DB)",
            "fix": "brew install exploitdb  |  Linux: docs/GUIA.md, «Herramientas externas»",
        },
        {
            "tool": "Tor (127.0.0.1:9050)", "ok": tor, "impact": "Dark web",
            "fix": "brew services start tor  |  systemctl start tor",
        },
    ]
    codigo = _lectura_del_codigo()
    return filas + [codigo] if codigo else filas


def _lectura_del_codigo() -> Dict:
    """Antigüedad de la lectura del código de la organización. {} si no se usa.

    Muchas conclusiones salen de esa lectura: si es vieja, señala cosas ya
    corregidas y no ve lo subido después.
    """
    if not os.getenv("GITHUB_ORG", "").strip():
        return {}
    try:
        from .codigo_org import CodigoOrg, frescura
        f = frescura(CodigoOrg().cargar())
    except Exception as e:  # noqa: BLE001
        log.debug(f"    [!] Lectura del código: {ocultar_secretos(e)}")
        return {}
    return {"tool": "Lectura del código", "ok": not f["caducada"],
            "impact": f"Credenciales, nombres y versiones en los repositorios ({f['texto']})",
            "fix": "python scripts/leer_codigo_org.py (solo relee lo que ha cambiado)", "fecha": f["fecha"]}


# Fuentes de pago que la herramienta ya sabe usar si se le da la clave. El coste es
# ORIENTATIVO (cambia; confirmar en la web del proveedor antes de pedirlo). `caso`
# dice qué aportaría en un incidente de cuentas de clientes (relleno de
# credenciales, cuentas en venta), que es donde las fuentes gratuitas se quedan cortas.
FUENTES_PAGO = [
    {"fuente": "Have I Been Pwned", "env": ["HIBP_API_KEY"], "coste": "desde unos 4 USD/mes",
     "url": "https://haveibeenpwned.com/API/Key",
     "aporta": "Brechas por correo con fecha exacta y qué datos expuso cada una. La búsqueda por dominio (gratis "
               "tras verificar el dominio) lista los correos corporativos afectados.",
     "caso": "Fecha fiable de cada brecha de una lista de clientes: confirma si una contraseña ya circulaba antes "
             "del incidente. No identifica clientes que no le demos."},
    {"fuente": "LeakCheck (API v2)", "env": ["LEAKCHECK_API_KEY"], "coste": "Enterprise: desde 179 USD por 3 meses o 716 USD al año. Los planes de 2,99 a 69,99 USD no incluyen la búsqueda por dominio",
     "url": "https://leakcheck.io", "requiere_plan": True,
     "aporta": "Búsqueda por dominio y por correo con la fuente, la fecha y los campos de cada registro, incluidos "
               "registros de infostealers.",
     "caso": "Es la que más acerca a «qué clientes»: la búsqueda por el dominio de la aplicación devuelve las "
             "cuentas con credenciales guardadas para nuestra URL de acceso."},
    {"fuente": "Dehashed", "env": ["DEHASHED_API_KEY"], "coste": "unos 6 USD/mes más créditos por consulta",
     "url": "https://dehashed.com",
     "aporta": "La mayor base de credenciales filtradas: por correo, usuario, dominio, IP o contraseña.",
     "caso": "Buscar por el correo o el alias de un ATACANTE para encontrar sus otras identidades, y por IP para "
             "ver qué cuentas se registraron desde las IP de los actores."},
    {"fuente": "Intelligence X (plan de pago)", "env": ["INTELX_API_KEY"], "coste": "del orden de 2.000 USD/año",
     "url": "https://intelx.io/product", "requiere_plan": True,
     "aporta": "Leer el CONTENIDO de pastes, foros y volcados archivados (el plan gratuito solo da el título y "
               "unas pocas búsquedas al día).",
     "caso": "Convertir las «pistas sin verificar» de IntelX en hechos: abrir el documento y ver si de verdad "
             "nombra la herramienta o las cuentas."},
    {"fuente": "SOCRadar (créditos y clave avanzada)", "env": ["SOCRADAR_ADVANCED_API_KEY"], "coste": "créditos de la cuenta. Probar antes con la clave normal: SOCRADAR_MAX_CREDITS=1 y --socradar-credits "
              "gastan 1 crédito; la clave avanzada solo hace falta si responde que la exige",
     "url": "https://platform.socradar.com",
     "aporta": "Identity Intelligence: credenciales por correo o dominio con origen (infostealer, combolist) y fecha.",
     "caso": "Identificar una a una las cuentas robadas por infostealer para el dominio de la "
             "aplicación, con la fecha de la infección."},
    {"fuente": "Hudson Rock (Cavalier de pago)", "env": [], "coste": "a consultar",
     "url": "https://www.hudsonrock.com",
     "aporta": "El detalle de lo que la consulta gratuita solo cuenta: qué usuarios, desde qué equipo y cuándo.",
     "caso": "La lista nominal de los clientes en infostealers por URL de acceso, que hoy solo conocemos como un número."},
    {"fuente": "Censys (organización de pago)", "env": ["CENSYS_ORG_ID"], "coste": "plan Starter o superior",
     "url": "https://platform.censys.io",
     "aporta": "Búsqueda por certificado, servicio y huella en todo Internet (el plan gratuito no permite la API de búsqueda).",
     "caso": "Útil si se localiza un servidor de los actores: encontrar otros con la misma huella."},
    {"fuente": "Pastebin Pro", "env": ["PASTEBIN_API_KEY"], "coste": "unos 9 USD/mes",
     "url": "https://pastebin.com/pro",
     "aporta": "El flujo de pastes nuevos en tiempo real (sin él solo se ve el archivo público).",
     "caso": "Ver una lista de cuentas o una configuración el día que se pega, no cuando alguien la indexa."},
]


def fuentes_de_pago(threat_results: Dict = None) -> List[Dict]:
    """Qué fuentes de pago hay configuradas y qué daría cada una de las que
    faltan. No contrata ni consulta nada: es la tabla para decidir si se piden."""
    threat_results = threat_results or {}
    lk_error = (((threat_results.get("darkweb") or {}).get("breaches") or {}).get("leakcheck_error") or {})
    out = []
    for f in FUENTES_PAGO:
        con_clave = bool(f["env"]) and all(os.getenv(v, "").strip() for v in f["env"])
        probadas = ((threat_results.get("socradar") or {}).get("identity_intelligence") or {}).get("results") or []
        if not f["env"]:
            estado = "no contratada"
        elif f["fuente"].startswith("SOCRadar") and not con_clave and os.getenv("SOCRADAR_API_KEY", "").strip():
            # Se puede usar con la clave normal: lo que responda la API es lo que manda.
            estado = {"ok": "funciona con la clave normal", "advanced_key_required": "exige la clave avanzada",
                      "no_credits": "sin créditos"}.get((probadas or [{}])[-1].get("status"), "clave normal, sin probar")
        elif not con_clave:
            estado = "sin clave"
        elif f["fuente"].startswith("LeakCheck") and lk_error:
            estado = "clave sin plan de pago"
        elif f["fuente"].startswith("Intelligence X") and "free." in os.getenv("INTELX_BASE", "https://free.intelx.io"):
            estado = "plan gratuito (limitado)"
        else:
            estado = "configurada"
        out.append({"fuente": f["fuente"], "estado": estado, "coste": f["coste"], "url": f["url"],
                    "aporta": f["aporta"], "caso": f["caso"]})
    return out


def pago_markdown(diag: Dict) -> str:
    filas = (diag or {}).get("fuentes_pago") or []
    if not filas:
        return ""
    out = ["**Fuentes de pago: qué daría cada una** (coste orientativo; la herramienta ya las usa si se le da la clave)", "",
           "| Fuente | Estado | Coste | Qué aporta | En un incidente de cuentas de clientes |", "|---|---|---|---|---|"]
    out += [f"| {f['fuente']} | {f['estado']} | {f['coste']} | {f['aporta']} | {f['caso']} |" for f in filas]
    return "\n".join(out) + "\n"


def pago_html(diag: Dict) -> str:
    from html import escape as e
    filas = (diag or {}).get("fuentes_pago") or []
    if not filas:
        return ""
    cuerpo = "".join(
        f"<tr><td><b>{e(f['fuente'])}</b></td><td>{e(f['estado'])}</td><td>{e(f['coste'])}</td>"
        f"<td>{e(f['aporta'])}</td><td>{e(f['caso'])}</td></tr>" for f in filas)
    return ("<h3>Fuentes de pago: qué daría cada una</h3><p class='muted'>Coste orientativo. La herramienta ya sabe "
            "usarlas: basta con poner la clave en <code>.env</code>. Nada de esto se contrata ni se consulta solo.</p>"
            "<div class='tablewrap'><table><thead><tr><th>Fuente</th><th>Estado</th><th>Coste</th><th>Qué aporta</th>"
            "<th>En un incidente de cuentas de clientes</th></tr></thead><tbody>" + cuerpo + "</tbody></table></div>")


def build(threat_results: Dict, include_tools: bool = True) -> Dict:
    """Construye el bloque de diagnóstico completo para UI e informes."""
    apis = analyze_apis(threat_results)
    tools = analyze_tools() if include_tools else []

    keys_to_fix = [a for a in apis if a["status"] in ("invalid_key", "quota_exceeded")]
    if keys_to_fix:
        for a in keys_to_fix:
            log.warning(f"   [!] {a['name']}: {a['label']} → {a['action']}")

    return {
        "apis": apis,
        "tools": tools,
        "apis_ok": sum(1 for a in apis if a["status"] == "ok"),
        "apis_parciales": sum(1 for a in apis if a["status"] == "parcial"),
        "apis_total": sum(1 for a in apis if a["status"] != "skipped"),
        "keys_to_fix": keys_to_fix,
        "tools_missing": [t for t in tools if not t["ok"]],
        "fuentes_pago": fuentes_de_pago(threat_results),
    }
