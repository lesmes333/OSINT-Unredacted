#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Modo monitorización: compara el escaneo actual con los anteriores del mismo dominio.

Busca los informes JSON previos (`<dominio>_activos_<fecha>.json`) en la carpeta de
salida y calcula qué ha cambiado:

  - Subdominios nuevos / desaparecidos.
  - CVEs nuevos (identificadores CVE-XXXX-XXXX que no estaban antes).
  - Puertos abiertos nuevos (de los datos de Shodan, si están disponibles).
  - Cambios en amenazas (`cambios_amenazas.py`).

«Nuevo» significa lo mismo en toda la herramienta: visto por primera vez después del
último escaneo completo de OTRO DÍA. Para los nombres manda el inventario
(`intel_store.py`), que tiene todo el histórico; aquí solo se comparan listas cuando
no hay inventario. No modifica nada: solo lee informes previos.
"""

import datetime as _dt
import glob
import json
import os
import re
from typing import Dict, List, Optional

from .utils import get_logger, motivo_de_red, ocultar_secretos

log = get_logger()

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_RE_FECHA_NOMBRE = re.compile(r"_(\d{2})-(\d{2})-(\d{4})(?:_(\d{2})h(\d{2}))?\.json$")


def _momento(ruta: str) -> _dt.datetime:
    """Cuándo se hizo un informe. Manda la fecha de su nombre: la de modificación
    cambia al copiar o restaurar la carpeta de salidas, y entonces todos los
    informes parecerían de hoy."""
    m = _RE_FECHA_NOMBRE.search(os.path.basename(ruta))
    if m:
        d, mes, a, h, mi = m.groups()
        try:
            return _dt.datetime(int(a), int(mes), int(d), int(h or 0), int(mi or 0))
        except ValueError:
            pass
    return _dt.datetime.fromtimestamp(os.path.getmtime(ruta))


def _previous_reports(output_dir: str, dominio_slug: str, max_n: int = 6, hoy: _dt.date = None) -> list:
    """Informes de DÍAS ANTERIORES a `hoy`, del más reciente al más antiguo.

    Repetir el escaneo el mismo día no debe borrar los cambios de la semana:
    comparado consigo mismo, el segundo pase diría «sin cambios». Se admiten el
    formato actual (una subcarpeta por escaneo) y los nombres antiguos.
    """
    hoy = hoy or _dt.date.today()
    rutas = set()
    for patron in (os.path.join(output_dir, "*", f"{dominio_slug}_activos_*.json"),
                   os.path.join(output_dir, "*", f"activos_{dominio_slug}_*.json"),
                   os.path.join(output_dir, f"{dominio_slug}_activos_*.json"),
                   os.path.join(output_dir, f"activos_{dominio_slug}_*.json")):
        rutas.update(glob.glob(patron))
    otros = [(m, r) for m, r in ((_momento(r), r) for r in rutas) if m.date() < hoy]
    return [r for _, r in sorted(otros, reverse=True)[:max_n]]


def _cargar(ruta: str) -> Optional[Dict]:
    try:
        with open(ruta, encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else None
    except (OSError, ValueError) as e:
        log.warning("   [!] Informe anterior ilegible, no se usa para comparar: %s (%s)", os.path.basename(ruta), e)
        return None


def _ids_cve(bloque):
    """De una lista de CVE, solo sus identificadores: la descripción de uno cita otros."""
    if isinstance(bloque, list):
        return [_ids_cve(x) for x in bloque]
    return bloque["id"] if isinstance(bloque, dict) and "id" in bloque else bloque


def _extract_snapshot(data: Dict) -> Dict[str, Optional[set]]:
    """Reduce un informe completo a los conjuntos que queremos comparar. None = esa
    parte no se ejecutó en ese escaneo (que no es lo mismo que «no había nada»)."""
    discovery = data.get("discovery", {}) or {}
    threat = data.get("threat_intel", {}) or {}

    subdominios = {s for s in discovery.get("subdomains", []) or [] if isinstance(s, str)}

    # CVE: solo los confirmados de cada tecnología. Los avisos tempranos de INCIBE y los
    # «posibles» (versión incompleta) cambian solos de un día a otro y anunciaban como
    # nuevas vulnerabilidades que nadie ha visto en nuestros equipos.
    vulnerabilities = threat.get("vulnerabilities") or {}
    cves = None
    if vulnerabilities.get("status") in ("success", "partial"):
        fuente = vulnerabilities
        if isinstance(vulnerabilities.get("results"), list):
            fuente = [t.get("cves") for t in vulnerabilities["results"] if isinstance(t, dict)]
        cves = {m.upper() for m in CVE_RE.findall(json.dumps(_ids_cve(fuente), default=str))}

    # Puertos abiertos (Shodan): "ip:puerto" para distinguir por host.
    puertos = None
    shodan = threat.get("shodan", {})
    if isinstance(shodan, dict) and shodan.get("status") in ("ok", "success"):
        ip = shodan.get("ip") or data.get("dominio_analizado", "")
        puertos = {f"{ip}:{p}" for p in shodan.get("ports", []) or []}

    return {"subdominios": subdominios, "cves": cves, "puertos": puertos}


def _nuevos(actual: Optional[set], anteriores: List[Optional[set]]) -> list:
    """Lo de hoy que no está en NINGÚN escaneo anterior en que esa parte se ejecutó."""
    vistos = [a for a in anteriores if a is not None]
    if actual is None or not vistos:
        return []
    return sorted(actual - set().union(*vistos))


def nombres_nuevos(data: Dict) -> List[str]:
    """Nombres nuevos de un informe, con la definición única.

    Un informe de la versión actual ya los trae bien. En uno antiguo la lista salía
    de comparar en bruto con el escaneo anterior: se descartan los que el propio
    inventario conocía de antes y los que no existen en el DNS.
    """
    cambios = data.get("changes_since_last_scan") or {}
    nuevos = [n for n in cambios.get("subdominios_nuevos") or [] if isinstance(n, str)]
    if cambios.get("criterio_nuevos") or not nuevos:
        return nuevos
    inv = (data.get("discovery") or {}).get("inventario") or {}
    activos = {a.get("host"): a for a in inv.get("activos") or [] if isinstance(a, dict)}
    ref = str(cambios.get("previo_timestamp") or "")
    out = []
    for n in nuevos:
        a = activos.get(n)
        if a:
            if not (a.get("resuelve") or a.get("cnames")):
                continue
            primera = str(a.get("primera_vez") or "")
            if not a.get("es_nuevo") and primera and ref and primera <= ref:
                continue
        out.append(n)
    return out


def compute(current_data: Dict, output_dir: str, dominio_slug: str) -> Dict:
    """
    Compara el escaneo actual con los informes de días anteriores.

    Devuelve un dict con la forma:
      {
        "status": "ok" | "sin_referencia",
        "previo": <ruta del informe anterior>,
        "previo_timestamp": <timestamp del informe anterior>,
        "subdominios_nuevos": [...], "subdominios_eliminados": [...],
        "subdominios_nuevos_sin_resolver": [...],   (informativo: no existen en el DNS)
        "cves_nuevos": [...], "puertos_nuevos": [...],
        "criterio_nuevos": "inventario" | "informes",
        "hay_cambios": bool,
      }
    """
    try:
        hoy = _dt.date.fromisoformat(str(current_data.get("timestamp") or "")[:10])
    except ValueError:
        hoy = _dt.date.today()
    leidos = [(r, _cargar(r)) for r in _previous_reports(output_dir, dominio_slug, hoy=hoy)]
    leidos = [(r, d) for r, d in leidos if d]
    if not leidos:
        return {"status": "sin_referencia", "hay_cambios": False}
    previo_path, previo = leidos[0]
    anteriores = [d for _, d in leidos]

    # Cambios en amenazas (reputación, credenciales, incidentes, software…),
    # cada sección contra el último escaneo de otro día en que sí se ejecutó.
    try:
        from . import cambios_amenazas
        amenazas = cambios_amenazas.comparar(current_data, anteriores)
    except Exception as e:  # noqa: BLE001
        log.warning("   [!] No se han podido comparar las amenazas con el escaneo anterior: %s", ocultar_secretos(e))
        amenazas = {"cambios": [], "bases": {}, "sin_referencia": [], "no_ejecutadas": [], "error": motivo_de_red(e, 200)}

    fotos = [_extract_snapshot(d) for d in anteriores]
    act = _extract_snapshot(current_data)

    # Nombres: manda el inventario, que conoce todo el histórico y sabe cuáles
    # existen de verdad. Sin él (se omitió o falló) se comparan las listas.
    disc = current_data.get("discovery") or {}
    inv, inv_c = disc.get("inventario") or {}, disc.get("inventario_cambios") or {}
    sin_resolver: List[str] = []
    if inv.get("activos") and "activos_nuevos" in inv_c and not inv_c.get("es_primer_escaneo"):
        criterio = "inventario"
        subs_nuevos = sorted(c["host"] for c in inv_c.get("activos_nuevos") or [])
        subs_fuera = sorted(inv_c.get("activos_desaparecidos") or [])
        sin_resolver = sorted((inv_c.get("informativos") or {}).get("nuevos_sin_resolver") or [])
    else:
        criterio = "informes"
        subs_nuevos = _nuevos(act["subdominios"], [f["subdominios"] for f in fotos])
        # Un nombre que solo cita una fuente y que el DNS dice que no existe no es nuevo.
        no_existen = {a.get("host") for a in inv.get("activos") or [] if a.get("estado_dns") == "nxdomain"}
        sin_resolver = [n for n in subs_nuevos if n in no_existen]
        subs_nuevos = [n for n in subs_nuevos if n not in no_existen]
        # Ni ha desaparecido el que solo conocían fuentes que hoy no han contestado.
        caidas = set(disc.get("source_status") or {})
        antes = (previo.get("discovery") or {}).get("subdomain_sources") or {}
        subs_fuera = sorted(n for n in fotos[0]["subdominios"] - act["subdominios"]
                            if not (antes.get(n) and set(antes[n]) <= caidas))
    cves_nuevos = _nuevos(act["cves"], [f["cves"] for f in fotos])
    puertos_nuevos = _nuevos(act["puertos"], [f["puertos"] for f in fotos])

    hay_cambios = bool(subs_nuevos or subs_fuera or cves_nuevos or puertos_nuevos
                       or amenazas.get("cambios"))

    return {
        "status": "ok",
        "previo": previo_path,
        "previo_timestamp": previo.get("timestamp", ""),
        "subdominios_nuevos": subs_nuevos,
        "subdominios_eliminados": subs_fuera,
        "subdominios_nuevos_sin_resolver": sin_resolver,
        "criterio_nuevos": criterio,
        "cves_nuevos": cves_nuevos,
        "puertos_nuevos": puertos_nuevos,
        "amenazas": amenazas,
        "hay_cambios": hay_cambios,
    }
