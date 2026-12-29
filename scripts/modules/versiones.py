"""A qué versión hay que subir un programa, según endoflife.date (gratis y sin clave).

Solo se le pide la ficha pública de cada programa por su nombre («nginx», «python»): ni la versión
que se ha visto, ni en qué máquina.
"""
import datetime as dt
import json
import os
import re
from typing import Dict, Iterable, List, Optional

import requests

from .utils import escribir_atomico, get_logger, motivo_de_red

log = get_logger()

API = "https://endoflife.date/api/{}.json"
CACHE = ".versiones_cache.json"
DIAS_CACHE = 3
_FICHA = {"nginx": "nginx", "python": "python", "php": "php", "apache": "apache-http-server", "apache http server": "apache-http-server",
          "wordpress": "wordpress", "openssl": "openssl", "node.js": "nodejs", "mysql": "mysql", "mariadb": "mariadb",
          "postgresql": "postgresql", "redis": "redis", "apache tomcat": "tomcat", "tomcat": "tomcat", "django": "django",
          "drupal": "drupal", "symfony": "symfony", "laravel": "laravel", "jquery": "jquery", "angular": "angular"}


def _ficha(programa: str) -> str:
    return _FICHA.get(programa.strip().lower(), "")


def leer(outputs: str) -> Dict:
    try:
        with open(os.path.join(outputs, CACHE), encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def refrescar(programas: Iterable[str], outputs: str) -> Dict:
    """Pide las fichas que falten o estén viejas. Lo que no conteste se queda como estaba."""
    cache, hoy, cambia = leer(outputs), dt.date.today().isoformat(), False
    viejo = (dt.date.today() - dt.timedelta(days=DIAS_CACHE)).isoformat()
    for f in sorted({_ficha(p) for p in programas} - {""}):
        if str((cache.get(f) or {}).get("fecha") or "") > viejo:
            continue
        try:
            r = requests.get(API.format(f), timeout=8)
            r.raise_for_status()
            ramas = [{k: x.get(k) for k in ("cycle", "latest", "eol")} for x in r.json() if isinstance(x, dict)]
        except (requests.RequestException, ValueError, TypeError) as e:
            log.debug("versiones de %s: %s", f, motivo_de_red(e, 80))
            continue
        if ramas:
            cache[f], cambia = {"fecha": hoy, "ramas": ramas}, True
    if cambia:
        try:
            escribir_atomico(os.path.join(outputs, CACHE), json.dumps(cache, ensure_ascii=False))
        except OSError as e:
            log.debug("caché de versiones: %s", e)
    return cache


def _num(v: str) -> List[int]:
    return [int(x) for x in re.findall(r"\d+", str(v))]


def objetivo(programa: str, version: str, cache: Dict, hoy: Optional[str] = None) -> str:
    """«1.30.9», o "" si no se sabe. Si la rama en uso tiene soporte, la última de esa rama (es
    el cambio pequeño); si no, la última de la rama estable más nueva."""
    f = _ficha(programa)
    hoy = hoy or dt.date.today().isoformat()
    # «eol» es una fecha o un booleano: True es una rama acabada sin decir cuándo.
    vivas = [r for r in (cache.get(f) or {}).get("ramas") or []
             if r.get("latest") and (r.get("eol") is False or isinstance(r.get("eol"), str) and r["eol"] > hoy)]
    propia = [r for r in vivas if _num(version)[:len(_num(r["cycle"]))] == _num(r["cycle"])]
    if f == "nginx":            # las ramas impares son las de desarrollo
        vivas = [r for r in vivas if len(_num(r["cycle"])) > 1 and _num(r["cycle"])[1] % 2 == 0]
    if not vivas:
        return ""
    mejor = str((propia or [max(vivas, key=lambda r: _num(r["cycle"]))])[0]["latest"])
    # La que ya es la última no tiene nada a lo que subir, y nunca se propone una más vieja.
    return "" if _num(version) >= _num(mejor) else mejor
