#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Rotación por antigüedad: que una cuota no deje siempre los mismos sin mirar.

Varias fuentes gratuitas cortan tras unas pocas consultas. Si la lista se
recorre siempre en el mismo orden, los primeros se comprueban en cada escaneo y
los últimos nunca. Aquí se recuerda CUÁNDO se comprobó cada elemento para
empezar por los que nunca se han mirado y seguir por los más antiguos.

    orden = orden_por_antiguedad("xposedornot", correos, cache_dir)
    ... consultar en ese orden hasta que el servicio corte ...
    marcar("xposedornot", los_que_contestaron, cache_dir)

Solo se marca lo que el servicio CONTESTÓ. Esto ordena; no da nada por
comprobado hoy: lo de ayer sigue siendo de ayer (ver `ultima_comprobacion`).

En disco no se guarda ningún correo en claro, solo un HMAC con una sal propia de
la instalación, para que el fichero no sirva de lista de personas ni se pueda
probar una lista de correos contra él sin tener también la sal.
"""

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from typing import Dict, Iterable, List, Optional

from .utils import escribir_atomico, get_logger

log = get_logger()

FICHERO = ".rotacion.json"

# Nombre común de las fuentes que consultan varios módulos: con nombres distintos
# cada uno llevaría su propia cuenta y volverían a quedar los mismos sin mirar.
XPOSEDORNOT = "xposedornot"
HUDSON_CORREO = "hudson_correo"

# Lo que lleva un año sin aparecer se olvida: el fichero no crece sin fin.
CADUCIDAD_S = 365 * 86400

# Varias fuentes marcan a la vez desde hilos distintos del mismo proceso.
_cerrojo = threading.RLock()


def _norm(elemento) -> str:
    return str(elemento if elemento is not None else "").strip().lower()


def _ruta(cache_dir: Optional[str]) -> str:
    return os.path.join(cache_dir, FICHERO) if cache_dir else ""


def _cargar(cache_dir: Optional[str]) -> Dict:
    """{"sal": str, "marcas": {nombre: {hmac: epoch}}}. Un fichero ausente o
    estropeado equivale a «nunca comprobado»: se vuelve a mirar todo."""
    ruta = _ruta(cache_dir)
    if ruta:
        try:
            with open(ruta, encoding="utf-8") as fh:
                d = json.load(fh)
            if isinstance(d, dict) and isinstance(d.get("sal"), str) and d["sal"] \
                    and isinstance(d.get("marcas"), dict):
                return d
        except (OSError, ValueError):
            pass
    return {"sal": secrets.token_hex(16), "marcas": {}}


def _clave(sal: str, elemento) -> str:
    return hmac.new(sal.encode(), _norm(elemento).encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:32]


def _marcas(datos: Dict, nombre: str) -> Dict[str, float]:
    m = datos["marcas"].get(nombre)
    if not isinstance(m, dict):
        return {}
    ahora = time.time()
    # Una marca del futuro (reloj cambiado) dejaría ese elemento siempre el último.
    return {k: float(t) for k, t in m.items() if isinstance(t, (int, float)) and 0 < t <= ahora + 60}


def orden_por_antiguedad(nombre: str, elementos: Iterable[str], cache_dir: str = None) -> List[str]:
    """Los nunca comprobados primero (en el orden recibido) y luego del más
    antiguo al más reciente. Quita repetidos y vacíos. No escribe nada."""
    unicos: List[str] = []
    vistos = set()
    for e in elementos or []:
        n = _norm(e)
        if n and n not in vistos:
            vistos.add(n)
            unicos.append(e)
    with _cerrojo:
        datos = _cargar(cache_dir)
    marcas = _marcas(datos, nombre)
    return sorted(unicos, key=lambda e: marcas.get(_clave(datos["sal"], e), 0.0))   # sorted es estable


def marcar(nombre: str, elementos_comprobados: Iterable[str], cache_dir: str = None) -> None:
    """Anota que estos elementos se han comprobado AHORA (el servicio contestó).
    Un fallo al escribir no detiene el escaneo: solo se pierde el orden."""
    elementos = [e for e in elementos_comprobados or [] if _norm(e)]
    ruta = _ruta(cache_dir)
    if not elementos or not ruta:
        return
    with _cerrojo:
        datos = _cargar(cache_dir)
        ahora = time.time()
        marcas = {k: t for k, t in _marcas(datos, nombre).items() if ahora - t < CADUCIDAD_S}
        marcas.update({_clave(datos["sal"], e): ahora for e in elementos})
        datos["marcas"][nombre] = marcas
        try:
            escribir_atomico(ruta, json.dumps(datos))
        except OSError as e:
            log.debug("rotación %s: no se pudo guardar (%s)", nombre, e)


def ultima_comprobacion(nombre: str, elementos: Iterable[str], cache_dir: str = None) -> Dict[str, str]:
    """{elemento: «AAAA-MM-DD»} de los que se comprobaron alguna vez. Para poder
    decir «hoy sin comprobar; la última vez, el …» sin darlo por comprobado hoy."""
    with _cerrojo:
        datos = _cargar(cache_dir)
    marcas = _marcas(datos, nombre)
    out: Dict[str, str] = {}
    for e in elementos or []:
        t = marcas.get(_clave(datos["sal"], e))
        if t:
            out[e] = time.strftime("%Y-%m-%d", time.localtime(t))
    return out
