#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Lo que cada organización añade a los catálogos generales: puertos de sus propios
servicios, palabras de su sector y piezas con las que nombra sus máquinas.

Va en `ajustes_locales.json`, en la raíz del proyecto (o donde diga AJUSTES_LOCALES),
fuera del repositorio: un puerto raro o una palabra del negocio ya cuentan a qué se
dedica quien usa la herramienta. El formato está en `ajustes_locales.example.json`.

Sin fichero no cambia nada. Uno mal escrito se avisa y se ignora entero o por partes:
nunca impide un escaneo.
"""

import functools
import os
from typing import Dict, List, Tuple

from .utils import get_logger, leer_json

log = get_logger()

_RAIZ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_RIESGOS = ("medio", "alto", "critico")


@functools.lru_cache(maxsize=1)
def _leer() -> Dict:
    ruta = os.getenv("AJUSTES_LOCALES") or os.path.join(_RAIZ, "ajustes_locales.json")
    try:
        datos = leer_json(ruta)
        if not isinstance(datos, dict):
            raise ValueError("tiene que ser un objeto, entre llaves, como el del ejemplo")
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        log.warning("   [!] ajustes_locales.json no se puede leer (%s): se sigue sin él", e)
        return {}
    return datos


def _seccion(clave: str, tipo: type):
    valor = _leer().get(clave)
    if valor is None or isinstance(valor, tipo):
        return valor or tipo()
    log.warning("   [!] ajustes_locales.json: «%s» no está escrito como en el ejemplo, se ignora", clave)
    return tipo()


def puertos() -> Dict[int, Tuple[str, str]]:
    """{número: (servicio, riesgo)}. Se añaden al catálogo y al barrido estándar."""
    out = {}
    for num, v in _seccion("puertos", dict).items():
        try:
            n, servicio, riesgo = int(num), str(v[0]), str(v[1]).lower().replace("í", "i")
        except (ValueError, TypeError, IndexError, KeyError):
            n, servicio, riesgo = 0, "", ""
        if 0 < n < 65536 and riesgo in _RIESGOS:
            out[n] = (servicio, riesgo)
        else:
            log.warning("   [!] ajustes_locales.json: puerto «%s» mal escrito, se ignora", str(num)[:20])
    return out


def lista(clave: str) -> List[str]:
    """Una lista de palabras del fichero, sin huecos ni repetidos."""
    return list(dict.fromkeys(x.strip() for x in _seccion(clave, list) if isinstance(x, str) and x.strip()))


@functools.lru_cache(maxsize=None)
def interruptor(clave: str) -> bool:
    """Una opción que solo se enciende con true. Se recuerda para avisar una vez si está mal escrita."""
    return _seccion(clave, bool)
