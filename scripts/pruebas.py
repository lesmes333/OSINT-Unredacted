#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Ejecuta TODAS las pruebas repartidas en procesos, un proceso por fichero.

    python scripts/pruebas.py            # todas
    python scripts/pruebas.py correos    # solo tests/test_correos.py

Hace lo mismo que `python -m unittest discover -s tests`, en menos tiempo. Sale
con 1 si falla alguna prueba, si un fichero no llega a ejecutar ninguna o si se
agota el tiempo: que no haya resultado nunca cuenta como bueno.
"""
import glob
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def lanzar(ruta):
    ini = time.time()
    try:
        r = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", os.path.basename(ruta)],
                           cwd=RAIZ, capture_output=True, text=True, timeout=300,
                           env={**os.environ, "PYTHON_DOTENV_DISABLED": "1"})     # sin el .env de quien las pasa
        codigo, salida = r.returncode, r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        codigo, salida = 1, "tiempo agotado (300 s)"
    m = re.search(r"^Ran (\d+) test", salida, re.M)
    n = int(m.group(1)) if m else 0
    return os.path.basename(ruta), codigo == 0 and n > 0, n, time.time() - ini, salida


def main():
    filtro = sys.argv[1:]
    rutas = sorted(glob.glob(os.path.join(RAIZ, "tests", "test_*.py")))
    if filtro:
        rutas = [r for r in rutas if any(f in os.path.basename(r) for f in filtro)]
    if not rutas:
        print("No hay ficheros de prueba que coincidan")
        return 1
    ini = time.time()
    with ThreadPoolExecutor(max_workers=max(2, min(6, os.cpu_count() or 2))) as ex:
        res = list(ex.map(lanzar, rutas))
    for nombre, bien, n, seg, salida in res:
        print(f"{'OK   ' if bien else 'FALLO'} {nombre:32} {n:4} pruebas {seg:6.1f} s")
        if not bien:
            print(salida[-4000:])
    print(f"{sum(r[2] for r in res)} pruebas en {time.time() - ini:.1f} s")
    return 0 if all(r[1] for r in res) else 1


if __name__ == "__main__":
    sys.exit(main())
