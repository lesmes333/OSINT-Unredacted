#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Los añadidos de cada organización: se suman a los catálogos y nunca impiden un escaneo."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_VER = """
import json
from scripts.modules import asset_inventory as ai, fingerprint as fp, vigilancia as v, wordlists as w
print(json.dumps({"puerto": ai.PORT_CATALOG.get(12345), "barrido": 12345 in ai.PORT_PROFILES["estandar"],
                  "completo": 12345 in ai.PORT_PROFILES["completo"], "total": len(ai.PORT_CATALOG),
                  "busca": "cupón gratis" in v.TERMINOS_FRAUDE,
                  "contexto": [bool(r.search("ofrezco cupón  gratis hoy")) for r in (v._RE_FRAUDE, v._RE_FRAUDE_FUERTE)],
                  "vacio": bool(v._RE_FRAUDE.search("una frase corriente")),
                  "pieza": "tienda" in w.HOUSE_STRUCT_TOKENS and "tienda" in w.SECOND_LEVEL_LABELS,
                  "plantilla": "tienda-{c}" in w.HOUSE_TEMPLATES, "excluye": "fotos." in fp.DEFAULT_EXCLUDE}))
"""


def _ver(contenido=None):
    """Los catálogos se montan al importar: cada caso, en su proceso."""
    with tempfile.TemporaryDirectory() as d:
        ruta = os.path.join(d, "a.json")
        if contenido is not None:
            with open(ruta, "w", encoding="utf-8") as fh:
                fh.write(contenido)
        r = subprocess.run([sys.executable, "-c", _VER], cwd=RAIZ, capture_output=True, text=True, timeout=60,
                           env={**os.environ, "AJUSTES_LOCALES": ruta, "PYTHONPATH": RAIZ, "PYTHONIOENCODING": "utf-8"})
    if r.returncode:
        raise AssertionError(r.stderr[-1500:])
    return json.loads(r.stdout.strip().splitlines()[-1])


class TestAjustesLocales(unittest.TestCase):
    def test_el_ejemplo_se_suma_a_los_catalogos(self):
        with open(os.path.join(RAIZ, "ajustes_locales.example.json"), encoding="utf-8") as fh:
            con, sin = _ver(fh.read()), _ver()
        self.assertEqual(con["puerto"], ["servicio propio de ejemplo", "alto"])
        self.assertEqual(con["total"], sin["total"] + 1)
        self.assertTrue(all((con["barrido"], con["completo"], con["busca"], con["pieza"], con["plantilla"], con["excluye"], *con["contexto"])))
        self.assertFalse(any((sin["barrido"], sin["busca"], sin["pieza"], sin["plantilla"], sin["excluye"], *sin["contexto"], sin["vacio"], con["vacio"])))

    def test_un_fichero_mal_escrito_no_impide_el_escaneo(self):
        base = _ver()
        for malo in ("{", "[]", '{"puertos": [1], "busquedas_fraude": "x", "piezas_de_nombres": [1, ""]}',
                     '{"puertos": {"x": ["a", "alto"], "70000": ["a", "alto"], "81": ["a"], "82": ["a", "raro"], "83": null}}'):
            with self.subTest(malo):
                self.assertEqual(_ver(malo), base)


if __name__ == "__main__":
    unittest.main()
