import glob
import os
import re
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.modules import estado  # noqa: E402
from scripts.modules.utils import escribir_atomico, ocultar_secretos  # noqa: E402


class TestEstado(unittest.TestCase):
    def test_un_error_no_es_cero(self):
        for r in (None, {}, {"status": "error", "total": 0}, {"total": 0}):
            self.assertFalse(estado.comprobado(r))

    def test_cobertura(self):
        self.assertEqual(estado.por_cobertura(0, 5)["estado"], estado.NO_COMPROBADO)
        self.assertEqual(estado.por_cobertura(3, 5)["estado"], estado.PARCIAL)
        self.assertEqual(estado.por_cobertura(5, 5)["estado"], estado.OK)
        self.assertEqual(estado.por_cobertura(0, 0)["estado"], estado.OMITIDO)

    def test_el_bloque_manda_sobre_status(self):
        r = {"status": "success", "consulta": estado.consulta(estado.NO_COMPROBADO, "HTTP 429")}
        self.assertFalse(estado.comprobado(r))
        self.assertEqual(estado.texto(r), "sin comprobar (HTTP 429)")


class TestUtilidades(unittest.TestCase):
    def test_escritura_atomica(self):
        with tempfile.TemporaryDirectory() as d:
            ruta = os.path.join(d, "a.json")
            escribir_atomico(ruta, "uno")
            with self.assertRaises(TypeError):
                escribir_atomico(ruta, 5)
            with open(ruta, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "uno")
            self.assertEqual(os.listdir(d), ["a.json"])
            self.assertEqual(stat.S_IMODE(os.stat(ruta).st_mode), 0o600)

    def test_oculta_claves(self):
        with mock.patch.dict(os.environ, {"EJEMPLO_API_KEY": "valorsecreto123"}):
            t = ocultar_secretos("GET https://api.ejemplo.com/x/valorsecreto123?key=abc123&q=1 "
                                 "Authorization: Bearer zzz999")
        for s in ("valorsecreto123", "abc123", "zzz999"):
            self.assertNotIn(s, t)
        self.assertIn("q=1", t)


RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestConfiguracion(unittest.TestCase):
    """.env.example es la referencia de las variables: tiene que decir lo mismo que el código."""

    # DEHASHED_EMAIL ya no se usa; el resto son del sistema (GIT_EDITOR se la pasa git a sus hooks).
    SIN_DOCUMENTAR = {"DEHASHED_EMAIL", "GIT_EDITOR", "HTTPS_PROXY", "NO_PROXY", "HOME", "PATH", "SSL_CERT_FILE", "SSL_CERT_DIR"}

    def test_env_example(self):
        with open(os.path.join(RAIZ, ".env.example"), encoding="utf-8") as fh:
            ejemplo = dict(re.findall(r'^(?:# )?([A-Z][A-Z0-9_]+)="([^"]*)"', fh.read(), re.M))
        leidas = {}
        for ruta in [os.path.join(RAIZ, "main.py"), *glob.glob(os.path.join(RAIZ, "scripts", "**", "*.py"), recursive=True)]:
            if "wappalyzer-next" in ruta:
                continue
            with open(ruta, encoding="utf-8") as fh:
                for nombre, defecto in re.findall(
                        r'(?:getenv|environ\.get|_env|_entero|_numero?|_int_env|_float_env|_activo)\(\s*"([A-Z][A-Z0-9_]+)"'
                        r'(?:,\s*"?(\d+(?:\.\d+)?)"?\s*[,)])?', fh.read()):
                    leidas.setdefault(nombre, set()).update({defecto} - {""})
        self.assertGreater(len(leidas), 100)
        self.assertEqual(sorted(set(leidas) - set(ejemplo) - self.SIN_DOCUMENTAR), [], "faltan en .env.example")
        for nombre, defectos in leidas.items():
            if ejemplo.get(nombre):
                for d in defectos:
                    self.assertEqual(float(ejemplo[nombre]), float(d), f"{nombre}: .env.example no dice el valor por defecto")

    def test_vigilancia_example(self):
        from scripts.modules import vigilancia
        lista = vigilancia.cargar(os.path.join(RAIZ, "vigilancia.example.json"))
        self.assertEqual(lista["descartados"], [])
        self.assertTrue(lista["contexto_obligatorio"] and lista["descartar"])


if __name__ == "__main__":
    unittest.main()
