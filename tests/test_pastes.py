"""Pastes: qué se da por encontrado, qué por buscado y qué pesa en el nivel de riesgo."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.modules import darkweb_sources as dw, estado, exposure, pastes  # noqa: E402

D = "ejemplo.com"
ID = "a" * 32


def bloque(texto, n=0, usuario="ana"):
    return (f"<div class='gist-snippet'><a href='/{usuario}'>x</a><a href='/{usuario}/{ID[:-2]}{n:02d}'><strong class='css-truncate-target'>"
            f"notas.txt</strong></a><relative-time datetime='2026-05-04T10:00:00Z'></relative-time>"
            f"<table><tr><td class='blob-code'>{texto}</td></tr></table></div>")


def pagina(*bloques, total=None):
    return f"<html><h3>{total or len(bloques)} gist results</h3>{''.join(bloques)}</html>"


VACIA = "<html><h2>We couldn’t find any gists matching 'x'</h2></html>"


class Gist(unittest.TestCase):
    def setUp(self):
        pastes._BUSCA.clear()
        self.addCleanup(pastes._BUSCA.clear)
        for p in (mock.patch.object(pastes, "PAUSA_S", 0), mock.patch.dict(os.environ, {"PASTES_GIST": "1"})):
            p.start()
            self.addCleanup(p.stop)

    def _web(self, *textos):
        return mock.patch.object(pastes, "request_with_retry", side_effect=[None if t is None else mock.Mock(text=t) for t in textos])

    def test_se_guarda_el_enlace_al_paste_y_nunca_la_clave(self):
        h = pastes.leer_gist(pagina(bloque(f"persona@{D}:MiClaveSecreta99")), D).hits[0]
        self.assertEqual((h["url"], h["fecha"], h["incluye_contrasena"]), (f"https://gist.github.com/ana/{ID[:-2]}00", "2026-05-04", True))
        self.assertNotIn("MiClave", h["extracto"])

    def test_otro_dominio_que_lo_contiene_no_cuenta(self):
        r = pastes.leer_gist(pagina(bloque(f"visita www.mi{D} hoy"), bloque(f"servidor en www.{D} hoy", 1)), D)
        self.assertEqual(len(r.hits), 1)

    def test_un_bloqueo_no_es_un_cero(self):
        self.assertEqual(pastes.leer_gist(VACIA, D).hits, [])
        self.assertIsNone(pastes.leer_gist("<html><p>Just a moment...</p></html>", D))

    def test_cero_de_verdad_solo_con_el_buscador_comprobado(self):
        info = {}
        with self._web(pagina(bloque(f"escribe a hola@{pastes.CONTROL} y te contesto")), VACIA, VACIA):
            self.assertEqual(pastes.buscar_dominio(D, info=info), [])
        self.assertEqual(info["consulta"]["estado"], estado.OK)
        pastes._BUSCA.clear()
        with self._web("<html>Just a moment...</html>"):
            self.assertEqual(pastes.buscar_dominio(D, info=info), [])
        self.assertEqual(info["consulta"]["estado"], estado.NO_COMPROBADO)

    def test_si_hay_mas_de_los_que_se_leen_se_dice(self):
        pastes._BUSCA["GitHub Gist"] = True
        diez = [pagina(*[bloque(f"texto con www.{D} dentro", p * 10 + n) for n in range(10)], total="1,234") for p in range(3)]
        info = {}
        with self._web(*diez):
            self.assertEqual(len(pastes.buscar_dominio(D, info=info)), 30)
        self.assertEqual(info["consulta"]["estado"], estado.PARCIAL)
        self.assertIn("1234", info["consulta"]["motivo"])


    def test_lo_que_no_ensena_el_trozo_no_se_da_por_mirado(self):
        pastes._BUSCA["GitHub Gist"] = True
        info = {}
        with self._web(pagina(bloque("otra cosa"), bloque(f"aviso a hola@{D} hoy", 1))):
            self.assertEqual(len(pastes.buscar_dominio(D, info=info)), 1)
        self.assertEqual(info["consulta"]["estado"], estado.PARCIAL)

    def test_apagado_no_pregunta_a_nadie_ni_cuenta_como_fallo(self):
        info = {}
        with mock.patch.dict(os.environ, {"PASTES_GIST": ""}), self._web() as web:
            self.assertEqual(pastes.buscar_dominio(D, info=info), [])
        self.assertEqual((web.call_count, info["consulta"]["estado"]), (0, estado.NO_CONFIGURADO))


class Nivel(unittest.TestCase):
    def test_nombrar_el_dominio_no_es_una_fuga(self):
        for clave, nivel in ((False, "LOW"), (True, "MEDIUM")):
            self.assertEqual(exposure._nivel_de_fuentes({"paste_hits": [{"incluye_contrasena": clave}]}), nivel)
        self.assertTrue(callable(dw.search_paste_sites))


if __name__ == "__main__":
    unittest.main()
