# -*- coding: utf-8 -*-
"""El Excel de tareas para Sistemas y Desarrollo, las versiones a las que subir y los avisos
a personas que ya se cerraron. Sin red y con datos inventados (ejemplo.com, 203.0.113.x)."""

import os
import sys
import tempfile
import unittest
from unittest import mock

import openpyxl

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts import recomendaciones as cli                                                    # noqa: E402
from scripts.modules import excel_tareas as xt, hallazgos as hz, versiones                    # noqa: E402
from scripts.modules import recomendaciones as rec                                            # noqa: E402
from tests.test_recomendaciones import DOM, M1, M2, M3, _activo, _ConCarpeta, _informe, _puerto    # noqa: E402

RAMAS = {"nginx": {"fecha": "2026-01-01", "ramas": [
    {"cycle": "1.31", "latest": "1.31.4", "eol": False}, {"cycle": "1.30", "latest": "1.30.9", "eol": False},
    {"cycle": "1.17", "latest": "1.17.10", "eol": "2020-04-21"}]},
    "python": {"fecha": "2026-01-01", "ramas": [{"cycle": "3.14", "latest": "3.14.2", "eol": "2030-10-31"},
                                                {"cycle": "3.11", "latest": "3.11.18", "eol": "2027-10-31"}]}}


class TestVersiones(unittest.TestCase):
    def _obj(self, p, v):
        return versiones.objetivo(p, v, RAMAS, "2026-06-01")

    def test_rama_viva_sin_soporte_y_al_dia(self):
        self.assertEqual(self._obj("Python", "3.11"), "3.11.18")        # la rama sigue viva: cambio pequeño
        self.assertEqual(self._obj("Nginx", "1.17.6"), "1.30.9")        # la 1.31 es de desarrollo
        self.assertEqual(self._obj("Python", "3.11.18"), "")
        self.assertEqual(self._obj("Programa raro", "1.0"), "")         # no se inventa

    def test_solo_se_pide_el_nombre_y_un_fallo_no_rompe(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(versiones.requests, "get", side_effect=versiones.requests.Timeout) as g:
            self.assertEqual(versiones.refrescar(["Nginx", "Programa raro"], d), {})
        self.assertEqual([c.args[0] for c in g.call_args_list], ["https://endoflife.date/api/nginx.json"])


class TestExcel(_ConCarpeta):
    def _libro(self, *activos):
        self._guardar(_informe(list(activos)))
        self.assertEqual(cli.generar(self.dir, "17-12-2025")["status"], "ok")
        ruta = os.path.join(self.dir, "recomendaciones_17-12-2025", xt.nombre("17-12-2025"))
        self.assertEqual(os.stat(ruta).st_mode & 0o777, 0o600)
        return openpyxl.load_workbook(ruta)

    @staticmethod
    def _filas(ws):
        filas = [list(f) for f in ws.iter_rows(min_row=4, values_only=True)]
        return [dict(zip(filas[0], f)) for f in filas[1:]]

    def test_cada_equipo_su_hoja_y_cada_puerto_su_fila(self):
        w = self._libro(_activo(puertos_abiertos=[_puerto()]))
        self.assertEqual(w.sheetnames[:3], ["Resumen", "Sistemas", "Desarrollo"])
        t = next(f for f in self._filas(w["Sistemas"]) if "puertos" in f["Tarea"])
        self.assertIn(t["Prioridad"], xt.COLOR)
        self.assertEqual(t["Estado"], "Pendiente")
        suyas = [f for f in self._filas(w["Detalle"]) if f["Nº"] == t["Nº"]]
        self.assertTrue(any("203.0.113.5 puerto" in f["Máquina, nombre o fichero"] for f in suyas), suyas)
        celda = next(c for c in w["Sistemas"]["F"] if c.hyperlink)
        self.assertTrue(celda.hyperlink.location.startswith("'Detalle'!A"))

    def test_sin_tareas_tambien_se_abre(self):
        w = self._libro(_activo())
        self.assertIn("Sistemas", w.sheetnames)

    def test_sin_simbolos_ni_escala_vieja(self):
        w = self._libro(_activo(puertos_abiertos=[_puerto()]))
        for ws in w:
            for fila in ws.iter_rows(values_only=True):
                for v in filter(lambda x: isinstance(x, str), fila):
                    self.assertFalse(set(v) & set("—–…«»·•→`"), v)
                    self.assertNotIn("URGENTE", v)

    def test_un_texto_con_igual_no_es_formula(self):
        from scripts.modules.mapa_dns import guardar_excel
        w = openpyxl.Workbook()
        xt._poner(w.active, 1, 1, "=1+1")
        xt._poner(w.active, 2, 1, "=cmd|' /C calc'!A0 · ñ")
        ruta = os.path.join(self.dir, "x.xlsx")
        guardar_excel(w, ruta)
        ws = openpyxl.load_workbook(ruta).active
        # openpyxl vuelve a adivinar al leer: lo que vale es lo que hay escrito en el fichero.
        import zipfile
        with zipfile.ZipFile(ruta) as z:
            self.assertNotIn(b"<f>", z.read("xl/worksheets/sheet1.xml"))
        self.assertIsNotNone(ws)

    def test_todos_los_tipos_de_los_dos_equipos_tienen_nombre_corto(self):
        faltan = [t for t, g in rec.GUIAS.items() if g.get("equipo") in xt.EQUIPOS and t not in xt.TAREA]
        self.assertEqual(faltan, [])


class TestCertificadoExpuesto(unittest.TestCase):
    def test_no_se_pide_instalar_el_que_tiene_la_clave_en_el_codigo(self):
        def r(tipo, clave, *ev):
            return {"tipo": tipo, "clave": clave, "titulo": "t", "resumen": "r", "equipo": "Sistemas", "apoyo": "", "plazo": "HOY",
                    "evidencia": list(ev), "dominios": [DOM], "elementos": [], "hosts": ["www.ejemplo.com"], "origen": []}
        pista = "Ya hay uno renovado de «*.ejemplo.com» (caduca el 2026-06-17) en 3 nombre(s): solo falta instalarlo aquí."
        caducado = r("cert_caducado", "cert:*.ejemplo.com:2025-12-01", pista)
        for fecha, vale in (("2026-06-17", False), ("2026-09-01", True)):       # otro certificado con el mismo nombre no cuenta
            recs = rec.fusionar([[dict(caducado)], [r("clave_privada_en_codigo", f"clave_cert:*.ejemplo.com:{fecha}", "x")]])
            c = next(x for x in recs if x["tipo"] == "cert_caducado")
            self.assertEqual(c["evidencia"] == [pista], vale, c["evidencia"])
            fila, = xt._de_certificado({**c, "objeto": "*.ejemplo.com"}, c, {}, {})
            self.assertEqual("otra clave" in fila[3], not vale, fila)


class TestAvisosCerrados(_ConCarpeta):
    CLAVE = "credencial:ana@ejemplo.com"

    def _rec(self, *alarmas):
        return {"clave": self.CLAVE, "tipo": "credencial_empleado", "titulo": "t", "resumen": "x", "equipo": "Seguridad", "apoyo": "",
                "plazo": "ESTA SEMANA", "evidencia": ["e"], "dominios": [DOM], "elementos": [f"alarma {a}" for a in alarmas],
                "origen": [{"fuente": "socradar", "dominio": DOM}]}

    def _pasar(self, est, momento, *alarmas):
        return hz.actualizar(est, [self._rec(*alarmas)], lambda h: (True, ""), momento)[0]

    def _cerrada(self):
        est = self._pasar(hz.vacio(), M1, "1")
        h = est["hallazgos"][self.CLAVE]
        h.update({"estado": "resuelto", "resuelto_el": M1, "resuelto_por": "cerrado a mano: avisada", "cerrado_con": hz._foto(h)})
        return est

    def test_la_misma_alarma_no_vuelve_y_otra_si(self):
        est = self._pasar(self._cerrada(), M2, "1")
        self.assertEqual(est["hallazgos"][self.CLAVE]["estado"], "resuelto")
        self.assertEqual(hz.resumen(est, M2, "2025-01-01")["resueltas"], [])        # ni se la vuelve a nombrar
        est = self._pasar(est, M3, "1", "2")
        self.assertEqual(est["hallazgos"][self.CLAVE]["estado"], "abierto")
        self.assertNotIn("cerrado_con", est["hallazgos"][self.CLAVE])

    def test_la_lista_de_personas(self):
        est = self._cerrada()
        vieja, nueva = ({"tipo": "credencial_publicada", "detalle": f"alarma {n} del 01/12/2025"} for n in (1, 2))
        ana = lambda *m: [{"correo": "ana@ejemplo.com", "motivos": list(m)}]                  # noqa: E731
        self.assertEqual(hz.sin_atendidas(ana(vieja), est=est), [])
        self.assertEqual(hz.sin_atendidas(ana(vieja, nueva), est=est)[0]["motivos"], [nueva])
        robo = {"tipo": "equipo_infectado", "detalle": "x"}
        self.assertEqual(hz.sin_atendidas(ana(vieja, robo), est=est)[0]["motivos"], [robo])


if __name__ == "__main__":
    unittest.main(verbosity=2)
