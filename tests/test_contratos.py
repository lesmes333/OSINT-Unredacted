#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Lo que un módulo deja y otro recoge, con los dos de verdad: la búsqueda de GitHub dentro de la
vigilancia, lo que identificó nmap hasta la ficha y el aviso, y la contraseña ya tapada hasta el
informe. Sin red y con datos inventados.
"""

import os
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_cierre_orquesta as tco  # noqa: E402
import test_inventario as ti  # noqa: E402
from scripts.modules import (avisos, cambios_amenazas, estado, intel_store, personas, recomendaciones,  # noqa: E402
                             socradar, vigilancia)

IP = ti.IP


class TestGithubEnLaVigilancia(ti.ConCarpeta):
    def test_solo_su_fuente_espera_y_el_resto_termina_antes(self):
        """main.py entrega la búsqueda sin terminar a la vigilancia de verdad."""
        puerta, orden = threading.Event(), []
        self.addCleanup(puerta.set)
        falso = tco.github_lento(puerta)

        def otra(*_a):
            orden.append("otra")
            puerta.set()                 # la búsqueda acaba cuando la otra fuente ya ha trabajado
            return [], vigilancia._estado("otra", ["acme"])

        def pedir(*_a, **_k):
            orden.append("github")
            return mock.Mock(status_code=200, headers={}, json=lambda: {"items": [], "total_count": 0})
        with mock.patch.object(vigilancia, "FUENTES", {"github": vigilancia.fuente_github, "otra": otra}), \
                mock.patch.object(vigilancia, "_tor_vivo", return_value=False), mock.patch.object(vigilancia.time, "sleep"), \
                mock.patch.object(vigilancia, "_pedir_con_paciencia", side_effect=pedir), \
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": "inventado", "VIGILANCIA_HILOS": "1"}):
            v = tco.main._VigilanciaEnMarcha(tco.main.parse_args([tco.A, "-o", self.dir]),
                                             vigilancia.normalizar({"terminos": ["acme"]}), falso)
            v.esperar(20)
        self.assertEqual((v.terminada, v._error), (True, ""))
        self.assertEqual((orden[0], set(orden[1:])), ("otra", {"github"}))
        falso.resultado.assert_called_once_with(vigilancia.ESPERA_GITHUB_S)
        self.assertEqual(v._res["consulta"]["estado"], estado.OK)


class TestPuertoHastaLaFichaYElAviso(ti.ConCarpeta):
    """La ficha y el aviso hablan del mismo puerto: no pueden dar dos plazos."""

    def _dia(self, dia, host, abiertos=(), **k):
        t = ti.TestInventarioCompleto()
        t.dir = self.dir
        inv = t.correr([ti.resolucion(host, [IP])], abiertos=[(IP, 443), *((IP, p) for p in abiertos)], **k)
        with intel_store.AssetStore(self.dir) as st:
            st.sync(inv, f"2026-12-{dia:02d} 09:00:00")
        fichas = recomendaciones.desde_informe({
            "dominio_analizado": "ejemplo.com", "timestamp": f"2026-12-{dia:02d} 09:00:00", "threat_intel": {},
            "discovery": {"inventario": {"status": "success", **inv}}})
        return ([f for f in fichas if f["tipo"] == "puerto_expuesto"],
                avisos.desde_cambios(cambios_amenazas.puertos_abiertos_nuevos(inv), "ejemplo.com"))

    def test_servicio_identificado_por_nmap(self):
        servicio = '<service name="{}" product="{}" method="probed" conf="10"/>'
        self.escribir("nmap_05-01-2026", "tcp_1.xml", texto=ti.xml_nmap(puertos=[
            ("tcp", 16379, "open", servicio.format("redis", "Redis key-value store")),
            ("tcp", 8081, "open", servicio.format("redis", "Redis"))]))
        self.assertEqual(self._dia(1, "app.ejemplo.com"), ([], []))              # ese día estaban cerrados
        (ficha,), lista = self._dia(8, "app.ejemplo.com", [16379, 8081])
        self.assertEqual((ficha["clave"], ficha["plazo"], ficha["niveles"]), (f"puerto:{IP}", "HOY", {"16379": 3, "8081": 3}))
        self.assertIn("Redis", " ".join(ficha["evidencia"]))
        # El 16379 no está en la lista de puertos de todos los días: sin saber si antes
        # estaba cerrado, es ficha nueva pero no «recién abierto».
        self.assertEqual([(a["gravedad"], a["plazo"]) for a in lista], [("critica", "HOY")])
        self.assertIn("8081 (Redis)", lista[0]["titulo"])

    def test_mismo_plazo_fuera_de_produccion(self):
        for puerto, gravedad, plazo in ((22, "alta", "ESTA SEMANA"), (8443, "critica", "HOY")):
            with self.subTest(puerto), tempfile.TemporaryDirectory() as self.dir:
                self._dia(1, "api-devel.ejemplo.com")
                (ficha,), (aviso,) = self._dia(8, "api-devel.ejemplo.com", [puerto])
                self.assertEqual((ficha["plazo"], aviso["plazo"], aviso["gravedad"]), (plazo, plazo, gravedad))

    def test_el_critico_de_un_tercero_se_pregunta_al_proveedor(self):
        a = ti.activo(es_tercero=True, puertos_abiertos=[{"puerto": 3389, "servicio": "RDP", "riesgo_base": "critico",
                                                          "ip": IP, "es_nuevo": True}])
        ficha, = recomendaciones._de_puertos({"inventario": {"activos": [a]}}, "ejemplo.com")
        aviso, = avisos.desde_cambios(cambios_amenazas.puertos_abiertos_nuevos({"activos": [a]}))
        self.assertEqual((ficha["plazo"], aviso["plazo"], aviso["gravedad"]), ("ESTE MES", "ESTE MES", "critica"))


class TestContrasenaTapada(unittest.TestCase):
    def test_ni_restos_ni_marcas_rotas_en_el_informe(self):
        """El texto de una alarma llega entero (informes viejos) o ya tapado (los nuevos)."""
        viejo = "Credential leak. Password: Zorro Azul 77 Type: Employee"
        for texto in (viejo, socradar._tapar_texto(viejo)):
            alarma = personas.sin_datos_personales({"alarm_text": texto}, {}, "ejemplo.com")["alarm_text"]
            self.assertNotIn("Azul", alarma)
            self.assertIn("Type: Employee", alarma)
            self.assertEqual(alarma.count("oculta"), 1)
            self.assertNotIn(") oculta>", alarma)
        # Y dentro de cualquier otra frase del informe.
        self.assertEqual(personas.sin_datos_personales("x Password: <contraseña oculta> y", {}), "x Password: (oculta) y")


if __name__ == "__main__":
    unittest.main()
