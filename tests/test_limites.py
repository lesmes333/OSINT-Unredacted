#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Cuotas compartidas y foros que contestan sin haber buscado.

Lo que pasó en un escaneo de dos dominios: los correos del primero gastaron el límite de
la fuente de infostealers y el segundo se quedó sin su consulta. Y ningún foro buscaba, por
motivos distintos que el informe confundía. Sin red y sin esperas reales.
"""

import json
import os
import sys
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_correos as tc  # noqa: E402
import test_exposicion as te  # noqa: E402
import test_main as tm  # noqa: E402
from scripts.modules import darkweb_forums as df, darkweb_sources as dw, estado, exposure, personas  # noqa: E402

main, A, B, OK, R = tm.main, tm.A, tm.B, tm.OK, tc.R
LIMITE = {"status": "http_429", "employees": 0, "users": 0, "consulta": estado.consulta(estado.NO_COMPROBADO, "HTTP 429")}


def equipos(empleados=0, usuarios=0):
    return {"status": "success", "employees": empleados, "users": usuarios, "consulta": OK}


class Reloj:
    """Reloj falso: dormir solo lo adelanta."""

    def __init__(self):
        self.t, self.siestas = 1000.0, []

    def modulo(self):
        return types.SimpleNamespace(monotonic=lambda: self.t, sleep=self.dormir, time=time.time,
                                     strftime=time.strftime, localtime=time.localtime)

    def dormir(self, s):
        self.siestas.append(s)
        self.t += s


# ============================================================
# Dominios antes que correos
# ============================================================
class TestLoteConLimite(tm.Ensayo):
    def setUp(self):
        super().setUp()
        self.reloj = Reloj()
        self.pila.enter_context(mock.patch.object(exposure, "time", self.reloj.modulo()))

    def test_los_dominios_del_lote_van_antes_que_ningun_correo(self):
        self.lista()
        vigila = []
        with mock.patch.object(tm.vigilancia, "ejecutar",
                               side_effect=lambda *a, **k: vigila.append(list(self.orden_hudson)) or tm.vigilancia_ok()):
            self.assertEqual(self.correr(), 0, self.salida[-3000:])
        self.assertEqual(self.orden_hudson[:2], [A, B])
        self.assertEqual(vigila, [[A, B]], "la lista de vigilancia también pregunta por correos")
        self.assertEqual(self.reloj.siestas, [])

    def _con_limite(self, fallos, usuarios=7):
        """B contesta 429 las primeras `fallos` veces, y siempre a la consulta de su propia fase."""
        veces = []

        def hudson(dominio):
            self.orden_hudson.append(dominio)
            if dominio == B:
                veces.append(1)
                if len(veces) <= fallos:
                    return dict(LIMITE)
            return equipos(0, usuarios if dominio == B else 0)

        def capa6(s):
            capa = json.loads(json.dumps(tm.capa_dark()))
            if s.domain == B:
                capa.update(infostealer=dict(LIMITE), nivel_incompleto=True)
                capa["cobertura"].update(hudson_rock=LIMITE["consulta"], ransomlook=OK)
            return capa
        with mock.patch.object(dw, "check_hudson_rock", side_effect=hudson), \
                mock.patch.object(exposure.ExposureMonitor, "layer_darkweb_sources", capa6):
            return self.correr()

    def _comprobar_b(self):
        darkweb = self.informe(B)["threat_intel"]["darkweb"]
        ds, resumen = darkweb["dark_sources"], darkweb["summary"]
        self.assertEqual((ds["infostealer"]["users"], ds["cobertura"]["hudson_rock"]["estado"], ds["nivel_riesgo"]),
                         (7, estado.OK, "HIGH"))
        self.assertEqual((resumen["infostealer_usuarios"], resumen["infostealer_comprobado"], resumen["nivel_exposicion"]),
                         (7, True, "HIGH"))
        self.assertFalse(ds["nivel_incompleto"])

    def test_el_limite_durante_la_fase_no_pierde_lo_ya_contestado(self):
        self.assertEqual(self._con_limite(0), 0, self.salida[-3000:])
        self._comprobar_b()

    def test_lo_que_falta_se_reintenta_antes_de_escribir_los_informes(self):
        escritos, inf = [], main.informar
        with mock.patch.object(main, "informar",
                               side_effect=lambda r, *a: (escritos.append(list(self.orden_hudson)), inf(r, *a))):
            self.assertEqual(self._con_limite(4), 0, self.salida[-3000:])
        self._comprobar_b()
        ultimo = max(i for i, x in enumerate(self.orden_hudson) if x == B)
        self.assertLess(ultimo, self.orden_hudson.index("correos"), "los correos esperan a todos los dominios")
        self.assertEqual([e.count(B) for e in escritos], [5, 5], "ningún informe sale antes del reintento")

    def test_si_no_contesta_nunca_la_espera_tiene_fin_y_se_dice(self):
        self._con_limite(99)
        self.assertLessEqual(sum(self.reloj.siestas), main.ESPERA_DOMINIOS_INICIO + main.ESPERA_DOMINIOS_FINAL)
        ds = self.informe(B)["threat_intel"]["darkweb"]["dark_sources"]
        self.assertEqual(ds["cobertura"]["hudson_rock"]["estado"], estado.NO_COMPROBADO)
        self.assertIn("correos", self.orden_hudson)
        self.assertIn(f"{B} (hudson_rock)", self.salida)


class TestDominiosPrimero(unittest.TestCase):
    def setUp(self):
        self.reloj = Reloj()
        p = mock.patch.object(exposure, "time", self.reloj.modulo())
        p.start()
        self.addCleanup(p.stop)

    def test_con_un_429_no_se_insiste_con_los_demas_hasta_esperar(self):
        pedidos = []

        def hudson(d):
            pedidos.append(d)
            return dict(LIMITE) if len(pedidos) == 1 else equipos()
        with mock.patch.dict(os.environ, {"XON_API_KEYS": ""}), mock.patch.object(dw, "check_hudson_rock", side_effect=hudson):
            p = exposure.DominiosPrimero([A, B, A])
            self.assertEqual(p.preguntar(0), [("hudson_rock", A), ("hudson_rock", B)])
            self.assertEqual((pedidos, self.reloj.siestas), ([A], []))
            self.assertEqual(p.preguntar(60), [])
            self.assertEqual(pedidos, [A, A, B])
            p.preguntar(60)
        self.assertEqual(len(pedidos), 3, "lo contestado no se vuelve a preguntar")
        self.assertEqual(p.previas(B)["hudson_rock"]["status"], "success")

    def test_una_fuente_que_revienta_no_cuenta_como_contestada(self):
        with mock.patch.dict(os.environ, {"XON_API_KEYS": ""}), \
                mock.patch.object(dw, "check_hudson_rock", side_effect=RuntimeError("roto")):
            self.assertEqual(exposure.DominiosPrimero([A]).preguntar(0), [("hudson_rock", A)])

    def test_xposedornot_por_dominio_tambien_va_delante_y_respeta_la_espera(self):
        bueno = te.Resp({"status": "success", "metrics": {"Breaches_Details": [{"email": f"ana@{A}", "breach": "Foro"}]}})
        with mock.patch.dict(os.environ, {"XON_API_KEYS": f"{A}:k"}), \
                mock.patch.object(dw, "check_hudson_rock", return_value=equipos()), \
                mock.patch.object(exposure.requests, "post",
                                  side_effect=[te.Resp("", 429, {"Retry-After": "9"}), bueno]) as post:
            p = exposure.DominiosPrimero([A, B])
            self.assertEqual(p.preguntar(0), [])
            m = te.monitor(previas=p.previas(A))
            m.domain = A
            self.assertEqual(m._xon_domain_breaches()["emails"], [f"ana@{A}"])
        self.assertEqual((post.call_count, self.reloj.siestas), (2, [9.0]))


class TestCompletarDespues(te.Base):
    """Poner el dato más tarde tiene que dejar la capa igual que si hubiera llegado a tiempo."""
    _escaneo = te.TestInfostealer._escaneo

    def test_la_capa_usa_lo_contestado_al_empezar(self):
        m = te.monitor(cache_dir=self.dir, previas={"hudson_rock": equipos(0, 3)})
        with mock.patch.object(dw, "run_full_darkweb_scan", return_value=self._escaneo(check_hudson_rock=dict(LIMITE))):
            r = m.layer_darkweb_sources()
        self.assertEqual((r["infostealer"]["users"], r["nivel_riesgo"]), (3, "HIGH"))

    def test_mismo_resultado_que_a_tiempo(self):
        victima = [{"grupo": "g", "victima": "acme.com", "coincidencia": "dominio"}]
        casos = [{}, {"check_pulsedive": {"status": "success", "risk": "low"}},
                 {"search_paste_sites": [{"url": "https://pastes.example/1"}]},
                 {"search_paste_sites": [{"url": "https://pastes.example/1", "incluye_contrasena": True}]},
                 {"search_telegram": {"hits": [{"variante": te.D}], "mode": "web"}},
                 {"search_telegram": {"hits": [{"variante": "acme"}], "mode": "web"}},
                 {"buscar_ransomlook": {"hits": victima, "a_revisar": [], "consulta": OK}},
                 {"buscar_ransomlook": {"hits": [{**victima[0], "grupo": "catálogo"}], "a_revisar": [], "consulta": OK}}]
        campos = ("nivel_riesgo", "nivel_incompleto", "consulta", "cobertura", "fuentes_activas", "infostealer")
        for extra in casos:
            for info in (equipos(), equipos(0, 3), equipos(2, 3)):
                with self.subTest(extra=extra, info=info):
                    esperado = self._escaneo(check_hudson_rock=dict(info), **extra)
                    tarde = self._escaneo(check_hudson_rock=dict(LIMITE), **extra)
                    self.assertTrue(exposure.poner_infostealer(tarde, info, te.D, self.dir))
                    self.assertEqual({c: sorted(tarde[c]) if c == "fuentes_activas" else tarde[c] for c in campos},
                                     {c: sorted(esperado[c]) if c == "fuentes_activas" else esperado[c] for c in campos})

    def test_lo_ya_contestado_no_gasta_otra_consulta(self):
        m = te.monitor(cache_dir=self.dir, previas={"hudson_rock": equipos(0, 3)})
        otras = {"buscar_ransomlook": {"hits": [], "a_revisar": [], "consulta": OK},
                 "_search_forum_registry": {"status": "success", "hits": [], "buscados": 1}, "check_pulsedive": {"status": "success"},
                 "search_paste_sites": [], "search_telegram": {"hits": [], "mode": "web"}}
        for nombre, v in otras.items():
            p = mock.patch.object(dw, nombre, return_value=v)
            p.start()
            self.addCleanup(p.stop)
        with mock.patch.object(dw, "check_hudson_rock", return_value=dict(LIMITE)) as pedida:
            r = m.layer_darkweb_sources()
        self.assertEqual((r["infostealer"]["users"], r["nivel_riesgo"], pedida.call_count), (3, "HIGH", 0))

    def test_no_pisa_lo_que_la_capa_ya_tiene(self):
        ds = self._escaneo(check_hudson_rock=equipos(1, 1))
        self.assertFalse(exposure.poner_infostealer(ds, equipos(5, 5), te.D, self.dir))
        self.assertEqual(ds["infostealer"]["employees"], 1)

    def test_brechas_por_dominio_que_llegan_tarde(self):
        filas = [{"email": "ana@acme.com", "found": False, "breaches": [], "no_comprobado": True, "error": "HTTP 429"},
                 {"email": "luis@acme.com", "found": True, "breaches": ["Vieja"]},
                 {"email": "eva@otra.example", "found": False, "breaches": [], "no_comprobado": True}]
        b = {"results": filas, "domain_breaches": {"consulta": estado.consulta(estado.NO_COMPROBADO, "HTTP 429")}, "fuentes": {}}
        d = {"keyword": te.D, "breaches": b, "summary": {}}
        xon = {"por_correo": {"luis@acme.com": ["Foro"], "sol@acme.com": ["Foro"]}, "consulta": OK}
        exposure.poner_consultas_de_dominio(d, {"xposedornot": xon})
        por = {f["email"]: f for f in b["results"]}
        self.assertEqual((por["ana@acme.com"]["found"], "no_comprobado" in por["ana@acme.com"]), (False, False))
        self.assertEqual(por["luis@acme.com"]["breaches"], ["Foro", "Vieja"])
        self.assertTrue(por["eva@otra.example"]["no_comprobado"], "de otro dominio no dice nada")
        self.assertEqual((d["summary"]["emails_comprometidos"], b["unchecked_emails"]), (2, 1))


class TestCalmaCompartida(tc.SinEsperas):
    def test_la_calma_que_pide_el_servicio_vale_para_todos(self):
        with mock.patch.object(personas.requests.Session, "get", return_value=R(429, cabeceras={"Retry-After": "25"})):
            personas.infostealer_por_correo(["a@ejemplo.com"], cache_dir=self.dir)
        self.dormir.reset_mock()
        with personas.turno_hudson():         # la consulta por dominio, en otro hilo
            pass
        self.assertAlmostEqual(self.dormir.call_args.args[0], 25, delta=1)


# ============================================================
# Foros
# ============================================================
RELLENO = "<div>" + "sección del foro · " * 120 + "</div>"
ESPERA = "<title>Loading</title><p>Do not refresh the page</p>"


class TestForosQueNoBuscan(tc.SinEsperas):
    FORO = {"name": "ForoA", "onion": "http://foro.example", "search_path": "/search?q={q}", "method": "search"}

    def _motivo(self, *respuestas, terms=("ejemplo.com",)):
        with mock.patch.object(df, "request_with_retry", side_effect=list(respuestas)) as g:
            r = df.consultar_foro(self.FORO, "ejemplo.com", list(terms))
        self.pedidas = g.call_count
        return r["hits"], next(iter(r["pendientes"].values()), "")

    def test_cada_motivo_se_dice_claro(self):
        q = "?redirect=/search?q=ejemplo.com"
        entrada = "<form><input name='user'><input type='password' name='p'></form><a>I forgot my password</a>"
        casos = {
            "exige iniciar sesión": R(texto="<title>ForoA</title>" + entrada, url="http://foro.example/" + q),
            "captcha o protección anti-bot": R(texto="<p>C&nbsp;A&nbsp;P&nbsp;T&nbsp;C&nbsp;H&nbsp;A Select 4 elements</p>"
                                                     "<input name='prev' value='/search?q=ejemplo.com'>"),
            df.MUDADO: R(texto="<h1>ForoA has moved</h1><p>We are here</p>"),
            "devuelve el formulario relleno, sin resultados ni aviso de que no los haya":
                R(texto=RELLENO + "<form><input name='q' value='ejemplo.com'></form>"),
        }
        for motivo, resp in casos.items():
            with self.subTest(motivo):
                self.assertEqual(self._motivo(resp), ([], motivo))
        reto = R(texto=RELLENO + "Verifying", url="https://foro.example/challenge/" + q)
        self.assertEqual(self._motivo(reto)[1], "captcha o protección anti-bot")

    def test_pitch_se_pregunta_por_mensajes(self):
        ruta, = [f["search_path"] for f in df.FORUM_REGISTRY if f["key"] == "pitchprash"]
        self.assertEqual(ruta.format(q="x"), "/search?q=x&s=posts")       # sin «s» no busca nada

    def test_un_error_de_red_dice_cual(self):
        def falla(*_a, info=None, **_k):
            info["motivo"] = "tiempo agotado"
        with mock.patch.object(df, "request_with_retry", side_effect=falla):
            r = df.consultar_foro(self.FORO, "", ["x"])
        self.assertEqual(r["pendientes"], {"x": "no responde (tiempo agotado)"})

    def test_la_pagina_de_espera_se_espera_una_vez(self):
        bien = R(texto=RELLENO + "<p>vendo cuentas de ejemplo.com recién sacadas, precio a convenir por privado</p>")
        hits, motivo = self._motivo(R(texto=ESPERA, cabeceras={"Refresh": "5"}), bien)
        self.assertEqual((len(hits), motivo, self.pedidas), (1, "", 2))
        self.dormir.assert_any_call(6.0)
        meta = R(texto="<meta http-equiv='Refresh' content='6'>Bitte warten")
        self.assertIn("captcha", self._motivo(meta, R(texto="<p>captcha</p>"))[1])
        self.assertEqual(self.pedidas, 2)
        for otra in ("300", "3; url=https://otro.example/"):        # ni esperas largas ni saltos a otro sitio
            self._motivo(R(texto=ESPERA, cabeceras={"Refresh": otra}, url="http://foro.example/search"))
            self.assertEqual(self.pedidas, 1)

    def test_el_titulo_con_el_recuento_no_es_una_mencion(self):
        self.assertEqual(self._motivo(R(texto="<div><p>Search posts</p><h2>ejemplo.com · 0 posts</h2><p>no posts found</p></div>")),
                         ([], ""))

    def test_un_lote_de_cuentas_en_venta_no_es_el_recuento_de_la_busqueda(self):
        for lote in ("120 hits", "5,000 messages"):
            with self.subTest(lote):
                hits, motivo = self._motivo(R(texto=f"{RELLENO}<p>[HQ] ejemplo.com {lote}, captura completa, precio por privado a gente seria</p>"))
                self.assertEqual((len(hits), motivo), (1, ""))

    def test_resultados_que_no_ensenan_el_termino_no_son_cero(self):
        pagina = R(texto=RELLENO + "<h2>@ejemplo.com · 2 posts</h2><li>mensaje largo recortado … read more</li>")
        hits, motivo = self._motivo(pagina, R(texto=RELLENO + "<p>otro.example: no results</p>"),
                                    terms=("@ejemplo.com", "otro.example"))
        self.assertEqual((hits, motivo, self.pedidas), ([], f"cuenta 2 {df.SIN_VER}", 2))      # los demás términos siguen

    def test_mencion_resaltada_dentro_de_un_mensaje_largo(self):
        largo = "texto del mensaje " * 60
        hits, _ = self._motivo(R(texto=f"{RELLENO}<div class='post'>{largo} para ana<span>@ejemplo.com</span> y {largo}</div>"),
                               terms=("@ejemplo.com",))
        self.assertEqual(len(hits), 1)
        self.assertIn("@ejemplo.com", hits[0]["extracto"])

    def test_el_certificado_propio_solo_vale_en_una_onion(self):
        vistos = {}
        with mock.patch.object(df.HTTPAdapter, "send", autospec=True,
                               side_effect=lambda _s, r, verify=True, **_k: vistos.update({r.url: verify})):
            s = df._sesion_onion()
            for url in (f"https://{te.OTRO}/", "https://ejemplo.com/", f"https://{te.OTRO}.ejemplo.com/"):
                s.get_adapter(url).send(types.SimpleNamespace(url=url), verify=True)
        self.assertEqual(list(vistos.values()), [False, True, True])


if __name__ == "__main__":
    unittest.main()
