#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Correos, Telegram y foros: que «no se pudo mirar» nunca parezca «limpio».
Sin red: todo lo que sale fuera está simulado."""

import datetime
import json
import os
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.modules import (  # noqa: E402
    comprobar_correos as cc, darkweb_forums as df, estado, personas, rotacion, telegram_mtproto as tg, vigilancia as vig)


class Rotacion(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.dir = self._t.name
        self.addCleanup(self._t.cleanup)

    def test_nunca_comprobados_primero_y_luego_los_mas_antiguos(self):
        todos = ["a@ejemplo.com", "b@ejemplo.com", "c@ejemplo.com", "d@ejemplo.com"]
        with mock.patch.object(rotacion.time, "time", return_value=1_000_000):
            rotacion.marcar("xon", ["b@ejemplo.com"], self.dir)
        with mock.patch.object(rotacion.time, "time", return_value=1_000_500):
            rotacion.marcar("xon", ["A@ejemplo.com "], self.dir)
        self.assertEqual(rotacion.orden_por_antiguedad("xon", todos, self.dir),
                         ["c@ejemplo.com", "d@ejemplo.com", "b@ejemplo.com", "a@ejemplo.com"])
        # Cada fuente lleva su propia cuenta.
        self.assertEqual(rotacion.orden_por_antiguedad("otra", todos, self.dir), todos)

    def test_con_cuota_corta_todos_acaban_comprobados(self):
        todos = [f"u{i}@ejemplo.com" for i in range(10)]
        vistos = set()
        for dia in range(4):
            lote = rotacion.orden_por_antiguedad("xon", todos, self.dir)[:3]
            vistos |= set(lote)
            with mock.patch.object(rotacion.time, "time", return_value=1_000_000 + dia):
                rotacion.marcar("xon", lote, self.dir)
        self.assertEqual(vistos, set(todos))

    def test_no_guarda_correos_en_claro_y_permisos_600(self):
        rotacion.marcar("xon", ["ana.perez@ejemplo.com"], self.dir)
        ruta = os.path.join(self.dir, rotacion.FICHERO)
        with open(ruta, encoding="utf-8") as fh:
            crudo = fh.read()
        self.assertNotIn("ana", crudo)
        self.assertNotIn("ejemplo", crudo)
        self.assertEqual(os.stat(ruta).st_mode & 0o777, 0o600)

    def test_fichero_roto_o_sin_carpeta_no_rompe(self):
        with open(os.path.join(self.dir, rotacion.FICHERO), "w", encoding="utf-8") as fh:
            fh.write('{"sal": "x", "marc')
        self.assertEqual(rotacion.orden_por_antiguedad("xon", ["b", "a", "b", ""], self.dir), ["b", "a"])
        self.assertEqual(rotacion.orden_por_antiguedad("xon", ["b", "a"], None), ["b", "a"])
        rotacion.marcar("xon", ["a"], None)
        rotacion.marcar("xon", ["a"], self.dir)
        self.assertEqual(list(rotacion.ultima_comprobacion("xon", ["a", "b"], self.dir)), ["a"])

    def test_marcar_desde_varios_hilos_no_pierde_marcas(self):
        hilos = [threading.Thread(target=rotacion.marcar, args=(f"f{i % 3}", [f"e{i}"], self.dir)) for i in range(18)]
        [h.start() for h in hilos]
        [h.join() for h in hilos]
        total = sum(len(rotacion.ultima_comprobacion(f"f{n}", [f"e{i}" for i in range(18)], self.dir)) for n in range(3))
        self.assertEqual(total, 18)



# ============================================================
# Respuestas simuladas
# ============================================================
class R:
    """Respuesta HTTP simulada."""

    def __init__(self, codigo=200, cuerpo=None, texto=None, cabeceras=None, url=""):
        self.status_code, self._c, self.headers, self.url = codigo, cuerpo, cabeceras or {}, url
        self.text = texto if texto is not None else json.dumps(cuerpo)

    def json(self):
        if self._c is None:
            raise ValueError("no es JSON")
        return self._c


LIMPIO = {"message": "no asociado a un equipo infectado", "stealers": []}


class SinEsperas(unittest.TestCase):
    """Carpeta temporal y esperas anuladas (time.sleep es el mismo en todos los módulos)."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.dir = t.name
        self.addCleanup(t.cleanup)
        p = mock.patch.object(time, "sleep")
        self.dormir = p.start()
        self.addCleanup(p.stop)
        calma = mock.patch.object(personas, "_hudson_no_antes", 0.0)      # la de una prueba no pasa a otra
        calma.start()
        self.addCleanup(calma.stop)


# ============================================================
# Infostealers por correo
# ============================================================
class InfostealerPorCorreo(SinEsperas):
    def _lanzar(self, respuestas, correos, **kw):
        with mock.patch.object(personas.requests.Session, "get", side_effect=respuestas) as g:
            r = personas.infostealer_por_correo(correos, cache_dir=self.dir, **kw)
        return r, g

    def test_respuesta_ilegible_o_sin_lista_no_es_limpio_ni_rompe(self):
        # Antes: r.json() fuera del try tumbaba toda la sección; y un JSON sin «stealers» contaba como limpio.
        r, _ = self._lanzar([R(200, None, "<html>mantenimiento</html>"), R(200, {"error": "x"}), R(200, LIMPIO)],
                            ["a@ejemplo.com", "b@ejemplo.com", "c@ejemplo.com"])
        self.assertEqual(r["sin_comprobar"], ["a@ejemplo.com", "b@ejemplo.com"])
        self.assertEqual(r["consultados"], 1)
        self.assertEqual(r["consulta"]["estado"], estado.PARCIAL)

    def test_la_cache_caduca_por_correo_y_no_por_fichero(self):
        ruta = os.path.join(self.dir, ".infostealer_correos.json")
        with open(ruta, "w", encoding="utf-8") as fh:      # recién escrito, pero «a» se miró hace dos días
            json.dump({"a@ejemplo.com": {"t": time.time() - 2 * 86400, "v": []},
                       "b@ejemplo.com": {"t": time.time(), "v": []}}, fh)
        r, g = self._lanzar([R(200, LIMPIO)], ["a@ejemplo.com", "b@ejemplo.com"])
        self.assertEqual(g.call_count, 1)
        self.assertEqual(g.call_args.kwargs["params"], {"email": "a@ejemplo.com"})
        self.assertEqual(r["consultados"], 2)

    def test_lee_la_cache_con_el_formato_antiguo(self):
        with open(os.path.join(self.dir, ".infostealer_correos.json"), "w", encoding="utf-8") as fh:
            json.dump({"a@ejemplo.com": [{"fecha": "2026-01-03", "equipo": "PC-1"}]}, fh)
        r, g = self._lanzar([], ["a@ejemplo.com"])
        self.assertEqual(g.call_count, 0)
        self.assertEqual(r["infectados"]["a@ejemplo.com"][0]["equipo"], "PC-1")

    def test_los_que_quedaron_sin_mirar_van_primero_la_proxima_vez(self):
        correos = [f"u{i}@ejemplo.com" for i in range(4)]
        self._lanzar([R(200, LIMPIO), R(200, LIMPIO), R(429), R(429)], correos)
        os.unlink(os.path.join(self.dir, ".infostealer_correos.json"))          # otro día: la caché ya no vale
        r, g = self._lanzar([R(200, LIMPIO), R(200, LIMPIO), R(429), R(429)], correos)
        pedidos = [c.kwargs["params"]["email"] for c in g.call_args_list[:2]]
        self.assertEqual(pedidos, ["u2@ejemplo.com", "u3@ejemplo.com"])
        self.assertIn("429", r["consulta"]["motivo"])

    def test_servicio_caido_no_espera_por_todos(self):
        correos = [f"u{i}@ejemplo.com" for i in range(30)]
        r, g = self._lanzar(OSError("sin red"), correos)
        self.assertEqual(g.call_count, 3)
        self.assertEqual(len(r["sin_comprobar"]), 30)
        self.assertEqual(r["consulta"]["estado"], estado.NO_COMPROBADO)

    def test_un_429_pasajero_se_reintenta(self):
        r, _ = self._lanzar([R(429, cabeceras={"Retry-After": "7"}), R(200, LIMPIO)], ["a@ejemplo.com"])
        self.assertEqual(r["sin_comprobar"], [])
        self.assertAlmostEqual(max(c.args[0] for c in self.dormir.call_args_list), 7.0, delta=0.5)
        self.assertEqual(r["consulta"], estado.consulta(estado.OK, "", 1, 1))

    def test_dos_hilos_no_preguntan_a_la_vez(self):
        dentro, maximo = [], []

        def lento(*_a, **_k):
            dentro.append(1)
            maximo.append(len(dentro))
            threading.Event().wait(0.02)
            dentro.pop()
            return R(200, LIMPIO)
        with mock.patch.object(personas.requests.Session, "get", side_effect=lento):
            hs = [threading.Thread(target=personas.infostealer_por_correo, args=([f"{x}{i}@ejemplo.com" for i in range(3)],),
                                   kwargs={"cache_dir": self.dir}) for x in "ab"]
            [h.start() for h in hs]
            [h.join() for h in hs]
        self.assertEqual(max(maximo), 1)
        with open(os.path.join(self.dir, ".infostealer_correos.json"), encoding="utf-8") as fh:
            self.assertEqual(len(json.load(fh)), 6)         # ninguna pasada pisa a la otra


# ============================================================
# Comprobación de una lista de correos
# ============================================================
class FuentesPorCorreo(SinEsperas):
    A, B = "a@ejemplo.com", "b@ejemplo.com"

    def _con(self, respuestas):
        return mock.patch.object(cc.requests, "get", side_effect=respuestas)

    def test_leakcheck_error_con_http_200_no_es_limpio(self):
        nota = {}
        with self._con([R(200, {"success": False, "error": "Not found"}),
                        R(200, {"success": False, "error": "Limit reached"})]):
            res, sin = cc.fuente_leakcheck([self.A, self.B], vig.Cache(), 10, nota)
        self.assertEqual(res, {self.A: []})
        self.assertEqual(sin, [self.B])
        self.assertIn("Limit reached", nota["motivo"])

    def test_leakcheck_no_afirma_en_que_filtracion_esta_la_contrasena(self):
        cache = vig.Cache()
        cache.guardar("leakcheck", self.A, {"found": 2, "fields": ["password"], "sources": [
            {"name": "Uno.example", "date": "2020-01"}, {"name": "Dos.example", "date": "2026-03"}]})
        hs = cc.fuente_leakcheck([self.A], cache, 5)[0][self.A]
        self.assertTrue(all(h["clave_sin_precisar"] for h in hs))
        corte = cc.parsear_fecha("15/01/2026")
        self.assertFalse(cc.clasificar(hs, corte)["con_contrasena_antes_del_corte"])     # pudo ser la de marzo
        self.assertTrue(cc.clasificar(hs[:1] if hs[0]["fecha"] < "2021" else hs[1:], corte)["con_contrasena_antes_del_corte"])

    def test_xon_no_encontrado_con_200_es_limpio_y_otra_cosa_no(self):
        def get(url, **_k):
            if url.endswith("/breaches"):
                return R(200, {"exposedBreaches": []})
            return R(200, {"Error": "Not found", "email": None} if url.endswith(self.A) else {"mensaje": "mantenimiento"})
        with self._con(get):
            res, sin = cc.fuente_xon([self.A, self.B], vig.Cache(), 10)
        self.assertEqual((res, sin), ({self.A: []}, [self.B]))

    def test_xon_sin_catalogo_no_dice_que_no_expuso_contrasenas_ni_lo_recuerda(self):
        cache = vig.Cache()
        with self._con([R(200, {"breaches": [["Tienda"]]}), R(200, {"exposedBreaches": []})]):
            res, _ = cc.fuente_xon([self.A], cache, 10)
        self.assertIn("no se sabe si expuso contraseñas", res[self.A][0]["detalle"])
        self.assertIsNone(cache.leer("xon", "catalogo"))

    def test_xon_empieza_por_los_nunca_comprobados(self):
        correos = [f"u{i}@ejemplo.com" for i in range(4)]
        limpio = R(200, {"Error": "Not found", "email": None})
        with self._con([limpio, limpio, R(429), R(429)]):
            cc.fuente_xon(correos, vig.Cache(self.dir), 10)
        with self._con([limpio, limpio, limpio, limpio]) as g:           # otro día: caché vacía
            cc.fuente_xon(correos, vig.Cache(self.dir), 10)
        self.assertTrue(g.call_args_list[0].args[0].endswith("u2@ejemplo.com"))
        self.assertTrue(g.call_args_list[1].args[0].endswith("u3@ejemplo.com"))

    def test_brechas_xon_dice_cuales_faltan_y_solo_repite_esos(self):
        limpio = R(200, {"Error": "Not found", "email": None})
        with self._con([limpio, R(429), R(429)]):
            filas = cc.brechas_xon([self.A, self.B], self.dir)
        self.assertNotIn("no_comprobado", filas[0])
        self.assertTrue(filas[1]["no_comprobado"])
        with self._con([R(200, {"breaches": [["Tienda"]]})]) as g:
            filas = cc.brechas_xon([self.A, self.B], self.dir)
        self.assertEqual(g.call_count, 1)
        self.assertEqual((filas[1]["found"], filas[1]["breaches"]), (True, ["Tienda"]))

    def test_fuente_caida_se_corta_a_los_tres_fallos(self):
        correos = [f"u{i}@ejemplo.com" for i in range(20)]
        nota = {}
        with self._con(OSError("sin red")) as g:
            _, sin = cc.fuente_comb(correos, vig.Cache(), 60, nota)
        self.assertEqual((g.call_count, len(sin)), (3, 20))
        self.assertIn("error de red", nota["motivo"])

    def test_comb_sin_lista_o_recortada_no_es_limpio(self):
        otros = [f"x{i}{self.B}:clave" for i in range(100)]
        with self._con([R(200, {"count": 0}), R(200, {"lines": otros})]):
            res, sin = cc.fuente_comb([self.A, self.B], vig.Cache(), 10)
        self.assertEqual((res, sin), ({}, [self.A, self.B]))

    def test_hibp_espera_lo_que_pide_y_no_cuenta_spam_ni_brechas_falsas(self):
        brechas = [{"Name": "Real", "BreachDate": "2024-01-01", "DataClasses": ["Passwords"], "IsVerified": True},
                   {"Name": "Lista", "BreachDate": "2017-01-01", "DataClasses": [], "IsSpamList": True},
                   {"Name": "Inventada", "BreachDate": "2020-01-01", "DataClasses": ["Passwords"], "IsFabricated": True},
                   {"Name": "Dudosa", "BreachDate": "2020-01-01", "DataClasses": [], "IsVerified": False}]
        with mock.patch.dict(os.environ, {"HIBP_API_KEY": "clave-de-prueba"}), \
                self._con([R(429, cabeceras={"Retry-After": "6"}), R(200, brechas)]):
            res, sin = cc.fuente_hibp([self.A], vig.Cache(), 10)
        self.assertEqual(sin, [])
        self.assertIn(mock.call(6.0), self.dormir.call_args_list)
        self.assertEqual([(h["detalle"].split("»")[0], h["grado"]) for h in res[self.A]],
                         [("brecha «Real", "A"), ("brecha «Dudosa", "C")])

    def test_hibp_por_dominio_resuelve_los_propios_y_pregunta_por_el_resto(self):
        def get(url, **_k):
            if url.endswith("/breachedDomain/ejemplo.com"):
                return R(200, {"a": ["Real"], "desconocido": ["Real"]})
            if url.endswith("/breaches"):
                return R(200, [{"Name": "Real", "BreachDate": "2024-01-01", "DataClasses": ["Passwords"]}])
            if "/breachedaccount/" in url:
                return R(404)
            raise AssertionError(url)
        with mock.patch.dict(os.environ, {"HIBP_API_KEY": "clave-de-prueba"}), self._con(get) as g:
            cache = vig.Cache()
            res, sin = cc.fuente_hibp([self.A, self.B], cache, 10, propios=["ejemplo.com"])
            self.assertIn("desconocido@ejemplo.com", cc.hibp_dominio("ejemplo.com", cache))
        self.assertEqual((res[self.A][0]["incluye_contrasena"], res[self.B], sin), (True, [], []))
        self.assertEqual(sum("/breachedaccount/" in c.args[0] for c in g.call_args_list), 1)

    def test_lista_en_ansi_y_filas_sin_correo_avisan(self):
        ruta = os.path.join(self.dir, "lista.csv")
        with open(ruta, "wb") as fh:
            fh.write("nombre;correo\nMaría;maria@ejemplo.com\nLuis;luis(arroba)ejemplo.com\n".encode("cp1252"))
        with self.assertLogs("osint", "WARNING") as logs:
            filas = cc.leer_fichero(ruta)
        self.assertEqual([(f["correo"], f["nombre"]) for f in filas], [("maria@ejemplo.com", "María")])
        self.assertIn("1 fila(s)", logs.output[0])


class ComprobarLista(SinEsperas):
    def _comprobar(self, get, **kw):
        with mock.patch.dict(os.environ, {"HIBP_API_KEY": ""}), mock.patch.object(cc.requests, "get", side_effect=get), \
                mock.patch.object(personas.requests.Session, "get", side_effect=lambda *a, **k: R(200, LIMPIO)):
            return cc.comprobar([{"correo": "a@ejemplo.com"}], cache_dir=self.dir, **kw)

    def _get(self, url, **_k):
        if "leakcheck" in url:
            return R(503)
        if "comb" in url:
            return R(200, {"count": 0, "lines": []})
        return R(200, {"Error": "Not found", "email": None})

    def test_sin_hallazgos_con_una_fuente_caida_es_sin_concluir(self):
        res = self._comprobar(self._get, dark_web=False)
        self.assertEqual((res["comprometidos"], res["limpios"], res["sin_concluir"]), (0, 0, 1))
        self.assertEqual(res["consulta"]["estado"], estado.PARCIAL)
        self.assertIn("HTTP 503", res["motivos_sin_comprobar"]["LeakCheck, consulta pública"])
        for texto in (cc.a_markdown(res), cc.a_html(res)):
            self.assertIn("sin concluir", texto.lower())
            self.assertIn("HTTP 503", texto)
            self.assertIn("HIBP_API_KEY", texto) if texto.startswith("#") else None
        rutas = cc.escribir(res, os.path.join(self.dir, "salida"))
        self.assertTrue(all(os.stat(r).st_mode & 0o777 == 0o600 for r in rutas))
        with open([r for r in rutas if r.endswith("correos.csv")][0], encoding="utf-8") as fh:
            self.assertIn("a@ejemplo.com;sin concluir;", fh.read())

    def test_los_pendientes_se_reintentan_al_final(self):
        veces = []

        def get(url, **k):
            if "leakcheck" in url:
                veces.append(url)
                return R(503) if len(veces) == 1 else R(200, {"success": False, "error": "Not found"})
            return self._get(url, **k)
        vacio = {"cobertura": [], "coincidencias": []}
        with mock.patch.object(cc.vig, "buscar", return_value=vacio), mock.patch.object(cc, "REINTENTO_TRAS_S", 0):
            res = self._comprobar(get)
        self.assertEqual((len(veces), res["sin_comprobar"], res["limpios"]), (2, {}, 1))

    def test_un_informe_antiguo_se_sigue_pintando(self):
        fila = {"correo": "a@ejemplo.com", "hallazgos": [], "sin_comprobar_en": ["X"], **cc.clasificar([], None)}
        viejo = {"fecha": "2026-01-01", "total": 1, "comprometidos": 0, "antes_del_corte": 0, "filas": [fila]}
        self.assertIn("a@ejemplo.com", cc.a_markdown(viejo))
        self.assertIn("a@ejemplo.com", cc.a_html(viejo))


# ============================================================
# Foros
# ============================================================
RELLENO = "<div>" + "sección del foro · " * 120 + "</div>"


class Foros(SinEsperas):
    FORO = {"name": "ForoA", "lang": "en", "onion": "http://foro.example", "search_path": "/search?q={q}", "method": "search"}

    def _buscar(self, *respuestas, terms=("ejemplo.com",)):
        with mock.patch.object(df, "request_with_retry", side_effect=list(respuestas)) as g:
            r = df.search_forum(self.FORO, "ejemplo.com", terms=list(terms))
        return r, g

    def test_caido_captcha_sesion_o_portada_son_none_y_buscar_sin_exito_es_lista_vacia(self):
        casos = {
            "caído": None,
            "captcha": R(texto="<title>Just a moment...</title>"),
            "sesión": R(texto=RELLENO + "<p>You must be logged in to search ejemplo.com</p>"),
            "portada": R(texto=RELLENO + "<h1>Bienvenido</h1>"),
            "404": R(texto="<h1>404 - Page not found</h1><p>/search?q=ejemplo.com</p>"),
            "login": R(texto=RELLENO + "ejemplo.com", url="http://foro.example/login?next=/search"),
        }
        for nombre, resp in casos.items():
            with self.subTest(nombre):
                self.assertIsNone(self._buscar(resp)[0])
        self.assertEqual(self._buscar(R(texto=RELLENO + "<input name='q' value='ejemplo.com'><p>No results</p>"))[0], [])

    def test_un_hilo_sobre_captchas_no_es_un_bloqueo(self):
        html = RELLENO + ("<script src='https://cdnjs.cloudflare.com/a.js'></script><li>captcha solver y cloudflare bypass</li>"
                          "<li>Vendo la base de datos de ejemplo.com con cuarenta mil cuentas, pago por adelantado</li>")
        r, _ = self._buscar(R(texto=html))
        self.assertEqual(len(r), 1)

    def test_eco_y_palabra_a_medias_no_son_menciones(self):
        r, _ = self._buscar(R(texto=RELLENO + "<h1>Search results for ejemplo.com</h1><li>cuentas de miejemplo.com y "
                                              "ejemplo.community muy baratas, escribid por privado</li>"))
        self.assertEqual(r, [])

    def test_extracto_centrado_en_la_mencion(self):
        largo = "<div><p>" + "texto anterior del mensaje " * 30 + "volcado de ejemplo.com a la venta</p></div>"
        r, _ = self._buscar(R(texto=RELLENO + largo))
        self.assertIn("ejemplo.com", r[0]["extracto"])

    def test_se_buscan_todos_los_terminos_y_no_solo_los_dos_primeros(self):
        def resp(t):
            return R(texto=RELLENO + f"<li>oferta: paquete de cuentas {t} recién sacado, precio a convenir</li>")
        terms = ["uno.example", "dos.example", "tres.example"]
        r, g = self._buscar(*[resp(t) for t in terms], terms=terms)
        self.assertEqual(g.call_count, 3)
        self.assertEqual([h["termino"] for h in r], terms)

    def test_foro_caido_no_gasta_tiempo_en_el_resto_de_terminos(self):
        r, g = self._buscar(None, terms=["a.example", "b.example", "c.example"])
        self.assertIsNone(r)
        self.assertEqual(g.call_count, 1)

    def test_dominios_incautados_fuera_aunque_esten_en_la_configuracion(self):
        ruta = os.path.join(self.dir, "o.json")
        with open(ruta, "w", encoding="utf-8") as fh:
            json.dump({"cracked": {"clearnet": "https://cracked.io"}, "xss": {"onion": "http://nuevo.example"}, "dread": 3}, fh)
        with mock.patch.dict(os.environ, {df.ONIONS_CONFIG_ENV: ruta}):
            por_clave = {f["key"]: f for f in df.load_forum_targets()}
            nombres = [f["name"] for f in df.accesibles()]
        self.assertEqual(por_clave["cracked"]["clearnet"], "")
        self.assertNotIn("Cracked.io", nombres)
        self.assertNotIn("Nulled.to", nombres)
        self.assertIn("XSS.is", nombres)                # con una dirección nueva sí se consulta

    def test_una_onion_imposible_no_se_consulta_y_se_dice(self):
        from scripts.modules import darkweb_sources
        ruta, mala = os.path.join(self.dir, "o.json"), "http://" + "a" * 57 + ".onion"
        with open(ruta, "w", encoding="utf-8") as fh:
            json.dump({"dread": {"onion": mala}, "germania": {"onion": 123},
                       "exploit": {"onion": "abcdefghij234567.onion", "clearnet": ["x"]}}, fh)
        pedidas = []

        def get(_s, url, **_k):
            pedidas.append(url)
            return R(texto=RELLENO + "<p>No results</p>")
        with mock.patch.dict(os.environ, {df.ONIONS_CONFIG_ENV: ruta}), mock.patch.object(df, "request_with_retry", side_effect=get):
            r = df.search_all_forums("ejemplo.com")
            ctx = {"tor": True, "cache": vig.Cache(), "presupuestos": {"foros": 20}, "control": False}
            _h, est = vig.fuente_foros([{"valor": "AcmeChecker", "tipo": "termino"}], [], ctx)
            salud = [o for _n, _c, o in darkweb_sources._onion_targets_for_health()]
        self.assertFalse([u for u in pedidas if ".onion" in u or "123" in u])
        self.assertEqual(r["sin_respuesta"], {"Dread": df.IMPOSIBLE, "Germania": df.IMPOSIBLE})
        self.assertNotIn("Dread", r["sin_endpoint"])
        self.assertIn("Exploit.in", r["respondieron"])      # le queda la dirección web
        self.assertEqual(r["consulta"]["estado"], estado.PARCIAL)
        self.assertIn(mala, salud)                          # el sondeo la sigue enseñando como imposible
        self.assertIn(f"Dread ({df.IMPOSIBLE})", est["detalle"])
        self.assertEqual(est["consulta"]["estado"], estado.PARCIAL)

    def test_el_total_dice_cuantos_foros_buscaron_de_verdad(self):
        foros = [{**self.FORO, "name": n} for n in ("Vivo", "Caido", "Captcha")]

        def falso(f, _d, terms, **_k):
            if f["name"] == "Vivo":
                return {"hits": [], "contestados": terms, "pendientes": {}, "consulta": {}}
            return {"hits": [], "contestados": [], "pendientes": {t: "no responde" for t in terms}, "consulta": {}}
        with mock.patch.object(df, "load_forum_targets", return_value=foros), mock.patch.object(df, "consultar_foro", falso):
            r = df.search_all_forums("ejemplo.com")
        self.assertEqual((r["buscados"], r["respondieron"], sorted(r["sin_respuesta"])), (3, ["Vivo"], ["Caido", "Captcha"]))
        self.assertEqual((r["consulta"]["estado"], r["consulta"]["hechas"], r["consulta"]["previstas"]), (estado.PARCIAL, 2, 6))

    def test_control_de_vida_y_de_eco(self):
        def get(_s, url, **_k):
            if "vivo" in url:
                return R(texto=RELLENO + "<p>No results</p>")
            if "eco" in url:
                q = url.split("q=")[1]
                return R(texto=RELLENO + f"<li>El mejor sitio para comprar {q} barato y con garantía de devolución</li>")
            return None
        foros = [{**self.FORO, "name": n, "onion": f"http://{n}.example"} for n in ("vivo", "eco", "caido")]
        with mock.patch.object(df, "request_with_retry", side_effect=get):
            r = df.probar_foros(foros)
        self.assertEqual({n: (v["responde"], v["eco"]) for n, v in r.items()},
                         {"vivo": (True, False), "eco": (True, True), "caido": (False, False)})
        self.assertEqual(r["caido"]["motivo"], "no responde")

    def test_la_lista_de_vigilancia_no_cuenta_ni_guarda_un_foro_caido(self):
        ctx = {"tor": True, "cache": vig.Cache(), "presupuestos": {"foros": 20}, "control": False}
        with mock.patch.object(df, "load_forum_targets", return_value=[self.FORO]), \
                mock.patch.object(df, "request_with_retry", return_value=None):
            _, est = vig.fuente_foros([{"valor": "AcmeChecker", "tipo": "termino"}], [], ctx)
        self.assertEqual((est["terminos_buscados"], est["terminos_pendientes"]), ([], ["AcmeChecker"]))
        self.assertEqual(ctx["cache"].datos, {})


# ============================================================
# Telegram (Telethon simulado)
# ============================================================
class _Flood(Exception):
    def __init__(self, seconds):
        super().__init__(f"espera {seconds}")
        self.seconds = seconds


class UsernameNotOccupiedError(Exception):
    pass


class ChannelInvalidError(Exception):
    pass


class Msg:
    def __init__(self, i, texto):
        self.id, self.message, self.file = i, texto, None
        self.date = datetime.datetime(2026, 1, 1) + datetime.timedelta(hours=i)


class RelojFalso:
    """Reloj que solo avanza cuando alguien espera: ninguna prueba espera de verdad."""

    def __init__(self):
        self.t = 1_800_000_000.0
        self.esperado = []

    def time(self): return self.t
    def monotonic(self): return self.t

    async def dormir(self, segundos):
        self.esperado.append(segundos)
        self.t += segundos


class Telegram(SinEsperas):
    """Un Telegram en miniatura: canales con mensajes, búsqueda y registro de peticiones."""

    def setUp(self):
        super().setUp()
        self.canales = {}               # nombre → [Msg] del más viejo al más nuevo
        self.globales = {}              # término → [(usuario, título)]
        self.peticiones = []            # ("buscar", canal, término) · ("leer", canal, min_id) · ("ids", canal, [ids])…
        self.fallos = {}                # petición → [excepciones que lanzar]
        self.limites = {}               # operación → [(tras cuántas peticiones, segundos que pide esperar)]
        self.reintentos_antes_de_tiempo = []
        self.reloj = RelojFalso()
        self.con_hash = True            # la búsqueda global trae el access_hash de cada canal
        prueba, hasta, hechas = self, {}, {}

        def _fallar(clave):
            op = clave[0]
            prueba.peticiones.append(clave)
            if prueba.reloj.t < hasta.get(op, 0):
                prueba.reintentos_antes_de_tiempo.append(clave)
            hechas[op] = hechas.get(op, 0) + 1
            if prueba.limites.get(op) and hechas[op] > prueba.limites[op][0][0]:
                segundos = prueba.limites[op].pop(0)[1]
                hasta[op] = prueba.reloj.t + segundos
                raise _Flood(segundos)
            pend = prueba.fallos.get(clave[:3]) or prueba.fallos.get(clave[:2])
            if pend:
                raise pend.pop(0)

        def _canal(nombre):
            i = 1000 + sorted(prueba.canales).index(nombre) if nombre in prueba.canales else 9000
            return types.SimpleNamespace(username=nombre, id=i, access_hash=i * 7, title=nombre, broadcast=True,
                                         megagroup=False, participants_count=9000)

        class Cliente:
            def __init__(self, *_a, **k):
                self.flood_sleep_threshold = k.get("flood_sleep_threshold")
                prueba.cliente = self

            async def connect(self): pass
            async def disconnect(self): pass
            async def is_user_authorized(self): return True

            async def __call__(self, pet):
                if hasattr(pet, "id"):
                    _fallar(("verificar", tuple(i for i, _h in pet.id)))
                    vivos = {c.id: c for c in map(_canal, prueba.canales)}
                    if any(i not in vivos or vivos[i].access_hash != h for i, h in pet.id):
                        raise ChannelInvalidError()
                    return types.SimpleNamespace(chats=[vivos[i] for i, _h in pet.id])
                _fallar(("descubrir", pet.q))
                chats = [_canal(u) for u, _t in prueba.globales.get(pet.q, [])]
                for c, (_u, t) in zip(chats, prueba.globales.get(pet.q, [])):
                    c.title = t
                    if not prueba.con_hash:
                        c.access_hash = None
                return types.SimpleNamespace(chats=chats, users=[])

            async def get_entity(self, nombre):
                _fallar(("abrir", nombre))
                if nombre not in prueba.canales:
                    raise UsernameNotOccupiedError()
                return _canal(nombre)

            async def iter_messages(self, ent, search=None, limit=None, min_id=0, offset_id=0):
                _fallar(("buscar", ent.username, search) if search else ("leer", ent.username, min_id))
                n = 0
                for m in reversed(prueba.canales[ent.username]):
                    if m.id <= min_id or (offset_id and m.id >= offset_id) or n >= limit:
                        continue
                    if search and search.lower() not in m.message.lower():
                        continue
                    n += 1
                    yield m

            async def get_messages(self, ent, ids=None):
                _fallar(("ids", ent.username, tuple(ids)))
                por_id = {m.id: m for m in prueba.canales[ent.username]}
                return [por_id.get(i) for i in ids]

        falso = types.ModuleType("telethon")
        falso.TelegramClient = Cliente
        falso.functions = types.SimpleNamespace(
            contacts=types.SimpleNamespace(SearchRequest=lambda q, limit: types.SimpleNamespace(q=q)),
            channels=types.SimpleNamespace(GetChannelsRequest=lambda id: types.SimpleNamespace(id=id)))
        falso.types = types.SimpleNamespace(InputPeerChannel=lambda i, h: (i, h))
        self._entorno = {"TELEGRAM_API_ID": "1", "TELEGRAM_API_HASH": "x", "TELEGRAM_SESSION": os.path.join(self.dir, "s"),
                         "TELEGRAM_SLEEP_S": "0", "TELEGRAM_DISCOVERY_TERMS": "data leak", "TELEGRAM_VIGILANCIA_RECIENTES": "5"}
        for p in (mock.patch.dict(sys.modules, {"telethon": falso}), mock.patch.dict(os.environ, self._entorno),
                  mock.patch.object(tg, "time", self.reloj), mock.patch.object(tg, "_dormir", self.reloj.dormir),
                  mock.patch.object(tg, "_avisado_flood_max", False),
                  mock.patch.object(tg, "_curated_channels", side_effect=lambda: list(self.curados))):
            p.start()
            self.addCleanup(p.stop)
        self.curados = ["fugas"]

    def _pasada(self, terms=("AcmeChecker",), budget_s=60, **kw):
        self.peticiones.clear()
        return tg.run_telegram_mtproto("" if terms else "ejemplo.com", terms=list(terms) if terms else None, budget_s=budget_s, **kw)

    def _buscadas(self):
        return [p for p in self.peticiones if p[0] == "buscar"]

    def _llenar(self, canal, n, **especiales):
        self.canales[canal] = [Msg(i, especiales.get(f"m{i}", f"mensaje corriente {i}")) for i in range(1, n + 1)]

    def test_la_segunda_pasada_solo_lee_lo_nuevo_y_conserva_lo_encontrado(self):
        self._llenar("fugas", 50, m3="vendo AcmeChecker barato")
        r1 = self._pasada()
        self.assertEqual([h["url"] for h in r1["hits"]], ["https://t.me/fugas/3"])
        self.assertEqual((r1["terminos_completados"], r1["consulta"]["estado"]), (["AcmeChecker"], estado.OK))
        self.assertEqual(len(self._buscadas()), 1)
        self.canales["fugas"].append(Msg(51, "nuevo AcmeChecker 2.0"))
        r2 = self._pasada()
        self.assertEqual(self._buscadas(), [])                          # el historial ya está recorrido
        self.assertEqual(sorted(h["url"] for h in r2["hits"]), ["https://t.me/fugas/3", "https://t.me/fugas/51"])
        self.assertEqual(r2["terminos_completados"], ["AcmeChecker"])
        # Una mención borrada en Telegram deja de salir.
        self.canales["fugas"] = [m for m in self.canales["fugas"] if m.id != 3]
        self.assertEqual([h["url"] for h in self._pasada()["hits"]], ["https://t.me/fugas/51"])

    def test_un_termino_nuevo_si_recorre_el_historial(self):
        self._llenar("fugas", 50, m3="AcmeChecker", m4="lista de OtroNombre")
        self._pasada()
        r = self._pasada(["AcmeChecker", "OtroNombre"])
        self.assertEqual(self._buscadas(), [("buscar", "fugas", "OtroNombre")])
        self.assertEqual(sorted(h["variante"] for h in r["hits"]), ["AcmeChecker", "OtroNombre"])

    def test_si_hubo_mas_mensajes_nuevos_de_los_que_se_leen_se_busca_otra_vez(self):
        self._llenar("fugas", 50)
        self._pasada()
        self._llenar("fugas", 90, m55="AcmeChecker")
        with mock.patch.dict(os.environ, {"TELEGRAM_NUEVOS_MAX": "10"}):
            r = self._pasada()
        self.assertEqual(len(self._buscadas()), 1)                      # quedaba un hueco: 51 a 80
        self.assertEqual(len(r["hits"]), 1)

    def test_el_corte_del_mensaje_no_separa_una_clave_de_su_correo(self):
        """«verano.madrid» detrás de un correo es su contraseña; sin él delante parecería un dominio que buscar."""
        for n in range(110, 150):
            self._llenar("fugas", 1, m1="ana@otro.example verano.madrid " + "x" * n + " vendo AcmeChecker barato")
            (h,) = self._pasada()["hits"]
            self.assertIn("AcmeChecker", h["extracto"])
            self.assertNotIn("verano.madrid", h["iocs"].get("dominios", []), h["extracto"])
            self.assertNotIn("verano.madrid", vig._iocs_del_extracto(h).get("dominios", []))

    def test_no_guarda_textos_ni_terminos_en_disco(self):
        self._llenar("fugas", 9, m3="AcmeChecker cliente@ejemplo.com:Secreta123")
        self._pasada()
        with open(os.path.join(self.dir, "historial.json"), encoding="utf-8") as fh:
            crudo = fh.read().lower()
        self.assertNotIn("secreta", crudo)
        self.assertNotIn("acmechecker", crudo)

    def test_un_canal_que_falla_deja_el_termino_pendiente(self):
        self._llenar("fugas", 50)
        self.fallos[("buscar", "fugas", "AcmeChecker")] = [RuntimeError("corte de red")]
        r = self._pasada()
        self.assertEqual(r["terminos_completados"], [])
        self.assertEqual(r["terminos_solo_recientes"], ["AcmeChecker"])
        # Lo reciente sí se ha leído: es una parte, no nada.
        self.assertEqual(r["consulta"]["estado"], estado.PARCIAL)
        self.assertIn("recientes de 1 de 1 canal(es)", r["consulta"]["motivo"])

    def test_tras_una_espera_corta_se_repite_la_busqueda(self):
        self._llenar("fugas", 50, m3="AcmeChecker")
        self.fallos[("buscar", "fugas", "AcmeChecker")] = [_Flood(0)]
        r = self._pasada()
        self.assertEqual((len(r["hits"]), r["terminos_completados"]), (1, ["AcmeChecker"]))
        self.assertEqual(self.cliente.flood_sleep_threshold, 0)     # la librería no espera por su cuenta

    def test_sin_ningun_canal_no_hay_terminos_completados(self):
        r = self._pasada()                      # el único canal ya no existe
        self.assertEqual(r["terminos_completados"], [])
        self.assertEqual(r["canales_inexistentes"], ["fugas"])
        self.assertFalse(estado.comprobado(r))

    def test_un_mensaje_que_nombra_dos_terminos_cuenta_para_los_dos(self):
        self._llenar("fugas", 9, m3="AcmeChecker y AcmeCombo juntos")
        r = self._pasada(["AcmeChecker", "AcmeCombo"])
        self.assertEqual(sorted(h["variante"] for h in r["hits"]), ["AcmeChecker", "AcmeCombo"])

    def test_homonimos_al_final_y_sin_gastar_historial(self):
        self.globales["data leak"] = [("superacmemotor", "Motos Superacmemotor"), ("acmecheckers", "acmecheckers"),
                                      ("otrasfugas", "Fugas")]
        for c in ("fugas", "superacmemotor", "acmecheckers", "otrasfugas"):
            self._llenar(c, 50)
        r = self._pasada(["acme"])
        self.assertEqual(r["canales"][0], "acmecheckers")               # suena a venta: se mira el primero
        self.assertEqual(r["canales"][-1], "superacmemotor")
        self.assertEqual(r["canales_solo_recientes"], ["superacmemotor"])
        self.assertNotIn(("buscar", "superacmemotor", "acme"), self.peticiones)
        self.assertIn(("leer", "superacmemotor", 0), self.peticiones)
        self.assertEqual(len(r["nombres_coincidentes"]), 2)             # se siguen anotando los dos
        self.assertEqual(r["terminos_completados"], ["acme"])

    def test_ip_y_huellas_van_las_ultimas(self):
        self._llenar("fugas", 50)
        self._pasada(["203.0.113.9", "a" * 32, "AcmeChecker"])
        self.assertEqual([p[2] for p in self._buscadas()], ["AcmeChecker", "203.0.113.9", "a" * 32])

    def test_el_descubrimiento_se_recuerda_unos_dias(self):
        self.globales["data leak"] = [("otrasfugas", "Fugas")]
        self._llenar("fugas", 9)
        self._llenar("otrasfugas", 9)
        self._pasada()
        r = self._pasada()
        self.assertNotIn(("descubrir", "data leak"), self.peticiones)
        self.assertEqual([c["canal"] for c in r["channels_discovered"]], ["otrasfugas"])
        self.assertEqual(r["descubrimiento"]["reutilizadas"], 1)
        with mock.patch.dict(os.environ, {"TELEGRAM_DISCOVERY_DIAS": "0"}):
            self._pasada()
        self.assertIn(("descubrir", "data leak"), self.peticiones)

    def test_modo_dominio_dice_su_cobertura_y_exige_palabra_completa(self):
        self._llenar("fugas", 50, m3="base de ejemplo.com en venta", m4="visita miejemplo.com.ar hoy", m5="ejemplos varios")
        r = self._pasada(None)
        self.assertEqual([h["url"] for h in r["hits"]], ["https://t.me/fugas/3"])
        self.assertEqual(r["consulta"]["estado"], estado.OK)
        self.assertNotIn("@ejemplo.com", [p[2] for p in self._buscadas()])

    # ── Esperas que pide Telegram ──
    def _abiertos_por_nombre(self):
        return [p[1] for p in self.peticiones if p[0] == "abrir"]

    def _varios(self, n, **especiales):
        self.curados = [f"canal{i:02}" for i in range(n)]
        for c in self.curados:
            self._llenar(c, 50, **especiales)

    def test_si_limitan_abrir_canales_se_busca_en_los_abiertos_y_luego_se_vuelve(self):
        # 25 canales abiertos, Telegram pide 55 s y quedan 15 por abrir.
        self._varios(40, m3="vendo AcmeChecker")
        self.limites["abrir"] = [(25, 55)]
        r = self._pasada(["AcmeChecker", "AcmeCombo"], budget_s=600)
        self.assertEqual(self.reintentos_antes_de_tiempo, [])
        primera = next(i for i, p in enumerate(self.peticiones) if p[0] == "buscar")
        self.assertEqual(len([p for p in self.peticiones[:primera] if p[0] == "abrir"]), 26)     # no se espera parado
        self.assertEqual((len(r["canales"]), r["canales_sin_leer"], len(r["hits"])), (40, [], 40))
        self.assertEqual((r["terminos_completados"], r["consulta"]["estado"]), (["AcmeChecker", "AcmeCombo"], estado.OK))
        self.assertEqual((r["esperas"]["veces"], r["esperas"]["mayor_s"]), (1, 55))
        self.assertTrue(55 <= sum(self.reloj.esperado) < 60, self.reloj.esperado)

    def test_si_la_espera_no_cabe_se_acaba_lo_demas_y_se_dice(self):
        self._varios(4, m3="vendo AcmeChecker")
        self.limites["abrir"] = [(2, 4000)]
        r = self._pasada(budget_s=600)
        self.assertEqual((self.reintentos_antes_de_tiempo, self.reloj.esperado), ([], []))
        self.assertEqual((len(r["hits"]), len(self._buscadas()), r["canales_sin_leer"]), (2, 2, ["canal02", "canal03"]))
        self.assertEqual((r["consulta"]["estado"], r["terminos_completados"]), (estado.PARCIAL, []))
        self.assertIn("más para abrir canales por su nombre", r["consulta"]["motivo"])
        self.assertEqual((r["recientes"]["canales"], r["recientes"]["previstos"]), (2, 4))
        # La espera vale para la cuenta: la pasada siguiente no la rompe, y lee lo que ya conoce.
        r = self._pasada(budget_s=600)
        self.assertEqual((self._abiertos_por_nombre(), self.reintentos_antes_de_tiempo, r["canales"]), ([], [], ["canal00", "canal01"]))
        self.reloj.t += 4000
        self.assertEqual(self._pasada(budget_s=600)["terminos_completados"], ["AcmeChecker"])
        self.assertEqual((self._abiertos_por_nombre(), self.reintentos_antes_de_tiempo), (["canal02", "canal03"], []))

    def test_se_respeta_el_tope_de_espera(self):
        self._varios(2)
        self.limites["abrir"] = [(1, 55)]
        with mock.patch.dict(os.environ, {"TELEGRAM_ESPERA_MAX_S": "20"}):
            r = self._pasada(budget_s=600)
        self.assertEqual((self.reloj.esperado, r["canales_sin_leer"]), ([], ["canal01"]))

    def test_la_variable_antigua_no_corta_y_se_avisa_una_vez(self):
        self._varios(2)
        self.limites["abrir"] = [(1, 55)]
        with mock.patch.dict(os.environ, {"TELEGRAM_FLOOD_MAX_S": "20"}), mock.patch.object(tg.log, "warning") as aviso:
            r = self._pasada(budget_s=600)
            self._pasada(budget_s=600)
        self.assertEqual((r["canales_sin_leer"], r["consulta"]["estado"]), ([], estado.OK))
        avisos = [c.args[0] for c in aviso.call_args_list if "TELEGRAM_FLOOD_MAX_S" in c.args[0]]
        self.assertEqual(len(avisos), 1)
        self.assertIn("TELEGRAM_ESPERA_MAX_S", avisos[0])

    def test_si_limitan_descubrir_se_sigue_con_los_conocidos(self):
        self._llenar("fugas", 50, m3="AcmeChecker")
        self.limites["descubrir"] = [(0, 500)]
        r = self._pasada(budget_s=600, discovery_extra=["acme leak"])
        self.assertEqual([p for p in self.peticiones if p[0] == "descubrir"], [("descubrir", "acme leak")])
        self.assertEqual((len(r["hits"]), r["descubrimiento"]["sin_hacer"], r["terminos_completados"]), (1, 2, ["AcmeChecker"]))

    def test_si_limitan_la_lectura_y_la_busqueda_se_espera_y_no_se_pierde_nada(self):
        self._varios(3, m3="AcmeChecker", m49="AcmeChecker")
        self.limites.update(leer=[(1, 30), (2, 30)], buscar=[(1, 40)])
        r = self._pasada(budget_s=600)
        self.assertEqual((self.reintentos_antes_de_tiempo, len(r["hits"]), r["consulta"]["estado"]), ([], 6, estado.OK))

    def test_si_telegram_insiste_se_deja_esa_operacion(self):
        self._varios(2, m3="AcmeChecker")
        self.limites["buscar"] = [(0, 5)] * 50
        r = self._pasada(budget_s=600)
        self.assertEqual((len(self._buscadas()), self.reintentos_antes_de_tiempo), (tg.MAX_ESPERAS_SEGUIDAS, []))
        self.assertEqual((r["consulta"]["estado"], r["terminos_solo_recientes"]), (estado.PARCIAL, ["AcmeChecker"]))

    # ── Canales ya abiertos ──
    def test_los_canales_abiertos_no_se_vuelven_a_pedir_por_su_nombre(self):
        self._varios(5)
        self._pasada()
        self.assertEqual(len(self._abiertos_por_nombre()), 5)
        ruta = os.path.join(self.dir, "telegram_canales.json")
        self.assertEqual(os.stat(ruta).st_mode & 0o777, 0o600)
        r = self._pasada()
        self.assertEqual((self._abiertos_por_nombre(), len([p for p in self.peticiones if p[0] == "verificar"])), ([], 1))
        self.assertEqual(r["canales"], self.curados)

    def test_un_canal_que_ya_no_existe_o_cambio_de_nombre_no_arrastra_a_los_demas(self):
        self._varios(3)
        self._pasada()
        ruta = os.path.join(self.dir, "telegram_canales.json")
        with open(ruta, encoding="utf-8") as fh:
            d = json.load(fh)
        d["canales"]["canal00"]["id"] = 5                                   # identificador que ya no vale
        d["canales"]["canal01"].update(d["canales"]["canal02"])             # ese @nombre es ahora de otro canal
        with open(ruta, "w", encoding="utf-8") as fh:
            json.dump(d, fh)
        r = self._pasada()
        self.assertEqual((self._abiertos_por_nombre(), r["canales"]), (["canal00", "canal01"], self.curados))

    def test_una_cache_de_canales_rota_no_rompe_la_pasada(self):
        self._varios(2)
        for contenido in ("{", "[]", '{"version": 1, "canales": {"canal00": {"id": "x"}}, "esperas": {"abrir": "x"}}'):
            with open(os.path.join(self.dir, "telegram_canales.json"), "w", encoding="utf-8") as fh:
                fh.write(contenido)
            self.assertEqual(self._pasada()["consulta"]["estado"], estado.OK)

    def test_lo_que_trae_la_busqueda_global_no_se_pide_por_su_nombre(self):
        self.globales["data leak"] = [("otrasfugas", "Fugas")]
        self._llenar("fugas", 9)
        self._llenar("otrasfugas", 9)
        self._pasada()
        self.assertEqual(self._abiertos_por_nombre(), ["fugas"])
        self.con_hash = False
        with mock.patch.dict(os.environ, {"TELEGRAM_DISCOVERY_DIAS": "0"}):
            os.unlink(os.path.join(self.dir, "telegram_canales.json"))
            self._pasada()
        self.assertEqual(self._abiertos_por_nombre(), ["fugas", "otrasfugas"])

    def test_dos_busquedas_no_abren_la_sesion_a_la_vez(self):
        self.assertTrue(tg._cerrojo_sesion.acquire(blocking=False))
        try:
            with mock.patch.dict(os.environ, {"TELEGRAM_ESPERA_SESION_S": "0"}):
                r = self._pasada()
        finally:
            tg._cerrojo_sesion.release()
        self.assertEqual((r["status"], r["consulta"]["estado"]), ("error", estado.NO_COMPROBADO))
        self.assertEqual(self.peticiones, [])


if __name__ == "__main__":
    unittest.main()
