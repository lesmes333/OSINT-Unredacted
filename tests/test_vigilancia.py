#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Pruebas de la lista de vigilancia, el pivoting, el rastro de identidades, la
pasada diaria y el informe de incidente. Sin red: todas las respuestas son
simuladas y los nombres, inventados.

    python -m unittest tests.test_vigilancia
"""

import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
import zlib
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts import informe_incidente  # noqa: E402
from scripts.modules import darkweb_forums as df  # noqa: E402
from scripts.modules import darkweb_sources as dw  # noqa: E402
from scripts.modules import diario, estado, identidad, ioc_extractor, pivot  # noqa: E402
from scripts.modules import vigilancia as vig  # noqa: E402

CLAVE = "Secreta1234"


class R:
    """Respuesta HTTP simulada."""

    def __init__(self, codigo=200, cuerpo=None, texto="", cabeceras=None, url="https://t.me/s/canal"):
        self.status_code, self._c, self.text = codigo, cuerpo, texto
        self.headers, self.url, self.encoding = cabeceras or {}, url, "utf-8"

    def json(self):
        if self._c is None:
            raise ValueError("sin JSON")
        return self._c

    def iter_content(self, _n):
        yield self.text.encode()

    def close(self):
        pass


def item(valor, tipo):
    return {"valor": valor, "tipo": tipo}


def ctx(cache=None, **topes):
    return {"tor": True, "cache": cache or vig.Cache(), "siembra": [], "contexto": {},
            "presupuestos": {"foros": 20, "leaksites": 20, "onion": 20, "pastes": 20, "telegram": 20},
            "topes": {"github": 25, "intelx": 30, "intelx_dia": 45, "intelx_resultados": 100, "urlscan": 40, "hudson": 25, **topes},
            "pausa_github": 0, "pausa_intelx": 0, "pausa_urlscan": 0}


def coincidencia(termino="AcmeChecker", tipo="termino", capa="telegram", fuente="telegram/canal_a", url="https://t.me/canal_a/1",
                 texto="AcmeChecker combo de cuentas", **k):
    return vig._hit(item(termino, tipo), capa, fuente, texto, [], url=url, **k)


class SinEsperas(unittest.TestCase):
    """Sin pausas reales y con un entorno conocido."""
    ENTORNO = {"INTELX_API_KEY": "x", "GITHUB_TOKEN": "x", "URLSCAN_API_KEY": "x", "GITHUB_ORG": "",
               "VIGILANCIA_SIN_CACHE": "", "INTELX_BASE": "https://intelx.example"}

    def setUp(self):
        for p in (mock.patch.object(vig.time, "sleep"), mock.patch.dict(os.environ, self.ENTORNO)):
            p.start()
            self.addCleanup(p.stop)


# ============================================================
# Contraseñas
# ============================================================
class TestContrasenas(unittest.TestCase):
    def test_se_ocultan_en_todos_los_formatos(self):
        for t in (f"ana@ejemplo.com:{CLAVE}", f"https://app.ejemplo.com/login:usuario:{CLAVE}",
                  f"app.ejemplo.com/login:612345678:{CLAVE}", f"DB_PASSWORD={CLAVE}", f"contraseña: {CLAVE}",
                  f"https://ana:{CLAVE}@ejemplo.com/"):
            limpio, hay = ioc_extractor.ocultar_credenciales(t)
            self.assertNotIn(CLAVE, limpio, t)
            self.assertTrue(hay, t)
            self.assertEqual(ioc_extractor.ocultar_credenciales(limpio)[0], limpio)     # repetirlo no cambia nada

    def test_no_marca_como_contrasena_lo_que_no_lo_es(self):
        for t in ("git@servidor.example:org/repo.git", "https://ejemplo.com:8443/ruta", "ana@ejemplo.com, luis@ejemplo.com"):
            self.assertFalse(ioc_extractor.ocultar_credenciales(t)[1], t)

    def test_el_corte_no_deja_la_contrasena_a_la_vista(self):
        # La credencial empieza justo antes del recorte del extracto.
        for relleno in range(60, 140, 3):
            texto = f"ana@ejemplo.com:{CLAVE} " + "x" * relleno + " AcmeChecker en venta"
            self.assertNotIn(CLAVE, vig.sanear(texto, ["acmechecker"], centro="AcmeChecker")[0])

    def test_el_extracto_se_centra_en_lo_hallado(self):
        texto = "ejemplo.com al principio " + "relleno " * 200 + "AcmeChecker aparece aquí"
        self.assertIn("AcmeChecker", vig._hit(item("AcmeChecker", "termino"), "foros", "foro:A", texto, ["ejemplo.com"])["extracto"])

    def test_los_iocs_no_llevan_credenciales_en_claro(self):
        iocs = ioc_extractor.extract_iocs(f"ana@ejemplo.com:{CLAVE} logo icono@2x.png", "ejemplo.com")
        self.assertNotIn(CLAVE, repr(iocs))
        self.assertNotIn("icono@2x.png", repr(iocs))

    def test_una_contrasena_no_es_un_indicador_tenga_la_forma_que_tenga(self):
        md5, sha512 = "5f4dcc3b5aa765d61d8327deb882cf99", "ab12" * 32
        formas = ("Verano2026.Madrid", "verano2026.madrid", "verano.madrid", md5, md5.upper(), "1234567890" * 4, "ab12" * 16, sha512,
                  "abcdefghij234567.onion", "Hola2026@verano.madrid")
        marcos = ("ana@ejemplo.com:{}", "ana@ejemplo.com;{}", "ana@ejemplo.com | {}", "https://app.ejemplo.com/login:ana:{}",
                  "app.ejemplo.com:ana.perez:{}", "contraseña: {}", "password={}", "Password is {}", "clave {}", "pass -> {}",
                  "Email: ana@ejemplo.com\nPassword: {}\n", "https://ana:{}@ejemplo.com/", "juan:{}",
                  "ana@ejemplo.com | hash: {}", "lista\nluis@ejemplo.com:Otra1234\nana@ejemplo.com:{} fin")
        sueltos = ("ana@ejemplo.com {}", "ana@ejemplo.com\t{}", "ana@ejemplo.com,{},ES", "ana@ejemplo.com - {}")
        for forma in formas:
            for marco in marcos + sueltos:
                if "@" in forma and (marco in sueltos or marco.startswith(("juan", "ana@ejemplo.com;", "ana@ejemplo.com |"))):
                    continue        # dos correos seguidos; «juan:clave@servidor» va aparte
                with self.subTest(marco=marco, forma=forma[:40]):
                    iocs = ioc_extractor.extract_iocs(marco.format(forma), "ejemplo.com")
                    dicho = {str(v).lower() for vals in iocs.values() for v in vals}
                    self.assertFalse([v for v in dicho if forma.lower() in v or (len(v) > 7 and v in forma.lower())], dicho)

    def test_una_contrasena_en_una_cadena_de_conexion_no_es_un_correo(self):
        for t in (f"https://ana:{CLAVE}@ejemplo.com/", f"psql ana:{CLAVE}@ejemplo.com:5432/tienda", f"ana:{CLAVE}@ejemplo.com",
                  f"https://ana:P@{CLAVE}@ejemplo.com/", f"ana:P@{CLAVE}@ejemplo.com",
                  f"ana:{CLAVE.lower()}@ejemplo.com"):
            iocs = ioc_extractor.extract_iocs(t, "ejemplo.com")
            self.assertNotIn(CLAVE.lower(), repr(iocs).lower(), t)
            self.assertIn("ejemplo.com", iocs["dominios"], t)
        self.assertNotIn(CLAVE, ioc_extractor.ocultar_credenciales(f"psql ana:{CLAVE}@ejemplo.com:5432/tienda")[0])
        # Un correo con su contraseña detrás, o con su etiqueta delante, sigue siendo un correo.
        for t in (f"combo:Ana1980@ejemplo.com:{CLAVE}", "Usuario:Ana1980@ejemplo.com", "Contacto: Ana1980@ejemplo.com."):
            self.assertEqual(ioc_extractor.extract_iocs(t, "ejemplo.com")["emails_dominio"], {"ana1980@ejemplo.com"}, t)

    def test_los_indicadores_de_verdad_se_siguen_sacando(self):
        md5, sha256, cartera = "5f4dcc3b5aa765d61d8327deb882cf99", "ab12" * 16, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
        t = (f"C2: malo1.example y https://otro2.example:8443/panel, servidor:tres3.example. app2.ejemplo.com\n"
             f"IP 192.0.2.1 no, 8.8.4.4 y 2001:4860:4860::8844 sí. CVE-2026-1234 BTC:{cartera}")
        i = ioc_extractor.extract_iocs(t, "ejemplo.com")
        self.assertEqual(i["dominios"], {"malo1.example", "otro2.example", "tres3.example", "app2.ejemplo.com"})
        self.assertEqual((i["ips"], i["ipv6"], i["cve"], i["btc"]), ({"8.8.4.4"}, {"2001:4860:4860::8844"}, {"CVE-2026-1234"}, {cartera}))
        i = ioc_extractor.extract_iocs(f"muestra MD5: {md5}, sha256:{sha256} en malo.example")
        self.assertEqual((i["md5"], i["sha256"], i["dominios"]), ({md5}, {sha256}, {"malo.example"}))

    def test_un_texto_hostil_no_dispara_el_tiempo(self):
        """Cuatro veces más texto, unas cuatro veces más tiempo. Con una expresión que se dispare serían 16 o más.
        Un tope en segundos dependía de lo rápida y ocupada que estuviera la máquina."""
        def tarda(n):
            t0 = time.process_time()
            for t in ("a", "a.", "password", "a:b.co ", "a1:b.co|", "1:"):
                ioc_extractor.extract_iocs(t * (n // len(t)))
            return time.process_time() - t0
        corto = min(tarda(5000), tarda(5000))
        self.assertLess(tarda(20000), corto * 10)


class TestPivot(unittest.TestCase):
    RESUMEN = {"iocs": {"emails_dominio": ["ana@ejemplo.com", f"luis@ejemplo.com:{CLAVE}"], "emails": ["tercero@otro.example"],
                        "credenciales": [f"ana@ejemplo.com:{CLAVE}"], "dominios": ["gmail.com", "t.me", "malo.example"]}}

    def test_nunca_salen_credenciales_ni_correos_de_terceros(self):
        s = pivot.collect_pivot_seeds(self.RESUMEN, "ejemplo.com")
        self.assertEqual(s, {"emails": ["ana@ejemplo.com"], "credenciales": [], "dominios": ["malo.example"]})

    def test_busca_cada_semilla_y_guarda_sin_contrasenas(self):
        pedidas = []

        def foros(_dominio, terms=None, **_k):
            pedidas.append(tuple(terms))
            return {"hits": [{"foro": "A", "url": f"http://a.example/{terms[0]}", "termino": terms[0],
                              "extracto": f"volcado {terms[0]}:{CLAVE} fin"}]}
        with mock.patch.object(df, "search_all_forums", side_effect=foros):
            r = pivot.run_pivot("ejemplo.com", self.RESUMEN)
        self.assertEqual(sorted(pedidas), [("ana@ejemplo.com",), ("malo.example",)])
        self.assertNotIn(CLAVE, json.dumps(r))
        self.assertEqual(r["consulta"]["estado"], estado.OK)

    def test_un_fallo_no_es_cero_resultados(self):
        with mock.patch.object(df, "search_all_forums", side_effect=RuntimeError("caído")):
            r = pivot.run_pivot("ejemplo.com", self.RESUMEN)
        self.assertEqual((r["status"], r["consulta"]["estado"]), ("success", estado.NO_COMPROBADO))


# ============================================================
# IntelX
# ============================================================
class TestIntelx(SinEsperas):
    ITEMS = [item("acme checker", "termino"), item("alias_malo", "usuario"), item("198.51.100.7", "ip"),
             item("198.51.100.8", "ip"), item("ejemplo.com", "dominio")]

    def _red(self, registros=None, codigo=200, estados=(1,)):
        """Simula la API; devuelve (post, get, términos pedidos)."""
        pedidos, turnos = [], {}

        def post(_url, json=None, **_k):
            pedidos.append(json["term"])
            return R(codigo, {"id": json["term"], "status": 0})

        def get(url, params=None, **_k):
            if url.endswith("/terminate"):
                return R(204)
            n = turnos[params["id"]] = turnos.get(params["id"], -1) + 1
            st = estados[min(n, len(estados) - 1)]
            return R(200, {"status": st, "records": (registros or []) if st in (0, 1) else []})
        return post, get, pedidos

    def _correr(self, items, propios=("ejemplo.com",), cache=None, topes=None, **red):
        post, get, pedidos = self._red(**red)
        with mock.patch.object(vig.requests, "post", side_effect=post), mock.patch.object(vig.requests, "get", side_effect=get):
            hits, est = vig.fuente_intelx(items, list(propios), ctx(cache, **(topes or {})))
        return hits, est, pedidos

    def test_no_gasta_cuota_en_terminos_que_no_admite(self):
        _h, est, pedidos = self._correr(self.ITEMS)
        self.assertEqual(sorted(pedidos), ["198.51.100.7", "198.51.100.8", "ejemplo.com"])
        self.assertEqual(est["terminos_no_aplicables"], ["acme checker", "alias_malo"])
        self.assertNotIn("acme checker", est["terminos_buscados"] + est["terminos_pendientes"])

    def test_los_dominios_propios_van_primero_y_el_resto_rota(self):
        cache = vig.Cache()
        _h, est, p1 = self._correr(self.ITEMS, cache=cache, topes={"intelx": 2})
        self.assertEqual(p1, ["ejemplo.com", "198.51.100.7"])
        self.assertEqual(est["terminos_pendientes"], ["198.51.100.8"])
        for k in cache.datos:                                   # al día siguiente
            cache.datos[k]["t"] -= 2 * 86400
        _h, _e, p2 = self._correr(self.ITEMS, cache=cache, topes={"intelx": 2})
        self.assertEqual(p2, ["ejemplo.com", "198.51.100.8"])

    def test_reserva_cuota_para_un_dominio_propio_que_aun_no_se_ha_mirado(self):
        _h, _e, pedidos = self._correr([item("198.51.100.7", "ip"), item("198.51.100.8", "ip")], topes={"intelx_dia": 2})
        self.assertEqual(len(pedidos), 1)

    def test_lo_no_consultado_conserva_lo_anterior_con_su_fecha(self):
        cache = vig.Cache()
        reg = [{"name": "x.txt", "date": "2026-01-01", "bucket": "leaks.logs", "media": 24, "systemid": "1"}]
        h1, _e, _p = self._correr([item("ejemplo.com", "dominio")], cache=cache, registros=reg)
        cache.datos["intelx|ejemplo.com"]["t"] -= 3 * 86400
        h2, est, _p = self._correr([item("ejemplo.com", "dominio")], cache=cache, codigo=402)
        self.assertEqual(est["terminos_pendientes"], ["ejemplo.com"])
        self.assertEqual([h["id"] for h in h2], [h["id"] for h in h1])          # el mismo aviso, no uno nuevo
        self.assertTrue(h2[0]["previa"])
        self.assertIn("sin volver a comprobar desde el", h2[0]["nota"])
        self.assertIn("402", est["motivo"])

    def test_un_fichero_empujado_por_otros_nuevos_no_desaparece(self):
        def reg(*ids):
            return [{"name": f"{i}.txt", "date": f"2026-01-0{i}", "bucket": "leaks.logs", "media": 24, "systemid": str(i)} for i in ids]
        cache, uno = vig.Cache(), [item("ejemplo.com", "dominio")]

        def dia(registros, tope=2):
            for e in cache.datos.values():
                e["t"] -= 86400
            hits, est, _p = self._correr(uno, cache=cache, registros=registros, topes={"intelx_resultados": tope})
            return {h["extracto"].split(".txt")[0][-1]: h for h in hits}, est
        antes, _e = dia(reg(1, 2))
        ahora, est = dia(reg(2, 3))
        self.assertEqual(sorted(ahora), ["1", "2", "3"])
        self.assertEqual(ahora["1"]["id"], antes["1"]["id"])            # el mismo, no uno nuevo
        self.assertTrue(ahora["1"]["previa"])
        self.assertNotIn("previa", ahora["3"])
        self.assertIn("ejemplo.com (1)", est["detalle"])
        self.assertEqual(sorted(dia(reg(4, 5))[0]), ["1", "2", "3", "4", "5"])      # tampoco al tercer día
        for e in cache.datos.values():
            e["t"] -= 86400
        sin_cuota, _e, _p = self._correr(uno, cache=cache, codigo=402, topes={"intelx_resultados": 2})
        self.assertEqual(len(sin_cuota), 5)                                         # ni el día que no contesta
        entera, _e = dia(reg(5), tope=9)            # respuesta entera: IntelX ha quitado los demás, pero lo robado sigue robado
        self.assertEqual(sorted(entera), ["1", "2", "3", "4", "5"])
        self.assertIn("IntelX ya no lo enseña", entera["1"]["nota"])
        self.assertNotIn("previa", entera["5"])
        self.assertNotIn("ya no lo enseña", dia(reg(1, 5), tope=9)[0]["1"]["nota"])                     # y si vuelve, vuelve
        for r in cache.datos["intelx_visto|ejemplo.com"]["v"]:
            r["visto"] = "2020-01-01"
        self.assertEqual(sorted(dia(reg(5), tope=9)[0]), ["5"])                                         # ni para siempre

    def test_una_web_o_un_paste_retirados_no_se_conservan(self):
        cache, uno = vig.Cache(), [item("ejemplo.com", "dominio")]
        reg = [{"name": "a.txt", "date": "2026-01-01", "bucket": "pastes", "media": 1, "systemid": "1"}]
        self.assertEqual(len(self._correr(uno, cache=cache, registros=reg)[0]), 1)
        for e in cache.datos.values():
            e["t"] -= 86400
        self.assertEqual(self._correr(uno, cache=cache)[0], [])

    def test_todavia_no_hay_no_es_no_hay(self):
        reg = [{"name": "x.txt", "bucket": "leaks.logs", "systemid": "1"}]
        hits, _e, _p = self._correr([item("ejemplo.com", "dominio")], registros=reg, estados=(3, 3, 0, 1))
        self.assertEqual(len(hits), 1)

    def test_una_busqueda_que_no_termina_queda_pendiente(self):
        reloj = iter(range(0, 100000, 10))
        cache = vig.Cache()
        with mock.patch.object(vig.time, "monotonic", side_effect=lambda: next(reloj)):
            hits, est, _p = self._correr([item("ejemplo.com", "dominio")], cache=cache, estados=(3,))
        self.assertEqual((hits, est["terminos_pendientes"]), ([], ["ejemplo.com"]))
        self.assertIsNone(cache.leer("intelx", "ejemplo.com"))
        self.assertEqual(est["consulta"]["estado"], estado.NO_COMPROBADO)

    def test_un_error_no_se_guarda_como_sin_resultados(self):
        cache = vig.Cache()
        _h, est, _p = self._correr([item("ejemplo.com", "dominio")], cache=cache, codigo=500)
        self.assertEqual(est["terminos_pendientes"], ["ejemplo.com"])
        self.assertIsNone(cache.leer("intelx", "ejemplo.com"))

    def test_clasifica_por_cubo_y_no_por_formato(self):
        self.assertEqual(vig._medio_intelx("leaks.private.general", 24), "volcado")
        self.assertEqual(vig._medio_intelx("web.public.com", 24), "web")
        self.assertEqual(vig._medio_intelx("darknet.tor", 23), "dark web")

    def test_avisa_si_hay_mas_resultados_de_los_leidos(self):
        reg = [{"name": f"{n}.txt", "bucket": "leaks.logs", "systemid": str(n)} for n in range(5)]
        _h, est, _p = self._correr([item("ejemplo.com", "dominio")], registros=reg, topes={"intelx_resultados": 5})
        self.assertIn("Hay más resultados", est["detalle"])


# ============================================================
# API con límites
# ============================================================
class TestApisConLimite(SinEsperas):
    def test_github_espera_y_repite_ante_el_limite(self):
        respuestas = [R(429, {}, cabeceras={"Retry-After": "5"}), R(200, {"total_count": 0, "items": []})]
        with mock.patch.object(vig.requests, "get", side_effect=respuestas):
            _h, est = vig.fuente_github([item("198.51.100.7", "ip")], [], ctx())
        self.assertEqual((est["estado"], est["terminos_buscados"]), ("ok", ["198.51.100.7"]))

    def test_github_un_422_no_es_sin_resultados(self):
        c = vig.Cache()
        with mock.patch.object(vig.requests, "get", return_value=R(422, {})):
            _h, est = vig.fuente_github([item("198.51.100.7", "ip")], [], ctx(c))
        self.assertEqual(est["terminos_pendientes"], ["198.51.100.7"])
        self.assertIsNone(c.leer("github", "198.51.100.7"))

    def test_github_no_guarda_contrasenas_en_la_cache(self):
        c = vig.Cache()
        cuerpo = {"total_count": 1, "items": [{"path": "x", "html_url": "https://github.com/x/y", "repository": {"full_name": "x/y"},
                                               "text_matches": [{"fragment": f"ana@ejemplo.com:{CLAVE}"}]}]}
        with mock.patch.object(vig.requests, "get", return_value=R(200, cuerpo)):
            vig.fuente_github([item("ana@ejemplo.com", "correo")], ["ejemplo.com"], ctx(c))
        self.assertNotIn(CLAVE, json.dumps(c.datos))

    def test_urlscan_un_error_no_se_guarda_como_vacio(self):
        c = vig.Cache()
        with mock.patch.object(vig.requests, "get", return_value=R(503, {})):
            _h, est = vig.fuente_urlscan([item("AcmeChecker", "termino")], [], ctx(c))
        self.assertEqual(est["terminos_pendientes"], ["AcmeChecker"])
        self.assertIsNone(c.leer("urlscan", "AcmeChecker"))

    def test_urlscan_no_cuenta_nuestra_propia_pagina(self):
        def fila(dominio):
            return {"_id": dominio, "page": {"domain": dominio, "title": "AcmeChecker"}, "task": {"url": f"https://{dominio}/"}}
        with mock.patch.object(vig.requests, "get", return_value=R(200, {"total": 2, "results": [fila("www.ejemplo.com"), fila("malo.example")]})):
            hits, _e = vig.fuente_urlscan([item("AcmeChecker", "termino")], ["ejemplo.com"], ctx())
        self.assertEqual([h["iocs"]["dominios"] for h in hits], [["malo.example"]])


# ============================================================
# Foros y leak sites
# ============================================================
class TestForos(SinEsperas):
    FOROS = [{"name": n, "onion": f"http://{n.lower()}.onion", "search_path": "/s?q={q}", "method": "search"} for n in ("Lento", "Rapido")]
    ITEMS = [item(f"termino{n}", "termino") for n in range(4)]

    def _correr(self, buscar, sondeo=lambda f: "vivo", presupuesto=20, cache=None):
        def consultar(f, d, terms):
            r = buscar(f, d, terms)         # lista = contestó; None o un motivo = no
            return {"hits": r if isinstance(r, list) else [], "contestados": terms if isinstance(r, list) else [],
                    "pendientes": {} if isinstance(r, list) else {t: r or "no responde" for t in terms}}
        c = ctx(cache)
        c["presupuestos"]["foros"] = presupuesto
        with mock.patch.object(df, "load_forum_targets", return_value=self.FOROS), \
                mock.patch.object(vig, "_probar_foro", side_effect=sondeo), mock.patch.object(df, "consultar_foro", side_effect=consultar):
            return vig.fuente_foros(self.ITEMS, [], c)

    def test_un_foro_caido_no_cuenta_como_sin_menciones(self):
        hits, est = self._correr(lambda f, d, terms: [], sondeo=lambda f: "no responde" if f["name"] == "Lento" else "vivo")
        self.assertEqual((hits, est["estado"], est["consulta"]["estado"]), ([], "parcial", estado.PARCIAL))
        self.assertIn("Lento (no responde)", est["detalle"])

    def test_un_foro_lento_no_deja_sin_tiempo_al_rapido(self):
        parar = threading.Event()
        self.addCleanup(parar.set)
        vistos = []

        def buscar(f, _d, terms):
            if f["name"] == "Lento":
                parar.wait(8)
                return []
            vistos.append(terms[0])
            return []
        _h, est = self._correr(buscar, presupuesto=1)
        self.assertEqual(sorted(vistos), [i["valor"] for i in self.ITEMS])
        self.assertIn("Rapido 4/4", est["detalle"])

    def test_si_el_foro_se_cae_a_mitad_sus_vacios_no_se_creen(self):
        cache, veces = vig.Cache(), {}

        def sondeo(f):
            veces[f["name"]] = veces.get(f["name"], 0) + 1
            return "no responde" if f["name"] == "Lento" and veces[f["name"]] > 1 else "vivo"
        _h, est = self._correr(lambda f, d, terms: [], sondeo=sondeo, cache=cache)
        self.assertEqual(est["terminos_buscados"], [])
        self.assertIn("dejaron de contestar a mitad: Lento", est["motivo"])
        self.assertFalse([k for k in cache.datos if k.startswith("foros|lento")])
        self.assertTrue([k for k in cache.datos if k.startswith("foros|rapido")])

    def test_unos_resultados_recortados_no_dejan_el_foro_sin_preguntar(self):
        cache, orden = vig.Cache(), []

        def buscar(_f, _d, terms):
            orden.append(terms[0])
            if terms[0] != "termino3":
                return "cuenta 2 " + df.SIN_VER
            return [{"extracto": f"vendo {terms[0]} con cuentas y todo lo demás", "url": "http://foro.example/1"}]
        with mock.patch.object(self, "FOROS", self.FOROS[1:]), mock.patch.dict(os.environ, {"VIGILANCIA_FOROS_HILOS": "1"}):
            hits, est = self._correr(buscar, cache=cache)
            self.assertEqual(([h["termino"] for h in hits], est["terminos_buscados"]), (["termino3"], ["termino3"]))
            self.assertEqual((est["estado"], est["consulta"]["hechas"]), ("parcial", 1))
            self.assertIn("mirar a mano: Rapido (termino0, termino1, termino2)", est["motivo"])
            self.assertNotIn("dejaron de contestar", est["motivo"])
            # Otro día no van delante los que ya se preguntaron: van los que llevan más tiempo.
            for n, k in enumerate(("foros_recortado|rapido|termino0", "foros_recortado|rapido|termino1", "foros|rapido|termino3")):
                cache.datos[k]["t"] = time.time() - 3 * 86400 + n
            del cache.datos["foros_recortado|rapido|termino2"]
            orden.clear()
            self._correr(buscar, cache=cache)
        self.assertEqual(orden, ["termino2", "termino0", "termino1", "termino3"])

    def test_sin_respuesta_no_se_guarda_y_se_deja_el_foro(self):
        cache, llamadas = vig.Cache(), []

        def buscar(f, _d, terms):
            llamadas.append(f["name"])
            return None
        with mock.patch.dict(os.environ, {"VIGILANCIA_FOROS_HILOS": "1"}):
            _h, est = self._correr(buscar, cache=cache)
        self.assertEqual(len(llamadas), 2 * vig.FALLOS_SEGUIDOS)
        self.assertEqual(est["terminos_buscados"], [])
        self.assertFalse([k for k in cache.datos if k.startswith("foros|")])


class TestLeaksites(SinEsperas):
    PAGINA = "<p>ninguna</p>" + "<p>otra víctima publicada</p>" * 20

    def _correr(self, cuantos, pagina, cache=None):
        sitios = [{"group": f"g{n}", "onion": f"g{n}.onion", "url": f"http://g{n}.onion", "type": "DLS"} for n in range(cuantos)]
        dw._LEAKSITES.olvidar()
        self.addCleanup(dw._LEAKSITES.olvidar)
        sesion = mock.Mock()
        sesion.get.side_effect = lambda url, **_k: pagina(url)
        with mock.patch.object(dw, "get_ransomware_onion_sites", return_value=sitios), \
                mock.patch.object(dw, "_tor_session", return_value=sesion):
            return vig.fuente_leaksites([item("AcmeChecker", "termino"), item("198.51.100.7", "ip")], [], ctx(cache)) + (sesion,)

    def test_mira_todos_los_sitios_y_no_solo_ochenta(self):
        hits, est, _s = self._correr(95, lambda u: R(200, texto=self.PAGINA.replace("ninguna", "AcmeChecker") if "g94." in u else self.PAGINA))
        self.assertEqual([h["fuente"] for h in hits], ["leaksite:g94"])
        self.assertIn("95 de 95", est["detalle"])
        self.assertEqual(est["terminos_no_aplicables"], ["198.51.100.7"])

    def test_una_pagina_de_captcha_no_es_una_portada_leida(self):
        _h, est, _s = self._correr(2, lambda u: R(200, texto="<html>Please complete the captcha to continue</html>" if "g0" in u else self.PAGINA))
        self.assertEqual((est["consulta"]["hechas"], est["consulta"]["previstas"]), (1, 2))

    def test_la_portada_se_descarga_una_sola_vez(self):
        _h, _e, sesion = self._correr(3, lambda u: R(200, texto=self.PAGINA))
        # El escaneo de un dominio que venga después usa las mismas páginas.
        sitios = [{"group": f"g{n}", "onion": f"g{n}.onion", "url": f"http://g{n}.onion", "type": "DLS"} for n in range(3)]
        with mock.patch.object(dw, "_tor_session", return_value=sesion), \
                mock.patch.object(dw, "get_ransomware_onion_sites", return_value=sitios):
            r = dw.scan_all_ransomware_leaksites("ejemplo.com")
        self.assertEqual((sesion.get.call_count, r["scanned"]), (3, 3))

    def test_si_otro_la_esta_descargando_se_espera_en_vez_de_saltarla(self):
        sitio = {"group": "g0", "onion": "g0.onion", "url": "http://g0.onion", "type": "DLS"}
        dentro, soltar, descargas = threading.Event(), threading.Event(), []

        def descargar(s):
            descargas.append(s["url"])
            dentro.set()
            soltar.wait(5)
            return {"estado": "leida", "motivo": "", "html": zlib.compress(b"<p>AcmeChecker</p>")}
        dw._LEAKSITES.olvidar()
        self.addCleanup(dw._LEAKSITES.olvidar)
        with mock.patch.object(dw, "get_ransomware_onion_sites", return_value=[sitio]), \
                mock.patch.object(dw._LEAKSITES, "_descargar", side_effect=descargar), ThreadPoolExecutor(2) as ex:
            uno = ex.submit(dw.paginas_leaksites, "ejemplo.com", 5)
            self.assertTrue(dentro.wait(5))
            dos = ex.submit(dw.paginas_leaksites, "vigilancia", 5)
            soltar.set()
            leidas = [uno.result()["leidas"], dos.result()["leidas"]]
        self.assertEqual((leidas, len(descargas)), ([1, 1], 1))


class TestTelegram(SinEsperas):
    def test_si_falla_la_api_de_cliente_se_dice(self):
        from scripts.modules import telegram_mtproto as tg, tor_utils
        with mock.patch.object(tg, "is_configured", return_value=True), mock.patch.object(tg, "session_exists", return_value=True), \
                mock.patch.object(tg, "run_telegram_mtproto", side_effect=RuntimeError("database is locked")), \
                mock.patch.object(dw, "_telegram_channels", return_value=["canal"]), \
                mock.patch.object(dw, "_parse_telegram_messages", return_value=[]), \
                mock.patch.object(tor_utils, "request_with_retry", return_value=R(200)):
            _h, est = vig.fuente_telegram([item("AcmeChecker", "termino")], [], ctx())
        self.assertEqual(est["estado"], "parcial")
        self.assertIn("database is locked", est["motivo"])
        self.assertNotEqual(est["consulta"]["estado"], estado.OK)


    def test_ip_y_huellas_vistas_solo_en_lo_reciente_cuentan_y_se_dice(self):
        from scripts.modules import telegram_mtproto as tg
        # `consulta` es la que calcula telegram_mtproto: cuenta como pendiente el historial de la IP.
        res = {"status": "ok", "hits": [], "terminos_completados": ["AcmeChecker"], "terminos_solo_recientes": ["203.0.113.9"],
               "recientes": {"canales": 3, "limite": 50, "mensajes": 90, "desde": "2026-01-01"}, "channels_scanned": 3,
               "consulta": estado.consulta(estado.PARCIAL, "historial pendiente de 1 término(s)", 3, 6)}
        items = [item("AcmeChecker", "termino"), item("203.0.113.9", "ip")]
        with mock.patch.object(tg, "is_configured", return_value=True), mock.patch.object(tg, "session_exists", return_value=True), \
                mock.patch.object(tg, "run_telegram_mtproto", return_value=res) as correr:
            _h, est = vig.fuente_telegram(items, [], ctx())
            self.assertEqual((est["estado"], est["consulta"]["estado"]), ("ok", estado.OK))
            self.assertEqual(vig.consulta_global([est])["estado"], estado.OK)
            self.assertIn("1 IP o huella(s)", json.dumps(est, ensure_ascii=False))
            # Un TÉRMINO sin terminar sí deja la fuente a medias.
            correr.return_value = {**res, "terminos_completados": [], "terminos_solo_recientes": ["AcmeChecker", "203.0.113.9"]}
            est = vig.fuente_telegram(items, [], ctx())[1]
            self.assertEqual((est["estado"], est["consulta"]["estado"]), ("parcial", estado.PARCIAL))

    def test_lo_mirado_solo_en_mensajes_recientes_no_sale_como_sin_buscar(self):
        from scripts.modules import telegram_mtproto as tg
        res = {"status": "ok", "hits": [], "terminos_completados": [], "terminos_solo_recientes": [],
               "recientes": {"canales": 25, "previstos": 40, "limite": 200, "mensajes": 900, "desde": "2026-01-01"},
               "channels_scanned": 25, "canales_sin_leer": ["fugas_a"], "descubrimiento": {"sin_hacer": 2},
               "esperas": {"veces": 1, "mayor_s": 55, "esperados_s": 0, "operaciones": ["abrir canales por su nombre"]},
               "consulta": estado.consulta(estado.PARCIAL, "x", 0, 40)}
        items = [item("AcmeChecker", "termino"), item("203.0.113.9", "ip"), item("otra.example", "dominio"),
                 item("ejemplo.com", "dominio")]
        with mock.patch.object(tg, "is_configured", return_value=True), mock.patch.object(tg, "session_exists", return_value=True), \
                mock.patch.object(tg, "run_telegram_mtproto", return_value=res) as correr:
            _h, est = vig.fuente_telegram(items, ["ejemplo.com"], ctx())
        # Los dominios propios, los primeros.
        self.assertEqual(correr.call_args.kwargs["terms"], ["ejemplo.com", "AcmeChecker", "otra.example", "203.0.113.9"])
        est["clave"] = "telegram"
        # Para dar algo por resuelto sigue pendiente…
        self.assertEqual((est["estado"], est["terminos_buscados"], len(est["terminos_pendientes"])), ("parcial", [], 4))
        self.assertIn("recientes de 25 de 40 canal(es)", est["motivo"])
        for dicho in ("fugas_a", "55 s", "2 búsqueda(s) de canales nuevos sin hacer"):
            self.assertIn(dicho, est["detalle"])
        # …pero no se cuenta como si nadie lo hubiera mirado.
        v = {"status": "ok", "coincidencias": [], "cobertura": [est]}
        fila = vig.sin_resultado(v)[0]
        self.assertEqual((fila["sin_buscar"], len(fila["solo_recientes"])), ([], 4))
        self.assertIn("Solo en mensajes recientes", vig.a_markdown(v))
        self.assertIn("Solo en mensajes recientes", vig.a_html(v))
        # Sin ningún canal leído sí es «sin buscar».
        res["recientes"] = {"canales": 0, "previstos": 40}
        with mock.patch.object(tg, "is_configured", return_value=True), mock.patch.object(tg, "session_exists", return_value=True), \
                mock.patch.object(tg, "run_telegram_mtproto", return_value=res):
            _h, est = vig.fuente_telegram(items, ["ejemplo.com"], ctx())
        self.assertEqual(len(vig.sin_resultado({"cobertura": [est]})[0]["sin_buscar"]), 4)


class TestEjecutar(SinEsperas):
    LISTA = {"terminos": ["AcmeChecker"], "ips": ["203.0.113.9"], "ja3": ["ab12" * 8], "correos": ["malo@ejemplo.org"]}

    def _ejecutar(self, fuentes, lista=None, **k):
        with mock.patch.object(vig, "FUENTES", fuentes), mock.patch.object(vig, "_tor_vivo", return_value=False):
            return vig.ejecutar(vig.normalizar(lista or {"terminos": ["AcmeChecker"]}), **k)

    def test_ip_huellas_e_identidades_van_a_la_vez_que_la_busqueda(self):
        juntas = threading.Barrier(4, timeout=5)        # si alguna va en serie, no se juntan las cuatro

        def llegar(valor):
            juntas.wait()
            return valor
        with mock.patch.object(vig, "enriquecer_ips", side_effect=lambda *_a: llegar({"fichas": {}})), \
                mock.patch.object(vig, "comprobar_ja3", side_effect=lambda *_a: llegar({"visto": 1})), \
                mock.patch.object(identidad, "investigar", side_effect=lambda *_a: llegar({"identidades": ["x"]})):
            r = self._ejecutar({"urlscan": lambda *_a: llegar(([], vig._estado("urlscan", ["AcmeChecker"])))}, self.LISTA)
        self.assertEqual((r["ja3"].get("visto"), r["identidades"]["identidades"], r["consulta"]["estado"]), (1, ["x"], estado.OK))

    def test_solo_la_fuente_github_espera_a_la_busqueda_de_la_organizacion(self):
        otras_hechas, orden, cerrojo = threading.Event(), [], threading.Lock()

        class Github:
            def resultado(self, espera=None):
                orden.append(("esperada", otras_hechas.wait(5), espera))
                raise RuntimeError("aunque falle, se busca")
        nombres = [f"otra{n}" for n in range(5)]

        def otra(*_a):
            with cerrojo:
                orden.append("otra")
                if orden.count("otra") == len(nombres):
                    otras_hechas.set()
            return [], vig._estado("otra", ["AcmeChecker"])
        # Con un solo hilo, la que espera no puede quedarse con el único que hay.
        with mock.patch.dict(os.environ, {"VIGILANCIA_HILOS": "1"}), \
                mock.patch.object(vig.requests, "get", return_value=R(200, {"items": [], "total_count": 0})) as pedir:
            r = self._ejecutar({"github": vig.fuente_github, **{n: otra for n in nombres}}, github=Github())
        self.assertEqual(orden[-1], ("esperada", True, vig.ESPERA_GITHUB_S))
        self.assertTrue(pedir.called)
        self.assertEqual(r["consulta"]["estado"], estado.OK)

    def test_una_contrasena_con_forma_de_dominio_no_llega_a_la_segunda_vuelta(self):
        from scripts.modules import telegram_mtproto as tg
        for clave in ("Verano2026.Madrid", "verano.madrid", "5f4dcc3b5aa765d61d8327deb882cf99"):
            # Los indicadores de una versión anterior (o de su caché) traían la contraseña como dominio.
            res = {"status": "ok", "terminos_completados": ["AcmeChecker"], "channels_scanned": 1, "consulta": estado.consulta(estado.OK),
                   "hits": [{"variante": "AcmeChecker", "fuente": "telegram/canal", "url": "https://t.me/canal/1",
                             "extracto": f"AcmeChecker ana@ejemplo.com:{clave} en malo.example",
                             "iocs": {"dominios": [clave.lower(), "malo.example"], "md5": [clave]}}]}
            pedidos, cache = [], vig.Cache()

            def urlscan(items, _p, _c, pedidos=pedidos):
                pedidos.extend(i["valor"] for i in items)
                return [], vig._estado("urlscan", [i["valor"] for i in items])
            with mock.patch.object(tg, "is_configured", return_value=True), mock.patch.object(tg, "session_exists", return_value=True), \
                    mock.patch.object(tg, "run_telegram_mtproto", return_value=res), mock.patch.object(vig, "Cache", return_value=cache):
                r = self._ejecutar({"telegram": vig.fuente_telegram, "urlscan": urlscan}, pivot=True)
            self.assertEqual(sorted(r["pivot"]["semillas"]), ["ejemplo.com", "malo.example"])
            self.assertEqual(sorted(pedidos), ["AcmeChecker", "ejemplo.com", "malo.example"])
            self.assertNotIn(clave.lower(), json.dumps([r, cache.datos]).lower())

    def test_el_corte_de_un_foro_no_separa_la_contrasena_de_su_correo(self):
        foro = {"name": "ForoA", "onion": "http://foro.example", "search_path": "/s?q={q}", "method": "search"}
        for relleno in range(60, 130, 3):
            html = f"<li>ana.maria@ejemplo.org:verano.madrid {'x' * relleno} AcmeChecker en venta con cuentas</li>"
            (h,) = df._extract_forum_hits(html, ["AcmeChecker"], foro, "u", False, "")
            self.assertNotIn("madrid", json.dumps(h), relleno)

    def test_una_contrasena_en_la_lista_no_se_busca_ni_se_repite(self):
        lista = vig.normalizar({"terminos": [f"ana@ejemplo.com:{CLAVE}", "acme config"], "usuarios": [f"ana:{CLAVE}", "live:.cid.1a2b3c4d"],
                                "correos": [f"ana@ejemplo.com:{CLAVE}"], "ips": ["2001:4860:4860::8a2e", f"ana:{CLAVE}"]})
        self.assertEqual([e["valor"] for e in vig.elementos(lista)], ["acme config", "live:.cid.1a2b3c4d", "2001:4860:4860::8a2e"])
        self.assertEqual(len(lista["descartados"]), 4)
        self.assertNotIn(CLAVE, json.dumps(lista))


# ============================================================
# Consultas compartidas con el escaneo de dominio
# ============================================================
class TestCompartido(SinEsperas):
    def test_hudson_con_200_sin_lista_no_es_no_infectado(self):
        for cuerpo, esperado in (({"message": "mantenimiento"}, None), ({"stealers": []}, [])):
            with mock.patch.object(vig.requests, "get", return_value=R(200, cuerpo)):
                self.assertEqual(vig._hudson("search-by-email", {"email": "a@ejemplo.com"}, vig.Cache()), esperado)

    def test_la_cuota_de_intelx_es_una_sola(self):
        with tempfile.TemporaryDirectory() as d:
            vigilancia = vig.Cache(d)               # ya abierta cuando el escaneo gasta
            with mock.patch.object(dw, "consultar_intelx", return_value={"registros": [], "consulta": estado.consulta(estado.OK)}):
                dw.intelx_del_dominio("cuota.example", "clave", d)
            self.assertEqual(vig.intelx_gastadas(vigilancia), 1)
            vig.intelx_apuntar(vigilancia)
            self.assertEqual(vig.intelx_gastadas(vig.Cache(d)), 2)


# ============================================================
# Caché
# ============================================================
class TestCache(unittest.TestCase):
    def test_dos_pasadas_no_se_pisan(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = vig.Cache(d), vig.Cache(d)
            a.guardar("github", "uno", 1)
            b.guardar("github", "dos", 2)
            a.volcar()
            b.volcar()
            c = vig.Cache(d)
            self.assertEqual((c.leer("github", "uno"), c.leer("github", "dos")), (1, 2))
            self.assertEqual(stat.S_IMODE(os.stat(c.ruta).st_mode), 0o600)

    def test_recuerda_lo_ultimo_de_intelx_pero_no_lo_da_por_de_hoy(self):
        with tempfile.TemporaryDirectory() as d:
            a = vig.Cache(d)
            a.guardar("intelx", "ejemplo.com", ["x"])
            a.guardar("foros", "A|ejemplo.com", ["x"])
            for e in a.datos.values():
                e["t"] -= 20 * 86400
            a.volcar()
            b = vig.Cache(d)
            self.assertIsNone(b.leer("intelx", "ejemplo.com"))
            self.assertEqual(b.ultimo("intelx", "ejemplo.com")[1], ["x"])
            self.assertGreater(b.ultimo("foros", "A|ejemplo.com")[0], 0)        # se sabe cuándo…
            self.assertIsNone(b.ultimo("foros", "A|ejemplo.com")[1])            # …pero no se guarda el contenido


# ============================================================
# Clases, descartes y lectura
# ============================================================
class TestClases(unittest.TestCase):
    LISTA = {"terminos": ["acme"], "dominios": ["ejemplo.com"], "ips": ["203.0.113.9"]}

    def test_separa_lo_nuestro_de_lo_del_atacante(self):
        ip = coincidencia("203.0.113.9", "ip", "github", "github:código", "https://github.com/x/y", "bloquear 203.0.113.9")
        suelta = coincidencia("acme", "termino", "telegram", texto="muebles acme en oferta", verificado=False, nota="sin contexto")
        relacionada = coincidencia("acme", "termino", "telegram", texto="acme ejemplo.com hoy", verificado=False, nota="sin contexto")
        buena = coincidencia()
        self.assertEqual([vig.clase_de(h, ["ejemplo.com"]) for h in (ip, suelta, relacionada, buena)],
                         ["actor", "mencion", "pista", "propia"])
        md = vig.a_markdown({"status": "ok", "coincidencias": [ip, buena], "cobertura": []})
        self.assertIn("Sobre nosotros: coincidencias verificadas (1)", md)
        self.assertIn("Sobre los atacantes", md)

    def test_descartar_no_borra_y_no_calla_una_fuga(self):
        lista = vig.normalizar({**self.LISTA, "descartar": [{"canal": "@canal_a", "motivo": "tienda homónima"}, {"patron": "x"}, "basura"]})
        self.assertEqual(len(lista["descartar"]), 1)
        self.assertEqual(len(lista["descartados"]), 2)              # las reglas mal escritas se dicen
        normal = coincidencia()
        con_clave = coincidencia(url="https://t.me/canal_a/2", texto=f"AcmeChecker ana@ejemplo.com:{CLAVE}")
        quedan, revisadas = vig.separar_revisadas([normal, con_clave], lista["descartar"])
        self.assertEqual([h["id"] for h in quedan], [con_clave["id"]])
        self.assertEqual(revisadas[0]["descartada_por"]["motivo"], "tienda homónima")

    def test_contexto_obligatorio(self):
        lista = vig.normalizar({**self.LISTA, "contexto_obligatorio": {"Acme": "cupones"}})
        h1, h2 = (coincidencia("acme", texto=t) for t in ("cocinas acme baratas", "acme cupones cuentas"))
        vig.aplicar_contexto([h1, h2], lista["contexto_obligatorio"])
        self.assertEqual((h1["verificado"], h2["verificado"]), (False, True))
        self.assertEqual(vig.clase_de(h1, [], lista["contexto_obligatorio"]), "mencion")

    def test_sin_coincidencias_no_se_afirma_si_falto_mirar(self):
        cob = [vig._estado("Foros", [], ["acme"], "error", "caídos")]
        md = vig.a_markdown({"status": "ok", "coincidencias": [], "cobertura": cob})
        self.assertIn("incompleta en: Foros", md)
        self.assertNotIn("✅", md)

    def test_un_extracto_ajeno_no_mete_html_ni_enlaces(self):
        h = coincidencia(texto="AcmeChecker <img src=x> [pulsa](http://malo.example) | fin")
        md = vig.a_markdown({"status": "ok", "coincidencias": [h], "cobertura": []})
        self.assertNotIn("<img", md)
        self.assertNotIn(" [pulsa]", md)

    def test_varias_caras_de_una_fuente_no_suben_el_grado(self):
        hs = [coincidencia(capa="github", fuente=f, url=f"https://github.com/{n}") for n, f in enumerate(("github:código", "github:repositorio"))]
        una = [dict(h) for h in hs[:1]]
        self.assertEqual(vig.graduar(hs)[0]["grado"], vig.graduar(una)[0]["grado"])

    def test_la_marca_de_un_dominio_co_uk(self):
        self.assertEqual(vig._marca(["app.acme.co.uk", "acme.com"]), {"acme"})

    def test_ja3_de_herramienta_corriente(self):
        ja3 = "a" * 32
        h = coincidencia(ja3, "ja3", "github", "github:código", texto=f"{ja3}: python-requests/2.31")
        self.assertEqual(vig.herramientas_ja3(ja3, [h]), ["python requests"])
        t = vig.texto_ja3({"estado": "ok", "coincidencias": {}, "herramientas_comunes": {ja3: ["python requests"]}}, ja3)
        self.assertIn("no identifica a nadie", t)
        self.assertIn("no se ha podido", vig.texto_ja3({"estado": "no disponible (HTTP 500)"}, ja3))


class TestJa3YIp(SinEsperas):
    def test_una_lista_vacia_es_un_fallo(self):
        with mock.patch.object(vig.requests, "get", return_value=R(200, texto="<html>mantenimiento</html>")):
            r = vig.comprobar_ja3(["a" * 32])
        self.assertIn("no disponible", r["estado"])
        self.assertFalse(estado.comprobado(r))

    def test_abuseipdb_caido_no_deja_la_ip_a_cero(self):
        c = vig.Cache()
        c.guardar("ip", "203.0.113.9", {"abuseipdb": {"denuncias": 7, "nota": 50}, "fuentes": ["AbuseIPDB"], "sin_datos": []})
        c.datos["ip|203.0.113.9"]["t"] -= 2 * 86400
        with mock.patch.dict(os.environ, {"ABUSEIPDB_API_KEY": "x"}), mock.patch.object(vig.requests, "get", return_value=R(429, {})):
            f = vig.enriquecer_ip("203.0.113.9", c)
            g = vig.enriquecer_ip("203.0.113.10", c)
        self.assertEqual(f["resumen"]["denuncias"], 7)
        self.assertIn("dato del", vig.texto_denuncias(f))
        self.assertEqual(vig.texto_denuncias(g), "sin comprobar")


# ============================================================
# Orquestación y memoria
# ============================================================
class TestOrquestacion(unittest.TestCase):
    def test_estado_de_cada_fuente(self):
        def falla(*_a):
            raise RuntimeError("https://api.example/?token=SUPERSECRETO")
        fuentes = {"github": falla, "leaksites": vig.fuente_leaksites}
        with mock.patch.object(vig, "FUENTES", fuentes):
            r = vig.buscar([item("AcmeChecker", "termino")], usar_tor=False)
        est = {c["clave"]: c["consulta"]["estado"] for c in r["cobertura"]}
        self.assertEqual(est, {"github": estado.NO_COMPROBADO, "leaksites": estado.OMITIDO})
        self.assertNotIn("SUPERSECRETO", json.dumps(r))
        self.assertEqual(r["consulta"]["estado"], estado.NO_COMPROBADO)

    def test_una_fuente_colgada_no_retiene_la_pasada(self):
        parar = threading.Event()
        self.addCleanup(parar.set)
        with mock.patch.object(vig, "FUENTES", {"github": lambda *_a: parar.wait(15)}), \
                mock.patch.dict(os.environ, {"VIGILANCIA_LIMITE_S": "0.5"}):
            t0 = time.monotonic()
            r = vig.buscar([item("AcmeChecker", "termino")], usar_tor=False)
        self.assertLess(time.monotonic() - t0, 6)
        self.assertIn("no terminó", r["cobertura"][0]["motivo"])

    def test_si_la_memoria_falla_se_dice(self):
        from scripts.modules import intel_store
        res = {"status": "ok", "coincidencias": [coincidencia()], "resumen": []}
        with mock.patch.object(intel_store, "persist_and_enrich", side_effect=lambda g, *_a: g), mock.patch.object(vig.time, "sleep"):
            vig.registrar(res, "/no/importa")
        self.assertEqual(res["registro"]["estado"], "error")
        self.assertNotIn("nueva", res["coincidencias"][0])

    def test_un_fallo_en_las_fichas_de_ip_no_tumba_la_pasada(self):
        with mock.patch.object(vig, "FUENTES", {"github": lambda *_a: ([], vig._estado("GitHub", ["203.0.113.9"]))}), \
                mock.patch.object(vig, "enriquecer_ips", side_effect=RuntimeError("caído")), \
                mock.patch.dict(os.environ, {"VIGILANCIA_IDENTIDAD": "0"}), tempfile.TemporaryDirectory() as d:
            r = vig.ejecutar(vig.normalizar({"ips": ["203.0.113.9"]}), usar_tor=False, cache_dir=d)
        self.assertEqual(r["status"], "ok")
        self.assertEqual(r["ips"]["consulta"]["estado"], estado.NO_COMPROBADO)
        self.assertEqual(r["ips"]["fichas"], {})

    def test_una_segunda_pasada_del_dia_no_la_vuelve_conocida(self):
        with tempfile.TemporaryDirectory() as d:
            for ts, esperado in (("2026-01-07 07:00:00", True), ("2026-01-07 19:00:00", True), ("2026-01-08 07:00:00", False)):
                res = vig.registrar({"status": "ok", "coincidencias": [coincidencia()], "resumen": [], "elementos": []}, d, ts)
                self.assertEqual(res["registro"]["estado"], "ok")
                self.assertEqual(res["coincidencias"][0]["nueva"], esperado, ts)

    def test_reintentar_y_volver_a_fallar_no_borra_lo_que_habia(self):
        its = [item("AcmeChecker", "termino")]
        previo = {"status": "ok", "coincidencias": [coincidencia(capa="foros", fuente="foro:A", url="http://a.example/1")],
                  "cobertura": [{**vig._estado("Foros", ["AcmeChecker"]), "clave": "foros"}]}
        parcial = {"status": "ok", "coincidencias": [], "cobertura": [{**vig._estado("Foros", [], ["AcmeChecker"], "error", "caído"), "clave": "foros"}]}
        r = vig.fusionar(previo, parcial, ["foros"], its, [])
        self.assertEqual((len(r["coincidencias"]), r["cobertura"][0]["estado"]), (1, "ok"))

    def test_no_pivota_sobre_dominios_que_salen_en_todas_partes(self):
        h = coincidencia(iocs={"dominios": ["github.com", "malo.example"]})
        self.assertEqual([s["valor"] for s in vig.semillas_pivot({"coincidencias": [h]}, vig.normalizar({"terminos": ["AcmeChecker"]}))],
                         ["malo.example"])


class TestIdentidad(unittest.TestCase):
    def test_dice_el_motivo_y_no_lo_guarda_para_todo_el_dia(self):
        c = vig.Cache()
        with mock.patch.object(identidad, "_get", return_value=R(429, {})), mock.patch.object(identidad.time, "sleep"):
            r = identidad.investigar([], ["alias_prueba"], c)
        self.assertIn("429", r["identidades"][0]["filas"][0]["detalle"])
        self.assertEqual(r["consulta"]["estado"], estado.NO_COMPROBADO)
        self.assertIsNone(c.leer("identidad", "alias_prueba"))

    def test_un_perfil_aproximado_no_es_grado_b(self):
        def get(url, *_a, **_k):
            if "search/users" in url:
                return R(200, {"items": [{"login": "otro", "html_url": "https://github.com/otro"}]})
            if "/users/otro" in url:
                return R(200, {"email": None})
            return R(200, {"total_count": 1, "items": [{"html_url": "u", "commit": {"author": {"email": "distinto@otro.example"}}}]})
        with mock.patch.object(identidad, "_get", side_effect=get), mock.patch.object(identidad.time, "sleep"), \
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": "x"}):
            perfil, commits = identidad.github_por_correo("ana@ejemplo.com")
        self.assertEqual((perfil["grado"], commits["estado"]), ("D", "no existe"))


# ============================================================
# Pasada diaria e informe de incidente
# ============================================================
class TestDiario(unittest.TestCase):
    HUDSON = {"status": "success", "employees": 0, "users": 3, "urls": [], "urls_todas": [], "por_acceso": []}

    def _pasada(self, d, dia, vigilancia, hudson=None, telegram=None):
        real = time.strftime
        fijas = {"%Y-%m-%d %H:%M:%S": f"2026-01-{dia:02d} 07:30:00", "%d-%m-%Y": f"{dia:02d}-01-2026", "%Hh%M": "07h30"}
        tg = telegram or {"hits": [], "mode": "mtproto"}
        with mock.patch.object(dw, "check_hudson_rock", return_value=dict(hudson or self.HUDSON)), \
                mock.patch.object(dw, "search_telegram", **({"side_effect": tg} if isinstance(tg, Exception) else {"return_value": tg})), \
                mock.patch.object(vig, "ejecutar", side_effect=vigilancia), \
                mock.patch.object(diario, "reputacion", return_value={"status": "sin_ips"}), \
                mock.patch.object(diario.time, "strftime", side_effect=lambda f, *a: fijas.get(f) or real(f, *a)):
            return diario.ejecutar(["ejemplo.com"], d, lista=vig.normalizar({"terminos": ["AcmeChecker"]}), usar_tor=False)

    @staticmethod
    def _vig(hits, *cobertura):
        return lambda *a, **k: {"status": "ok", "coincidencias": [dict(h) for h in hits], "resumen": [], "elementos": [],
                                "cobertura": list(cobertura)}

    def test_un_fallo_cambia_el_codigo_de_salida(self):
        with tempfile.TemporaryDirectory() as d:
            r = self._pasada(d, 7, RuntimeError("disco lleno"))
            self.assertEqual(r["codigo_salida"], diario.SALIDA_CON_FALLOS)
            self.assertIn("disco lleno", " ".join(r["fallos"]))
            self.assertIn("NO se ha podido mirar", diario.a_markdown(r))
            r = self._pasada(d, 7, self._vig([]))
            self.assertEqual((r["codigo_salida"], r["fallos"]), (0, []))
            r = self._pasada(d, 7, self._vig([]), hudson={"status": "http_429"})
            self.assertEqual(r["codigo_salida"], diario.SALIDA_CON_FALLOS)
            r = self._pasada(d, 7, self._vig([]), telegram=RuntimeError("caído"))
            self.assertEqual(r["codigo_salida"], diario.SALIDA_CON_FALLOS)
            self.assertIn("sin comprobar", diario.a_markdown(r))

    def test_los_pastes_sin_buscador_no_avisan_cada_dia(self):
        with tempfile.TemporaryDirectory() as d:
            est = {**vig._estado("Pastes", [], ["AcmeChecker"], "error", "sin buscador"), "clave": "pastes"}
            r = self._pasada(d, 7, self._vig([], est))
        self.assertEqual(r["codigo_salida"], 0)
        self.assertTrue(any("Pastes" in i for i in r["incompletas"]))

    def test_una_fuente_que_ayer_fallo_no_inventa_novedades(self):
        h = coincidencia()
        with tempfile.TemporaryDirectory() as d:
            self._pasada(d, 6, self._vig([h]))
            self._pasada(d, 7, self._vig([]))           # ayer la fuente no contestó
            r = self._pasada(d, 8, self._vig([h]))
            self.assertEqual((r["novedades"], r["codigo_salida"]), (0, 0))
            nueva = coincidencia(url="https://t.me/canal_a/2")
            r = self._pasada(d, 9, self._vig([h, nueva]))
            self.assertEqual(r["codigo_salida"], diario.SALIDA_CON_NOVEDADES)
            self.assertEqual([c["id"] for c in r["novedades_detalle"][0]["coincidencias"]], [nueva["id"]])

    def test_telegram_caido_ayer_no_inventa_novedades(self):
        tg = {"hits": [{"url": "https://t.me/c/1", "extracto": f"ana@ejemplo.com:{CLAVE}"}], "mode": "mtproto"}
        with tempfile.TemporaryDirectory() as d:
            r = self._pasada(d, 6, self._vig([]), telegram=tg)
            self.assertNotIn(CLAVE, json.dumps(r))
            self._pasada(d, 7, self._vig([]), telegram=RuntimeError("caído"))
            self.assertEqual(self._pasada(d, 8, self._vig([]), telegram=tg)["novedades"], 0)

    def test_reputacion_dice_que_ip_no_se_consultaron(self):
        ips = {f"203.0.113.{n}": ["a.ejemplo.com"] for n in range(3)}
        resp = [R(200, {"data": {"totalReports": 0}}), R(200, texto="<html>"), R(429, {})]
        with mock.patch.dict(os.environ, {"ABUSEIPDB_API_KEY": "x"}), mock.patch.object(diario.requests, "get", side_effect=resp):
            r = diario.reputacion(ips)
        self.assertEqual((r["status"], r["sin_consultar"]), ("ok", ["203.0.113.1", "203.0.113.2"]))
        self.assertEqual(r["consulta"]["estado"], estado.PARCIAL)
        self.assertIn("429", r["consulta"]["motivo"])


class TestInformeIncidente(unittest.TestCase):
    def _texto(self, v, dominios=None):
        return informe_incidente.a_markdown(informe_incidente.bloques(
            {"fecha": "07-01-2026", "vigilancia": v, "correos": {}, "dominios": dominios or {}, "origen": {}}))

    def test_dice_lo_que_recorta_y_lo_que_no_se_pudo_mirar(self):
        citas = [coincidencia("203.0.113.9", "ip", "github", "github:código", f"https://github.com/x/{n}", "bloquear 203.0.113.9")
                 for n in range(65)]
        v = {"status": "ok", "coincidencias": citas, "elementos": [], "cobertura": [vig._estado("Foros", [], ["x"], "error", "caídos")],
             "ja3": {"comprobadas": ["a" * 32], "estado": "no disponible (HTTP 500)", "coincidencias": {}},
             "ips": {"fichas": {"203.0.113.9": {"resumen": {"denuncias": 0}}}}}
        t = self._texto(v, {"ejemplo.com": {"threat_intel": {}}})
        self.assertIn("Y 5 cita(s) más", t)
        self.assertIn("INCOMPLETA en: Foros", t)
        self.assertIn("SIN COMPROBAR", t)
        self.assertIn("no se ha podido cotejar", t)
        self.assertNotIn("0 (nota", t)

    def test_nombra_lo_que_solo_se_vio_en_mensajes_recientes(self):
        est = {**vig._estado("Telegram", [], ["AcmeChecker", "otra.example"], "parcial", "tiempo"), "terminos_recientes": ["AcmeChecker"]}
        t = self._texto({"status": "ok", "coincidencias": [], "elementos": [], "cobertura": [est]})
        self.assertIn("otra.example; falta el historial, sí vistos en mensajes recientes: AcmeChecker", t)

    def test_salen_los_cambios_de_reputacion(self):
        cambio = {"severidad": "critica", "categoria": "Reputación de IPs propias", "titulo": "La IP propia 203.0.113.9 ha sido denunciada"}
        # Con la forma real del JSON de un escaneo.
        con = {"changes_since_last_scan": {"status": "ok", "amenazas": {"cambios": [cambio]}}}
        self.assertIn("203.0.113.9 ha sido denunciada", self._texto({}, {"ejemplo.com": con}))
        self.assertIn("no se sabe qué hay de nuevo", self._texto({}, {"ejemplo.com": {}}))

    def test_avisa_a_quien_ha_salido_en_los_escaneos(self):
        motivo = {"que": "Su correo y una contraseña aparecen en una lista publicada", "detalle": "alarma 1", "que_hacer": "Cambiarla."}
        d = {"threat_intel": {"personas_a_avisar": [{"correo": "ana@ejemplo.com", "nombre": "Ana", "motivos": [motivo]}]}}
        t = self._texto({}, {"ejemplo.com": d, "ejemplo.org": d}).split("## 8.")[1]
        self.assertEqual(t.count("ana@ejemplo.com"), 1)                        # una vez aunque salga en dos dominios
        self.assertIn("no se ha comprobado ninguna", t)                       # y de la lista de cuentas no se afirma nada
        self.assertNotIn("Ninguna cuenta", t)

    def test_el_texto_ajeno_no_cuela_enlaces_en_markdown(self):
        cambio = {"severidad": "alta", "categoria": "Reputación de IPs propias", "titulo": "t",
                  "evidencia": ["[ver](https://malo.example/x) <img src=x>"]}
        t = self._texto({}, {"ejemplo.com": {"changes_since_last_scan": {"status": "ok", "amenazas": {"cambios": [cambio]}}}})
        self.assertIn("malo.example", t)
        self.assertNotIn("[ver](", t)
        self.assertNotIn("<img", t)


if __name__ == "__main__":
    unittest.main()
