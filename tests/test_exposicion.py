"""Pruebas de la exposición: brechas, dark web, leak sites, infostealers y grafo.

Sin red: todo lo que saldría fuera está simulado. Casi todas comprueban lo mismo
desde sitios distintos: que «no se pudo mirar» no se lea como «no hay nada», y que
una empresa que se llama parecido no se confunda con la nuestra.
"""
import base64
import hashlib
import json
import os
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.modules import browser_fetch, darkweb_monitor, estado, exposure, onion_selfheal, tor_utils  # noqa: E402
from scripts.modules import darkweb_forums as df, darkweb_sources as dw, telegram_web  # noqa: E402
from scripts.modules import entities  # noqa: E402

D = "acme.com"


def onion(semilla: str) -> str:
    """Dirección .onion v3 inventada, pero con su suma de comprobación correcta."""
    clave = hashlib.sha256(semilla.encode()).digest()
    suma = hashlib.sha3_256(b".onion checksum" + clave + b"\x03").digest()[:2]
    return base64.b32encode(clave + suma + b"\x03").decode().lower() + ".onion"


MOTOR, OTRO, TERCERO = onion("motor"), onion("otro"), onion("tercero")


class Resp:
    def __init__(self, cuerpo="", status=200, headers=None):
        self._json = cuerpo
        self.status_code = status
        self.text = cuerpo if isinstance(cuerpo, str) else json.dumps(cuerpo)
        self.headers = headers or {"content-type": "application/json"}

    def json(self):
        if isinstance(self._json, str):
            raise ValueError("no es JSON")
        return self._json

    def close(self):
        pass


def monitor(**kw):
    with mock.patch.object(exposure, "_tor_available", return_value=kw.pop("tor", False)), \
            mock.patch.dict(os.environ, kw.pop("env", {}), clear=False):
        for v in ("HIBP_API_KEY", "INTELX_API_KEY", "URLSCAN_API_KEY", "GITHUB_TOKEN", "PASTEBIN_API_KEY",
                  "LEAKCHECK_API_KEY", "DEHASHED_API_KEY"):
            if v not in kw.get("claves", {}):
                os.environ.pop(v, None)
        kw.pop("claves", None)
        return exposure.ExposureMonitor(D, **kw)


class Base(unittest.TestCase):
    def setUp(self):
        dw.olvidar_memoria()
        self.addCleanup(dw.olvidar_memoria)
        self.dir = tempfile.mkdtemp()
        p = mock.patch.object(time, "sleep")
        p.start()
        self.addCleanup(p.stop)


# ============================================================
# Quién es la empresa y quién se llama parecido
# ============================================================
class TestIdentidad(Base):
    def test_marca_de_un_dominio(self):
        self.assertEqual([dw.marca_de(d) for d in ("acme.com", "app.acme.com", "acme.co.uk", "www.acme.com.br")],
                         ["acme"] * 4)
        self.assertEqual(dw._domain_variants("app.acme.com")[2], "acme")      # antes, «app»

    def test_dominios_de_otros(self):
        for t in ("visita acme.com.br hoy", "otra-acme.com", "hacme.com", "acme.community"):
            self.assertEqual(dw._buscar_variante(t, D), -1, t)
        for t in ("acme.com", "app.acme.com", "http://acme.com/x", "leak-acme.com.sql", "acme.com.gz", "x@acme.com",
                  "vendo acme.com. Precio"):
            self.assertGreaterEqual(dw._buscar_variante(t, D), 0, t)

    def test_tipo_de_mencion(self):
        self.assertEqual(dw.tipo_mencion("ACME.COM 120 GB", D), "dominio")
        self.assertEqual(dw.tipo_mencion("Acme Fontaneros S.L.", D), "marca")
        self.assertEqual(dw.tipo_mencion("acmespa", D), "")

    def test_host_propio(self):
        self.assertTrue(dw.es_host_propio("https://app.acme.com/x", D))
        for u in ("hacme.com", "acme.com.malo.net", "https://malo.net/acme.com"):
            self.assertFalse(dw.es_host_propio(u, D), u)


# ============================================================
# Direcciones .onion y lectura por Tor
# ============================================================
class TestTor(Base):
    def test_onion_valida(self):
        self.assertTrue(tor_utils.onion_valida(f"http://sub.{OTRO}/ruta?x=1"))
        errata = ("a" if OTRO[0] != "a" else "b") + OTRO[1:]
        for mala in (errata, "a" * 57 + ".onion", "abcdefghij234567.onion", "acme.com", "", None):
            self.assertFalse(tor_utils.onion_valida(mala), mala)

    def test_todas_las_direcciones_del_codigo_pueden_existir(self):
        import re
        carpeta = os.path.dirname(dw.__file__)
        for nombre in ("darkweb_sources.py", "darkweb_monitor.py", "exposure.py"):
            with open(os.path.join(carpeta, nombre), encoding="utf-8") as fh:
                for o in re.findall(r"[a-z0-9]{16,}\.onion", fh.read()):
                    self.assertTrue(tor_utils.onion_valida(o), f"{nombre}: {o}")

    def test_motivo_del_fallo(self):
        s = mock.Mock(headers={}, proxies={})
        s.request.return_value = Resp("", 404)
        info = {}
        self.assertIsNone(tor_utils.request_with_retry(s, "http://x/", retries=0, info=info))
        self.assertEqual(info["motivo"], "HTTP 404")

    def test_tope_de_lectura(self):
        r = mock.Mock()
        r.iter_content.return_value = iter([b"a" * 1000] * 100)
        self.assertTrue(tor_utils.leer_con_tope(r, 10, max_bytes=5000))
        self.assertEqual(len(r._content), 5000)
        r.close.assert_called_once()


class TestNavegador(Base):
    def test_no_reutiliza_el_navegador_de_otra_via(self):
        with mock.patch.object(browser_fetch, "_INSTANCE", None):
            directo = browser_fetch.get_fetcher(use_tor=False)
            por_tor = browser_fetch.get_fetcher(use_tor=True)
            self.assertTrue(por_tor.use_tor)
            self.assertIsNot(directo, por_tor)
            self.assertIs(browser_fetch.get_fetcher(use_tor=True), por_tor)


# ============================================================
# Motores .onion
# ============================================================
class TestMotores(Base):
    PLANTILLA = f"http://{MOTOR}/search?q={{q}}"

    def _res(self, html, variantes=(D, f"@{D}")):
        return dw._resultados_de_motor(html, "M", self.PLANTILLA, list(variantes), D)

    def test_direccion_recortada(self):
        # Excavator: enlaza por una redirección propia y enseña la dirección recortada.
        corta = f"{OTRO[:12]}........{OTRO[-13:]}"
        html = f"""<div class="mx-auto"><h6><a href="http://{MOTOR}/out/x">Base de datos</a></h6> {corta}/
                   <p class="text-truncate">volcado de acme.com con claves</p><hr></div>"""
        hits = self._res(html)
        self.assertEqual(len(hits), 1)
        self.assertIn(corta, hits[0]["enlace"])

    def test_extracto_largo_de_un_solo_destino(self):
        relleno = "texto de la página " * 260            # Excavator: unos 5.000 caracteres
        corta = f"http://{OTRO[:12]}........{OTRO[-13:]}/"
        uno = f'<div><h6><a href="http://{MOTOR}/out/x">T</a></h6> {corta} <p>{relleno} acme.com {relleno}</p></div>'
        hits = self._res(uno)
        self.assertEqual(len(hits), 1)
        self.assertIn(D, hits[0]["texto"])               # el recorte enseña la mención
        # Con varios destinos no se sabe cuál es: es la página, no un resultado.
        self.assertEqual(self._res(uno.replace(corta, f"{corta} http://{TERCERO}/")), [])

    def test_resaltado_del_termino(self):
        html = f'<li><a href="http://{OTRO}/">Volcado</a><p>claves de <b>acme</b>.com en venta</p></li>'
        self.assertEqual(len(self._res(html)), 1)

    def test_eco_de_la_busqueda_no_es_resultado(self):
        html = f'<div>Your search for "acme.com" returned 0 results. <a href="http://{OTRO}/">Anuncio</a></div>'
        self.assertEqual(self._res(html), [])

    def test_sin_respuesta_no_es_cero_resultados(self):
        with mock.patch.object(dw, "request_with_retry", return_value=None):
            self.assertIsNone(dw._search_one_tor_engine(("M", self.PLANTILLA, D)))

    def _buscar(self, pagina):
        """`pagina(url)` → texto o None."""
        def pedir(_s, url, **kw):
            t = pagina(url)
            return None if t is None else Resp(t)
        motores = [("A", f"http://{MOTOR}/?q={{q}}"), ("B", f"http://{TERCERO}/?q={{q}}")]
        with mock.patch.object(dw, "TOR_SEARCH_ENGINES", motores), \
                mock.patch.object(dw, "request_with_retry", side_effect=pedir) as p, \
                mock.patch.object(dw, "_tor_session", return_value=mock.Mock()):
            return dw.buscar_en_motores(D), p, dw.buscar_en_motores(D)

    def test_busqueda_de_control(self):
        # A funciona; B contesta siempre su portada: su «0 resultados» no vale.
        def pagina(url):
            if MOTOR in url and "bitcoin" in url:
                return f'<li><a href="http://{OTRO}/">bitcoin mixer</a></li>'
            return "<html>portada</html>"
        r, _p, _ = self._buscar(pagina)
        estados = {m["motor"]: m["estado"] for m in r["motores"]}
        self.assertEqual(estados, {"A": "ok", "B": "sin_busqueda"})
        self.assertEqual(r["consulta"]["estado"], estado.PARCIAL)

    def test_todos_caidos(self):
        r, p, _ = self._buscar(lambda u: None)
        self.assertEqual(r["consulta"]["estado"], estado.NO_COMPROBADO)
        self.assertEqual(p.call_count, 2)        # a un motor caído no se le insiste, ni se repite la búsqueda

    def test_pivoting_no_envia_contrasenas(self):
        pedidas = []

        def pedir(_s, url, **kw):
            pedidas.append(url)
            return Resp("")
        with mock.patch.object(dw, "request_with_retry", side_effect=pedir), \
                mock.patch.object(dw, "_token_formulario", return_value=""):
            dw.search_terms_in_tor_engines(["ana@acme.com:Secreta1", "ana@acme.com"])
        self.assertTrue(pedidas)
        self.assertFalse([u for u in pedidas if "Secreta1" in u])
        self.assertEqual(len(pedidas), len(dw.TOR_SEARCH_ENGINES))      # y sin repetir el correo


# ============================================================
# Leak sites de ransomware
# ============================================================
class TestLeaksites(Base):
    GRUPOS = [
        {"name": "ficheros", "locations": [{"available": True, "fqdn": OTRO, "type": "Files", "slug": ""}]},
        {"name": "grupo", "locations": [
            {"available": True, "fqdn": MOTOR, "type": "DLS", "slug": f"http://{MOTOR}/leaks"},
            {"available": True, "fqdn": TERCERO, "type": "Chat", "slug": ""},
            {"available": False, "fqdn": onion("caido"), "type": "DLS", "slug": ""},
            {"available": True, "fqdn": "a" * 56 + ".onion", "type": "DLS", "slug": ""}]}]

    def _sitios(self, n):
        return [{"group": f"g{i}", "onion": onion(f"s{i}"), "url": f"http://{onion(f's{i}')}/", "type": "DLS"}
                for i in range(n)]

    def _escanear(self, sitios, paginas, **kw):
        ses = mock.Mock()
        ses.get.side_effect = lambda url, **k: paginas(url)
        with mock.patch.object(dw, "get_ransomware_onion_sites", return_value=sitios), \
                mock.patch.object(dw, "_tor_session", return_value=ses):
            return dw.scan_all_ransomware_leaksites(D, **kw), ses

    def test_pagina_de_victimas_y_orden(self):
        with mock.patch.object(dw, "json_publico", return_value=(self.GRUPOS, "")):
            s = dw.get_ransomware_onion_sites()
        # La página donde publica, no la portada; sin chats, caídos ni direcciones imposibles.
        self.assertEqual([x["url"] for x in s], [f"http://{MOTOR}/leaks", f"http://{OTRO}"])

    def test_cuenta_los_leidos_y_no_los_de_la_lista(self):
        s = self._sitios(4)
        largo = "<p>" + "víctima publicada " * 30 + "</p>"
        pags = {s[0]["url"]: Resp(largo), s[1]["url"]: Resp("", 503), s[2]["url"]: Resp("<title>Just a moment</title>"),
                s[3]["url"]: Resp("<div id='app'></div>")}
        r, _ = self._escanear(s, pags.get)
        self.assertEqual((r["scanned"], r["total"], r["hits"]), (1, 4, []))
        self.assertEqual(r["consulta"]["estado"], estado.PARCIAL)
        for t in ("sin respuesta", "captcha", "sin contenido"):
            self.assertIn(t, r["consulta"]["motivo"])

    def test_homonimo_va_aparte(self):
        s = self._sitios(2)
        pags = {s[0]["url"]: Resp("<h3>Acme Fontaneros</h3> 30 GB"), s[1]["url"]: Resp("<h3>acme.com</h3> 30 GB")}
        r, _ = self._escanear(s, pags.get)
        self.assertEqual([h["grupo"] for h in r["hits"]], ["g1"])
        self.assertEqual([h["grupo"] for h in r["a_revisar"]], ["g0"])

    def test_una_sola_descarga_para_todos(self):
        s = self._sitios(3)
        largo = Resp("<p>" + "otra empresa cualquiera " * 30 + "</p>")
        ses = mock.Mock()
        ses.get.return_value = largo
        with mock.patch.object(dw, "get_ransomware_onion_sites", return_value=s), \
                mock.patch.object(dw, "_tor_session", return_value=ses):
            dw.scan_all_ransomware_leaksites(D)
            dw.scan_all_ransomware_leaksites("ejemplo.com")
            rec = dw.paginas_leaksites("vigilancia")
        self.assertEqual(ses.get.call_count, 3)
        self.assertEqual(len(rec["paginas"]), 3)

    def test_rotacion(self):
        """Lo que no cupo en un escaneo va primero en el siguiente."""
        marcas = {}
        falso = types.ModuleType("scripts.modules.rotacion")
        falso.orden_por_antiguedad = lambda n, el, c=None: sorted(el, key=lambda e: marcas.get((n, e), 0))
        falso.marcar = lambda n, el, c=None: marcas.update({(n, e): 1 for e in el})
        s = self._sitios(4)
        with mock.patch.dict(sys.modules, {"scripts.modules.rotacion": falso}):
            _, a = self._escanear(s, lambda u: Resp("x"), max_sites=2, cache_dir=self.dir)
            dw.olvidar_memoria()
            _, b = self._escanear(s, lambda u: Resp("x"), max_sites=2, cache_dir=self.dir)
        vistos = {c.args[0] for c in a.get.call_args_list} | {c.args[0] for c in b.get.call_args_list}
        self.assertEqual(vistos, {x["url"] for x in s})


# ============================================================
# Víctimas de ransomware
# ============================================================
class TestVictimas(Base):
    def _ransomlook(self, posts=(), recientes=(), catalogo=()):
        def api(url, cabeceras=None, params=None, timeout=25):
            if url.endswith("/api/posts"):
                self.assertEqual(params, {"days": dw.RANSOMLOOK_DIAS})
                return {"posts": list(posts)}, ""
            return (list(recientes) if "recent" in url else list(catalogo)), ""
        return mock.patch.object(dw, "json_publico", side_effect=api)

    def test_campos_reales_de_ransomlook(self):
        posts = [{"group_name": "g", "post_title": "acme.com", "discovered": "2026-02-01 10:00:00"},
                 {"group_name": "g", "post_title": "Acme Fontaneros", "discovered": "2026-03-01"},
                 {"group_name": "g", "post_title": "hacme.com", "discovered": "2026-04-01"}]
        with self._ransomlook(posts, [{"group_name": "h", "post_title": "Otra", "description": "proveedor de acme.com"}]):
            r = dw.buscar_ransomlook(D)
        self.assertEqual([(h["victima"], h["coincidencia"]) for h in r["hits"]],
                         [("acme.com", "dominio"), ("Otra", "mencion")])
        self.assertEqual([h["victima"] for h in r["a_revisar"]], ["Acme Fontaneros"])
        self.assertEqual(r["desde"], "2026-02-01")
        self.assertEqual(r["consulta"]["estado"], estado.OK)

    def test_ransomlook_caido(self):
        with mock.patch.object(dw, "json_publico", return_value=(None, "HTTP 502")):
            self.assertEqual(dw.buscar_ransomlook(D)["consulta"]["estado"], estado.NO_COMPROBADO)

    def _capa4(self, victimas, ataques=(), malti=None, estado_http=200):
        def get(url, **kw):
            if estado_http != 200:
                return Resp("", estado_http)
            return Resp(list(victimas) if "victims" in url else list(ataques) if "cyber" in url
                        else {"posts": []} if "posts" in url else [])
        m = monitor()
        m.session = mock.Mock()
        m.session.get.return_value = Resp(malti or {"classification": "neutral"})
        with mock.patch("requests.get", side_effect=get) as g:
            return m.layer_ransomware(), g, m

    def test_nombre_parecido_no_es_critico(self):
        r, _, _ = self._capa4([{"post_title": "Acme Fontaneros", "website": "acme-fontaneros.es", "group_name": "g"},
                               {"post_title": "Pharmacmedia", "website": "pharmacmedia.com", "group_name": "g"}])
        self.assertEqual(r["nivel_riesgo"], "LOW")
        self.assertEqual(r["victims"], [])
        self.assertEqual([x["victima"] for x in r["a_revisar"]], ["Acme Fontaneros"])

    def test_victima_por_dominio_si_es_critica(self):
        r, _, _ = self._capa4([{"post_title": "Acme", "website": "https://www.acme.com", "group_name": "g",
                                "discovered": "2026-05-01"}])
        self.assertEqual(r["nivel_riesgo"], "CRITICAL")
        self.assertIn("2026-05-01", r["nota"])       # dice desde cuándo cubre

    def test_todo_caido_se_dice(self):
        r, _, _ = self._capa4([], estado_http=503)
        self.assertNotEqual(r["consulta"]["estado"], estado.OK)
        self.assertIn("ransomware_live", r["consulta"]["motivo"])

    def test_maltiverse_benigno_no_sube(self):
        r, _, _ = self._capa4([], malti={"classification": "whitelist", "blacklist": [{"description": "benign"}]})
        self.assertEqual(r["nivel_riesgo"], "LOW")
        r, _, _ = self._capa4([], malti={"classification": "malicious"})
        self.assertEqual(r["nivel_riesgo"], "HIGH")

    def test_una_peticion_por_ejecucion(self):
        # ransomware.live admite una por minuto: el segundo dominio reutiliza la primera.
        _, g, m = self._capa4([])
        n = g.call_count
        with mock.patch("requests.get", side_effect=AssertionError("no debe volver a pedirse")):
            m.layer_ransomware()
        self.assertEqual(n, 5)

    def test_sin_clave_no_se_envia_el_dominio(self):
        _, g, _ = self._capa4([])
        self.assertFalse([c for c in g.call_args_list if D in str(c)])


# ============================================================
# Infostealers, Pulsedive e IntelX
# ============================================================
class TestInfostealer(Base):
    def test_respuesta_rara_no_es_cero(self):
        for resp in (Resp("<html>mantenimiento</html>"), Resp("<html>404</html>", 404), Resp({"message": "x"})):
            with mock.patch("requests.get", return_value=resp):
                r = dw.check_hudson_rock(D)
            self.assertNotEqual(r["status"], "success")
            self.assertEqual(r["consulta"]["estado"], estado.NO_COMPROBADO)

    def test_reintenta_el_429(self):
        bueno = Resp({"employees": 2, "users": 3, "third_parties": 0, "total": 5, "data": {}})
        with mock.patch("requests.get", side_effect=[Resp("", 429), bueno]):
            r = dw.check_hudson_rock(D)
        self.assertEqual((r["status"], r["employees"]), ("success", 2))

    def test_ultimo_dato_bueno(self):
        dw.con_ultimo_dato({"status": "success", "employees": 4, "users": 9}, D, self.dir)
        hoy = dw.con_ultimo_dato({"status": "http_429", "employees": 0, "users": 0}, D, self.dir)
        self.assertEqual(hoy["ultimo_dato"]["employees"], 4)
        self.assertEqual(hoy["employees"], 0)          # no se inventa la cifra de hoy

    def _escaneo(self, **fuentes):
        base = {
            "buscar_ransomlook": {"hits": [], "a_revisar": [], "consulta": estado.consulta("ok")},
            "_search_forum_registry": {"status": "success", "hits": [], "buscados": 1},
            "check_hudson_rock": {"status": "success", "employees": 0, "users": 0},
            "check_pulsedive": {"status": "success", "risk": "unknown"},
            "search_paste_sites": [], "search_telegram": {"hits": [], "mode": "web"}}
        base.update(fuentes)
        parches = [mock.patch.object(dw, k, return_value=v) for k, v in base.items()]
        for p in parches:
            p.start()
        try:
            return dw.run_full_darkweb_scan(D, use_tor=False, cache_dir=self.dir)
        finally:
            for p in parches:
                p.stop()

    def test_un_corte_no_baja_el_nivel(self):
        self._escaneo(check_hudson_rock={"status": "success", "employees": 1, "users": 0})
        r = self._escaneo(check_hudson_rock={"status": "http_429", "employees": 0, "users": 0})
        self.assertEqual(r["nivel_riesgo"], "CRITICAL")
        self.assertTrue(r["nivel_incompleto"])

    def test_pulsedive_caido_no_es_riesgo(self):
        r = self._escaneo(check_pulsedive={"status": "timeout"})
        self.assertEqual(r["nivel_riesgo"], "LOW")
        self.assertFalse([f for f in r["fuentes_activas"] if "pulsedive" in f])

    def test_mencion_ajena_es_alto_y_no_critico(self):
        h = {"grupo": "g", "victima": "Otra", "coincidencia": "mencion"}
        r = self._escaneo(buscar_ransomlook={"hits": [h], "consulta": estado.consulta("ok")})
        self.assertEqual(r["nivel_riesgo"], "HIGH")

    def test_foro_eco_y_marca(self):
        hits = [{"foro": "F", "termino": D, "extracto": "Search results for acme.com"},
                {"foro": "F", "termino": "acme", "extracto": "la tienda Acme de la esquina vende tornillos"},
                {"foro": "F", "termino": D, "extracto": "vendo base de datos completa de acme.com, 2 GB"}]
        r = self._escaneo(_search_forum_registry={"status": "success", "hits": hits, "buscados": 1})
        self.assertEqual(len(r["forum_hits"]), 1)
        self.assertEqual((r["forum_hits"][0]["fuente"], r["forum_hits"][0]["variante"]), ("F", D))
        self.assertEqual(len(r["a_revisar"]), 1)

    def test_lo_no_configurado_no_cuenta_como_comprobado(self):
        nada = {"status": "error", "hits": []}
        with mock.patch.dict(os.environ, {"INTELX_API_KEY": ""}):
            r = self._escaneo(buscar_ransomlook=nada, _search_forum_registry=nada,
                              check_hudson_rock=nada, check_pulsedive=nada, search_paste_sites=[], search_telegram=nada)
        self.assertEqual(r["cobertura"]["intelx"]["estado"], estado.NO_CONFIGURADO)
        self.assertEqual(r["consulta"]["estado"], estado.NO_COMPROBADO)

    def test_pulsedive_sin_ficha(self):
        with mock.patch("requests.get", return_value=Resp({"error": "Indicator not found."}, 404)):
            r = dw.check_pulsedive(D)
        self.assertEqual((r["status"], r["risk"]), ("success", "unknown"))
        with mock.patch("requests.get", return_value=Resp("", 500)):
            self.assertEqual(dw.check_pulsedive(D)["status"], "error")


class TestIntelx(Base):
    def _consultar(self, paginas):
        with mock.patch("requests.post", return_value=Resp({"id": "x", "status": 0})) as p, \
                mock.patch("requests.get", side_effect=[Resp(x) for x in paginas]):
            return dw.intelx_del_dominio(D, "clave", self.dir), p

    @staticmethod
    def _rec(i, cubo, media=24):
        return {"systemid": str(i), "name": f"f{i}", "bucket": cubo, "media": media, "date": "2026-01-01T00:00:00"}

    def test_lee_hasta_el_final_y_una_sola_vez(self):
        r, p = self._consultar([{"status": 3, "records": []}, {"status": 0, "records": [self._rec(1, "leaks.logs")]},
                                {"status": 1, "records": [self._rec(2, "darknet.tor")]}])
        self.assertEqual({x["medio"] for x in r["registros"]}, {"registro de infostealer", "dark web"})
        self.assertEqual(r["consulta"]["estado"], estado.OK)
        with mock.patch("requests.post", side_effect=AssertionError("segunda consulta")):
            self.assertEqual(len(dw.check_intelx_domain(D, "clave", self.dir)), 2)
        self.assertEqual(p.call_args.kwargs["json"]["media"], 0)

    def test_su_propia_web_no_es_exposicion(self):
        self._consultar([{"status": 1, "records": [self._rec(1, "web.public.com"), self._rec(2, "dns"),
                                                   self._rec(3, "leaks.public")]}])
        self.assertEqual([h["fuente"] for h in dw.check_intelx_domain(D, "clave", self.dir)], ["intelx:volcado"])

    def test_sin_cuota(self):
        with mock.patch("requests.post", return_value=Resp("", 402)):
            r = dw.intelx_del_dominio(D, "clave", self.dir)
        self.assertEqual(r["consulta"]["estado"], estado.NO_COMPROBADO)
        self.assertIn("402", r["consulta"]["motivo"])


# ============================================================
# Foros, pastes y Telegram
# ============================================================
class TestFuentesHtml(Base):
    def test_un_hilo_un_hallazgo(self):
        html = "<div><div><ul><li><p>vendo base de datos de acme.com completa</p></li></ul></div></div>"
        self.assertEqual(len(dw._extract_hits(html, [D], "F", "u")), 1)

    def _breachforums(self, respuesta):
        """Lo que da el registro de foros con otro foro que contesta y BreachForums con `respuesta`."""
        eco = "<div>Sorry, your search for acme.com: no results were found in this forum</div>"
        foros = [{"name": "ForoA", "clearnet": "https://foro.example", "search_path": "/s?q={q}", "method": "search"},
                 next(f for f in df.FORUM_REGISTRY if f["key"] == "breachforums")]
        with mock.patch.object(df, "load_forum_targets", return_value=foros), \
                mock.patch.object(df, "request_with_retry",
                                  side_effect=lambda _s, url, **_k: Resp(eco) if "foro.example" in url else respuesta and Resp(respuesta)):
            return dw._search_forum_registry(D)

    def test_breachforums_se_cuenta_con_los_demas_foros(self):
        r = self._breachforums("<p>acme.com: no results were found in this forum</p>")
        self.assertEqual((sorted(r["respondieron"]), r["consulta"]["estado"]), (["BreachForums", "ForoA"], estado.OK))
        for respuesta, motivo in ((None, "no responde"), ("<h1>THIS WEBSITE HAS BEEN SEIZED</h1> by the FBI and the DOJ", df.INCAUTADO),
                                  ("<h1>Bienvenido al foro</h1>", "no parece una respuesta")):
            escaneo = TestInfostealer._escaneo(self, _search_forum_registry=self._breachforums(respuesta))
            self.assertEqual(escaneo["cobertura"]["foros"]["estado"], estado.PARCIAL, motivo)
            self.assertIn(motivo, escaneo["foros_sin_respuesta"]["BreachForums"])
            self.assertEqual(escaneo["foros_respondieron"], ["ForoA"])

    def test_telegram_no_guarda_contrasenas_ni_partidas_por_el_corte(self):
        texto = "x" * 370 + f" persona@{D}:MiClaveSecreta99 fin"
        msg = {"text": texto, "link": "https://t.me/canal/1", "fecha": "2026-01-01"}
        with mock.patch.object(telegram_web, "_telegram_channels", return_value=["canal"]), \
                mock.patch.object(telegram_web, "request_with_retry", return_value=Resp("<html></html>")), \
                mock.patch.object(telegram_web, "_parse_telegram_messages", return_value=[msg]):
            hits = dw.search_telegram_leak_channels(D)
        self.assertEqual(len(hits), 1)
        self.assertNotIn("MiClave", json.dumps(hits))

    def test_canal_de_telegram_sin_vista_publica(self):
        with mock.patch.object(telegram_web, "_telegram_channels", return_value=["canal"]), \
                mock.patch.object(telegram_web, "request_with_retry", return_value=Resp("<html>Contact @canal</html>")):
            info = {}
            self.assertEqual(dw.search_telegram_leak_channels(D, info=info), [])
        self.assertEqual(info["consulta"]["estado"], estado.NO_COMPROBADO)


# ============================================================
# Capa 1: brechas
# ============================================================
class TestBrechas(Base):
    def test_cualquier_error_es_sin_comprobar(self):
        m = monitor(emails=["a@acme.com"])
        with mock.patch("requests.get", return_value=Resp("", 503)):
            r = m.layer_breaches()
        self.assertEqual((r["checked_emails"], r["unchecked_emails"]), (0, 1))
        self.assertEqual(r["consulta"]["estado"], estado.NO_COMPROBADO)
        self.assertEqual(r["leakcheck_error"].get("error"), None)     # el informe hace .get() sobre él

    def test_consulta_por_dominio(self):
        datos = {"status": "success", "metrics": {"Breaches_Details": [
            {"breach": "Uno", "domain": D, "email": "ana@acme.com"},
            {"breach": "Dos", "domain": D, "email": "ana@acme.com"},
            {"breach": "Uno", "domain": "otro.com", "email": "x@otro.com"}]}}
        with mock.patch.dict(os.environ, {"XON_API_KEYS": "otro.com:k0; acme.com:k1"}), \
                mock.patch("requests.post", return_value=Resp(datos)) as p, \
                mock.patch("requests.get", side_effect=AssertionError("no hace falta ir correo a correo")):
            r = monitor(emails=["beto@acme.com"]).layer_breaches()
        self.assertEqual(p.call_args.kwargs["headers"]["x-api-key"], "k1")
        self.assertEqual({f["email"]: f["breaches"] for f in r["results"]},
                         {"ana@acme.com": ["Uno", "Dos"], "beto@acme.com": []})
        self.assertEqual((r["domain_breaches"]["count"], r["unchecked_emails"]), (2, 0))

    def test_sin_clave_de_dominio_se_dice(self):
        with mock.patch.dict(os.environ, {"XON_API_KEYS": ""}):
            self.assertEqual(monitor()._xon_domain_breaches()["consulta"]["estado"], estado.NO_CONFIGURADO)

    def test_no_repite_lo_consultado_hoy(self):
        with mock.patch("requests.get", return_value=Resp({"Error": "Not found", "email": None}, 404)) as g:
            for _ in range(2):
                monitor(emails=["a@acme.com"], cache_dir=self.dir).layer_breaches()
        self.assertEqual(g.call_count, 1)

    def test_contrasenas_enmascaradas(self):
        m = monitor()
        m.leakcheck_key = "k"
        m.session = mock.Mock()
        m.session.get.return_value = Resp({"success": True, "result": [
            {"email": "a@acme.com", "password": "Secreta1", "source": {"name": "Uno", "breach_date": "2024-01"}}]})
        r = m._leakcheck_domain()
        self.assertNotIn("Secreta1", json.dumps(r))
        self.assertTrue(r[0]["incluye_contrasena"])
        self.assertEqual((r[0]["source"], r[0]["last_breach"]), (["Uno"], "2024-01"))
        m.session.get.return_value = Resp("", 500)
        self.assertEqual(m._leakcheck_domain()[0]["error"], "http")

    def test_hibp_que_falla_no_es_limpio(self):
        m = monitor(emails=["a@acme.com"])
        m.hibp_key = "k"
        with mock.patch("requests.get", return_value=Resp("", 503)):
            r = m.layer_breaches()
        self.assertEqual(r["fuentes"]["hibp"]["estado"], estado.NO_COMPROBADO)

    def test_segunda_pasada(self):
        dwb = {"keyword": D, "dark_sources": {}, "summary": {"emails_comprometidos": 0}, "breaches": {"results": [
            {"email": "a@acme.com", "found": False, "breaches": [], "no_comprobado": True}]}}
        with mock.patch("requests.get", return_value=Resp({"breaches": [["Uno"]]})):
            exposure.completar_correos(dwb, ["a@acme.com", "nuevo@acme.com", "x@otro.com"], self.dir)
        self.assertEqual([f["email"] for f in dwb["breaches"]["results"]], ["a@acme.com", "nuevo@acme.com"])
        self.assertEqual(dwb["breaches"]["unchecked_emails"], 0)
        self.assertEqual((dwb["summary"]["emails_comprometidos"], dwb["summary"]["nivel_exposicion"]), (2, "HIGH"))
        exposure.completar_correos({"status": "error"}, ["a@acme.com"])          # no rompe con un escaneo fallido


# ============================================================
# Capas 2, 3 y 5 y conjunto
# ============================================================
class TestCapas(Base):
    def test_indice_sin_motores_no_es_buena_noticia(self):
        caidos = {"hits": [], "motores": [{"motor": "A", "estado": "sin_respuesta", "motivo": "x"}],
                  "consulta": estado.consulta(estado.NO_COMPROBADO, "A: x")}
        with mock.patch.object(dw, "buscar_en_motores", return_value=caidos):
            r = monitor(tor=True).layer_ahmia()
        self.assertEqual(r["status"], "error")
        self.assertNotIn("(A", r["method"])
        self.assertEqual(r["consulta"]["estado"], estado.NO_COMPROBADO)

    def test_github(self):
        def item(repo, frag):
            return {"repository": {"full_name": repo}, "path": "f", "html_url": repo, "text_matches": [{"fragment": frag}]}
        lista = "\n".join(f"sitio{i}.com" for i in range(9)) + "\nacme.com\npassword.com"
        datos = {"total_count": 4, "items": [
            item("ajeno/uno", "SMTP_PASSWORD=x\nhost=mail.acme.com"), item("ajeno/lista", lista),
            item("propia/infra", "password acme.com"), item("ajeno/otro", "https://hacme.com")]}
        m = monitor()
        m.github_token, m.session = "t", mock.Mock()
        m.session.get.return_value = Resp(datos)
        with mock.patch.dict(os.environ, {"GITHUB_ORG": "propia"}):
            items, total, cons = m._github_code_search()
        self.assertEqual([(i["repo"], i["credenciales"]) for i in items], [("ajeno/uno", True), ("ajeno/lista", False)])
        self.assertEqual((total, cons["estado"]), (2, estado.OK))
        self.assertEqual(m.session.get.call_args.kwargs["params"]["q"], '"acme.com" -org:propia')

    def test_menciones_en_github_sin_claves_no_suben_el_nivel(self):
        d = {"summary": {"github_menciones": 500, "github_credenciales": 0}}
        exposure.valorar(d)
        self.assertEqual(d["summary"]["nivel_exposicion"], "LOW")
        self.assertTrue(d["summary"]["nivel_incompleto"])

    def test_rastreo_exige_nombrar_el_dominio(self):
        m = darkweb_monitor.DarkWebMonitor(D)

        def pagina(html):
            with mock.patch.object(tor_utils, "request_with_retry", return_value=Resp(html)):
                return m._crawl_single(f"http://{OTRO}/")
        ajena = pagina("<p>hacked database leak password</p> ana@otro.com")
        self.assertEqual((ajena["threat_level"], ajena["emails"]), ("LOW", []))
        self.assertEqual(pagina("<p>leak de acme.com</p>")["threat_level"], "HIGH")
        # La contraseña de una dirección no es un correo de la empresa.
        self.assertEqual(pagina("<p>https://ana:Secreta99@acme.com/ y Luis@app.acme.com</p>")["emails"], ["luis@app.acme.com"])
        self.assertEqual(pagina("<p>tienda: acme.com</p>")["threat_level"], "MEDIUM")

    def test_un_correo_repetido_se_analiza_una_vez(self):
        """Un hilo que repite la misma dirección en cada mensaje no gasta el tiempo de las demás páginas."""
        from scripts.modules import ioc_extractor
        m = darkweb_monitor.DarkWebMonitor(D)
        with mock.patch.object(tor_utils, "request_with_retry", return_value=Resp("<p>de ana@acme.com para todos</p>\n" * 300)), \
                mock.patch.object(ioc_extractor, "extract_iocs", side_effect=ioc_extractor.extract_iocs) as ex:
            r = m._crawl_single(f"http://{OTRO}/")
        self.assertEqual(r["emails"], ["ana@acme.com"])
        self.assertEqual(ex.call_count, 1)

    def test_run_all_aguanta_capas_sin_tiempo(self):
        capas = {k: {"status": "timeout", "message": "x"} for k in
                 ("breaches", "ahmia", "pastes", "ransomware", "tor", "dark_sources")}
        with mock.patch.object(exposure, "run_named_parallel", return_value=capas):
            r = monitor().run_all()
        self.assertEqual(r["summary"]["nivel_exposicion"], "LOW")
        self.assertTrue(r["summary"]["nivel_incompleto"])
        self.assertEqual(len(r["summary"]["sin_comprobar"]), 6)
        json.dumps(r)


# ============================================================
# Grafo de entidades
# ============================================================
class TestGrafo(Base):
    def _grafo(self, discovery=None, darkweb=None):
        g = entities.build_entity_graph(D, discovery or {}, {"darkweb": darkweb or {}})
        return {(e["type"], e["value"]): e for e in g["entities"]}

    def test_fuentes_de_subdominios(self):
        e = self._grafo({"subdomains": ["a.acme.com", "b.acme.com"],
                         "subdomain_sources": {"a.acme.com": ["crtsh", "github_org"], "b.acme.com": ["historico"]}})
        self.assertEqual({v for t, v in e if t == "subdominio"}, {"a.acme.com", "b.acme.com"})
        self.assertEqual(e[("subdominio", "a.acme.com")]["sources"], ["crtsh", "github_org"])
        self.assertEqual(e[("subdominio", "a.acme.com")]["grade"], "A")
        self.assertEqual(e[("subdominio", "b.acme.com")]["grade"], "B")

    def test_formato_antiguo_invertido(self):
        e = self._grafo({"subdomains": ["a.acme.com"], "subdomain_sources": {"crtsh": ["a.acme.com"]}})
        self.assertEqual(e[("subdominio", "a.acme.com")]["sources"], ["crtsh"])

    def test_correos_filtrados(self):
        e = self._grafo(darkweb={"breaches": {"results": [
            {"email": "a@acme.com", "found": True, "breaches": ["Uno"]}, {"email": "b@acme.com", "found": False}]}})
        self.assertEqual([v for t, v in e if t == "email"], ["a@acme.com"])

    def test_el_agregado_no_es_otra_fuente(self):
        hit = {"fuente": "canal", "iocs": {"emails": ["x@acme.com"]}}
        e = self._grafo(darkweb={"dark_sources": {"telegram_hits": [hit]},
                                 "iocs": {"iocs": {"emails": ["x@acme.com", "y@acme.com"]}}})
        self.assertEqual(e[("email", "x@acme.com")]["grade"], "C")
        self.assertIn(("email", "y@acme.com"), e)

    def test_nombre_de_canal_no_da_fiabilidad(self):
        self.assertEqual(entities.source_tier("telegram:github_leaks"), "mixed")
        self.assertEqual(entities.source_tier("pivot_tor:hunter"), "unknown")
        self.assertEqual(entities.source_tier("ransomware.live"), "trusted")

    def test_onion_unificada(self):
        e = self._grafo(darkweb={"dark_sources": {
            "onion_seeds": [{"onion": OTRO, "titulo": "T", "fuente": "dir"}],
            "onion_health": [{"onion": f"http://{OTRO}/", "estado": "ok", "servicio": "S"}]}})
        self.assertEqual(e[("onion", OTRO)]["attrs"], {"titulo": "T", "estado": "ok", "servicio": "S"})


# ============================================================
# Autorreparación de direcciones
# ============================================================
class TestGrafoPorDominio(Base):
    def test_las_ip_de_toda_la_empresa_no_son_de_este_dominio(self):
        g = entities.build_entity_graph(
            D, {"dns_records": {"A": ["203.0.113.1"]}, "inventario": {"activos": [{"host": f"w.{D}", "ips": ["203.0.113.2"]}]}},
            {"socradar": {"status": "success", "asm": {"status": "ok", "ips": ["203.0.113.1", "203.0.113.2", "198.51.100.9"]}}})
        self.assertNotIn("198.51.100.9", {e["value"] for e in g["entities"]})
        self.assertTrue({"203.0.113.1", "203.0.113.2"} <= {e["value"] for e in g["entities"]})


class TestSelfheal(Base):
    def setUp(self):
        super().setUp()
        self.ruta = os.path.join(self.dir, "onions.json")
        self.sug = os.path.join(self.dir, "sugeridas.json")
        for p in (mock.patch.dict(os.environ, {onion_selfheal.ONIONS_CONFIG_ENV: self.ruta}),
                  mock.patch.object(onion_selfheal, "SUGGESTED_FILE", self.sug),
                  mock.patch.object(onion_selfheal, "load_forum_targets",
                                    return_value=[{"key": "dread", "name": "Dread", "onion": MOTOR}])):
            p.start()
            self.addCleanup(p.stop)

    def _curar(self, titulo="Dread", salud=None, semilla="Dread mirror"):
        salud = salud or [{"onion": f"http://{MOTOR}", "estado": "down"}, {"onion": f"http://{TERCERO}", "estado": "ok"}]
        with mock.patch.object(onion_selfheal, "request_with_retry",
                               return_value=Resp(f"<title>{titulo}</title> enlaces: dread")):
            return onion_selfheal.self_heal_onions(seeds=[{"onion": OTRO, "titulo": semilla}], health=salud, apply=True)

    def test_aplica(self):
        r = self._curar()
        self.assertTrue(r["applied"])
        with open(self.ruta) as fh:
            self.assertEqual(json.load(fh)["dread"]["onion"], f"http://{OTRO}")

    def test_config_ilegible_no_se_pisa(self):
        with open(self.ruta, "w") as fh:
            fh.write('{"dread": {"onion": "x"},}')
        r = self._curar()
        self.assertFalse(r["applied"])
        with open(self.ruta) as fh:
            self.assertEqual(fh.read(), '{"dread": {"onion": "x"},}')
        self.assertTrue(os.path.isfile(self.sug))

    def test_solo_aplica_si_el_titulo_lo_nombra(self):
        self.assertFalse(self._curar(titulo="Directorio de enlaces")["applied"])
        self.assertFalse(os.path.isfile(self.ruta))

    def test_palabra_completa(self):
        self.assertEqual(self._curar(semilla="Dreadlocks shop")["healed"], [])

    def test_tor_caido(self):
        r = self._curar(salud=[{"onion": f"http://{MOTOR}", "estado": "down"}])
        self.assertEqual((r["healed"], r["applied"]), ([], False))
        self.assertIn("Tor", r["message"])


if __name__ == "__main__":
    unittest.main()
