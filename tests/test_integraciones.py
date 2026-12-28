"""Piezas que hablan con otros: el navegador, la atribución de hosting, la comparación de
claves de Shodan y la capa de brechas hasta el informe. Sin red, sin Firefox y sin esperas."""
import contextlib
import io
import json
import os
import re
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.modules import browser_fetch, entities, estado, exposure, hosting, shodan_compare, shodan_intel  # noqa: E402
from scripts.modules.report import ReportGenerator  # noqa: E402

D = "ejemplo.com"
IP = "8.8.4.4"        # las de documentación no son «públicas» para el módulo ipaddress


class ConCarpeta(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = t.name

    def poner(self, *parches):
        for p in parches:
            p.start()
            self.addCleanup(p.stop)


# ============================================================
# Navegador (browser_fetch.py)
# ============================================================
class _Firefox:
    """Playwright de pega. `paginas`: {url: html | código HTTP | excepción | función}."""

    def __init__(self, paginas, arranca=True):
        self.paginas, self.arranca = paginas, arranca
        self.lanzado, self.pedidas, self.abiertas, self.cerrado, self.hilos = [], [], 0, 0, set()
        self.ruta = None
        self.firefox = self

    def modulo(self):
        m = types.ModuleType("playwright.sync_api")
        m.sync_playwright = lambda: types.SimpleNamespace(start=lambda: self)
        return mock.patch.dict(sys.modules, {"playwright": types.ModuleType("playwright"), "playwright.sync_api": m})

    def launch(self, **kw):
        self.lanzado.append(kw)
        if not self.arranca:
            raise RuntimeError("falta el ejecutable")
        return self

    def new_context(self, **_kw):
        return self

    def route(self, _patron, f):
        self.ruta = f

    def new_page(self):
        self.abiertas += 1
        self.hilos.add(threading.current_thread().name)
        fox, estado_pagina = self, {}

        class Pagina:
            def goto(self, url, timeout, wait_until):
                fox.pedidas.append(url)
                r = fox.paginas[url]
                r = r() if callable(r) else r
                if isinstance(r, Exception):
                    raise r
                estado_pagina["html"] = r if isinstance(r, str) else "<h1>error</h1>"
                return types.SimpleNamespace(status=r if isinstance(r, int) else 200)

            def content(self):
                return estado_pagina["html"]

            def close(self):
                fox.abiertas -= 1
        return Pagina()

    def close(self):
        self.cerrado += 1

    def stop(self):
        self.cerrado += 1


class TestNavegador(ConCarpeta):
    def abrir(self, paginas=None, ram=4000, arranca=True, **kw):
        fox = _Firefox(paginas or {}, arranca)
        self.poner(fox.modulo(), mock.patch.object(browser_fetch, "_mem_available_mb", return_value=ram),
                   mock.patch.object(browser_fetch, "log"))
        f = browser_fetch.BrowserFetcher(page_timeout=5, min_ram_mb=700, **kw)
        self.addCleanup(f.close)
        return f, fox

    def test_solo_devuelve_contenido_de_verdad(self):
        f, fox = self.abrir({"http://a/": "<p>hola</p>", "http://b/": 403, "http://c/": RuntimeError("corte"), "http://d/": "<p>fin</p>"})
        self.assertEqual(fox.lanzado, [])                      # no se abre hasta que hace falta
        # Un 403 o un corte son None (quien llama usa su respaldo), no una página vacía.
        self.assertEqual([f.fetch(f"http://{x}/") for x in "abcd"], ["<p>hola</p>", None, None, "<p>fin</p>"])
        self.assertEqual((len(fox.lanzado), fox.abiertas), (1, 0))       # un navegador, ninguna pestaña olvidada
        self.assertEqual(fox.hilos, {"browser-fetcher"})
        f.close()
        self.assertEqual(fox.cerrado, 3)                       # contexto, navegador y Playwright

    def test_sin_memoria_no_se_lanza(self):
        f, fox = self.abrir({"http://a/": "x"}, ram=200)
        self.assertIsNone(f.fetch("http://a/"))
        self.assertFalse(f.is_available())
        self.assertEqual(fox.lanzado, [])
        self.assertIn("200MB", f._fatal)

    def test_si_firefox_no_arranca_no_se_queda_esperando(self):
        f, fox = self.abrir({"http://a/": "x"}, arranca=False)
        self.assertIsNone(f.fetch("http://a/"))
        self.assertIn("falta el ejecutable", f._fatal)
        self.assertEqual(fox.pedidas, [])

    def test_por_tor_sale_por_el_proxy(self):
        f, fox = self.abrir({"http://a/": "x"}, use_tor=True)
        f.fetch("http://a/")
        self.assertEqual(fox.lanzado[0]["proxy"], {"server": browser_fetch.TOR_SOCKS})
        g, otro = self.abrir({"http://a/": "x"})
        g.fetch("http://a/")
        self.assertNotIn("proxy", otro.lanzado[0])

    def test_no_descarga_lo_pesado(self):
        f, fox = self.abrir({"http://a/": "x"})
        f.fetch("http://a/")
        for tipo, sigue in (("image", False), ("font", False), ("document", True), ("script", True)):
            r = mock.Mock(request=types.SimpleNamespace(resource_type=tipo))
            fox.ruta(r)
            self.assertEqual((r.continue_.called, r.abort.called), (sigue, not sigue), tipo)

    def test_varios_hilos_a_la_vez_reciben_cada_uno_lo_suyo(self):
        f, fox = self.abrir({f"http://{n}/": f"<p>{n}</p>" for n in range(12)})
        r = {}
        hilos = [threading.Thread(target=lambda n=n: r.update({n: f.fetch(f"http://{n}/")})) for n in range(12)]
        for h in hilos:
            h.start()
        for h in hilos:
            h.join(30)
        self.assertEqual(r, {n: f"<p>{n}</p>" for n in range(12)})
        self.assertEqual(len(fox.lanzado), 1)

    def test_se_puede_volver_a_usar_tras_cerrarlo(self):
        f, fox = self.abrir({"http://a/": "x"})
        f.fetch("http://a/")
        f.close()
        self.assertEqual(f.fetch("http://a/"), "x")
        self.assertEqual(len(fox.lanzado), 2)


# ============================================================
# Atribución de hosting (hosting.py)
# ============================================================
class _DNS:
    """Team Cymru de pega: {nombre consultado: respuesta TXT}."""

    def __init__(self, zona):
        self.zona, self.preguntas = zona, []

    def resolve(self, nombre, _tipo):
        self.preguntas.append(nombre)
        if nombre not in self.zona:
            raise TimeoutError("sin respuesta")
        return [f'"{self.zona[nombre]}"']


class TestAtribucion(ConCarpeta):
    ORIGEN = "4.4.8.8.origin.asn.cymru.com"

    def setUp(self):
        super().setUp()
        self.poner(mock.patch.object(hosting, "_asn_cache", {}), mock.patch.object(hosting, "_asname_cache", {}),
                   mock.patch.object(hosting, "_asn_persistente", None),
                   mock.patch.object(hosting, "_ASN_FICHERO", os.path.join(self.dir, "asn.json")),
                   mock.patch.object(hosting, "reverse_dns", return_value=""), mock.patch.object(hosting, "log"))

    def clasificar(self, zona, ip=IP, rangos=(), **kw):
        r = hosting.CloudRanges(self.dir)
        for x in rangos:
            r._add(*x)
        self.dns = _DNS(zona)
        with mock.patch.object(hosting, "_cymru_resolver", return_value=self.dns):
            return hosting.classify_ip(ip, r, **kw)

    ZONA = {ORIGEN: "8560 | 8.8.4.0/24 | DE | ripencc | 2010-01-01", "AS8560.asn.cymru.com": "8560 | DE | ripencc | 2010 | IONOS-AS, DE"}

    def test_por_asn(self):
        i = self.clasificar(self.ZONA)
        self.assertEqual((i["proveedor"], i["asn"], i["pais"], i["prefijo"], i["metodo"]),
                         ("IONOS", "8560", "DE", "8.8.4.0/24", "ASN AS8560"))

    def test_el_rango_oficial_manda_sobre_el_asn(self):
        i = self.clasificar(self.ZONA, rangos=[("8.8.0.0/16", "AWS", "EC2", "eu-west-1")])
        self.assertEqual((i["proveedor"], i["servicio"], i["region"], i["metodo"], i["pais"]),
                         ("AWS", "EC2", "eu-west-1", "rangos oficiales", "DE"))

    def test_un_dns_mudo_no_cambia_el_proveedor(self):
        self.clasificar(self.ZONA)
        # Otro día, con la memoria vacía y sin que conteste nadie, vale lo último que se supo.
        with mock.patch.object(hosting, "_asn_cache", {}), mock.patch.object(hosting, "_asname_cache", {}), \
                mock.patch.object(hosting, "_asn_persistente", None):
            i = self.clasificar({})
            self.assertEqual((i["proveedor"], i["asn"]), ("IONOS", "8560"))
            self.assertEqual(self.dns.preguntas, [self.ORIGEN] * 2)         # y se intentó dos veces

    def test_sin_nada_es_desconocido_y_no_se_guarda(self):
        i = self.clasificar({})
        self.assertEqual((i["proveedor"], i["metodo"]), ("desconocido", ""))
        self.assertFalse(os.path.exists(os.path.join(self.dir, "asn.json")))

    def test_ultimo_recurso_rdns_y_cname(self):
        self.assertEqual(self.clasificar({}, ptr="ec2-8-8-4-4.compute.amazonaws.com")["metodo"], "rDNS")
        with mock.patch.object(hosting, "_asn_cache", {}):
            i = self.clasificar({}, cname="tienda.ejemplo.com.cdn.cloudflare.net")
        self.assertEqual((i["proveedor"], i["metodo"], i["es_cdn"]), ("Cloudflare", "CNAME", True))

    def test_un_cdn_dentro_de_una_nube_oculta_el_origen(self):
        nube = [("8.8.4.0/24", "AWS", "", "")]
        self.assertFalse(self.clasificar({}, rangos=nube)["es_cdn"])
        self.assertTrue(self.clasificar({}, rangos=nube, ptr="server-8-8-4-4.mad.r.cloudfront.net")["es_cdn"])
        self.assertTrue(self.clasificar({}, rangos=[("8.8.4.0/24", "AWS", "CLOUDFRONT", "GLOBAL")])["es_cdn"])

    def test_una_ip_que_no_es_de_internet_no_se_consulta(self):
        for ip in ("10.0.0.1", "100.64.0.9", "no-es-una-ip"):
            self.clasificar(self.ZONA, ip=ip)
            self.assertEqual(self.dns.preguntas, [], ip)
            self.assertFalse(hosting.ip_publica(ip))

    def test_nombre_del_as_legible(self):
        self.assertEqual(hosting.provider_from_asn({"asn": "64500", "as_name": "EJ-AS - Alojamientos Ejemplo SL, ES"}), "Alojamientos Ejemplo SL")
        self.assertEqual(hosting.provider_from_asn({"asn": "64500", "as_name": "RED_EJEMPLO, ES"}), "Red Ejemplo")
        self.assertIsNone(hosting.provider_from_asn({"asn": "", "as_name": ""}))

    FEEDS = {
        "ip-ranges.amazonaws.com": {"prefixes": [{"ip_prefix": "8.8.0.0/16", "service": "AMAZON", "region": "eu-west-1"},
                                                 {"ip_prefix": "8.8.0.0/16", "service": "S3", "region": "eu-west-1"}],
                                    "ipv6_prefixes": [{"ipv6_prefix": "2600:9000::/28", "service": "CLOUDFRONT", "region": "GLOBAL"}]},
        "cloud.json": {"prefixes": [{"ipv4Prefix": "34.0.0.0/15", "service": "Google Cloud", "scope": "europe-west1"}]},
        "goog.json": {"prefixes": [{"ipv4Prefix": "34.0.0.0/15"}, {"ipv6Prefix": "2001:4860::/32"}]},
        "details.aspx": '<a href="https://download.microsoft.com/download/1/ServiceTags_Public_20260101.json">',
        "ServiceTags_Public": {"values": [{"name": "Storage.X", "properties": {
            "systemService": "AzureStorage", "region": "westeurope", "addressPrefixes": ["20.0.0.0/16"]}}]},
        "ips-v4": "104.16.0.0/13\n\n", "ips-v6": "2606:4700::/32\n",
        "public-ip-list": {"addresses": ["151.101.0.0/16"], "ipv6_addresses": []},
        "google.csv": "159.65.0.0/16,NL,NL-NH,Amsterdam,\nlinea rota\n",
        "public_ip_ranges.json": {"regions": [{"region": "eu-madrid-1", "cidrs": [{"cidr": "129.148.0.0/20"}]}]},
        "api.github.com": {"pages": ["185.199.108.0/22"]},
        "geoip.linode.com": "# comentario\n172.104.0.0/16,US,US-NJ,X,\n",
    }

    def cargar(self, feeds, dias=0):
        s = mock.Mock()

        def get(url, timeout):
            c = next((v for k, v in feeds.items() if k in url), None)
            return mock.Mock(status_code=200 if c else 503, text=c if isinstance(c, str) else json.dumps(c) if c else "")
        s.get.side_effect = get
        reloj = types.SimpleNamespace(time=lambda: __import__("time").time() + dias * 86400)
        with mock.patch.object(hosting, "make_session", return_value=s), mock.patch.object(hosting, "time", reloj):
            r = hosting.CloudRanges(self.dir)
            r.load()
        return r, s

    def test_los_rangos_de_cada_proveedor(self):
        r, _ = self.cargar(self.FEEDS)
        for ip, espera in (("8.8.4.4", ("AWS", "S3", "eu-west-1")), ("2600:9000::1", ("AWS", "CLOUDFRONT", "GLOBAL")),
                           ("34.0.0.1", ("Google Cloud", "Google Cloud", "europe-west1")), ("2001:4860::1", ("Google", "", "")),
                           ("20.0.0.1", ("Azure", "AzureStorage", "westeurope")), ("104.16.0.1", ("Cloudflare", "CDN/WAF", "")),
                           ("151.101.0.1", ("Fastly", "CDN", "")), ("159.65.0.1", ("DigitalOcean", "", "NL-NH")),
                           ("129.148.0.1", ("Oracle Cloud", "", "eu-madrid-1")), ("185.199.108.1", ("GitHub", "pages", "")),
                           ("172.104.0.1", ("Linode", "", "US")), ("203.0.113.1", None)):
            self.assertEqual(r.lookup(ip), espera, ip)
        self.assertTrue(all(r.loaded_sources.values()), r.loaded_sources)

    def test_cache_de_rangos(self):
        self.cargar(self.FEEDS)
        r, s = self.cargar({})                       # al día siguiente no se pide nada
        s.get.assert_not_called()
        r, s = self.cargar({}, dias=30)              # caducada y sin red: mejor lo viejo que nada
        self.assertTrue(s.get.called)
        self.assertEqual(r.lookup("8.8.4.4")[0], "AWS")

    def test_una_pagina_de_error_no_se_queda_en_la_cache(self):
        r, _ = self.cargar({**self.FEEDS, "ip-ranges.amazonaws.com": "<html>mantenimiento</html>"})
        self.assertEqual(r.loaded_sources["AWS"], 0)
        r, _ = self.cargar(self.FEEDS)
        self.assertEqual(r.lookup("8.8.4.4")[0], "AWS")


# ============================================================
# Comparación de claves de Shodan (shodan_compare.py)
# ============================================================
class _R:
    def __init__(self, datos=None, codigo=200):
        self._d, self.status_code, self.text, self.url = datos, codigo, "", "https://x.example/"

    def json(self):
        if self._d is None:
            raise ValueError("no es JSON")
        return self._d


class TestCompararClaves(ConCarpeta):
    """La salida real de ShodanIntel.run_domain, con la API simulada, hasta los ficheros."""
    VIEJA, NUEVA = "claveviejaaaa1111", "clavenuevaaaa2222"

    def api(self, caida=()):
        self.saldo = {self.VIEJA: 0, self.NUEVA: 100}

        def get(url, params=None, timeout=None):
            clave = (params or {}).get("key") or (self.VIEJA if self.VIEJA in url else self.NUEVA)
            if clave in caida:
                return _R(codigo=503)
            pago = clave == self.NUEVA
            if "api-info" in url:
                return _R({"plan": "dev" if pago else "oss", "query_credits": self.saldo[clave], "scan_credits": 0, "unlocked": pago,
                           "usage_limits": {"query_credits": 100}})
            if "host/count" in url:
                return _R({"total": 1})
            if "host/search" in url:
                self.saldo[clave] -= 1
                return _R({"total": 1, "matches": [{"ip_str": "203.0.113.2", "port": 9200}]}) if pago else _R(codigo=401)
            if "/shodan/host/" in url:
                n = 9200 if url.split("?")[0].endswith("203.0.113.2") else 443
                return _R({"ip_str": url.split("/")[-1], "ports": [n], "hostnames": [f"p{n}.ejemplo.com"],
                           "vulns": ["CVE-2025-0001"], "data": [{"port": n, "product": "nginx", "version": "1.2"}]})
            return _R({"ip": "203.0.113.1", "ports": [443], "hostnames": ["p443.ejemplo.com"], "vulns": []})
        return mock.Mock(get=get)

    def comparar(self, dominios=(D,), claves=None, rico=False, **kw):
        salida = io.StringIO()
        with mock.patch.object(shodan_compare, "make_session", return_value=self.api(**kw)), contextlib.redirect_stdout(salida), \
                mock.patch.object(shodan_intel.socket, "gethostbyname", return_value="203.0.113.1"), \
                mock.patch.object(shodan_compare.ui, "enabled", return_value=rico):
            codigo = shodan_compare.run(list(dominios), *(claves or (self.VIEJA, self.NUEVA)), 10, self.dir)
        textos = {}
        for carpeta, _, ficheros in os.walk(self.dir):
            for f in ficheros:
                with open(os.path.join(carpeta, f), encoding="utf-8") as fh:
                    textos[f] = fh.read()
        return codigo, textos, salida.getvalue()

    def test_dice_lo_que_aporta_la_clave_nueva(self):
        codigo, f, consola = self.comparar()
        self.assertEqual(codigo, 0)
        c = json.loads(f["comparacion_shodan.json"])["comparaciones"][0]
        self.assertEqual(c["diff"]["domain"], D)
        self.assertEqual(c["diff"]["puertos"], {"antigua": 1, "nueva": 2, "solo_nueva": [9200], "solo_antigua": []})
        self.assertEqual(c["diff"]["ips"]["descubiertas_search_nueva"], 1)
        self.assertEqual(c["diff"]["vulnerabilidades"]["solo_nueva"], ["CVE-2025-0001"])
        self.assertGreater(c["new"]["credits"]["consumidos"], 0)
        self.assertRegex(f["comparacion_shodan.md"], r"\| Puertos \| 1 \| 2 \| 9200 \|")
        self.assertIn("9200", consola)
        # La clave antigua no puede buscar: se dice, no se cuenta como «no hay nada más».
        self.assertRegex(f["comparacion_shodan.md"], r"Clave antigua: \*\*(sin comprobar|comprobado en parte)")

    def test_las_claves_no_se_escriben(self):
        _, f, consola = self.comparar()
        for texto in [*f.values(), consola]:
            self.assertNotIn(self.VIEJA, texto)
            self.assertNotIn(self.NUEVA, texto)

    def test_con_una_clave_caida_se_dice(self):
        codigo, f, _ = self.comparar(caida=(self.NUEVA,))
        self.assertEqual(codigo, 0)
        self.assertRegex(f["comparacion_shodan.md"], r"Clave nueva: \*\*(sin comprobar|comprobado en parte) .*503")

    def test_sin_una_de_las_claves_no_hay_comparacion(self):
        for claves in (("", self.NUEVA), (self.VIEJA, "")):
            codigo, f, _ = self.comparar(claves=claves)
            self.assertEqual((codigo, f), (1, {}))

    def test_en_consola_con_colores_y_varios_dominios(self):
        from rich.console import Console
        texto = io.StringIO()
        with mock.patch.object(shodan_compare.ui, "console", Console(file=texto, width=200)):
            codigo, f, _ = self.comparar((D, "ejemplo.net"), rico=True)
        self.assertEqual((codigo, len(json.loads(f["comparacion_shodan.json"])["comparaciones"])), (0, 2))
        for t in ("SALDO DE CRÉDITOS", "ejemplo.net", "9200", "bloqueada"):
            self.assertIn(t, texto.getvalue())


# ============================================================
# De la capa de brechas al informe
# ============================================================
class TestBrechasEnElInforme(ConCarpeta):
    """El informe leía claves que nadie generaba y salía «0 correos comprometidos». Aquí no
    hay datos escritos a mano: lo que devuelve layer_breaches va tal cual al informe."""

    def informe(self, filas, por_dominio=None):
        claves = ("HIBP_API_KEY", "LEAKCHECK_API_KEY", "DEHASHED_API_KEY", "XON_API_KEYS")
        with mock.patch.dict(os.environ), mock.patch.object(exposure, "_tor_available", return_value=False), \
                mock.patch.object(exposure, "log"), \
                mock.patch("scripts.modules.comprobar_correos.brechas_xon", side_effect=lambda correos, _c: [filas[c] for c in correos]):
            for c in claves:
                os.environ.pop(c, None)
            m = exposure.ExposureMonitor(D, emails=list(filas), run_tor=False, cache_dir=self.dir)
            if por_dominio:
                m._xon_domain_breaches = lambda: por_dominio
            capa = m.layer_breaches()
        dw = {"status": "success", "consulta": capa["consulta"], "breaches": capa, "summary": {}}
        g = ReportGenerator(self.dir, D, timestamp="01-01-2026_10h00")
        with contextlib.redirect_stdout(io.StringIO()):
            g.to_markdown({}, {"darkweb": dw})
            g.to_html({}, {"darkweb": dw})
        textos = []
        for ext in (".md", ".html"):
            nombre = next(n for n in sorted(os.listdir(self.dir)) if n.endswith(ext))
            with open(os.path.join(self.dir, nombre), encoding="utf-8") as fh:
                textos.append(re.sub(r"<[^>]+>", " ", fh.read()))
        return capa, textos, entities.build_entity_graph(D, {}, {"darkweb": dw})

    def test_un_correo_en_una_brecha_y_otro_sin_respuesta(self):
        capa, textos, grafo = self.informe({
            "ana@ejemplo.com": {"email": "ana@ejemplo.com", "breaches": ["ServicioX"], "found": True},
            "beto@ejemplo.com": {"email": "beto@ejemplo.com", "breaches": [], "found": False, "no_comprobado": True, "error": "HTTP 503"}})
        self.assertEqual(capa["consulta"]["estado"], estado.PARCIAL)
        for t in textos:
            self.assertIn("ServicioX", t)
            self.assertIn("1 de 2 correos sin comprobar (HTTP 503)", t)
            self.assertNotIn("ana@ejemplo.com", t)          # el correo entero, solo en personas a avisar
        self.assertRegex(textos[0], r"a\*\*\*a@ejemplo\.com.*\| ServicioX")
        self.assertEqual([e["value"] for e in grafo["entities"] if e["type"] == "email"], ["ana@ejemplo.com"])

    def test_nadie_contesto_no_es_ningun_correo(self):
        _, textos, _ = self.informe({"ana@ejemplo.com": {
            "email": "ana@ejemplo.com", "breaches": [], "found": False, "no_comprobado": True, "error": "HTTP 503"}})
        for t in textos:
            self.assertIn("HTTP 503", t)
            self.assertNotRegex(t, r"Ningun[oa]? (de los|correo)")

    def test_todos_comprobados_y_limpios(self):
        _, textos, _ = self.informe({"ana@ejemplo.com": {"email": "ana@ejemplo.com", "breaches": [], "found": False}})
        for t in textos:
            self.assertIn("Ninguno de los 1 correos revisados aparece en filtraciones", t)

    def test_brechas_por_dominio(self):
        _, textos, _ = self.informe({}, {"breaches": ["PlataformaY"], "count": 1, "emails": ["eva@ejemplo.com"],
                                         "por_correo": {"eva@ejemplo.com": ["PlataformaY"]}, "consulta": estado.consulta(estado.OK)})
        for t in textos:
            self.assertIn("PlataformaY", t)
        self.assertRegex(textos[0], r"e\*\*\*a@ejemplo\.com.*\| PlataformaY")


class TestSecurityTxtEnElInforme(ConCarpeta):
    def test_se_dice_lo_que_no_se_pudo_mirar(self):
        inv = {"status": "success", "consulta": estado.consulta(estado.OK), "total": 2, "activos": [], "security_txt": [
            {"host": "a.ejemplo.com", "estado": "publicado", "caduca": "2099-01-01", "detalle": ""},
            {"host": "b.ejemplo.com", "estado": "sin comprobar", "caduca": "", "detalle": "HTTP 403"}]}
        g = ReportGenerator(self.dir, D, timestamp="01-01-2026_10h00")
        with contextlib.redirect_stdout(io.StringIO()):
            g.to_markdown({"inventario": inv}, {})
        with open(os.path.join(self.dir, next(n for n in os.listdir(self.dir) if n.endswith(".md"))), encoding="utf-8") as fh:
            t = fh.read()
        self.assertIn("1 de 2 webs lo publican", t)
        self.assertRegex(t, r"b\.ejemplo\.com.*sin comprobar.*HTTP 403")


if __name__ == "__main__":
    unittest.main()
