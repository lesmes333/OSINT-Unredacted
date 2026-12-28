"""Fingerprinting, CVE, Shodan e INCIBE. Sin red ni Docker: «docker» es un programa de pega."""
import json
import logging
import os
import shlex
import stat
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.modules import cve_exploit, estado, incibe, shodan_compare, shodan_intel  # noqa: E402
from scripts.modules import fingerprint as fpm  # noqa: E402

# «docker» de pega. «compose run» hace de cliente y de contenedor: escribe lo que
# escribiría el lanzador y se queda esperando con las webs lentas. «rm -f» lo mata.
_DOCKER = r'''import json, os, signal, sys, time
base, a = os.environ["FP_PRUEBA"], sys.argv[1:]
with open(os.path.join(base, "llamadas"), "a") as fh:
    fh.write(json.dumps(a) + "\n")
if a[:2] == ["rm", "-f"]:
    try:
        os.kill(int(open(os.path.join(base, a[2])).read()), signal.SIGTERM)
    except OSError:
        pass
    sys.exit(0)
if a[0] != "compose":
    sys.exit(0)
if "--name" in a:
    open(os.path.join(base, a[a.index("--name") + 1]), "w").write(str(os.getpid()))
modo = os.environ.get("FP_MODO", "")
def dormir():
    # Avisa de que ya ha escrito todo lo que iba a escribir y se queda colgado.
    sys.stdout.flush()
    open(os.path.join(base, a[a.index("--name") + 1] + ".colgado"), "w").close()
    time.sleep(60)
tec = {"Nginx": {"version": "1.18.6", "confidence": 100}}
if modo == "roto":
    sys.stderr.write("no such image: acme\n"); sys.exit(1)
if "-c" in a:
    if modo == "clasico":
        sys.stderr.write("entrypoint no permitido\n"); sys.exit(2)
    urls = json.loads(a[-1])["urls"]
    for u in urls:
        if "lenta" not in u and "muda" not in u:
            bloqueo = {"http": 403, "tecnologias": {}} if "waf" in u else {"http": 200} if "abierta" in u else {}
            print("@@FP@@" + json.dumps({"tipo": "url", "url": u, "final": u, "tecnologias": tec, **bloqueo}), flush=True)
        if "muda" in u:
            print("@@FP@@" + json.dumps({"tipo": "fallo", "url": u, "error": "no contestó"}), flush=True)
    if any("lenta" in u for u in urls) and not (modo == "sola" and len(urls) == 1):
        dormir()
    elif modo == "sola" and "lenta" in urls[0]:
        print("@@FP@@" + json.dumps({"tipo": "url", "url": urls[0], "final": urls[0], "tecnologias": tec}))
else:
    urls = open(os.path.join(os.getcwd(), os.path.basename(a[a.index("-i") + 1]))).read().split()
    if any("lenta" in u for u in urls):
        dormir()
    dns = {"Apple iCloud Mail": {"version": ""}, "Amazon SES": {"version": ""}, "Amazon Web Services": {"version": ""}}
    print(json.dumps({u: {**tec, **dns} for u in urls}))
'''


class _PopenSinEspera(subprocess.Popen):
    """El plazo vence en cuanto el contenedor de pega se queda colgado, en vez de esperar
    los segundos configurados. Lo demás es real: el proceso, el aviso de tiempo agotado,
    el borrado por su nombre y la recogida de lo que ya había escrito."""
    plazos = []

    def communicate(self, input=None, timeout=None):
        if "--name" in self.args and self not in self.plazos:
            self.plazos.append(self)
            if not timeout or timeout > 2:
                raise AssertionError(f"el contenedor se lanzó con un plazo inesperado: {timeout}")
            marca = os.path.join(os.environ["FP_PRUEBA"], self.args[self.args.index("--name") + 1] + ".colgado")
            tope = time.monotonic() + 30
            while self.poll() is None and not os.path.exists(marca) and time.monotonic() < tope:
                time.sleep(0.005)
            timeout = 0.05 if self.poll() is None else 5
        return super().communicate(input, timeout)


def _sonda(url, cuerpo="a", ip="203.0.113.1", final=None, server="nginx"):
    return {"url": url, "final": final or url + "/", "status": 200, "ips": (ip,), "cuerpo": cuerpo,
            "cabeceras": (server, "", (), ("server",))}


class ConDocker(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        docker = os.path.join(self.dir, "docker")
        with open(docker + ".py", "w", encoding="utf-8") as fh:
            fh.write(_DOCKER)
        # Con sh por medio: la línea «#!» no admite un Python en una ruta con espacios.
        with open(docker, "w", encoding="utf-8") as fh:
            fh.write(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} {shlex.quote(docker + ".py")} "$@"\n')
        os.chmod(docker, os.stat(docker).st_mode | stat.S_IXUSR)
        self.clon = os.path.join(self.dir, "wappalyzer-next")
        os.makedirs(os.path.join(self.clon, "wappalyzer", "data"))
        with open(os.path.join(self.clon, "wappalyzer", "data", "technologies.json"), "w", encoding="utf-8") as fh:
            json.dump({"Apple iCloud Mail": {"dns": {"TXT": "apple-domain"}}, "Amazon SES": {"dns": {"TXT": "ses"}},
                       "Amazon Web Services": {"dns": {"NS": "awsdns"}, "headers": {"x-amz-id-2": ""}},
                       "Nginx": {"headers": {"Server": "nginx"}}}, fh)
        for p in (mock.patch.dict(os.environ, {"FP_PRUEBA": self.dir, "FP_MODO": "",
                                               "PATH": self.dir + os.pathsep + os.environ["PATH"]}),
                  mock.patch.multiple(fpm, FP_BATCH_BASE_S=2, FP_BATCH_PER_URL_S=0, FP_URL_TIMEOUT_S=1,
                                      FP_RETRY_URL_S=2, _MINIMO_LOTE_S=1, FP_SCAN_TYPE="balanced"),
                  mock.patch.object(fpm.subprocess, "Popen", _PopenSinEspera),
                  mock.patch.object(_PopenSinEspera, "plazos", [])):
            p.start()
            self.addCleanup(p.stop)
        self.fp = fpm.Fingerprinter(wappalyzer_dir=self.clon)
        nivel = fpm.log.level
        fpm.log.setLevel(logging.CRITICAL)
        self.addCleanup(fpm.log.setLevel, nivel)

    def llamadas(self):
        with open(os.path.join(self.dir, "llamadas"), encoding="utf-8") as fh:
            return [json.loads(x) for x in fh]

    def scan(self, sondas, **kw):
        with mock.patch.object(self.fp, "_sondear", return_value=sondas):
            return self.fp.scan(list(sondas), **kw)


class TestLotes(ConDocker):
    def _distintas(self, *nombres):
        return {f"https://{n}.ejemplo.com": _sonda(f"https://{n}.ejemplo.com", cuerpo=n) for n in nombres}

    def test_agotar_el_tiempo_conserva_lo_hecho_y_no_es_exito(self):
        r = self.scan(self._distintas("a", "lenta", "b"))
        self.assertEqual({f["url"] for f in r["results"]}, {"https://a.ejemplo.com", "https://b.ejemplo.com"})
        self.assertEqual(r["status"], "partial")
        self.assertEqual((r["consulta"]["hechas"], r["consulta"]["previstas"]), (2, 3))
        self.assertEqual([x["url"] for x in r["urls_no_analizadas"]], ["https://lenta.ejemplo.com"])
        self.assertIn("tiempo", r["urls_no_analizadas"][0]["motivo"])

    def test_el_contenedor_agotado_se_elimina_por_su_nombre(self):
        self.scan(self._distintas("lenta"))
        creados = [c[c.index("--name") + 1] for c in self.llamadas() if "--name" in c]
        borrados = [c[2] for c in self.llamadas() if c[:2] == ["rm", "-f"]]
        self.assertTrue(creados)
        self.assertEqual(creados, borrados)            # los suyos y ninguno más
        self.assertTrue(all(n.startswith("osint-fp-") for n in creados))

    def test_nada_analizado_nunca_es_exito(self):
        r = self.scan(self._distintas("lenta"))
        self.assertEqual(r["status"], "error")
        self.assertFalse(estado.comprobado(r))

    def test_reintento_en_solitario(self):
        with mock.patch.dict(os.environ, {"FP_MODO": "sola"}):
            r = self.scan(self._distintas("a", "lenta"))
        self.assertEqual(r["status"], "success")
        self.assertEqual(r["urls_scanned"], 2)

    def test_una_web_que_no_contesta_no_es_cero_tecnologias(self):
        r = self.scan(self._distintas("a", "muda"))
        self.assertEqual(r["status"], "partial")
        self.assertIn("no contestó", r["urls_no_analizadas"][0]["motivo"])

    def test_una_pagina_de_bloqueo_no_es_una_web_analizada(self):
        s = {f"https://waf{n}.ejemplo.com": _sonda(f"https://waf{n}.ejemplo.com") for n in range(8)}
        r = self.scan(s)
        self.assertEqual((r["status"], r["consulta"]["estado"], r["urls_scanned"]), ("error", estado.NO_COMPROBADO, 0))
        self.assertIn("HTTP 403", r["message"])
        self.assertEqual(r["urls_no_analizadas"][0]["hosts"], 8)
        self.assertEqual(sum("--name" in c for c in self.llamadas()), 1)     # insistir contra un WAF no sirve

    def test_bloqueo_en_una_de_dos(self):
        r = self.scan(self._distintas("a", "waf"))
        self.assertEqual((r["status"], r["consulta"]["hechas"], r["consulta"]["previstas"]), ("partial", 1, 2))

    def test_lo_visto_en_una_pagina_de_bloqueo_se_conserva(self):
        # Sin código del contenedor (orden clásica) vale el del sondeo.
        s = {u: {**_sonda(u), "status": 429} for u in ("https://a.ejemplo.com",)}
        r = self.scan(s)
        self.assertEqual([f["technology"] for f in r["results"]], ["Nginx"])
        self.assertFalse(estado.comprobado(r))
        # Si al contenedor sí le abrió, manda lo que vio él.
        s = {u: {**_sonda(u), "status": 403} for u in ("https://abierta.ejemplo.com",)}
        self.assertTrue(estado.comprobado(self.scan(s)))

    def test_varios_lotes(self):
        r = self.scan(self._distintas(*"abcdefghi"))
        self.assertEqual(r["urls_scanned"], 9)
        lotes = [json.loads(c[-1])["urls"] for c in self.llamadas() if "-c" in c]
        self.assertEqual([len(x) for x in lotes], [4, 4, 1])

    def test_docker_roto_se_dice_y_no_se_insiste(self):
        with mock.patch.dict(os.environ, {"FP_MODO": "roto"}):
            r = self.scan(self._distintas(*"abcdefghi"))
        self.assertEqual(r["status"], "error")
        self.assertIn("no such image", r["message"])
        self.assertEqual(sum("compose" in c for c in self.llamadas()), 2)

    def test_respaldo_con_la_orden_clasica_y_dns_aparte(self):
        with mock.patch.dict(os.environ, {"FP_MODO": "clasico"}):
            r = self.scan(self._distintas("a", "b", "c"))
        self.assertEqual(r["status"], "success")
        self.assertEqual({f["technology"] for f in r["results"]}, {"Nginx"})
        self.assertEqual({s["technology"] for s in r["servicios_dominio"]}, {"Amazon SES", "Amazon Web Services"})
        self.assertEqual([f for f in os.listdir(self.clon) if f.startswith(".fp")], [])


class TestCaida(unittest.TestCase):
    """De muchas tecnologías a ninguna no es un resultado: es una web que no se ha visto."""

    def _informe(self, n, dia, consulta=estado.OK):
        filas = [{"url": "https://a.ejemplo.com", "technology": f"T{i}", "version": ""} for i in range(n)]
        return {"timestamp": f"2026-01-{dia:02d} 08:00:00", "threat_intel": {
            "fingerprinting": {"status": "success", "results": filas, "total_technologies": n, "urls_scanned": 5,
                               "consulta": estado.consulta(consulta)},
            "vulnerabilities": {"status": "success", "results": [], "total_cves": 0, "consulta": estado.consulta(estado.OK)}}}

    def _comparar(self, hoy, *antes):
        from scripts.modules import cambios_amenazas
        r = cambios_amenazas.comparar(hoy, list(antes))
        return [c for c in r["cambios"] if c["clave"] == "tecnologias_a_cero"], hoy["threat_intel"]

    def test_de_muchas_a_cero_avisa_y_no_es_un_cero(self):
        avisos, t = self._comparar(self._informe(0, 9), self._informe(255, 8))
        self.assertEqual(len(avisos), 1)
        self.assertIn("255", avisos[0]["titulo"])
        self.assertEqual(avisos[0]["base"], "2026-01-08")
        self.assertFalse(estado.comprobado(t["fingerprinting"]))
        self.assertFalse(estado.comprobado(t["vulnerabilities"]))         # sin tecnologías no se han buscado sus CVE

    def test_sigue_avisando_mientras_siga_a_cero(self):
        caido = self._informe(0, 8, estado.NO_COMPROBADO)
        self.assertEqual(len(self._comparar(self._informe(0, 9), caido, self._informe(0, 7), self._informe(255, 6))[0]), 1)

    def test_no_avisa_sin_motivo(self):
        for hoy, antes in ((self._informe(0, 9), self._informe(3, 8)), (self._informe(40, 9), self._informe(255, 8)),
                           (self._informe(0, 9), self._informe(0, 8))):
            avisos, t = self._comparar(hoy, antes)
            self.assertEqual(avisos, [])
            self.assertTrue(estado.comprobado(t["fingerprinting"]))
        sin = {"timestamp": "2026-01-09", "threat_intel": {"fingerprinting": {"status": "skipped"}}}
        self.assertEqual(self._comparar(sin, self._informe(255, 8))[0], [])
        self.assertEqual(self._comparar(self._informe(0, 9), {"timestamp": "2026-01-08"})[0], [])       # informe antiguo


class TestAgrupar(ConDocker):
    def test_misma_aplicacion_se_analiza_una_vez(self):
        s = {f"https://{n}.ejemplo.com": _sonda(f"https://{n}.ejemplo.com") for n in "abc"}
        s["https://otra.ejemplo.com"] = _sonda("https://otra.ejemplo.com", cuerpo="b")
        r = self.scan(s)
        enviadas = [u for c in self.llamadas() if "-c" in c for u in json.loads(c[-1])["urls"]]
        self.assertEqual(enviadas, ["https://a.ejemplo.com", "https://otra.ejemplo.com"])
        copias = {f["url"]: f["igual_que"] for f in r["results"] if "igual_que" in f}
        self.assertEqual(copias, {"https://b.ejemplo.com": "a.ejemplo.com", "https://c.ejemplo.com": "a.ejemplo.com"})
        self.assertEqual((len(r["results"]), r["total_technologies"], r["urls_scanned"], r["urls_copiadas"]), (4, 2, 2, 2))

    def test_ante_la_duda_se_analiza_aparte(self):
        def grupos(**cambio):
            return len(fpm._agrupar({"https://a.ejemplo.com": _sonda("https://a.ejemplo.com"),
                                     "https://b.ejemplo.com": _sonda("https://b.ejemplo.com", **cambio)}))
        self.assertEqual(grupos(), 1)
        self.assertEqual(grupos(ip="203.0.113.2"), 2)
        self.assertEqual(grupos(cuerpo="b"), 2)
        self.assertEqual(grupos(server="Apache"), 2)
        self.assertEqual(grupos(final="https://b.ejemplo.com/login"), 2)
        sin_ip = {u: {**_sonda(u), "ips": ()} for u in ("https://a.ejemplo.com", "https://b.ejemplo.com")}
        self.assertEqual(len(fpm._agrupar(sin_ip)), 2)

    def test_mismo_destino_es_la_misma_web(self):
        d = "https://www.ejemplo.com/"
        s = {"https://a.ejemplo.com": _sonda("https://a.ejemplo.com", final=d),
             "https://b.ejemplo.com": _sonda("https://b.ejemplo.com", final=d, ip="203.0.113.9")}
        self.assertEqual(len(fpm._agrupar(s)), 1)

    def test_el_maximo_cuenta_aplicaciones_y_se_informa(self):
        s = {f"https://{n}.ejemplo.com": _sonda(f"https://{n}.ejemplo.com") for n in "abc"}
        s.update({f"https://{n}.ejemplo.com": _sonda(f"https://{n}.ejemplo.com", cuerpo=n) for n in "xy"})
        r = self.scan(s, max_urls=2)
        self.assertEqual(r["urls_scanned"], 2)
        self.assertEqual(r["status"], "partial")
        self.assertEqual([x["url"] for x in r["urls_no_analizadas"]], ["https://y.ejemplo.com"])

    def test_orden_una_de_cada_portada_antes_de_repetir(self):
        def a(h, t):
            return {"host": h, "estado_web": "ok", "ips": ["203.0.113.1"],
                    "http": [{"url": f"https://{h}:443/", "status": 200, "titulo": t, "longitud": 10}]}
        inv = {"activos": [a("a.ejemplo.com", "Panel"), a("b.ejemplo.com", "Panel"), a("c.ejemplo.com", "Otra")]}
        self.assertEqual(fpm.ordenar_hosts("a.ejemplo.com", ["b.ejemplo.com", "c.ejemplo.com"], inv),
                         ["a.ejemplo.com", "c.ejemplo.com", "b.ejemplo.com"])


class TestSondeo(ConDocker):
    def test_nadie_contesta_no_es_comprobado(self):
        with mock.patch.object(self.fp, "_sondear", return_value={}):
            r = self.fp.scan(["https://a.ejemplo.com"])
        self.assertFalse(estado.comprobado(r))
        self.assertEqual(r["urls_sin_respuesta"], ["https://a.ejemplo.com"])

    def test_viva_en_el_inventario_y_muda_ahora(self):
        inv = {"activos": [{"host": "b.ejemplo.com", "estado_web": "ok", "ips": ["203.0.113.1"]}]}
        s = {"https://a.ejemplo.com": _sonda("https://a.ejemplo.com")}
        with mock.patch.object(self.fp, "_sondear", return_value=s):
            r = self.fp.scan(["https://a.ejemplo.com", "https://b.ejemplo.com"], inventario=inv)
        self.assertEqual(r["status"], "partial")

    def test_solo_http(self):
        import requests

        class R:
            url, status_code, headers, cookies = "http://a.ejemplo.com/", 200, {"Server": "nginx"}, []
            __enter__ = lambda s: s  # noqa: E731
            __exit__ = lambda s, *a: None  # noqa: E731
            iter_content = lambda s, n: [b"hola a.ejemplo.com"]  # noqa: E731

        def get(url, **kw):
            if url.startswith("https"):
                raise requests.ConnectionError()
            return R()
        with mock.patch("requests.get", side_effect=get):
            s = self.fp._sondear(["https://a.ejemplo.com"], {"a.ejemplo.com": ("203.0.113.1",)})
        self.assertEqual(s["https://a.ejemplo.com"]["url"], "http://a.ejemplo.com")

    def test_la_exclusion_mira_etiquetas_no_trozos(self):
        ex = lambda u: fpm.Fingerprinter._excluida(u, [*fpm.DEFAULT_EXCLUDE, "interno"])  # noqa: E731
        self.assertTrue(ex("https://cdn.ejemplo.com"))
        self.assertTrue(ex("https://web-interno.ejemplo.com"))
        self.assertFalse(ex("https://www.ejemplomedia.com"))
        self.assertFalse(ex("https://socialmedia.ejemplo.com"))


class TestServiciosDominio(ConDocker):
    def _serv(self, *coincidencias):
        dns = {"ejemplo.com": {"coincidencias": [dict(zip(("tecnologia", "registro", "valor"), c)) for c in coincidencias]}}
        return self.fp._servicios_dominio({"dns": dns, "hechas": {}, "clasico": False})

    def test_una_vez_por_dominio_y_con_prueba(self):
        s = self._serv(("Amazon SES", "TXT", "v=spf1 include:amazonses.com"))
        self.assertEqual([(x["dominio"], x["technology"]) for x in s], [("ejemplo.com", "Amazon SES")])
        self.assertEqual(s[0]["evidencia"], ["TXT: v=spf1 include:amazonses.com"])

    def test_verificar_el_dominio_en_apple_no_es_usar_su_correo(self):
        self.assertEqual(self._serv(("Apple iCloud Mail", "TXT", "apple-domain=abc")), [])
        self.assertEqual(len(self._serv(("Apple iCloud Mail", "MX", "10 mx01.mail.icloud.com."))), 1)


class TestLanzador(unittest.TestCase):
    """El programa que corre dentro del contenedor, con un wappalyzer de pega."""

    def _lanzar(self, orden, analizador="", peticiones=""):
        with tempfile.TemporaryDirectory() as d:
            ficheros = {
                "tldextract.py": "class R:\n domain, suffix = 'ejemplo', 'com'\ndef extract(u): return R\n",
                "wappalyzer/__init__.py": "", "wappalyzer/core/__init__.py": "", "wappalyzer/parsers/__init__.py": "",
                "wappalyzer/core/config.py": "tech_db = {'Correo': {'dns': {'MX': 'mx'}}, 'Web': {'headers': {}}}\n",
                "wappalyzer/core/matcher.py": "def match(p, v): return (p in v, '', 100)\n",
                "wappalyzer/parsers/robots.py": "from wappalyzer.core.requester import get_response\n",
                "wappalyzer/core/requester.py":
                    "import time\nclass R:\n url='https://a.ejemplo.com/'; status_code=403; headers={}; encoding=None\n"
                    "def get_response(url, cookie=None, **kw):\n"
                    " assert kw.get('timeout')\n if 'lenta' in url: time.sleep(60)\n"
                    " return None if 'muda' in url else R()\n" + peticiones,
                "wappalyzer/core/analyzer.py":
                    "from wappalyzer.core.requester import get_response\n"
                    "def get_dns(d): return {'MX': ['mx.' + d]}\n"
                    "def analyze_from_response(r, modo):\n assert get_dns('x') == {}\n"
                    " return {'Web': {'version': '1.0', 'confidence': 100}}\n" + analizador,
            }
            for ruta, texto in ficheros.items():
                ruta = os.path.join(d, ruta)
                os.makedirs(os.path.dirname(ruta), exist_ok=True)
                with open(ruta, "w", encoding="utf-8") as fh:
                    fh.write(texto)
            p = subprocess.run([sys.executable, "-c", fpm._LANZADOR, json.dumps(orden)], capture_output=True,
                               text=True, timeout=30, env={**os.environ, "PYTHONPATH": d}, cwd=d)
        return [json.loads(x[len(fpm._MARCA):]) for x in p.stdout.splitlines() if x.startswith(fpm._MARCA)]

    ORDEN = {"plazo": 20, "http": 5, "modo": "balanced", "hilos": 2}

    def test_distingue_callar_de_no_detectar_y_separa_el_dns(self):
        r = self._lanzar({**self.ORDEN, "urls": ["https://a.ejemplo.com", "https://muda.ejemplo.com"]})
        por = {}
        for x in r:
            por.setdefault(x["tipo"], []).append(x)
        self.assertEqual([x["url"] for x in por["url"]], ["https://a.ejemplo.com"])     # un 403 también se analiza
        self.assertEqual([x["url"] for x in por["fallo"]], ["https://muda.ejemplo.com"])
        self.assertEqual([c["tecnologia"] for c in por["dns"][0]["coincidencias"]], ["Correo"])

    def test_cada_js_se_descarga_una_vez_y_la_cache_de_reglas_es_grande(self):
        # El analizador de pega pide el mismo .js dos veces por página, como el de verdad.
        r = self._lanzar({**self.ORDEN, "urls": [f"https://{n}.ejemplo.com" for n in "abc"]},
                         "import re, wappalyzer.core.requester as rq, wappalyzer.parsers.robots as ro\n"
                         "def analyze_from_response(r, modo):\n"
                         " for f in (get_response, ro.get_response):\n  f('https://cdn.ejemplo.com/app.js?v=1')\n"
                         " return {f'js={rq.PEDIDAS.count(\"https://cdn.ejemplo.com/app.js?v=1\")}': {'version': str(re._MAXCACHE)}}\n",
                         "PEDIDAS = []\noriginal = get_response\n"
                         "def get_response(url, cookie=None, **kw):\n PEDIDAS.append(url)\n return original(url, cookie, **kw)\n")
        vistas = [t for x in r if x["tipo"] == "url" for t in x["tecnologias"].items()]
        self.assertEqual({n for n, _ in vistas}, {"js=1"})
        self.assertEqual(len(vistas), 3)
        self.assertGreaterEqual(min(int(d["version"]) for _, d in vistas), 7000)      # caben todas las reglas

    def test_se_apaga_solo_al_cumplir_el_plazo(self):
        t = time.monotonic()
        r = self._lanzar({**self.ORDEN, "plazo": 1, "urls": ["https://a.ejemplo.com", "https://lenta.ejemplo.com"]})
        self.assertLess(time.monotonic() - t, 20)
        self.assertEqual(r[-1]["tipo"], "plazo")
        self.assertIn("url", [x["tipo"] for x in r])

    def test_version_incompatible_se_avisa(self):
        r = self._lanzar({**self.ORDEN, "urls": ["https://a.ejemplo.com"]}, "del analyze_from_response\n")
        self.assertEqual([x["tipo"] for x in r], ["incompatible"])


# ---------------------------------------------------------------------------
def _cve(ident, nota=7.5, criterio=None, texto="Fallo en gestor", publicado="2025-01-01T00:00:00", **limites):
    c = types.SimpleNamespace(id=ident, score=["V31", nota, ""], published=publicado, configurations=[],
                              descriptions=[types.SimpleNamespace(lang="en", value=texto)])
    if criterio:
        m = types.SimpleNamespace(criteria=criterio, vulnerable=True, **limites)
        c.configurations = [types.SimpleNamespace(nodes=[types.SimpleNamespace(cpeMatch=[m])])]
    return c


class ConCve(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        nivel = cve_exploit.log.level
        cve_exploit.log.setLevel(logging.CRITICAL)
        self.addCleanup(cve_exploit.log.setLevel, nivel)
        for p in (mock.patch.object(cve_exploit, "NVDLIB_AVAILABLE", True),
                  mock.patch.dict(cve_exploit._PRODUCTOS, {"gestor": "gestor"}),
                  mock.patch.object(cve_exploit.time, "sleep")):
            p.start()
            self.addCleanup(p.stop)

    def scanner(self, **kw):
        with mock.patch.object(cve_exploit.CveExploitScanner, "_has_searchsploit", return_value=False):
            sc = cve_exploit.CveExploitScanner(use_incibe=False, cache_dir=self.dir, **kw)
        sc.nvd_api_key = "x"
        return sc

    def scan(self, sc, nvd, tecnologias=(("Gestor", "7.1.5"),), kev=(), fabricantes=("ejemplo",)):
        with mock.patch.object(sc, "_nvd", side_effect=nvd), mock.patch.object(sc, "_kev", return_value=set(kev)), \
             mock.patch.object(sc, "_fabricantes", return_value=list(fabricantes)):
            return sc.scan({"results": [{"url": "https://a.ejemplo.com", "technology": t, "version": v}
                                        for t, v in tecnologias]})


class TestNvd(ConCve):
    def test_un_fallo_de_nvd_no_es_cero_cves(self):
        r = self.scan(self.scanner(), RuntimeError("HTTP 503"))
        self.assertEqual(r["status"], "error")
        self.assertFalse(estado.comprobado(r))
        self.assertIn("503", r["message"])

    def test_fallo_de_una_tecnologia_es_parcial(self):
        def nvd(**kw):
            if "nginx" in kw["cpeName"]:
                raise RuntimeError("HTTP 503")
            return []
        r = self.scan(self.scanner(), nvd, (("Gestor", "7.1.5"), ("nginx", "1.2.3")))
        self.assertEqual((r["status"], r["consulta"]["estado"]), ("success", estado.PARCIAL))
        self.assertEqual(r["tecnologias_sin_consultar"][0]["tecnologia"], "nginx 1.2.3")

    def test_respuesta_que_no_es_json_no_es_cero(self):
        # nvdlib devuelve [] y solo lo dice en su registro.
        def mala(**kw):
            logging.getLogger("nvdlib.get").error("Invalid search criteria syntax: <Response [200]>")
            return []
        with self.assertRaises(ValueError), mock.patch.object(logging.getLogger("nvdlib"), "propagate", False):
            self.scanner()._pedir_nvd(mala)

    def test_un_corte_pasajero_se_reintenta(self):
        f = mock.Mock(side_effect=[ConnectionError("corte"), ["x"]])
        self.assertEqual(self.scanner()._pedir_nvd(f), ["x"])

    def test_nvd_colgado_tiene_tope(self):
        import threading
        with mock.patch.object(cve_exploit, "NVD_MAX_S", 0.1), self.assertRaises(TimeoutError):
            self.scanner()._pedir_nvd(lambda **kw: threading.Event().wait(5))

    def test_la_cache_caduca_por_entrada(self):
        # Un escaneo diario renovaba el fichero entero y lo antiguo no caducaba nunca.
        viejo = time.time() - 30 * 3600
        with open(os.path.join(self.dir, ".nvd_cve_cache_v3.json"), "w", encoding="utf-8") as fh:
            json.dump({"gestor:7.1.5": {"t": viejo, "v": []}, "otro:1.0": {"t": time.time(), "v": [1]}}, fh)
        r = self.scan(self.scanner(), lambda **kw: [_cve("CVE-2025-0001", criterio="cpe:2.3:a:ejemplo:gestor:7.1.5:*")])
        self.assertEqual(r["total_cves"], 1)
        with open(os.path.join(self.dir, ".nvd_cve_cache_v3.json"), encoding="utf-8") as fh:
            guardado = json.load(fh)
        self.assertEqual(guardado["otro:1.0"]["v"], [1])
        self.assertGreater(guardado["gestor:7.1.5"]["t"], viejo + 3600)

    def test_fingerprint_a_medias_deja_los_cve_a_medias(self):
        r = self.scanner().scan({"status": "error", "results": [], "consulta": estado.consulta(estado.NO_COMPROBADO, "x")})
        self.assertFalse(estado.comprobado(r))

    def test_homonimos_de_otro_fabricante(self):
        # La extensión «Python» de un editor no es el intérprete.
        nombres = [types.SimpleNamespace(cpeName=f"cpe:2.3:a:{f}:python:3.11.0:*:*:*:*:*:*:*")
                   for f in ("microsoft", "microsoft", "python")]
        sc = self.scanner()
        with mock.patch.object(sc, "_pedir_nvd", return_value=nombres), \
             mock.patch.object(cve_exploit, "nvdlib", mock.Mock(), create=True):
            self.assertEqual(sc._fabricantes("python"), ["python"])


class TestVersiones(ConCve):
    def test_cabecera_con_varios_productos(self):
        self.assertEqual(cve_exploit.productos_de_cabecera("Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16"),
                         [("Apache", "2.4.6"), ("OpenSSL", "1.0.2k"), ("PHP", "5.4.16")])
        self.assertEqual(cve_exploit.productos_de_cabecera("awselb/2.0"), [])

    def test_paquete_de_distribucion_se_avisa(self):
        inv = {"activos": [{"host": "a.ejemplo.com", "ips": ["203.0.113.1"], "http": [{"server": "Apache/2.4.6 (CentOS)"}]}]}
        t = cve_exploit.tecnologias_de_cabeceras(inv)[0]
        self.assertEqual((t["distribucion"], t["ips"]), ("CentOS", ["203.0.113.1"]))

    def test_la_letra_de_openssl_cuenta(self):
        c = _cve("CVE-1", criterio="cpe:2.3:a:openssl:openssl:*:*", versionStartIncluding="1.0.2", versionEndExcluding="1.0.2f")
        self.assertEqual(cve_exploit.afecta_a_version(c, "openssl", "1.0.2k"), "no")
        self.assertEqual(cve_exploit.afecta_a_version(c, "openssl", "1.0.2d"), "si")

    def test_openssl_con_dos_letras(self):
        """Tras la 1.0.2z vienen la 1.0.2za, 1.0.2zb…: el soporte extendido."""
        def afecta(version, desde, hasta):
            return cve_exploit.afecta_a_version(_cve("CVE-1", criterio="cpe:2.3:a:openssl:openssl:*:*",
                                                     versionStartIncluding=desde, versionEndExcluding=hasta), "openssl", version)
        for v, hasta, r in (("1.0.2k", "1.0.2zd", "si"), ("1.0.2", "1.0.2zg", "si"), ("1.0.2z", "1.0.2za", "si"),
                            ("1.0.2zd", "1.0.2zg", "si"), ("1.0.2zg", "1.0.2zg", "no"), ("1.0.2zh", "1.0.2zg", "no"),
                            ("1.0.2k", "1.0.2f", "no")):
            self.assertEqual(afecta(v, "1.0.2", hasta), r, (v, hasta))
        self.assertEqual(afecta("1.1.1k", "1.1.1", "1.1.1za"), "si")
        self.assertEqual(cve_exploit.version_limpia("1.0.2zg-fips"), "1.0.2zg")
        self.assertEqual(cve_exploit.productos_de_cabecera("Apache OpenSSL/1.1.1zb"), [("OpenSSL", "1.1.1zb")])
        self.assertEqual(cve_exploit.version_limpia("2.4.0rc"), "2.4.0")          # no es una letra de parche

    def test_rama_sin_tercera_cifra_es_solo_posible(self):
        k = "cpe:2.3:a:python:python:*:*"
        cves = [_cve("CVE-2025-0001", criterio=k, versionStartIncluding="3.11.0", versionEndExcluding="3.11.4"),
                _cve("CVE-2025-0002", criterio=k, versionStartIncluding="3.0.0", versionEndExcluding="3.13.0")]
        r = self.scan(self.scanner(), lambda **kw: cves if ":3.11.0:" in kw["cpeName"] else [], (("Python", "3.11"),))
        t = r["results"][0]
        self.assertEqual([c["id"] for c in t["cves"]], ["CVE-2025-0002"])
        self.assertEqual([c["id"] for c in t["cves_posibles"]], ["CVE-2025-0001"])
        self.assertEqual((r["total_cves"], r["total_cves_posibles"]), (1, 1))
        self.assertIn("3.11", t["nota_version"])

    def test_por_palabra_clave_la_version_corregida_no_cuenta(self):
        cves = [_cve("CVE-2025-0001", criterio="cpe:2.3:a:x:cosa:*:*", texto="Cosa before 1.2.3 has a bug", versionEndExcluding="1.2.3"),
                _cve("CVE-2025-0002", texto="Cosa 1.2.3 has a bug")]
        r = self.scan(self.scanner(), lambda **kw: cves if "keywordSearch" in kw else [], (("Cosa", "1.2.3"),), fabricantes=())
        self.assertEqual([c["id"] for c in r["results"][0]["cves"]], ["CVE-2025-0002"])
        self.assertIn("palabra clave", r["results"][0]["cves"][0]["rango"])

    def test_producto_conocido_sin_cves_no_acaba_en_palabra_clave(self):
        def nvd(**kw):
            self.assertNotIn("keywordSearch", kw)
            return []
        self.assertEqual(self.scan(self.scanner(), nvd, (("Cosa", "1.2.3"),))["total_cves"], 0)

    def test_la_version_es_del_destino_de_la_redireccion(self):
        sc = self.scanner()
        with mock.patch.object(sc, "_nvd", return_value=[_cve("CVE-2025-0001", criterio="cpe:2.3:a:ejemplo:gestor:7.1.5:*")]), \
             mock.patch.object(sc, "_fabricantes", return_value=["ejemplo"]), mock.patch.object(sc, "_kev", return_value=set()):
            r = sc.scan({"results": [{"url": "https://a.ejemplo.com", "url_final": "https://www.ejemplo.org/x",
                                      "technology": "Gestor", "version": "7.1.5"}]})
        self.assertEqual(r["results"][0]["hosts"], ["www.ejemplo.org"])


class _Resp:
    def __init__(self, datos=None, codigo=200, texto=""):
        self.status_code, self._d, self.text, self.url = codigo, datos, texto, "https://x.example/"

    def json(self):
        if self._d is None:
            raise ValueError("no es JSON")
        return self._d


class TestPrioridad(ConCve):
    C = "cpe:2.3:a:ejemplo:gestor:7.1.5:*"

    def test_epss_en_una_peticion_con_cache_y_orden(self):
        cves = [_cve(f"CVE-2025-000{i}", n, self.C) for i, n in ((1, 9.8), (2, 7.5), (3, 5.0))]
        datos = {"data": [{"cve": "CVE-2025-0001", "epss": "0.01", "percentile": "0.5"},
                          {"cve": "CVE-2025-0002", "epss": "0.90", "percentile": "0.99"}]}
        sesion = mock.Mock()
        sesion.get.return_value = _Resp(datos)
        with mock.patch.object(cve_exploit, "make_session", return_value=sesion):
            r = self.scan(self.scanner(use_epss=True), lambda **kw: cves, kev={"CVE-2025-0003"})
            self.scan(self.scanner(use_epss=True), lambda **kw: cves)
        self.assertEqual(sesion.get.call_count, 1)
        self.assertEqual(sesion.get.call_args.kwargs["params"], {"cve": "CVE-2025-0001,CVE-2025-0002,CVE-2025-0003"})
        c = {x["id"][-1]: x for x in r["results"][0]["cves"]}
        self.assertEqual([c[i]["prioridad"] for i in "123"], [3, 2, 1])       # KEV, luego EPSS, luego gravedad
        self.assertEqual((c["2"]["epss"], c["3"]["epss"]), (0.9, None))
        self.assertEqual(r["results"][0]["cves"][0]["id"], "CVE-2025-0001")   # el primero sigue siendo el más grave
        self.assertEqual(r["fuentes"]["epss"]["estado"], estado.OK)

    def test_epss_caido_se_dice_y_no_estropea_el_resto(self):
        sesion = mock.Mock()
        sesion.get.return_value = _Resp(codigo=503)
        with mock.patch.object(cve_exploit, "make_session", return_value=sesion):
            r = self.scan(self.scanner(use_epss=True), lambda **kw: [_cve("CVE-2025-0001", 9.8, self.C)])
        self.assertEqual(r["fuentes"]["epss"]["estado"], estado.NO_COMPROBADO)
        self.assertEqual((r["total_cves"], r["consulta"]["estado"]), (1, estado.OK))

    def test_epss_se_puede_apagar(self):
        with mock.patch.dict(os.environ, {"EPSS_ENABLED": "0"}):
            self.assertFalse(self.scanner(use_epss=True).use_epss)

    def test_el_tope_no_deja_fuera_lo_que_se_explota(self):
        cves = [_cve(f"CVE-2025-{i:04d}", 9.0, self.C) for i in range(5)] + [_cve("CVE-2024-9999", 5.0, self.C)]
        r = self.scan(self.scanner(max_cves_tecnologia=3), lambda **kw: cves, kev={"CVE-2024-9999"})
        self.assertIn("CVE-2024-9999", [c["id"] for c in r["results"][0]["cves"]])
        self.assertEqual((r["total_cves"], r["total_cves_encontrados"], r["total_kev"]), (3, 6, 1))

    def test_kev_vacio_o_con_error_no_se_guarda_como_bueno(self):
        for resp in (_Resp({"title": "error"}), _Resp({}, codigo=503)):
            sc = self.scanner()
            with mock.patch("requests.get", return_value=resp):
                self.assertEqual(sc._kev(), set())
            self.assertEqual(sc._kev_consulta["estado"], estado.NO_COMPROBADO)
            self.assertFalse(os.path.exists(os.path.join(self.dir, ".kev_cache.json")))

    def test_kev_caido_usa_la_copia_anterior(self):
        ruta = os.path.join(self.dir, ".kev_cache.json")
        with open(ruta, "w", encoding="utf-8") as fh:
            json.dump({"ids": ["CVE-2025-0001"]}, fh)
        os.utime(ruta, (time.time() - 3 * 86400,) * 2)
        sc = self.scanner()
        with mock.patch("requests.get", side_effect=OSError("sin red")):
            self.assertEqual(sc._kev(), {"CVE-2025-0001"})
        self.assertEqual(sc._kev_consulta["estado"], estado.PARCIAL)

    def test_exploitdb_sin_instalar_no_es_que_no_haya_exploit(self):
        r = self.scan(self.scanner(), lambda **kw: [_cve("CVE-2025-0001", criterio=self.C)])
        self.assertEqual(r["fuentes"]["exploitdb"]["estado"], estado.NO_CONFIGURADO)

    def test_condicion(self):
        f = cve_exploit.condicion_cve
        self.assertIn("ngx_http_mp4_module", f("NGINX has a vulnerability in the module ngx_http_mp4_module"))
        self.assertIn("resolver", f("A security issue in nginx resolver was identified"))
        self.assertEqual(f("Buffer overflow in the parser"), "")


class TestIncibe(unittest.TestCase):
    def setUp(self):
        self.i = incibe.IncibeCert()
        self.i.session = mock.Mock()
        nivel = incibe.log.level
        incibe.log.setLevel(logging.CRITICAL)
        self.addCleanup(incibe.log.setLevel, nivel)

    def test_no_contestar_no_es_que_no_haya_ficha(self):
        for resp, esperado in ((_Resp(codigo=503), None), (_Resp(codigo=404), False), (_Resp(texto="CVE-2025-0001"), True)):
            self.i.session.get.side_effect = [resp]
            self.assertIs(self.i._page_exists("CVE-2025-0001"), esperado)
        self.i.session.get.side_effect = OSError()
        self.assertIsNone(self.i._page_exists("CVE-2025-0001"))

    def test_una_pagina_generica_no_es_una_ficha(self):
        r = _Resp(texto="No se ha encontrado")
        r.url = "https://x.example/cve-2025-0001"
        self.i.session.get.return_value = r
        self.assertIs(self.i._page_exists("CVE-2025-0001"), False)

    def test_feed_ilegible_se_dice(self):
        self.i.session.get.return_value = _Resp(texto="<html>mantenimiento</html>")
        self.assertEqual(self.i.fetch_feed(), {})
        self.assertEqual(self.i.consulta["estado"], estado.NO_COMPROBADO)

    def test_cruce_por_palabra_entera(self):
        self.i._feed_index = {
            "CVE-2025-0001": {"cve": "CVE-2025-0001", "titulo_es": "Fallo en phpMyAdmin", "descripcion": "chemical reaction"},
            "CVE-2025-0002": {"cve": "CVE-2025-0002", "titulo_es": "Fallo en PHP", "descripcion": "PHP 8."}}
        m = self.i.match_technologies(["PHP", "React"])
        self.assertEqual([(x["cve"], x["tecnologia"]) for x in m], [("CVE-2025-0002", "php")])


class TestShodan(unittest.TestCase):
    INFO = {"plan": "dev", "unlocked": True, "query_credits": 10}

    def cliente(self, rutas):
        def get(url, params=None, timeout=None):
            for trozo, r in rutas.items():
                if trozo in url:
                    if isinstance(r, Exception):
                        raise r
                    return r
            return _Resp(codigo=404)
        return shodan_intel.ShodanIntel("claveejemplo123", session=mock.Mock(get=get))

    def dominio(self, rutas, **kw):
        with mock.patch.object(shodan_intel.socket, "gethostbyname", return_value="203.0.113.1"):
            return self.cliente({"api-info": _Resp(self.INFO), "host/count": _Resp({"total": 1}), **rutas}).run_domain("ejemplo.com", **kw)

    def test_solo_cuenta_como_vulnerabilidad_lo_verificado(self):
        h = shodan_intel._extract_host({"ip_str": "203.0.113.1", "vulns": ["CVE-2025-0001", "CVE-2025-0002"], "data": [
            {"port": 443, "vulns": {"CVE-2025-0001": {"verified": True, "cvss": 9.8}, "CVE-2025-0002": {"verified": False}}}]})
        self.assertEqual(h["vulns_verificadas"], ["CVE-2025-0001"])
        self.assertEqual(h["vulns_sin_verificar"], ["CVE-2025-0002"])
        self.assertEqual(h["vulns"], ["CVE-2025-0001", "CVE-2025-0002"])      # la clave de siempre no cambia
        self.assertEqual(h["services"][0]["vulns"], ["CVE-2025-0001", "CVE-2025-0002"])

    def test_versiones_para_el_filtro_de_cve(self):
        r = {"hosts": [{"ip": "203.0.113.1", "services": [
            {"port": 15090, "http": {"server": "Python/3.11 websockets/12.0"}, "cpe": ["cpe:2.3:a:python:python:3.11"]},
            {"port": 443, "product": "nginx", "version": "1.18.6", "http": {"server": "nginx/1.18.6"}},
            {"port": 80, "product": "AWS ELB", "version": "2.0"}]}]}
        t = shodan_intel.tecnologias_de_shodan(r, None, {"status": "error"})
        self.assertEqual([(x["technology"], x["version"]) for x in t], [("Python", "3.11"), ("Websockets", "12.0"), ("Nginx", "1.18.6")])
        self.assertEqual(t[0]["origen"], "Shodan")

    def test_ip_con_error_o_fuera_de_tope_se_informa(self):
        ips = [{"ip_str": f"203.0.113.{n}"} for n in range(1, 6)]
        r = self.dominio({"host/search": _Resp({"total": 5, "matches": ips}), "/shodan/host/": _Resp(codigo=500),
                          "internetdb": _Resp(codigo=500)}, max_hosts=3)
        self.assertEqual(r["consulta"]["estado"], estado.PARCIAL)
        self.assertEqual(r["ips_sin_inspeccionar"], ["203.0.113.4", "203.0.113.5"])
        self.assertEqual(len(r["ips_con_error"]), 3)

    def test_resultados_sin_leer(self):
        r = self.dominio({"host/search": _Resp({"total": 250, "matches": [{"ip_str": "203.0.113.1"}]}),
                          "/shodan/host/": _Resp({"ip_str": "203.0.113.1"})})
        self.assertEqual(r["consulta"]["estado"], estado.PARCIAL)
        self.assertIn("249", r["consulta"]["motivo"])

    def test_sin_api_info_no_se_culpa_al_plan(self):
        r = self.dominio({"api-info": _Resp(codigo=503), "internetdb": _Resp(codigo=503)})
        self.assertEqual(r["consulta"]["estado"], estado.NO_COMPROBADO)
        self.assertIn("503", r["consulta"]["motivo"])

    def test_cuota_agotada_cae_a_los_datos_gratuitos(self):
        c = self.cliente({"api.shodan.io/shodan/host/": _Resp(codigo=429), "internetdb": _Resp({"ports": [443]})})
        c.unlocked = True
        r = c.host_lookup("203.0.113.1")
        self.assertEqual((r["ports"], r["source"]), ([443], "internetdb"))
        self.assertIn("cuota", r["degradado"])

    def test_reto_de_cloudflare_no_es_falta_de_plan(self):
        c = self.cliente({"host/search": _Resp(codigo=403, texto="<title>Just a moment...</title>")})
        c.unlocked = True
        self.assertEqual(c.search("x")["status"], "error")

    def test_la_clave_no_sale_en_los_errores(self):
        c = self.cliente({"api-info": OSError("https://api.shodan.io/api-info?key=claveejemplo123")})
        self.assertNotIn("claveejemplo123", c.api_info()["message"])

    def test_comparar_con_dos_claves_que_no_responden_no_es_un_empate(self):
        malo = {"status": "error", "message": "HTTP 503"}
        with tempfile.TemporaryDirectory() as d, mock.patch.object(shodan_compare.ShodanIntel, "api_info", return_value=malo), \
             mock.patch.object(shodan_compare, "ui"), mock.patch.object(shodan_compare, "credits_banner"):
            self.assertEqual(shodan_compare.run(["ejemplo.com"], "a", "b", 1, d), 1)
            self.assertEqual(os.listdir(d), [])


if __name__ == "__main__":
    unittest.main()
