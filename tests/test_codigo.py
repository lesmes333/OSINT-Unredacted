#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Pruebas de la lectura del código de la organización, SOCRadar, las APIs de threat
intelligence y el diagnóstico. No usan la red. Cada una corresponde a un fallo ya
corregido: con el código anterior, falla.

    venv/bin/python3 -m unittest tests.test_codigo -v
"""

import base64
import contextlib
import gzip
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import zlib
from unittest import mock

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)

from scripts import leer_codigo_org  # noqa: E402
from scripts.modules import codigo_org as co, diagnostics, estado, github_org as go, socradar as sr  # noqa: E402
from scripts.modules import threat_intel as ti  # noqa: E402

# Valores inventados y partidos en dos, para que ningún control de secretos los
# tome por reales.
CLAVE_AWS = "AKIA" + "Q3EXAMPLE7ZXWVTB"
CLAVE_AWS_2 = "AKIA" + "R8SAMPLES4KLMNPD"
CONTRASENA = "Zx9" + "kQ2vLm7Tr"


class Resp:
    """Respuesta HTTP de mentira."""

    def __init__(self, cuerpo=None, status=200, cabeceras=None, crudo=None, links=None):
        self.status_code, self.headers, self.links = status, cabeceras or {}, links or {}
        self._cuerpo = cuerpo
        self.text = cuerpo if isinstance(cuerpo, str) else json.dumps(cuerpo)
        self.content = self.text.encode()
        self.raw = io.BytesIO(crudo or b"")

    def json(self):
        if isinstance(self._cuerpo, str):
            raise ValueError("no es JSON")
        return self._cuerpo

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def callado(f):
    def envuelta(*a, **kw):
        with contextlib.redirect_stdout(io.StringIO()):
            return f(*a, **kw)
    return envuelta


class ConCarpeta(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="osint_test_")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def entorno(self, **kw):
        p = mock.patch.dict(os.environ, kw)
        p.start()
        self.addCleanup(p.stop)


# ============================================================
# SOCRadar
# ============================================================
class ApiSocradar:
    """Hace de API: pagina `activos` con pageNumber y pageLimit, como la documentada."""

    def __init__(self, activos=(), ignora_pagina=False, dark=None, incidentes=None):
        self.activos, self.ignora, self.dark, self.incidentes = list(activos), ignora_pagina, dark or {}, incidentes or []
        self.llamadas = []

    def get(self, url, headers=None, params=None, timeout=None):
        params = params or {}
        self.llamadas.append((url, dict(params)))
        if "/asm/v2" in url:
            n = 1 if self.ignora else int(params.get("pageNumber", 1))
            tam = int(params.get("pageLimit", 100))
            return Resp({"is_success": True, "data": {"data": self.activos[(n - 1) * tam:n * tam],
                                                      "pagination": {"total_count": len(self.activos),
                                                                     "total_pages": -(-len(self.activos) // tam)}}})
        for modulo, respuesta in self.dark.items():
            if f"/{modulo}/" in url:
                return respuesta
        if "/incidents/" in url:
            n, tam = int(params.get("page", 1)), int(params.get("limit", 20))
            return Resp({"is_success": True, "data": self.incidentes[(n - 1) * tam:n * tam],
                         "total_records": len(self.incidentes)})
        return Resp({"is_success": True, "data": {} if "/license/" in url else []})


def activo(i, tipo="Domain"):
    return {"asset": {"assetName": f"h{i}.ejemplo.com" if tipo == "Domain" else f"203.0.113.{i}", "assetType": tipo}}


class TestSocradar(ConCarpeta):
    def setUp(self):
        super().setUp()
        if hasattr(sr, "_LOTE"):
            sr._LOTE.clear()
            sr._CREDITOS_LOTE["gastados"] = 0
        p = mock.patch.object(sr.SocRadar, "_throttle", lambda s: None)
        p.start()
        self.addCleanup(p.stop)
        self.entorno(SOCRADAR_ADVANCED_API_KEY="", SOCRADAR_IDENTITY_DAYS="")

    def cliente(self, api):
        c = sr.SocRadar("ejemplo.com", company_id="1", api_key="k", cache_dir=self.dir)
        c.session = api
        return c

    @callado
    def test_lee_todas_las_paginas_y_las_ip(self):
        api = ApiSocradar([activo(i) for i in range(230)] + [activo(i, "IP Address") for i in range(1, 11)])
        r = self.cliente(api).get_asm_assets()
        self.assertEqual((r["total"], r["fetched"], len(r["domains"]), len(r["ips"])), (240, 240, 230, 10))
        self.assertEqual(estado.leer(r)["estado"], estado.OK)

    @callado
    def test_si_la_api_repite_la_pagina_se_dice(self):
        r = self.cliente(ApiSocradar([activo(i) for i in range(300)], ignora_pagina=True)).get_asm_assets()
        self.assertEqual(r["fetched"], 100)            # antes: 300, los mismos 100 repetidos
        c = estado.leer(r)
        self.assertEqual((c["estado"], c["hechas"], c["previstas"]), (estado.PARCIAL, 100, 300))

    @callado
    def test_modulo_de_dark_web_caido_no_es_cero(self):
        api = ApiSocradar(dark={"botnet-data": Resp("error", 500), "black-market": Resp("error", 500)})
        r = self.cliente(api).get_dark_web_monitoring()
        self.assertEqual(estado.leer(r)["estado"], estado.PARCIAL)
        self.assertIn("botnet-data", estado.leer(r)["motivo"])

    @callado
    def test_fallo_dicho_con_http_200(self):
        c = self.cliente(mock.Mock(get=mock.Mock(return_value=Resp({"is_success": False, "message": "no"}))))
        self.assertEqual(c.get_incidents()["status"], "error")

    @callado
    def test_lee_todos_los_incidentes(self):
        api = ApiSocradar(incidentes=[{"id": i, "status": "OPEN"} for i in range(130)])
        r = self.cliente(api).get_incidents()
        self.assertEqual((r["total"], r["abiertos"]), (130, 130))

    @callado
    def test_los_datos_de_la_empresa_se_piden_una_vez_por_lote(self):
        api = ApiSocradar([activo(1)])
        self.cliente(api).run_all()
        n = len(api.llamadas)
        self.cliente(api).run_all()                     # segundo dominio del lote
        self.assertEqual(len(api.llamadas), n)

    @callado
    def test_consulta_de_identidad_completa_y_sin_reintentos(self):
        c = self.cliente(ApiSocradar())
        pagadas = []

        def pedir(metodo, url, **kw):
            pagadas.append(kw.get("params"))
            return Resp({"is_success": True, "data": {"result": [{"username": "a**", "password": "legible1"}]}})

        c.session_creditos = mock.Mock(request=pedir)
        r = c.query_identity_intelligence("ejemplo.com")
        self.assertEqual(pagadas[0]["query_type"], "domain")
        self.assertTrue(pagadas[0]["log_start_date"] < pagadas[0]["log_end_date"])
        self.assertNotIn("legible1", json.dumps(r))
        c.query_identity_intelligence("ejemplo.com")
        self.assertEqual(len(pagadas), 1)               # la segunda sale de la caché
        guardado = [f for f in os.listdir(self.dir) if "identity" in f][0]
        self.assertEqual(os.stat(os.path.join(self.dir, guardado)).st_mode & 0o777, 0o600)

    @callado
    def test_el_tope_de_creditos_es_del_lote(self):
        api = ApiSocradar()
        pagadas = []

        def pedir(metodo, url, **kw):
            pagadas.append(1)
            return Resp({"is_success": True, "data": {"result": []}})

        with mock.patch.object(sr.SocRadar, "get_license_overview",
                               lambda s: {"status": "ok", "credits": {"identity_intelligence": 50}}):
            for dominio in ("ejemplo.com", "ejemplo.org"):
                c = self.cliente(api)
                c.session_creditos = mock.Mock(request=pedir)
                c.run_all(spend_credits=True, identity_targets=[dominio, "a@" + dominio], max_credits=2)
        self.assertEqual(len(pagadas), 2)

    @callado
    def test_lo_pagado_no_cuenta_para_el_tope_y_se_ensena_otros_dias(self):
        pagadas = []

        def pedir(metodo, url, **kw):
            pagadas.append(kw["params"]["query"])
            return Resp({"is_success": True, "data": {"result": [{"username": "ana"}]}})

        def pasada(dominio, tope, gastar=True):
            c = self.cliente(ApiSocradar())
            c.session_creditos = mock.Mock(request=pedir)
            r = c.run_all(spend_credits=gastar, identity_targets=[dominio], max_credits=tope)
            return (r.get("identity_intelligence") or {}).get("results")

        with mock.patch.object(sr.SocRadar, "get_license_overview",
                               lambda s: {"status": "ok", "credits": {"identity_intelligence": 50}}):
            self.assertIsNone(pasada("ejemplo.com", 1, gastar=False))       # nunca se pagó: no se inventa nada
            self.assertEqual(len(pasada("ejemplo.com", 1)), 1)
            self.assertEqual(len(pasada("ejemplo.com", 0)), 1)              # guardada: sale aunque no quede tope
            self.assertEqual(pasada("ejemplo.org", 1), [])                  # el tope del lote ya está gastado
            fichero = os.path.join(self.dir, next(f for f in os.listdir(self.dir) if "identity" in f))
            hace_dias = time.time() - 5 * 86400
            os.utime(fichero, (hace_dias, hace_dias))
            self.assertEqual(len(pasada("ejemplo.com", 0)), 1)              # hoy no se puede pagar: sale lo de hace cinco días
            for dias, sale in ((40, True), (91, False)):
                t = time.time() - dias * 86400
                os.utime(fichero, (t, t))
                self.assertEqual(bool(pasada("ejemplo.com", 1, gastar=False)), sale, dias)
        self.assertEqual(pagadas, ["ejemplo.com"])


# ============================================================
# GitHub: nombres de la organización
# ============================================================
class TestGithubOrg(ConCarpeta):
    def gh(self, buscar, textos):
        g = go.GithubOrg(token="t", org="acme", cache_dir=self.dir)

        def get(url, params=None, headers=None, timeout=None, **kw):
            if "/search/code" in url:
                return buscar(params)
            sha = url.rsplit("/", 1)[1]
            t = textos.get(sha)
            return t if isinstance(t, Resp) else Resp(t if t is not None else "", 200)

        g.session = mock.Mock(get=get)
        return g

    @staticmethod
    def item(sha, ruta="a.yml"):
        return {"repository": {"name": "infra"}, "path": ruta, "sha": sha}

    def test_un_fichero_sin_descargar_no_se_recuerda_como_vacio(self):
        buscar = lambda p: Resp({"total_count": 1, "items": [self.item("s1")]})  # noqa: E731
        g = self.gh(buscar, {"s1": Resp("", 500)})
        self.assertEqual(g.hosts(["ejemplo.com"]), {"ejemplo.com": {}})
        self.assertEqual(g.consulta("ejemplo.com")["estado"], estado.PARCIAL)
        g = self.gh(buscar, {"s1": "host: api.ejemplo.com"})
        self.assertIn("api.ejemplo.com", g.hosts(["ejemplo.com"])["ejemplo.com"])

    def test_dominio_nunca_leido_no_parece_vacio(self):
        def buscar(p):
            return Resp("", 500) if "ejemplo.org" in p["q"] else Resp({"total_count": 1, "items": [self.item("s1")]})
        g = self.gh(buscar, {"s1": "api.ejemplo.com"})
        r = g.hosts(["ejemplo.com", "ejemplo.org"])
        self.assertIn("api.ejemplo.com", r["ejemplo.com"])
        self.assertNotIn("ejemplo.org", r)
        self.assertTrue(g.aviso)
        self.assertEqual(g.consulta("ejemplo.org")["estado"], estado.NO_COMPROBADO)

    def test_busqueda_cortada_por_github(self):
        g = self.gh(lambda p: Resp({"total_count": 1, "items": [self.item("s1")], "incomplete_results": True}),
                    {"s1": "api.ejemplo.com"})
        g.hosts(["ejemplo.com"])
        self.assertEqual(estado.leer(g.resumen("ejemplo.com"))["estado"], estado.PARCIAL)

    def test_cache_antigua_no_arrastra_ficheros_vacios(self):
        with open(os.path.join(self.dir, go.CACHE_NAME), "w", encoding="utf-8") as fh:
            json.dump({"org": "acme", "blobs": {"s1": {"ejemplo.com": []}, "s2": {"ejemplo.com": ["www.ejemplo.com"]}},
                       "dominios": {"ejemplo.com": {"ts": 0, "ficheros": 1, "hosts": {}}}}, fh)
        g = self.gh(lambda p: Resp({"total_count": 1, "items": [self.item("s1")]}), {"s1": "api.ejemplo.com"})
        self.assertIn("api.ejemplo.com", g.hosts(["ejemplo.com"])["ejemplo.com"])

    def test_en_segundo_plano(self):
        paso = threading.Event()

        def buscar(p):
            paso.wait(5)
            return Resp({"total_count": 1, "items": [self.item("s1")]})
        g = self.gh(buscar, {"s1": "api.ejemplo.com"})
        t = go.en_segundo_plano(["ejemplo.com"], gh=g)
        self.assertEqual(t.resultado(0.01), {})
        self.assertIn("no ha terminado", t.aviso)
        paso.set()
        self.assertIn("api.ejemplo.com", t.resultado(5)["ejemplo.com"])
        self.assertEqual(t.consulta("ejemplo.com")["estado"], estado.OK)


# ============================================================
# Lectura del código
# ============================================================
def tarball(ficheros):
    crudo = io.BytesIO()
    with tarfile.open(fileobj=crudo, mode="w:gz") as tar:
        for ruta, texto in ficheros.items():
            datos = texto if isinstance(texto, bytes) else texto.encode()
            info = tarfile.TarInfo(f"acme-repo-abc/{ruta}")
            info.size = len(datos)
            tar.addfile(info, io.BytesIO(datos))
    return crudo.getvalue()


def tarball_cortado(ficheros):
    """La descarga se corta justo al acabar el primer fichero."""
    entero = gzip.decompress(tarball(ficheros))
    primero = 512 + -(-len(next(iter(ficheros.values()))) // 512) * 512
    c = zlib.compressobj(wbits=31)
    return c.compress(entero[:primero]) + c.flush(zlib.Z_SYNC_FLUSH)


class ApiGithub:
    """Organización de mentira: {repo: {"push", "ficheros", "error", "cortar", "commits"…}}."""

    def __init__(self, repos):
        self.repos, self.descargas = repos, []

    def get(self, url, params=None, stream=False, timeout=None, headers=None, **kw):
        params = params or {}
        if "/orgs/" in url:
            if self.repos is None:
                return Resp({"message": "Bad credentials"}, 401)
            return Resp([] if params["page"] > 1 else [
                {"name": n, "id": r.get("id", n), "pushed_at": r["push"], "size": r.get("size", 1),
                 "default_branch": "main", "private": True} for n, r in self.repos.items()])
        nombre = url.split("/repos/acme/")[1].split("/")[0]
        r = self.repos[nombre]
        if url.endswith("/tarball"):
            self.descargas.append(nombre)
            if r.get("error"):
                return Resp("fallo", r["error"])
            return Resp("", 200, crudo=(tarball_cortado if r.get("cortar") else tarball)(r["ficheros"]))
        if url.endswith("/commits"):
            return r.get("autores") or Resp((r.get("commits") or [])[(params["page"] - 1) * 100:params["page"] * 100])
        return Resp({"files": r["cambios"][url.rsplit("/", 1)[1]]})


INFRA = {"nginx/web.conf": "server_name www.ejemplo.com;\n", "config.py": f'KEY = "{CLAVE_AWS}"\n'}


class ConLector(ConCarpeta):
    def lector(self, repos):
        lector = co.CodigoOrg(token="t", org="acme", cache_dir=self.dir)
        self.api = lector.session = ApiGithub(repos)
        return lector


class TestLecturaIncremental(ConLector):
    def repos(self):
        return {"uno": {"push": "2026-01-01T00:00:00Z", "ficheros": INFRA},
                "dos": {"push": "2026-01-01T00:00:00Z", "ficheros": {"a.yml": "host: api.ejemplo.com\n"}}}

    def test_un_repo_que_falla_conserva_lo_anterior(self):
        repos = self.repos()
        lector = self.lector(repos)
        lector.leer_todo(["ejemplo.com"])
        repos["uno"].update(push="2026-02-02T00:00:00Z", error=500)
        r = lector.leer_todo(["ejemplo.com"])
        self.assertIn("www.ejemplo.com", r["hosts"])
        self.assertTrue(any(s["tipo"] == "clave de AWS" for s in r["secretos"]))
        self.assertTrue(r["errores"])
        self.assertEqual(estado.leer(r)["estado"], estado.PARCIAL)

    def test_pedir_un_repo_no_borra_los_demas(self):
        lector = self.lector(self.repos())
        lector.leer_todo(["ejemplo.com"])
        r = lector.leer_todo(["ejemplo.com"], solo=["dos"])
        self.assertEqual(sorted(x["nombre"] for x in r["repos"]), ["dos", "uno"])
        self.assertIn("www.ejemplo.com", r["hosts"])

    def test_solo_se_relee_lo_que_cambia(self):
        repos = self.repos()
        lector = self.lector(repos)
        lector.leer_todo(["ejemplo.com"])
        repos["dos"].update(push="2026-03-03T00:00:00Z", ficheros={"a.yml": "host: nuevo.ejemplo.com\n"})
        self.api.descargas.clear()
        r = lector.leer_todo(["ejemplo.com"])
        self.assertEqual(self.api.descargas, ["dos"])
        self.assertIn("nuevo.ejemplo.com", r["hosts"])
        self.assertNotIn("api.ejemplo.com", r["hosts"])
        self.api.descargas.clear()
        lector.leer_todo(["ejemplo.org"])               # un dominio nuevo obliga a releer
        self.assertEqual(sorted(self.api.descargas), ["dos", "uno"])
        r = lector.leer_todo(["ejemplo.org"])
        self.assertIn("www.ejemplo.com", r["hosts"])    # y no se olvidan los anteriores

    def test_si_no_se_lista_la_organizacion_no_se_toca_nada(self):
        lector = self.lector(self.repos())
        lector.leer_todo(["ejemplo.com"])
        self.api.repos = None
        with self.assertRaises(RuntimeError):
            lector.leer_todo(["ejemplo.com"])
        self.assertIn("www.ejemplo.com", lector.cargar()["hosts"])

    def test_descarga_cortada_es_un_error(self):
        lector = self.lector({"uno": {"push": "x", "ficheros": INFRA, "cortar": True}})
        r = lector.leer_todo(["ejemplo.com"])
        self.assertTrue(r["errores"])
        self.assertEqual(estado.leer(r)["estado"], estado.NO_COMPROBADO)

    def test_un_404_no_es_un_repo_vacio(self):
        r = self.lector({"uno": {"push": "x", "ficheros": {}, "error": 404},
                         "vacio": {"push": "x", "ficheros": {}, "error": 404, "size": 0}}).leer_todo(["ejemplo.com"])
        self.assertEqual(len(r["errores"]), 1)
        self.assertTrue(r["errores"][0].startswith("uno"))

    def test_repo_desaparecido_se_avisa_y_se_puede_olvidar(self):
        repos = self.repos()
        lector = self.lector(repos)
        lector.leer_todo(["ejemplo.com"])
        del repos["uno"]
        r = lector.leer_todo(["ejemplo.com"])
        self.assertIn("www.ejemplo.com", r["hosts"])
        self.assertTrue(any(a.startswith("uno") for a in r["avisos"]))
        self.assertNotIn("www.ejemplo.com", lector.olvidar(["uno"])["hosts"])

    def test_resumen_de_la_version_anterior(self):
        with open(os.path.join(self.dir, co.CACHE_NAME), "w", encoding="utf-8") as fh:
            json.dump({"org": "acme", "fecha": "2026-01-05 10:00:00", "dominios_buscados": ["ejemplo.com"],
                       "correos": {"a@ejemplo.com": "2026-01-01"}, "errores": [], "dominios": {"otra.com": 3},
                       "repos": [{"nombre": "uno", "ficheros": 2}, {"nombre": "dos", "ficheros": 1}],
                       "hosts": {"viejo.ejemplo.com": ["uno:x.conf:1"], "api.ejemplo.com": ["dos:a.yml:1"]},
                       "ips": {}, "imagenes": {}, "certificados": [],
                       "secretos": [{"tipo": "clave de AWS", "donde": "uno:config.py", "linea": 1, "gravedad": "alta"}]}, fh)
        repos = self.repos()
        repos["uno"]["error"] = 500
        r = self.lector(repos).leer_todo(["ejemplo.com"])
        self.assertIn("viejo.ejemplo.com", r["hosts"])
        self.assertIn("a@ejemplo.com", r["correos"])
        self.assertEqual(r["fecha"][:10], "2026-01-05")          # la del que lleva más sin leerse
        self.assertEqual([s["leido_el"] for s in r["secretos"]], ["2026-01-05"])
        self.assertTrue(co.frescura(r)["caducada"])

    def test_fallo_al_leer_los_autores_se_cuenta(self):
        repos = self.repos()
        repos["uno"]["autores"] = Resp("fallo", 500)
        r = self.lector(repos).leer_todo(["ejemplo.com"])
        self.assertTrue(any("correos" in e for e in r["errores"]))

    def test_ficheros_sensibles_grandes_o_binarios(self):
        r = self.lector({"uno": {"push": "x", "ficheros": {
            "certs/web.p12": b"\x00\x01binario", "android/app/debug.keystore": b"\x00\x01",
            "backup/id_rsa": "x" * (co.MAX_FICHERO + 10)}}}).leer_todo(["ejemplo.com"])
        por_ruta = {s["donde"].split(":")[1]: s.get("gravedad") for s in r["secretos"]}
        self.assertEqual(por_ruta["certs/web.p12"], "alta")       # sin gravedad no salía en ningún informe
        self.assertEqual(por_ruta["android/app/debug.keystore"], "info")

    def test_menciones_propias(self):
        r = self.lector(self.repos()).leer_todo(["ejemplo.com"])
        self.assertEqual(r["menciones_propias"]["ejemplo.com"], {"ficheros": 2, "repos": 2})

    def test_segundo_plano_sin_configurar(self):
        self.entorno(GITHUB_TOKEN="", GITHUB_ORG="")
        self.assertIsNone(co.actualizar_en_segundo_plano(["ejemplo.com"]))


class TestAnalisisDeFicheros(unittest.TestCase):
    def tipos(self, ruta, texto):
        return [s["tipo"] for s in co.analizar_fichero("r", ruta, texto, ["ejemplo.com"])["secretos"]]

    def test_variables_con_prefijo(self):
        self.assertEqual(self.tipos("settings.py", f'DB_PASSWORD = "{CONTRASENA}"\n'), ["contraseña o secreto en claro"])

    def test_contrasena_debil_no_es_un_ejemplo(self):
        self.assertTrue(self.tipos("settings.py", 'password = "Password' + '2019!"\n'))
        self.assertFalse(self.tipos("settings.py", 'password = "Password' + '123"\n'))

    def test_dominio_que_solo_termina_igual_es_ajeno(self):
        r = co.analizar_fichero("r", "a.tf", 'domain = "www.miejemplo.com"\n', ["ejemplo.com"])
        self.assertIn("miejemplo.com", r["dominios"])

    def test_dominio_registrable_con_sufijo_doble(self):
        r = co.analizar_fichero("r", "a.tf", 'domain = "www.otra.com.es"\n', ["ejemplo.com"])
        self.assertIn("otra.com.es", r["dominios"])

    def test_nunca_sale_el_valor(self):
        r = co.analizar_fichero("r", "config.py", f'KEY = "{CLAVE_AWS}"\npassword = "{CONTRASENA}"\n', ["ejemplo.com"])
        self.assertEqual(len(r["secretos"]), 2)
        self.assertNotIn(CLAVE_AWS, json.dumps(r))
        self.assertNotIn(CONTRASENA, json.dumps(r))


class TestFrescura(unittest.TestCase):
    AHORA = time.mktime(time.strptime("2026-03-20", "%Y-%m-%d"))

    def test_caduca_a_los_siete_dias(self):
        f = co.frescura({"fecha": "2026-03-01 10:00:00", "repos": [{"nombre": "a"}]}, ahora=self.AHORA)
        self.assertEqual((f["dias"], f["caducada"], f["atrasados"]), (19, True, ["a"]))
        f = co.frescura({"fecha": "2026-03-18 10:00:00", "repos": [{"nombre": "a"}]}, ahora=self.AHORA)
        self.assertFalse(f["caducada"])

    def test_sin_leer(self):
        self.assertTrue(co.frescura({})["caducada"])


class TestDominiosSinVigilar(unittest.TestCase):
    RESUMEN = {"dominios_buscados": ["acmecorp.com", "acmecorp.org"],
               "hosts": {"www.acmecorp.org": ["infra:a.conf:1"]},
               "dominios": {"acmecorpshop.com": 4, "cliente.com": 2, "proveedor.com": 1, "github.com": 9, "com.es": 3},
               "dominios_detalle": {"cliente.com": {"donde": ["infra:b.conf:1"], "declarado": True, "nombres": ["www.cliente.com"]},
                                    "proveedor.com": {"donde": ["infra:c.tf:1"], "declarado": False, "nombres": []}},
               "certificados": [{"cn": "*.oculto.net", "nombres": [], "con_clave": True, "donde": "infra:certs/x.pem"},
                                {"cn": "ajeno.net", "nombres": [], "con_clave": False, "donde": "infra:certs/y.pem"}]}

    def test_propone_con_su_confianza(self):
        r = {d["dominio"]: d["confianza"] for d in co.dominios_sin_vigilar(self.RESUMEN, ["acmecorp.com"])}
        self.assertEqual(r, {"acmecorp.org": "alta", "acmecorpshop.com": "alta", "oculto.net": "alta",
                             "cliente.com": "media", "proveedor.com": "baja"})

    def test_certificados_que_sirven_nuestras_maquinas(self):
        inv = {"activos": [{"host": "www.acmecorp.com", "tls": {"cn": "www.acmecorp.com", "nombres": ["www.nuevo.com"]}},
                           # Certificado por defecto del proveedor: no cubre ningún nombre nuestro.
                           {"host": "mail.acmecorp.com", "tls": {"cn": "*.proveedor.net"}},
                           {"host": "web.acmecorp.com", "tls": {"cn": "web.acmecorp.com",
                                                                "nombres": [f"cliente{i}.com" for i in range(30)]}},
                           {"host": "blog.acmecorp.com", "es_tercero": True, "tls": {"cn": "saas.io"}}]}
        r = {d["dominio"]: d["confianza"] for d in co.dominios_sin_vigilar({}, ["acmecorp.com"], [inv])}
        self.assertEqual(r, {"nuevo.com": "media"})

    def test_lo_vigilado_no_se_propone(self):
        r = co.dominios_sin_vigilar(self.RESUMEN, ["acmecorp.com", "acmecorp.org"])
        self.assertNotIn("acmecorp.org", [d["dominio"] for d in r])


# ============================================================
# Historial de git
# ============================================================
def commit(sha, fecha, padres=1):
    return {"sha": sha, "parents": [{}] * padres,
            "commit": {"committer": {"date": fecha + "T00:00:00Z"}, "author": {"email": "persona@ejemplo.com"}}}


class TestHistorial(ConLector):
    def repos(self):
        return {"uno": {
            "push": "x", "ficheros": {"config.py": "KEY = os.environ['KEY']\n"},
            "commits": [commit("c3", "2026-01-03"), commit("fusion", "2026-01-03", 2), commit("c2", "2026-01-02"),
                        commit("c1", "2026-01-01")],
            "cambios": {
                "c3": [{"filename": "config.py", "status": "modified",
                        "patch": f'@@ -5 +5 @@\n-KEY = "{CLAVE_AWS}"\n+KEY = os.environ["KEY"]'}],
                "c2": [{"filename": "otro.py", "status": "modified",
                        "patch": f'@@ -1,2 +1,2 @@\n x = 1\n-ANTIGUA = "{CLAVE_AWS_2}"\n+ANTIGUA = ""'}],
                "c1": [{"filename": "config.py", "status": "added", "patch": f'@@ -0,0 +5 @@\n+KEY = "{CLAVE_AWS}"'},
                       {"filename": "enorme.sql", "status": "added", "changes": 90000}]}}}

    def test_api_encuentra_lo_retirado_sin_guardar_el_valor(self):
        lector = self.lector(self.repos())
        lector.leer_todo(["ejemplo.com"])
        h = lector.leer_historial(modo="api")
        por_ruta = {x["ruta"]: x for x in h["hallazgos"]}
        self.assertEqual(sorted(por_ruta), ["config.py", "otro.py"])
        x = por_ruta["config.py"]
        self.assertEqual((x["commit"], x["fecha"], x["linea"], x["retirado_en"], x["retirado_el"]),
                         ("c1", "2026-01-01", 5, "c3", "2026-01-03"))
        self.assertIs(x["en_version_actual"], False)
        # Entró antes de lo que se mira, pero se ve al quitarse.
        self.assertEqual((por_ruta["otro.py"]["commit"], por_ruta["otro.py"]["retirado_en"], por_ruta["otro.py"]["linea"]),
                         ("", "c2", 2))
        self.assertEqual(h["sin_diferencias"], 1)
        with open(lector.ruta_historial, encoding="utf-8") as fh:
            guardado = fh.read()
        for prohibido in (CLAVE_AWS, CLAVE_AWS_2, "persona@"):
            self.assertNotIn(prohibido, guardado)
        self.assertEqual(os.stat(lector.ruta_historial).st_mode & 0o777, 0o600)
        self.assertEqual(len(lector.cargar()["historial"]["hallazgos"]), 2)

    def test_api_despues_solo_mira_lo_nuevo(self):
        repos = self.repos()
        lector = self.lector(repos)
        lector.leer_historial(modo="api")
        vistos = []
        original = lector.session.get
        lector.session = mock.Mock(get=lambda url, **kw: (vistos.append(url), original(url, **kw))[1])
        repos["uno"]["push"] = "y"
        repos["uno"]["commits"].insert(0, commit("c4", "2026-01-04"))
        repos["uno"]["cambios"]["c4"] = []
        h = lector.leer_historial(modo="api")
        self.assertEqual([u.rsplit("/", 1)[1] for u in vistos if "/commits/" in u], ["c4"])
        self.assertEqual(len(h["hallazgos"]), 2)

    def test_api_recortado_no_se_da_por_completo(self):
        h = self.lector(self.repos()).leer_historial(modo="api", max_commits=1)
        self.assertNotEqual(h["consulta"]["estado"], estado.OK)

    def test_mover_una_linea_no_es_retirarla(self):
        repos = self.repos()
        repos["uno"]["commits"] = [commit("c1", "2026-01-01")]
        repos["uno"]["cambios"]["c1"] = [{"filename": "config.py", "status": "modified",
                                          "patch": f'@@ -1,2 +1,2 @@\n-KEY = "{CLAVE_AWS}"\n x\n+KEY = "{CLAVE_AWS}"'}]
        h = self.lector(repos).leer_historial(modo="api")
        self.assertEqual([x["retirado_en"] for x in h["hallazgos"]], [""])

    def test_del_informe_de_gitleaks_solo_pasa_el_sitio(self):
        filas = [{"RuleID": "aws-access-token", "File": "a.py", "Commit": "c1", "Date": "2026-01-01T00:00:00Z",
                  "StartLine": 3, "Secret": CLAVE_AWS, "Match": CLAVE_AWS, "Email": "persona@ejemplo.com",
                  "Author": "Persona", "Message": "secreto " + CLAVE_AWS}]
        r = co._de_gitleaks("uno", filas)
        self.assertEqual((r[0]["ruta"], r[0]["commit"], r[0]["fecha"], r[0]["linea"]), ("a.py", "c1", "2026-01-01", 3))
        for prohibido in (CLAVE_AWS, "ersona"):
            self.assertNotIn(prohibido, json.dumps(r))

    @unittest.skipUnless(shutil.which("gitleaks") and shutil.which("git"), "gitleaks no está instalado")
    def test_gitleaks_de_verdad_con_un_repo_local(self):
        origen = os.path.join(self.dir, "origen")
        entorno = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}

        def git(*a):
            subprocess.run(["git", "-C", origen, "-c", "user.name=x", "-c", "user.email=x@ejemplo.com", "-c",
                            "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", *a], check=True,
                           capture_output=True, env=entorno)
        os.mkdir(origen)
        git("init", "-q")
        valor = "ghp_" + "a8Kd02LmQz7Xw4Rt9Yb1Nc6Vs3Hf5Jg0PeUi"
        for texto in (f'token = "{valor}"\n', "token = leer()\n"):
            with open(os.path.join(origen, "a.py"), "w", encoding="utf-8") as fh:
                fh.write(texto)
            git("add", "a.py")
            git("commit", "-qm", "cambio")
        tmp = os.path.join(self.dir, "tmp")
        os.mkdir(tmp)
        self.entorno(CODIGO_HISTORIAL_TMP=tmp)
        lector = self.lector({"uno": {"push": "x", "ficheros": {}}})
        with mock.patch.object(co.CodigoOrg, "_url_clon", lambda s, r: origen):
            h = lector.leer_historial(modo="gitleaks")
        self.assertEqual([(x["ruta"], x["linea"]) for x in h["hallazgos"]], [("a.py", 1)])
        self.assertEqual(h["consulta"]["estado"], estado.OK)
        self.assertEqual(os.listdir(tmp), [])                    # el clon no se queda
        with open(lector.ruta_historial, encoding="utf-8") as fh:
            self.assertNotIn(valor, fh.read())

    def test_el_token_no_va_en_los_argumentos(self):
        lector = co.CodigoOrg(token="tokensecreto", org="acme", cache_dir=self.dir)
        ordenes = []

        def run(orden, env=None, **kw):
            ordenes.append((orden, env))
            if orden[0] == "gitleaks":
                with open(orden[orden.index("--report-path") + 1], "w", encoding="utf-8") as fh:
                    fh.write("[]")
            return mock.Mock(returncode=0)
        with mock.patch.object(co.subprocess, "run", run):
            lector._historial_gitleaks({"name": "uno", "size": 1}, 60)
        codificado = base64.b64encode(b"x-access-token:tokensecreto").decode()
        self.assertNotIn("tokensecreto", " ".join(" ".join(o) for o, _ in ordenes))
        self.assertIn(codificado, ordenes[0][1]["GIT_CONFIG_VALUE_0"])
        self.assertNotIn(codificado, json.dumps(ordenes[1][1]))  # gitleaks no lo recibe


class TestOrdenDeLectura(ConLector):
    def ejecutar(self, repos, *args):
        self.entorno(GITHUB_TOKEN="t", GITHUB_ORG="acme", DNS_ZONE_DIR=self.dir)
        salida, aqui = io.StringIO(), os.getcwd()
        self.addCleanup(os.chdir, aqui)
        with mock.patch.object(co.requests, "Session", lambda: mock.Mock(headers={}, get=ApiGithub(repos).get)), \
                mock.patch.object(leer_codigo_org, "_cargar_env", lambda *a: None), \
                mock.patch.object(sys, "argv", ["x", "--dominios", "ejemplo.com", *args]), \
                contextlib.redirect_stdout(salida):
            return leer_codigo_org.main(), salida.getvalue()

    def test_fallo_al_listar(self):
        codigo, texto = self.ejecutar(None)
        self.assertEqual(codigo, 1)
        self.assertIn("se conserva", texto)

    def test_el_historial_que_no_se_puede_leer_se_avisa(self):
        with mock.patch.object(co.CodigoOrg, "leer_historial", side_effect=RuntimeError("falta gitleaks")):
            codigo, texto = self.ejecutar(TestHistorial.repos(self), "--historial")
        self.assertEqual(codigo, 1)
        self.assertIn("sin leer: falta gitleaks", texto)

    def test_el_historial_es_opcional(self):
        repos = TestHistorial.repos(self)
        self.assertEqual(self.ejecutar(repos)[0], 0)
        self.assertFalse(os.path.exists(os.path.join(self.dir, co.HISTORIAL_NAME)))
        codigo, texto = self.ejecutar(repos, "--historial", "--historial-modo", "api")
        self.assertEqual(codigo, 0)
        self.assertIn("siguen en el historial", texto)
        self.assertNotIn(CLAVE_AWS, texto)


# ============================================================
# Threat intelligence
# ============================================================
class TestThreatIntel(unittest.TestCase):
    CLAVE = "clavesecreta12345"

    def setUp(self):
        p = mock.patch.dict(os.environ, {**{k: self.CLAVE for k in (
            "VIRUSTOTAL_API_KEY", "SHODAN_API_KEY", "CENSYS_PAT", "IPINFO_API_KEY", "IPDATA_API_KEY", "HUNTER_API_KEY",
            "ABUSEIPDB_API_KEY", "GITHUB_TOKEN", "GITLAB_TOKEN")}, "GITHUB_ORG": "acme"})
        p.start()
        self.addCleanup(p.stop)
        with mock.patch.object(ti.socket, "gethostbyname", return_value="203.0.113.10"), \
                contextlib.redirect_stdout(io.StringIO()):
            self.t = ti.ThreatIntel("ejemplo.com")

    def con(self, get):
        self.t.session = mock.Mock(get=get)
        return self.t

    @callado
    def test_ningun_error_lleva_la_clave(self):
        def falla(url, **kw):
            raise ConnectionError(f"Max retries exceeded with url: {url}?key={self.CLAVE}&api_key={self.CLAVE}")
        t = self.con(falla)
        for q in ("query_hunter", "query_ipinfo", "query_ipdata", "query_virustotal", "query_github", "query_gitlab"):
            r = getattr(t, q)()
            self.assertNotIn(self.CLAVE, json.dumps(r), q)
            self.assertEqual(estado.leer(r)["estado"], estado.NO_COMPROBADO, q)
            self.assertIn("consulta", r, q)

    @callado
    def test_claves_en_cabecera(self):
        urls = []
        t = self.con(lambda url, params=None, headers=None, **kw: (urls.append(f"{url} {params}"), Resp({}, 500))[1])
        t.query_hunter()
        t.query_ipinfo()
        self.assertNotIn(self.CLAVE, " ".join(urls))

    @callado
    def test_shodan_sin_cuota_usa_los_datos_basicos_y_lo_dice(self):
        def con(codigo):
            return lambda url, **kw: (Resp({"ports": [443], "vulns": [], "hostnames": [], "tags": [], "cpes": []})
                                      if "internetdb" in url else Resp({}, codigo))
        for codigo, esperado in ((429, estado.PARCIAL), (500, estado.PARCIAL), (404, estado.OK), (403, estado.OK)):
            r = self.con(con(codigo)).query_shodan()
            self.assertEqual((r["ports"], estado.leer(r)["estado"]), ([443], esperado), codigo)

    @callado
    def test_censys_sin_plan_no_es_una_clave_mala(self):
        self.t.session = mock.Mock(get=lambda *a, **kw: Resp({}, 403), post=lambda *a, **kw: Resp({}, 403))
        r = self.t.query_censys()
        self.assertEqual(r["error_type"], "plan")

    @callado
    def test_hunter_dice_cuantos_hay_de_verdad(self):
        r = self.con(lambda *a, **kw: Resp({"data": {"emails": [{"value": f"a{i}@ejemplo.com"} for i in range(10)]},
                                            "meta": {"results": 57}})).query_hunter()
        self.assertEqual(r["total_emails"], 57)
        self.assertEqual(estado.leer(r)["estado"], estado.PARCIAL)

    @callado
    def test_subdominios_de_virustotal(self):
        def get(url, params=None, **kw):
            if url.endswith("/subdomains"):
                return Resp({"data": [{"id": "vivo.ejemplo.com"}, {"id": "muerto.ejemplo.com"}], "meta": {"count": 2}})
            return Resp({"data": {"attributes": {"last_analysis_stats": {}}}})

        def resolver(nombre):
            if nombre.startswith("vivo"):
                return nombre, [], ["203.0.113.5"]
            raise OSError("no existe")
        with mock.patch.object(ti.socket, "gethostbyname_ex", resolver):
            r = self.con(get).query_virustotal()
        self.assertEqual(r["subdomains"], ["vivo.ejemplo.com", "muerto.ejemplo.com"])
        self.assertEqual(self.t.subdomains_from_vt, ["vivo.ejemplo.com"])

    @callado
    def test_github_excluye_lo_propio_y_las_listas(self):
        consultas = []

        def get(url, params=None, headers=None, **kw):
            consultas.append((params or {}).get("q") or url)
            lista = "\n".join(f"sitio{i}.com" for i in range(8))
            return Resp({"total_count": 3, "incomplete_results": True, "items": [
                {"repository": {"full_name": "acme/web"}, "path": "a"},
                {"repository": {"full_name": "x/dominios"}, "path": "lista.txt", "text_matches": [{"fragment": lista}]},
                {"repository": {"full_name": "y/app"}, "path": "b", "text_matches": [{"fragment": "url = 'https://ejemplo.com'"}]}]})
        r = self.con(get).query_github()
        self.assertIn("-org:acme", consultas[0])
        self.assertEqual([i["repo"] for i in r["items"]], ["y/app"])
        self.assertEqual(r["listados_de_dominios"], 1)
        self.assertEqual(estado.leer(r)["estado"], estado.PARCIAL)

    @callado
    def test_github_sin_token(self):
        self.t.github_token = ""
        self.assertEqual(self.t.query_github()["status"], "no_api_key")

    @callado
    def test_abuseipdb_dice_que_ip_no_miro(self):
        def check(ip):
            return ({"status": "error", "code": 500} if ip.endswith(".2") else
                    {"status": "ok", "ip": ip, "abuse_score": 0, "total_reports": 0})
        self.t._abuseipdb_check = check
        ab = self.t.ampliar_abuseipdb({"status": "ok", "ip": "8.8.8.8", "abuse_score": 0},
                                      {"activos": [{"host": "a.ejemplo.com", "ips": ["8.8.4.1", "8.8.4.2"]}]})
        self.assertEqual(list(ab["ips_sin_consultar"]), ["8.8.4.2"])
        self.assertEqual(estado.leer(ab)["estado"], estado.PARCIAL)

    @callado
    def test_abuseipdb_sigue_aunque_falle_la_del_dominio(self):
        self.t._abuseipdb_check = lambda ip: {"status": "ok", "ip": ip, "abuse_score": 90, "total_reports": 9}
        ab = self.t.ampliar_abuseipdb({"status": "error", "message": "HTTP 500"}, {"activos": [{"host": "a.ejemplo.com", "ips": ["8.8.4.1"]}]})
        self.assertIn("8.8.4.1", json.dumps(ab))
        self.assertEqual(ab["status"], "error")

    @callado
    def test_una_api_colgada_no_para_la_fase(self):
        self.con(lambda *a, **kw: Resp({}, 500))
        self.t.session.post = lambda *a, **kw: Resp({}, 500)
        suelta = threading.Event()
        self.addCleanup(suelta.set)
        with mock.patch.dict(os.environ, {"THREAT_INTEL_TIMEOUT": "1"}), \
                mock.patch.object(ti.ThreatIntel, "query_hunter", lambda s: suelta.wait(8) and {}), \
                mock.patch.object(ti.ThreatIntel, "query_shodan_domain", lambda s: {"status": "ok"}):
            t0 = time.monotonic()
            r = self.t.run_all()
        self.assertLess(time.monotonic() - t0, 6)
        self.assertEqual(estado.leer(r["hunter"])["estado"], estado.NO_COMPROBADO)


# ============================================================
# Diagnóstico
# ============================================================
class TestDiagnostico(ConCarpeta):
    def test_plan_insuficiente_no_pide_renovar_la_clave(self):
        with mock.patch.object(diagnostics, "analyze_tools", lambda: []):
            d = diagnostics.build({"censys": {"status": "error", "error_type": "plan", "message": "HTTP 403"},
                                   "ipinfo": {"status": "error", "error_type": "invalid_key"}})
        fila = {a["key"]: a for a in d["apis"]}["censys"]
        self.assertEqual((fila["status"], fila["label"]), ("plan", "El plan no lo permite"))
        self.assertEqual([a["key"] for a in d["keys_to_fix"]], ["ipinfo"])

    def test_respuesta_a_medias_no_es_ok(self):
        filas = {a["key"]: a for a in diagnostics.analyze_apis(
            {"hunter": {"status": "ok", "consulta": estado.consulta(estado.PARCIAL, "solo 10 correos")},
             "github": {"status": "ok"}, "socradar": {"status": "error", "message": "HTTP 500"}})}
        self.assertEqual((filas["hunter"]["status"], filas["github"]["status"]), ("parcial", "ok"))
        self.assertIn("solo 10 correos", filas["hunter"]["action"])
        self.assertIn("HTTP 500", filas["socradar"]["action"])
        self.assertNotIn("netlas", filas)

    def test_lectura_vieja_del_codigo(self):
        self.entorno(GITHUB_ORG="acme", GITHUB_TOKEN="t", DNS_ZONE_DIR=self.dir)
        with open(os.path.join(self.dir, co.CACHE_NAME), "w", encoding="utf-8") as fh:
            json.dump({"org": "acme", "fecha": "2020-01-01 00:00:00", "repos": [{"nombre": "a"}]}, fh)
        with mock.patch.object(diagnostics, "_docker_running", lambda: False), \
                mock.patch.object(diagnostics, "_tor_running", lambda: False):
            fila = [t for t in diagnostics.analyze_tools() if t["tool"] == "Lectura del código"][0]
        self.assertFalse(fila["ok"])
        self.assertIn("2020-01-01", fila["impact"])

    def test_socradar_se_prueba_antes_con_la_clave_normal(self):
        self.entorno(SOCRADAR_API_KEY="k", SOCRADAR_ADVANCED_API_KEY="", LEAKCHECK_API_KEY="")
        fila = {f["fuente"].split()[0]: f for f in diagnostics.fuentes_de_pago({})}
        self.assertEqual(fila["SOCRadar"]["estado"], "clave normal, sin probar")
        self.assertIn("179", fila["LeakCheck"]["coste"])


if __name__ == "__main__":
    unittest.main()
