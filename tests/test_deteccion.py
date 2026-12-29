#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Pruebas de las funciones de detección. No usan la red ni Tor: todo son casos
guardados, la mayoría sacados de falsos positivos y regresiones reales.

    venv/bin/python3 -m unittest discover -s tests -v

Tardan un par de segundos. Hay que pasarlas antes de lanzar un escaneo completo
tras tocar la detección: un escaneo tarda 15 minutos en decir lo mismo.
"""

import json
import os
import sys
import tempfile
import unittest
from unittest import mock

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)

from scripts.modules import cambios_amenazas, darkweb_sources as dw, pastes, recomendaciones as rec  # noqa: E402
from scripts.modules import cve_exploit  # noqa: E402
from scripts.modules.fingerprint import ordenar_hosts  # noqa: E402

MOTOR = "m" * 56 + ".onion"
OTRO = "o" * 56 + ".onion"
OTRO2 = "p" * 56 + ".onion"
PLANTILLA = f"http://{MOTOR}/search?q={{q}}"


class _Resp:
    def __init__(self, text, status_code=200):
        self.text, self.status_code = text, status_code


# ============================================================
# Coincidencia de menciones
# ============================================================
class TestBuscarVariante(unittest.TestCase):
    def test_palabra_completa(self):
        self.assertGreaterEqual(dw._buscar_variante("<td>Acme S.L. - 40GB leaked</td>", "acme"), 0)
        self.assertGreaterEqual(dw._buscar_variante("victima: acme.com (2 GB)", "acme"), 0)

    def test_no_casa_dentro_de_otra_palabra(self):
        self.assertEqual(dw._buscar_variante("acmeson industries", "acme"), -1)
        self.assertEqual(dw._buscar_variante("superacme", "acme"), -1)

    def test_no_casa_dentro_de_base64(self):
        # Regresión: un dominio salió en CRÍTICO por casar dentro de una imagen en base64.
        blob = "j57IV9PR1ZFw0MVtXGbms+fPe/bocf/BAwIaxapsmbLOTi6z7Wdhogn" * 2 + "aAcmeT" + "qdhwaEm5hNI7Wfo5YsXPr6+MTEx0ps" * 3
        self.assertEqual(dw._buscar_variante(blob, "acme"), -1)
        # Aunque quede entre signos de base64, sigue siendo un bloque opaco.
        self.assertEqual(dw._buscar_variante(blob.replace("aAcmeT", "+acme/"), "acme"), -1)

    def test_correo_y_url(self):
        self.assertGreaterEqual(dw._buscar_variante("dump user@acme.com:pass", "@acme.com"), 0)
        self.assertGreaterEqual(dw._buscar_variante("visita https://app.acme.com/login ya", "acme.com"), 0)

    def test_vacios(self):
        self.assertEqual(dw._buscar_variante("", "acme"), -1)
        self.assertEqual(dw._buscar_variante("texto", ""), -1)

    def test_solo_en_busqueda(self):
        self.assertTrue(dw._solo_en_busqueda(f"http://{OTRO}/search?q=%40acme.com", "acme.com"))
        self.assertFalse(dw._solo_en_busqueda(f"http://{OTRO}/leaks/acme.com", "acme.com"))


# ============================================================
# Buscadores .onion: una mención es un RESULTADO, no un eco de la consulta
# ============================================================
class TestBuscadorOnion(unittest.TestCase):
    def _buscar(self, html):
        with mock.patch.object(dw, "_tor_session", return_value=object()), \
             mock.patch.object(dw, "_token_formulario", return_value=""), \
             mock.patch.object(dw, "request_with_retry", return_value=_Resp(html)):
            return dw._search_one_tor_engine(("Motor", PLANTILLA, "acme.com"))

    def test_ecos_no_son_hallazgos(self):
        # Caja de búsqueda con nuestra consulta, «últimas búsquedas», salto a otro
        # buscador con la misma consulta y paginación: nada de eso es una mención.
        html = f"""<html><head><title>acme.com - Motor</title></head><body>
        <form><input type="text" name="q" value="acme.com"></form>
        <div class="side">Last searches acme @acme.com acme.com breach database leak</div>
        <div>Searches related to "acme.com" leak <a href="http://{MOTOR}/search?q=acme.com+leak">acme.com leak</a></div>
        <a href="http://{OTRO}/search?q=%40acme.com" rel="nofollow">I2P</a>
        <a href="http://{MOTOR}/search?q=acme.com&page=2">2</a>
        <li><a href="http://{OTRO2}/">Tienda de tarjetas</a> los mejores precios</li>
        </body></html>"""
        self.assertEqual(self._buscar(html), [])

    def test_resultado_real(self):
        html = f"""<ul><li class="r"><a href="http://{OTRO}/post/123">Base de datos acme.com en venta</a>
        <p>40 GB de clientes de acme.com, muestra incluida</p></li></ul>"""
        hits = self._buscar(html)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["enlace"], f"http://{OTRO}")
        self.assertIn("acme.com", hits[0]["texto"])

    def test_resultado_con_redireccion_propia(self):
        # El enlace pasa por el propio buscador y el destino solo aparece como texto.
        html = f"""<div class="res"><a href="http://{MOTOR}/out/abc123">Filtración acme.com</a>
        <span>{OTRO}</span> credenciales de acme.com</div>"""
        hits = self._buscar(html)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["enlace"], f"http://{OTRO}")

    def test_resultado_ajeno(self):
        html = f"""<li><a href="http://{OTRO}/">Foro de hacking</a> sin relación con nadie</li>"""
        self.assertEqual(self._buscar(html), [])


class TestLeakSite(unittest.TestCase):
    def _sitio(self, texto):
        sesion = mock.Mock()
        sesion.get.return_value = _Resp(texto)
        with mock.patch.object(dw, "_tor_session", return_value=sesion):
            return dw.search_ransomware_leaksite(
                {"url": f"http://{OTRO}/", "group": "grupo", "onion": OTRO}, "acme.com", ["acme.com", "acme"])

    def test_base64_no_es_victima(self):
        blob = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo" * 3 + "aAcmeT" + "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo" * 3
        self.assertEqual(self._sitio(f'<img src="data:image/png;base64,{blob}">'), [])

    def test_victima_real(self):
        hits = self._sitio("<div class='victim'><h3>Acme Corp</h3><p>acme.com - 120 GB</p></div>")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["grupo"], "grupo")


# ============================================================
# CVEs
# ============================================================
class _FakeCve:
    def __init__(self, ident, score, desc="nginx bug"):
        self.id, self.score, self.published = ident, score, "2021-05-25T00:00:00"
        self.descriptions = [mock.Mock(lang="en", value=desc)]


class TestCve(unittest.TestCase):
    def test_version_limpia(self):
        self.assertEqual(cve_exploit.version_limpia("1.18.6 (Ubuntu)"), "1.18.6")
        self.assertEqual(cve_exploit.version_limpia(["2.4.49"]), "2.4.49")
        self.assertEqual(cve_exploit.version_limpia("10"), "")        # sin punto no acota nada
        self.assertEqual(cve_exploit.version_limpia("N/A"), "")
        self.assertEqual(cve_exploit.version_limpia(None), "")

    def test_producto(self):
        self.assertEqual(cve_exploit.producto_cpe("Nginx"), "nginx")
        self.assertEqual(cve_exploit.producto_cpe("Apache"), "http_server")
        self.assertIsNone(cve_exploit.producto_cpe("Cosa Rara"))

    def test_cve_de_plugin_no_es_del_nucleo(self):
        f = cve_exploit.CveExploitScanner._cve_ajeno
        self.assertTrue(f("WordPress", "The Foo plugin for WordPress is vulnerable to Stored XSS"))
        self.assertTrue(f("WordPress", "The bar WordPress plugin before 7.1.5 does not escape"))
        self.assertFalse(f("WordPress", "WordPress Core is vulnerable in versions up to 6.5.1"))
        self.assertFalse(f("Contact Form 7", "The Contact Form 7 plugin for WordPress is vulnerable"))
        self.assertTrue(f("Nginx", "Apache httpd 1.2 bug"))

    def test_cabeceras_del_inventario(self):
        inv = {"activos": [
            {"host": "a.ejemplo.com", "http": [{"server": "nginx/1.18.6", "powered_by": "PHP/7.4.3"},
                                               {"server": "nginx/1.18.6"}]},
            {"host": "b.ejemplo.com", "http": [{"server": "Apache/2.4.49 (Ubuntu)"}]},
            {"host": "lb.ejemplo.com", "http": [{"server": "awselb/2.0"}]},          # frontal gestionado
            {"host": "sin.ejemplo.com", "http": [{"server": "nginx"}]},              # sin versión
            {"host": "saas.ejemplo.com", "es_tercero": True, "http": [{"server": "nginx/1.0.0"}]},
        ]}
        vistos = {(t["url"], t["technology"].lower(), t["version"]) for t in cve_exploit.tecnologias_de_cabeceras(inv)}
        self.assertEqual(vistos, {("https://a.ejemplo.com", "nginx", "1.18.6"),
                                  ("https://a.ejemplo.com", "php", "7.4.3"),
                                  ("https://b.ejemplo.com", "apache", "2.4.49")})

    def _scanner(self, tmp):
        with mock.patch.object(cve_exploit.CveExploitScanner, "_has_searchsploit", return_value=False):
            return cve_exploit.CveExploitScanner(use_incibe=False, cache_dir=tmp)

    @unittest.skipUnless(cve_exploit.NVDLIB_AVAILABLE, "nvdlib no instalado")
    def test_scan_por_producto_y_version(self):
        llamadas = []

        def nvd(**kw):
            llamadas.append(kw)
            if kw.get("cpeName") == "cpe:2.3:a:f5:nginx:1.18.6:*:*:*:*:*:*:*":
                return [_FakeCve("CVE-2019-0001", ["V31", 5.3, "MEDIUM"]),
                        _FakeCve("CVE-2021-0002", ["V31", 7.7, "HIGH"]),
                        _FakeCve("CVE-2023-0003", 7.5)]
            return []

        with tempfile.TemporaryDirectory() as tmp:
            sc = self._scanner(tmp)
            with mock.patch.object(sc, "_nvd", side_effect=nvd), \
                 mock.patch.object(sc, "_fabricantes", return_value=["f5"]), \
                 mock.patch.object(sc, "_kev", return_value={"CVE-2023-0003"}):
                r = sc.scan({"results": [{"url": "https://a.ejemplo.com", "technology": "Nginx", "version": "1.18.6"},
                                         {"url": "https://a.ejemplo.com", "technology": "jQuery", "version": ""}]},
                            [{"url": "https://b.ejemplo.com", "technology": "nginx", "version": "1.18.6",
                              "origen": "cabecera HTTP"}])
        self.assertEqual(r["status"], "success")
        self.assertEqual(len(r["results"]), 1)                       # nginx y Nginx son UNA tecnología
        t = r["results"][0]
        self.assertEqual(t["hosts"], ["a.ejemplo.com", "b.ejemplo.com"])
        self.assertEqual([c["id"] for c in t["cves"]], ["CVE-2021-0002", "CVE-2023-0003", "CVE-2019-0001"])
        # Regresión: nvdlib devuelve la nota como lista y todo salía «UNKNOWN».
        self.assertEqual([c["severity"] for c in t["cves"]], ["HIGH", "HIGH", "MEDIUM"])
        self.assertEqual(r["total_kev"], 1)
        self.assertEqual(r["hosts_afectados"], 2)
        self.assertEqual(len(llamadas), 1)                           # una consulta por producto+versión
        json.dumps(r)                                                # el resultado se puede guardar


def _cve_con_rango(ident, criterio, publicado="2021-05-25T00:00:00", vulnerable=True, **limites):
    c = _FakeCve(ident, 7.5)
    c.published = publicado
    m = mock.Mock(spec=[])
    m.criteria, m.vulnerable = criterio, vulnerable
    for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"):
        setattr(m, k, limites.get(k))
    nodo = mock.Mock(spec=[]); nodo.cpeMatch = [m]
    conf = mock.Mock(spec=[]); conf.nodes = [nodo]
    c.configurations = [conf]
    return c


class TestCveRangoDeVersion(unittest.TestCase):
    """Un CVE solo cuenta si la versión detectada está en el rango que declara."""
    W = "cpe:2.3:a:ejemplo:gestor:%s:*:*:*:*:*:*:*"

    def test_afecta_a_version(self):
        a = lambda c, v="7.1.5": cve_exploit.afecta_a_version(c, "gestor", v)  # noqa: E731
        self.assertEqual(a(_cve_con_rango("CVE-A", self.W % "2.0.3")), "no")              # versión exacta antigua
        self.assertEqual(a(_cve_con_rango("CVE-B", self.W % "7.1.5")), "si")
        self.assertEqual(a(_cve_con_rango("CVE-C", self.W % "*", versionEndExcluding="4.9.9")), "no")
        self.assertEqual(a(_cve_con_rango("CVE-D", self.W % "*", versionStartIncluding="7.0", versionEndExcluding="7.1.6")), "si")
        self.assertEqual(a(_cve_con_rango("CVE-E", self.W % "*", versionEndIncluding="7.1.5")), "si")
        self.assertEqual(a(_cve_con_rango("CVE-F", self.W % "*", versionEndExcluding="7.1.5")), "no")
        self.assertEqual(a(_cve_con_rango("CVE-G", self.W % "*")), "sin_acotar")
        # El producto es solo la plataforma sobre la que corre un plugin vulnerable.
        self.assertEqual(a(_cve_con_rango("CVE-H", self.W % "*", vulnerable=False)), "no")
        self.assertEqual(a(_cve_con_rango("CVE-I", "cpe:2.3:a:otro:plugin:*:*:*:*:*:gestor:*:*")), "no")
        self.assertEqual(a(_FakeCve("CVE-J", 5.0)), "sin_datos")
        self.assertEqual(a(_cve_con_rango("CVE-K", self.W % "*", versionEndExcluding="1.18.10"), "1.18.6"), "si")  # 6 < 10

    @unittest.skipUnless(cve_exploit.NVDLIB_AVAILABLE, "nvdlib no instalado")
    def test_scan_descarta_lo_que_no_afecta(self):
        cves = [_cve_con_rango("CVE-2006-0001", self.W % "2.0.3", "2006-08-09T00:00:00"),
                _cve_con_rango("CVE-2012-0002", self.W % "*", "2012-01-01T00:00:00"),            # sin acotar y antiguo
                _cve_con_rango("CVE-2026-0003", self.W % "*", time_reciente()),                  # sin acotar y reciente
                _cve_con_rango("CVE-2025-0004", self.W % "*", versionEndExcluding="7.2")]
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(cve_exploit.CveExploitScanner, "_has_searchsploit", return_value=False):
                sc = cve_exploit.CveExploitScanner(use_incibe=False, cache_dir=tmp)
            with mock.patch.object(sc, "_nvd", return_value=cves), \
                 mock.patch.object(sc, "_fabricantes", return_value=["ejemplo"]), \
                 mock.patch.object(sc, "_kev", return_value=set()), \
                 mock.patch.dict(cve_exploit._PRODUCTOS, {"gestor": "gestor"}):
                r = sc.scan({"results": [{"url": "https://a.ejemplo.com", "technology": "Gestor", "version": "7.1.5"}]})
        ids = sorted(c["id"] for c in r["results"][0]["cves"])
        self.assertEqual(ids, ["CVE-2025-0004", "CVE-2026-0003"])
        self.assertIn("no acota", next(c for c in r["results"][0]["cves"] if c["id"] == "CVE-2026-0003")["rango"])


class TestPasteConBuscador(unittest.TestCase):
    """Un sitio de pastes solo cuenta si su buscador distingue lo que existe de lo que no."""

    def _probar(self, pagina):
        pastes._BUSCA.clear()
        resp = lambda _s, url, **_k: mock.Mock(text=pagina(url))  # noqa: E731
        with mock.patch.object(pastes, "request_with_retry", side_effect=resp), \
             mock.patch.object(pastes, "clearnet_session", return_value=None):
            return pastes.con_buscador("SitioX", "https://pastes.example/search?q={q}")

    def test_buscador_real(self):
        from urllib.parse import unquote_plus
        def pagina(url):
            q = unquote_plus(url.split("q=")[1])
            if q == pastes.CONTROL:
                return f"<html><li>Volcado de 2024 con 300 cuentas de {q} y sus claves, descargar aquí</li></html>"
            return "<html><p>Sin resultados</p></html>"
        self.assertTrue(self._probar(pagina))

    def test_pagina_fija_o_eco_no_es_buscador(self):
        from urllib.parse import unquote_plus
        self.assertFalse(self._probar(lambda url: "<html><p>Bienvenido al sitio de pastes más rápido</p></html>"))
        eco = lambda url: f"<html><p>Search results for {unquote_plus(url.split('q=')[1])}</p></html>"  # noqa: E731
        self.assertFalse(self._probar(eco))
        pastes._BUSCA.clear()


class TestPuertosNuevos(unittest.TestCase):
    """Un puerto es «nuevo» solo si ese activo ya se había barrido y estaba cerrado."""

    def _inv(self, activos, barrido=True):
        return {"dominio": "ejemplo.com", "puertos_lista": [80, 443] if barrido else [],
                "activos": [{"host": h, "ips": ["203.0.113.5"], "proveedor": "X",
                             "puertos_abiertos": [{"puerto": p, "servicio": "tcp"} for p in ps]} for h, ps in activos.items()]}

    def test_activo_incorporado_entre_dos_barridos_no_da_puertos_nuevos(self):
        from scripts.modules.intel_store import AssetStore
        with tempfile.TemporaryDirectory() as tmp:
            def pasada(inv, ts):
                with AssetStore(tmp) as st:
                    return st.sync(inv, ts)
            pasada(self._inv({"a.ejemplo.com": [80]}), "2026-01-01 10:00:00")
            pasada(self._inv({"a.ejemplo.com": [], "b.ejemplo.com": []}, barrido=False), "2026-01-08 10:00:00")
            c = pasada(self._inv({"a.ejemplo.com": [80, 443], "b.ejemplo.com": [80, 443]}), "2026-01-15 10:00:00")
        nuevos = sorted((x["host"], x["puerto"]) for x in c["puertos_nuevos"])
        self.assertEqual(nuevos, [("a.ejemplo.com", 443)])


def time_reciente():
    import time as _t
    return _t.strftime("%Y-%m-%dT00:00:00", _t.localtime(_t.time() - 30 * 86400))


# ============================================================
# Cambios en amenazas entre escaneos
# ============================================================
def _informe(fecha, **secciones):
    threat = {
        "abuseipdb": {"status": "ok", "ip": "203.0.113.10", "abuse_score": 0, "total_reports": 0},
        "darkweb": {"status": "success", "breaches": {"results": []},
                    "dark_sources": {"infostealer": {"status": "success", "employees": 0, "users": 10,
                                                     "urls": [{"url": "https://app.ejemplo.com", "ocurrencias": 10}]},
                                     "leaksites_hits": []}},
        "socradar": {"status": "success", "incidents": {"status": "ok", "incidents": [
            {"alarm_id": 1, "alarm_risk_level": "HIGH", "date": "2026-01-01", "alarm_text": "antigua"}]}},
        "vulnerabilities": {"status": "success", "results": []},
    }
    threat.update(secciones)
    return {"timestamp": f"{fecha} 10:00:00", "threat_intel": threat,
            "discovery": {"inventario": {"status": "success", "servicios_caidos": [],
                                         "certificados_con_problemas": [], "activos": []}}}


class TestCambiosAmenazas(unittest.TestCase):
    def test_sin_cambios(self):
        r = cambios_amenazas.comparar(_informe("2026-01-08"), [_informe("2026-01-01")])
        self.assertEqual(r["cambios"], [])
        self.assertEqual(r["sin_referencia"], [])

    def test_ip_propia_denunciada(self):
        actual = _informe("2026-01-08", abuseipdb={
            "status": "ok", "ip": "203.0.113.10", "abuse_score": 29, "total_reports": 6,
            "ips": {"203.0.113.10": {"abuse_score": 29, "total_reports": 6, "hosts": ["ejemplo.com"],
                                     "reports": [{"fecha": "2026-01-07T00:00:00", "comentario": "RCE attempt"}]},
                    "203.0.113.20": {"abuse_score": 0, "total_reports": 0}}})
        r = cambios_amenazas.comparar(actual, [_informe("2026-01-01")])
        self.assertEqual(len(r["cambios"]), 1)
        c = r["cambios"][0]
        self.assertEqual(c["severidad"], "critica")
        self.assertIn("203.0.113.10", c["titulo"])
        self.assertIn("0 → 6", c["detalle"])
        self.assertEqual(c["base"], "2026-01-01")

    def test_infostealers_e_incidente_nuevo(self):
        actual = _informe("2026-01-08")
        actual["threat_intel"]["darkweb"]["dark_sources"]["infostealer"].update(
            users=13, urls=[{"url": "https://app.ejemplo.com", "ocurrencias": 13}])
        actual["threat_intel"]["socradar"]["incidents"]["incidents"].append(
            {"alarm_id": 2, "alarm_risk_level": "HIGH", "date": "2026-01-07", "alarm_text": "employee credentials",
             "alarm_related_assets": [{"key": "email", "value": "persona@ejemplo.com"}]})
        titulos = [c["titulo"] for c in cambios_amenazas.comparar(actual, [_informe("2026-01-01")])["cambios"]]
        self.assertTrue(any("10 → 13" in t for t in titulos))
        self.assertTrue(any("Alarma nueva 2" in t and "persona@ejemplo.com" in t for t in titulos))
        self.assertFalse(any("Alarma nueva 1" in t for t in titulos))

    def test_seccion_no_ejecutada_antes_usa_un_escaneo_mas_antiguo(self):
        # El escaneo anterior se lanzó sin dark web: no se compara contra «nada».
        actual = _informe("2026-01-15")
        actual["threat_intel"]["darkweb"]["dark_sources"]["infostealer"]["users"] = 12
        sin_dark = _informe("2026-01-08", darkweb={"status": "skipped"})
        r = cambios_amenazas.comparar(actual, [sin_dark, _informe("2026-01-01")])
        c = [x for x in r["cambios"] if "10 → 12" in x["titulo"]]
        self.assertEqual(len(c), 1)
        self.assertEqual(c[0]["base"], "2026-01-01")
        self.assertEqual(r["bases"]["Reputación de IPs"], "2026-01-08")

    def test_seccion_no_ejecutada_hoy_no_inventa_mejoras(self):
        actual = _informe("2026-01-08", darkweb={"status": "skipped"}, socradar={"status": "skipped"})
        r = cambios_amenazas.comparar(actual, [_informe("2026-01-01")])
        self.assertEqual(r["cambios"], [])
        self.assertIn("Infostealers", r["no_ejecutadas"])
        self.assertIn("Incidentes", r["no_ejecutadas"])

    def test_sin_escaneo_anterior(self):
        r = cambios_amenazas.comparar(_informe("2026-01-08"), [])
        self.assertEqual(r["cambios"], [])
        self.assertIn("Reputación de IPs", r["sin_referencia"])

    def test_software_vulnerable_nuevo(self):
        actual = _informe("2026-01-08", vulnerabilities={"status": "success", "results": [
            {"technology": "Nginx", "version": "1.18.6", "hosts": ["a.ejemplo.com", "b.ejemplo.com"],
             "total_cves_tecnologia": 2,
             "cves": [{"id": "CVE-2021-0002", "severity": "HIGH"},
                      {"id": "CVE-2023-0003", "severity": "HIGH", "explotada_activamente": True}]}]})
        r = cambios_amenazas.comparar(actual, [_informe("2026-01-01")])
        self.assertEqual(len(r["cambios"]), 1)
        self.assertEqual(r["cambios"][0]["severidad"], "alta")        # explotación activa, fallo no crítico
        self.assertIn("2 host(s)", r["cambios"][0]["detalle"])

    def test_certificados_y_servicios(self):
        actual = _informe("2026-01-08")
        actual["discovery"]["inventario"].update(
            servicios_caidos=["api.ejemplo.com"],
            certificados_con_problemas=[{"host": "old.ejemplo.com", "problema": "CADUCADO el 2026-01-05",
                                         "dias_restantes": -3}])
        antes = _informe("2026-01-01")
        antes["discovery"]["inventario"]["certificados_con_problemas"] = [
            {"host": "x.ejemplo.com", "problema": "CADUCADO el 2025-12-01", "dias_restantes": -30}]
        cats = {(c["severidad"], c["categoria"]) for c in cambios_amenazas.comparar(actual, [antes])["cambios"]}
        self.assertIn(("alta", "Disponibilidad"), cats)
        self.assertIn(("alta", "Certificados"), cats)
        self.assertIn(("mejora", "Certificados"), cats)

    def test_un_certificado_que_ya_estaba_caducado_no_es_novedad(self):
        # Solo cambia el estado del servicio: el certificado caducado ya se servía antes.
        def activo(host, dias):
            return {"host": host, "resuelve": True, "tls": {"comprobado": True, "dias_restantes": dias}}
        antes, actual = _informe("2026-01-01"), _informe("2026-01-08")
        antes["discovery"]["inventario"]["activos"] = [activo("viejo.ejemplo.com", -3), activo("otro.ejemplo.com", 4)]
        actual["discovery"]["inventario"]["activos"] = [activo("viejo.ejemplo.com", -10), activo("otro.ejemplo.com", -3)]
        problemas = [{"host": h, "problema": "CADUCADO", "dias_restantes": d}
                     for h, d in (("viejo.ejemplo.com", -10), ("otro.ejemplo.com", -3))]
        actual["discovery"]["inventario"]["certificados_con_problemas"] = problemas
        cert = [c for c in cambios_amenazas.comparar(actual, [antes])["cambios"] if c["clave"] == "cert_caducado"]
        self.assertEqual([c["evidencia"] for c in cert], [["otro.ejemplo.com: CADUCADO"]])
        # Al revés: que deje de salir en la lista de problemas no lo da por resuelto.
        vuelta = cambios_amenazas.comparar(antes, [actual])["cambios"]
        self.assertFalse([c for c in vuelta if c["severidad"] == "mejora" and "viejo.ejemplo.com" in str(c["evidencia"])])

    def test_una_referencia_antigua_no_se_cuenta_como_actividad_nueva(self):
        def pasada(dia, *hits):
            return _informe(dia, vigilancia={"status": "ok", "fecha": f"{dia} 10:00:00", "coincidencias": [
                {"id": i, "termino": t, "tipo": tipo, "fuente": "urlscan", "fecha": f, "verificado": True}
                for i, t, tipo, f in hits]})
        antes = pasada("2026-01-08")
        actual = pasada("2026-01-15", ("1", "203.0.113.9", "ip", "2025-10-01"), ("2", "203.0.113.8", "ip", "2025-10-01"),
                        ("3", "203.0.113.8", "ip", "2026-01-12"), ("4", "AcmeChecker", "termino", "2025-10-01"),
                        ("5", "203.0.113.7", "ip", ""))
        c = {x["clave"]: x for x in cambios_amenazas.comparar(actual, [antes])["cambios"]}
        self.assertIn("1 referencia(s) antigua(s)", c["vigilancia:203.0.113.9"]["titulo"])
        self.assertIn("2 sitio(s) nuevo(s)", c["vigilancia:203.0.113.8"]["titulo"])
        self.assertIn("1 de 2 ya existía(n) antes", c["vigilancia:203.0.113.8"]["detalle"])
        self.assertEqual(c["vigilancia:acmechecker"]["severidad"], "alta")      # lo nuestro no se rebaja por antiguo
        self.assertNotIn("anteriores", c["vigilancia:203.0.113.7"]["detalle"])  # sin fecha no se sabe


# ============================================================
# AbuseIPDB ampliado, selección de hosts, terceros
# ============================================================
class TestAmpliarAbuse(unittest.TestCase):
    def test_no_crea_referencia_circular(self):
        # Regresión: guardar la ficha dentro de sí misma rompía el JSON del informe.
        from scripts.modules.threat_intel import ThreatIntel
        ti = ThreatIntel.__new__(ThreatIntel)
        ti.abuseipdb_api_key = "x"
        inv = {"activos": [
            {"host": "ejemplo.com", "ips": ["203.0.113.10"]},
            {"host": "api.ejemplo.com", "ips": ["203.0.113.20"]},
            {"host": "interno.ejemplo.com", "ips": ["10.0.0.5"]},
            {"host": "correo.ejemplo.com", "ips": ["198.51.100.7"], "es_tercero": True},
        ]}
        pedidas = []

        def otras(ips, max_ips=40):
            pedidas.extend(ips)
            return {ip: {"status": "ok", "ip": ip, "abuse_score": 40, "total_reports": 3,
                         "reportada_como_atacante": True} for ip in ips}

        ab = {"status": "ok", "ip": "203.0.113.10", "abuse_score": 0, "total_reports": 0,
              "reportada_como_atacante": False}
        with mock.patch("ipaddress.ip_address") as ipa:
            # Las redes de documentación no son «globales»; aquí hacen de IPs públicas.
            ipa.side_effect = lambda ip: mock.Mock(is_global=not ip.startswith("10."))
            with mock.patch.object(ti, "query_abuseipdb_ips", side_effect=otras):
                ab = ti.ampliar_abuseipdb(ab, inv)
        json.dumps(ab)
        self.assertEqual(pedidas, ["203.0.113.20"])                  # ni la privada ni la del tercero
        self.assertEqual(ab["ips_consultadas"], 2)
        self.assertEqual([a["ip"] for a in ab["atacantes"]], ["203.0.113.20"])
        self.assertEqual(ab["atacantes"][0]["hosts"], ["api.ejemplo.com"])


class TestOrdenarHosts(unittest.TestCase):
    def test_prioriza_webs_vivas_y_una_por_ip(self):
        inv = {"activos": [
            {"host": "0001.ejemplo.com", "estado_web": "no_resuelve", "ips": []},
            {"host": "a.ejemplo.com", "estado_web": "ok", "ips": ["203.0.113.1"]},
            {"host": "b.ejemplo.com", "estado_web": "ok", "ips": ["203.0.113.1"]},
            {"host": "c.ejemplo.com", "estado_web": "ok", "ips": ["203.0.113.2"]},
            {"host": "d.ejemplo.com", "estado_web": "caido", "ips": ["203.0.113.3"]},
            {"host": "m.ejemplo.com", "estado_web": "migrado", "ips": ["203.0.113.4"]},
            {"host": "saas.ejemplo.com", "estado_web": "ok", "ips": ["198.51.100.1"], "es_tercero": True},
            {"host": "ejemplo.com", "estado_web": "redirige", "ips": ["203.0.113.9"]},
        ]}
        subs = ["0001.ejemplo.com", "a.ejemplo.com", "b.ejemplo.com", "c.ejemplo.com", "d.ejemplo.com",
                "m.ejemplo.com", "saas.ejemplo.com", "*.w.ejemplo.com"]
        self.assertEqual(ordenar_hosts("ejemplo.com", subs, inv),
                         ["ejemplo.com", "a.ejemplo.com", "c.ejemplo.com", "d.ejemplo.com", "b.ejemplo.com"])

    def test_sin_inventario(self):
        self.assertEqual(ordenar_hosts("ejemplo.com", ["a.ejemplo.com", "*.x.ejemplo.com"], {}),
                         ["ejemplo.com", "a.ejemplo.com"])


class TestTerceros(unittest.TestCase):
    def test_microsoft_y_privadas_no_son_maquinas_propias(self):
        from scripts import inventario_unificado as iu
        self.assertTrue(iu.es_de_tercero("20.190.181.19", "", ["enterpriseregistration.windows.net"], "Azure"))
        self.assertTrue(iu.es_de_tercero("52.112.0.1", "", ["sipdir.online.lync.com"], "Azure"))
        self.assertFalse(iu.es_de_tercero("203.0.113.5", "host.proveedor.example", [], "AWS"))
        mapa = {"8.8.4.4": {"tercero": "", "proveedor": "x"}, "10.1.2.3": {"tercero": "", "proveedor": "x"},
                "1.1.1.1": {"tercero": "CDN", "proveedor": "x"}}
        self.assertEqual(iu.maquinas_propias(mapa), ["8.8.4.4"])


class TestCorreosLimite(unittest.TestCase):
    def test_429_es_sin_comprobar_y_no_limpio(self):
        from scripts.modules import comprobar_correos, exposure
        mon = exposure.ExposureMonitor.__new__(exposure.ExposureMonitor)
        with mock.patch("requests.get", return_value=mock.Mock(status_code=429, headers={})) as g, \
             mock.patch.object(comprobar_correos.time, "sleep"):
            r1, r2 = mon._xon_correos(["a@ejemplo.com", "b@ejemplo.com"])
        self.assertTrue(r1["no_comprobado"] and r2["no_comprobado"])
        self.assertFalse(r1["found"])
        self.assertEqual(g.call_count, 2)        # el segundo correo ni se intenta


# ============================================================
# Recomendaciones
# ============================================================
class TestRecomendaciones(unittest.TestCase):
    def _datos(self, dominio="ejemplo.com"):
        return {
            "dominio_analizado": dominio,
            "threat_intel": {
                "abuseipdb": {"status": "ok", "atacantes": [
                    {"ip": "203.0.113.10", "hosts": [dominio], "total_reports": 6, "distinct_reporters": 4,
                     "abuse_score": 29, "last_reported": "2026-01-07T00:00:00",
                     "reports": [{"fecha": "2026-01-07T00:00:00", "comentario": "RCE attempt"}]}]},
                "socradar": {"incidents": {"incidents": [
                    {"alarm_id": 9, "alarm_risk_level": "HIGH", "date": "2026-01-06",
                     "alarm_text": "employee credentials on hacker forums Date: 2026-01-01 UTC Source: lista.txt",
                     "alarm_related_assets": [{"key": "email", "value": "persona@ejemplo.com"}]}]}},
                "darkweb": {"dark_sources": {"infostealer": {"status": "success", "employees": 0, "users": 5,
                                                             "urls": [{"url": f"https://app.{dominio}", "ocurrencias": 5}]}}},
                "vulnerabilities": {"results": [
                    {"technology": "Nginx", "version": "1.18.6", "hosts": [f"a.{dominio}"], "origen": ["cabecera HTTP"],
                     "total_cves_tecnologia": 2,
                     "cves": [{"id": "CVE-2023-0003", "severity": "HIGH", "score": 7.5, "description": "d",
                               "explotada_activamente": True}]}]},
            },
            "discovery": {
                "inventario": {"servicios_caidos": [], "certificados_con_problemas": [
                    {"host": f"viejo.{dominio}", "problema": "CADUCADO el 2026-01-01", "dias_restantes": -7},
                    {"host": f"muerto.{dominio}", "problema": "no cubre el nombre", "dias_restantes": 90}]},
                "higiene_dns": {"acciones": {"borrar": [{"host": f"muerto.{dominio}", "motivo": "CNAME colgante"}]}},
            },
            "changes_since_last_scan": {"subdominios_nuevos": [f"nuevo.{dominio}"]},
        }

    def test_guias_completas(self):
        for tipo, g in rec.GUIAS.items():
            for campo in ("titulo", "equipo", "plazo", "por_que", "verificar", "corregir", "cerrado_cuando"):
                self.assertTrue(g.get(campo), f"{tipo}: falta {campo}")
            self.assertIn(g["equipo"], rec.EQUIPOS, tipo)
            self.assertIn(g["plazo"], rec.PLAZOS, tipo)

    def test_desde_informe(self):
        recs = rec.desde_informe(self._datos())
        tipos = {r["tipo"] for r in recs}
        self.assertTrue({"ip_atacante", "credencial_empleado", "infostealer_clientes", "software_vulnerable",
                         "cert_caducado", "dns_borrar", "subdominio_nuevo"} <= tipos)
        sw = next(r for r in recs if r["tipo"] == "software_vulnerable")
        self.assertEqual(sw["plazo"], "ESTA SEMANA")         # explotación activa de un fallo no crítico
        self.assertEqual(sw["equipo"], "Sistemas")           # viene de la cabecera del servidor
        datos = self._datos()
        datos["threat_intel"]["vulnerabilities"]["results"][0]["cves"][0]["severity"] = "CRITICAL"
        sw = next(r for r in rec.desde_informe(datos) if r["tipo"] == "software_vulnerable")
        self.assertEqual(sw["plazo"], "HOY")                 # explotación activa de un fallo crítico
        # Al nombre que hay que BORRAR no se le pide arreglar el certificado.
        self.assertNotIn("cert_cadena", tipos)
        # Si la IP denunciada está escrita en el código, la ficha dice dónde.
        ip = next(r for r in recs if r["tipo"] == "ip_atacante")
        self.assertFalse(any("escrita en el código" in e for e in ip["evidencia"]))
        ip_real = self._datos()["threat_intel"]["abuseipdb"]["atacantes"][0]["ip"]
        con = rec.desde_informe(self._datos(), codigo={"ips": {ip_real: ["infra:waf/main.tf:10"]}})
        ip = next(r for r in con if r["tipo"] == "ip_atacante")
        self.assertTrue(any("infra:waf/main.tf:10" in e for e in ip["evidencia"]))

    def test_fusionar_y_escribir(self):
        recs = rec.fusionar([rec.desde_informe(self._datos("ejemplo.com")),
                             rec.desde_informe(self._datos("ejemplo.io"))])
        # La misma IP denunciada en dos dominios es UNA recomendación con los dos.
        ips = [r for r in recs if r["tipo"] == "ip_atacante"]
        self.assertEqual(len(ips), 1)
        self.assertEqual(ips[0]["dominios"], ["ejemplo.com", "ejemplo.io"])
        self.assertEqual(recs[0]["plazo"], "HOY")
        self.assertEqual(recs[0]["tipo"], "ip_atacante")     # la posible intrusión, lo primero
        # La misma versión vulnerable en dos dominios: una ficha que suma los hosts.
        sw = [r for r in recs if r["tipo"] == "software_vulnerable"]
        self.assertEqual(len(sw), 1)
        self.assertIn("en 2 host(s)", sw[0]["resumen"])
        self.assertTrue(sw[0]["evidencia"][0].startswith("Hosts (2): a.ejemplo.com, a.ejemplo.io"))
        self.assertEqual([r["n"] for r in recs], list(range(1, len(recs) + 1)))
        with tempfile.TemporaryDirectory() as tmp:
            rutas = rec.escribir_carpeta(recs, tmp, "01-01-2026", ["ejemplo.com", "ejemplo.io"])
            nombres = {os.path.relpath(r, tmp) for r in rutas}
            self.assertIn("recomendaciones_01-01-2026.html", nombres)
            self.assertIn("SISTEMAS.md", nombres)
            self.assertIn("SEGURIDAD.md", nombres)
            self.assertIn(os.path.join("guias", "GUIA_ip_atacante.md"), nombres)
            with open(os.path.join(tmp, "recomendaciones_01-01-2026.html"), encoding="utf-8") as fh:
                html_ = fh.read()
            self.assertIn("203.0.113.10", html_)
            self.assertNotIn("<script>alert", html_)

    def test_html_escapa_la_evidencia(self):
        datos = self._datos()
        datos["threat_intel"]["abuseipdb"]["atacantes"][0]["reports"][0]["comentario"] = "<script>alert(1)</script>"
        recs = rec.fusionar([rec.desde_informe(datos)])
        self.assertNotIn("<script>alert(1)</script>", rec.a_html(recs, "01-01-2026", ["ejemplo.com"]))


# ============================================================
# Personas a avisar
# ============================================================
class TestPersonas(unittest.TestCase):
    def _threat(self):
        return {
            "hunter": {"emails": [{"value": "ana.perez@ejemplo.com"}, {"value": "info@ejemplo.com"},
                                  {"value": "externo@otro.org"}]},
            "socradar": {"incidents": {"incidents": [
                {"alarm_id": 7, "alarm_risk_level": "HIGH", "date": "2026-01-06 10:00:00",
                 "alarm_text": "detection of employee credentials on hacker forums. Email: l****z@ejemplo.com "
                               "Date: 2026-01-02 UTC Source: https://t.me/CanalDeListas/123 Password: A****! Type: raw",
                 "alarm_related_assets": [{"key": "email", "value": "Luis.Gomez@ejemplo.com"}]},
                {"alarm_id": 8, "alarm_risk_level": "HIGH", "alarm_text": "subdomain takeover check",
                 "alarm_related_assets": []}]}},
            "darkweb": {"breaches": {"results": [{"email": "ana.perez@ejemplo.com", "found": True,
                                                  "breaches": ["ServicioX"]},
                                                 {"email": "info@ejemplo.com", "found": False, "breaches": []}]},
                        "dark_sources": {"infostealer": {"status": "success", "users": 5, "employees": 0,
                                                         "urls": [{"url": "https://app.ejemplo.com", "ocurrencias": 5}]}}},
        }

    def test_correos_conocidos(self):
        from scripts.modules import personas
        c = personas.correos_conocidos(self._threat(), ["ejemplo.com"], ["Dev@Ejemplo.com", "no-es-correo"])
        self.assertEqual(c, ["ana.perez@ejemplo.com", "info@ejemplo.com", "dev@ejemplo.com", "luis.gomez@ejemplo.com"])

    def test_lista_unica_ordenada_por_gravedad(self):
        from scripts.modules import personas
        t = self._threat()
        t["infostealer_correos"] = {"infectados": {"dev@ejemplo.com": [
            {"fecha": "2026-01-03", "equipo": "PORTATIL-7", "sistema": "Windows 11", "malware": "Lumma",
             "servicios_corporativos": 4}]}}
        filas = personas.personas_a_avisar(t)
        self.assertEqual([f["correo"] for f in filas],
                         ["dev@ejemplo.com", "luis.gomez@ejemplo.com", "ana.perez@ejemplo.com"])
        self.assertEqual(filas[0]["motivos"][0]["tipo"], "infostealer")
        self.assertIn("PORTATIL-7", filas[0]["motivos"][0]["detalle"])
        luis = filas[1]
        self.assertEqual(luis["nombre"], "Luis Gomez")
        self.assertEqual(luis["motivos"][0]["fecha"], "2026-01-02")
        # Se dice el TIPO de fuente y una pista de la contraseña, nunca la dirección del volcado.
        self.assertIn("canal de Telegram", luis["motivos"][0]["detalle"])
        self.assertNotIn("t.me", json.dumps(filas))
        self.assertIn("empieza por «A» y acaba en «!»", luis["motivos"][0]["pista"])
        self.assertNotIn("empieza por", luis["motivos"][0]["detalle"])

    def test_nombre_deducido(self):
        from scripts.modules import personas
        self.assertEqual(personas.nombre_de("maria-jose.ruiz@ejemplo.com"), "Maria Jose Ruiz")
        self.assertEqual(personas.nombre_de("info@ejemplo.com"), "")
        self.assertEqual(personas.nombre_de("mjruiz@ejemplo.com"), "")

    def test_clientes_no_se_identifican(self):
        from scripts.modules import personas
        c = personas.clientes_sin_identificar(self._threat())
        self.assertEqual(c["total"], 5)
        self.assertEqual(c["urls"], [{"url": "https://app.ejemplo.com", "cuentas": 5}])

    def test_infostealer_por_correo_no_guarda_credenciales(self):
        from scripts.modules import personas
        resp = mock.Mock(status_code=200)
        resp.json.return_value = {"stealers": [{
            "date_compromised": "2026-01-03T10:00:00.000Z", "computer_name": "PORTATIL-7",
            "operating_system": "Windows 11", "stealer_family": "Lumma", "antiviruses": ["Defender"],
            "total_corporate_services": 4, "top_passwords": ["A*****1"], "top_logins": ["d**@ejemplo.com"]}]}
        limite = mock.Mock(status_code=429)
        with mock.patch.object(personas.requests.Session, "get", side_effect=[resp, limite]), \
             mock.patch.object(personas, "_hudson_no_antes", 0.0), mock.patch.object(personas.time, "sleep"):
            r = personas.infostealer_por_correo(["a@ejemplo.com", "b@ejemplo.com", "c@ejemplo.com"])
        self.assertEqual(r["consultados"], 1)
        self.assertEqual(r["sin_comprobar"], ["b@ejemplo.com", "c@ejemplo.com"])     # 429: no es «limpio»
        equipo = r["infectados"]["a@ejemplo.com"][0]
        self.assertEqual(equipo["fecha"], "2026-01-03")
        self.assertNotIn("A*****1", json.dumps(r))
        self.assertNotIn("top_", json.dumps(r))

    def test_infostealer_por_correo_recuerda_lo_comprobado(self):
        # El segundo dominio del mismo escaneo no vuelve a preguntar por las mismas personas.
        from scripts.modules import personas
        limpio = mock.Mock(status_code=200)
        limpio.json.return_value = {"stealers": []}
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(personas.time, "sleep"), \
                mock.patch.object(personas, "_hudson_no_antes", 0.0):
            with mock.patch.object(personas.requests.Session, "get",
                                   side_effect=[limpio, mock.Mock(status_code=429)]) as g:
                r1 = personas.infostealer_por_correo(["a@ejemplo.com", "b@ejemplo.com"], cache_dir=tmp)
            self.assertEqual((r1["consultados"], r1["sin_comprobar"]), (1, ["b@ejemplo.com"]))
            with mock.patch.object(personas.requests.Session, "get", side_effect=[limpio]) as g:
                r2 = personas.infostealer_por_correo(["a@ejemplo.com", "b@ejemplo.com"], cache_dir=tmp)
            self.assertEqual(g.call_count, 1)                 # solo el que quedó pendiente
            self.assertEqual((r2["consultados"], r2["sin_comprobar"]), (2, []))


# ============================================================
# Lectura del código de la organización
# ============================================================
class TestCodigoOrg(unittest.TestCase):
    def test_extrae_hosts_ips_e_imagenes(self):
        from scripts.modules import codigo_org
        texto = ('FROM nginx:1.18.6\n'
                 'server_name api.ejemplo.com panel.ejemplo.com;\n'
                 'proxy_pass http://93.184.216.34:8080;  # interno 10.0.0.4\n'
                 'upstream { server backend.proveedor-x.net; }\n')
        r = codigo_org.analizar_fichero("infra", "nginx/sitio.conf", texto, ["ejemplo.com"])
        self.assertEqual(set(r["hosts"]), {"api.ejemplo.com", "panel.ejemplo.com"})
        self.assertEqual(r["hosts"]["api.ejemplo.com"], "infra:nginx/sitio.conf:2")
        self.assertEqual(list(r["ips"]), ["93.184.216.34"])               # la privada no
        self.assertEqual(r["imagenes"], {"nginx:1.18.6": ["infra:nginx/sitio.conf:1"]})
        self.assertIn("proveedor-x.net", r["dominios"])

    def test_secretos_solo_ubicacion(self):
        from scripts.modules import codigo_org
        clave = "AKIA" + "ABCDEFGHIJKLMNOP"
        texto = (f'AWS_KEY = "{clave}"\n'
                 'password = "S3cretoDeVerdad!"\n'
                 'password = "${DB_PASSWORD}"\n'
                 'api_key: "changeme"\n'
                 'DATABASE_URL=postgres://app:Hunter2Hunter2@db.interno:5432/x\n')
        r = codigo_org.analizar_fichero("app", "settings.py", texto, [])
        tipos = sorted((s["tipo"], s["linea"]) for s in r["secretos"])
        self.assertEqual(tipos, [("URL con credenciales", 5), ("clave de AWS", 1),
                                 ("contraseña o secreto en claro", 2)])
        volcado = json.dumps(r)
        for valor in (clave, "S3cretoDeVerdad!", "Hunter2Hunter2"):
            self.assertNotIn(valor, volcado)                              # el valor NUNCA se guarda
        self.assertEqual({s["gravedad"] for s in r["secretos"]}, {"alta", "media"})

    def test_ruido_que_no_es_secreto(self):
        from scripts.modules import codigo_org
        f = codigo_org.analizar_fichero
        # Traducciones, tests y ficheros de ejemplo no son secretos.
        self.assertEqual(f("app", "assets/l10n/es.json", '{"password": "Contraseña1234"}', [])["secretos"], [])
        self.assertEqual(f("app", "users/tests/test_login.py", 'password = "Prueba1234"', [])["secretos"], [])
        self.assertEqual(f("app", "config.yml.example", 'password: "Real1234Real"', [])["secretos"], [])
        self.assertEqual(f("app", "settings.py", 'password = "SoloLetrasSinCifras"', [])["secretos"], [])
        # La clave de Google dentro de una app móvil es pública por diseño: informativa.
        g = "AIza" + "B" * 35
        movil = f("app", "android/app/google-services.json", f'"current_key": "{g}"', [])["secretos"]
        self.assertEqual([s["gravedad"] for s in movil], ["info"])
        servidor = f("api", "settings/production.py", f'MAPS_KEY = "{g}"', [])["secretos"]
        self.assertEqual([s["gravedad"] for s in servidor], ["alta"])

    def test_fichero_sensible_por_nombre(self):
        from scripts.modules import codigo_org
        for ruta, es in ((".env", True), ("config/.env.production", True), (".env.example", False),
                         ("keys/id_rsa", True), ("certs/servidor.key", True), ("src/monkey.py", False),
                         ("certs/chain.pem", False)):          # un certificado público no es un secreto
            r = codigo_org.analizar_fichero("app", ruta, "x=1\n", [])
            self.assertEqual(bool(r["secretos"]), es, ruta)

    def test_recomendaciones_desde_el_codigo(self):
        codigo = {
            "imagenes": {"nginx:1.18.6": ["web:docker/Dockerfile:3"]},
            "certificados": [
                {"huella": "aa", "cn": "*.ejemplo.com", "caduca_el": "2099-01-01", "con_clave": True,
                 "donde": "web:nginx/certs/servidor.pem"},
                {"huella": "bb", "cn": "*.ejemplo.com", "caduca_el": "2020-01-01", "con_clave": True,
                 "donde": "web:nginx/old/servidor.pem"}],
            "secretos": [{"tipo": "clave de AWS", "donde": "api:settings/production.py", "linea": 12, "gravedad": "alta"},
                         {"tipo": "clave de API de Google", "donde": "app:android/app/google-services.json",
                          "linea": 3, "gravedad": "info"}],
        }
        datos = {"dominio_analizado": "ejemplo.com", "threat_intel": {"vulnerabilities": {"results": [
            {"technology": "Nginx", "version": "1.18.6", "hosts": ["a.ejemplo.com"], "origen": ["cabecera HTTP"],
             "cves": [{"id": "CVE-2021-0002", "severity": "HIGH", "score": 7.7, "description": "d"}]}]}},
            "discovery": {"inventario": {"activos": [
                {"host": "a.ejemplo.com", "tls": {"huella": "aa", "cn": "*.ejemplo.com", "caduca_el": "2099-01-01"}},
                {"host": "b.ejemplo.com", "tls": {"huella": "aa", "cn": "*.ejemplo.com", "caduca_el": "2099-01-01"}},
                {"host": "c.ejemplo.com", "tls": {"huella": "cc", "cn": "c.ejemplo.com", "caduca_el": "2099-02-02"}}]}}}
        recs = rec.fusionar([rec.desde_informe(datos, codigo=codigo)])
        clave = [r for r in recs if r["tipo"] == "clave_privada_en_codigo"]
        self.assertEqual(len(clave), 1)                       # el caducado y sin uso no dispara nada
        self.assertEqual(clave[0]["plazo"], "HOY")
        self.assertIn("2 nombre(s)", clave[0]["resumen"])
        sw = next(r for r in recs if r["tipo"] == "software_vulnerable")
        self.assertEqual(sw["equipo"], "Desarrollo")          # está fijado en un Dockerfile: lo cambia Desarrollo
        self.assertIn("web:docker/Dockerfile:3", sw["evidencia"][1])
        sec = next(r for r in recs if r["tipo"] == "secretos_en_codigo")
        self.assertIn("1 fichero(s)", sec["resumen"])           # la clave pública de la app móvil no cuenta
        self.assertTrue(any("api:settings/production.py:12" in e for e in sec["evidencia"]))
        self.assertEqual(rec.desde_informe(datos), [r for r in rec.desde_informe(datos) if r["tipo"] == "software_vulnerable"])

    def test_donde_se_fija(self):
        from scripts.modules import codigo_org
        resumen = {"imagenes": {"nginx:1.18.6": ["infra:Dockerfile:1"], "library/nginx:1.18.6-alpine": ["app:d.yml:9"],
                                "nginx:1.25.3": ["web:Dockerfile:1"], "redis:5": ["app:d.yml:20"]}}
        self.assertEqual(codigo_org.donde_se_fija(resumen, "Nginx", "1.18.6"), ["app:d.yml:9", "infra:Dockerfile:1"])
        self.assertEqual(codigo_org.donde_se_fija(resumen, "Nginx", "1.19.0"), [])


# ============================================================
# Lista de vigilancia, comprobación de correos y comprobación diaria
# (datos inventados: AcmeChecker, ejemplo.com, 203.0.113.x)
# ============================================================
from scripts.modules import vigilancia as vig, comprobar_correos as cc, diagnostics, diario  # noqa: E402
from scripts.modules.entities import EntityGraph  # noqa: E402

JA3 = "0123456789abcdef0123456789abcdef"


def _coincidencia(termino="AcmeChecker", fuente="Telegram: canal_a", capa="telegram", verificado=True,
                  texto="Nuevo AcmeChecker v2 con capturas, pedir por privado", tipo="termino", **kw):
    return vig._hit({"valor": termino, "tipo": tipo}, capa, fuente, texto, ["ejemplo.com"],
                    verificado=verificado, **kw)


def _resultado(hits, **extra):
    r = {"status": "ok", "nombre": "prueba", "fecha": "2026-01-08", "elementos": [],
         "coincidencias": hits, "resumen": vig.graduar(hits),
         "cobertura": [{"fuente": "Telegram", "clave": "telegram", "estado": "ok", "motivo": "", "detalle": "",
                        "terminos_buscados": ["AcmeChecker", "acme combo"], "terminos_pendientes": ["acme config"]}]}
    r.update(extra)
    return r


class TestVigilanciaLista(unittest.TestCase):
    def test_normalizar_valida_y_deduplica(self):
        lista = vig.normalizar({"nombre": " caso ", "terminos": ["AcmeChecker", "acmechecker", "ab", "", "# nota"],
                                "ips": ["203.0.113.10", "no-es-ip"], "ja3": [JA3.upper(), "corta"],
                                "correos": ["Persona@Ejemplo.com", "sin-arroba"], "dominios": ["Ejemplo.COM"]})
        self.assertEqual(lista["terminos"], ["AcmeChecker"])
        self.assertEqual(lista["ips"], ["203.0.113.10"])
        self.assertEqual(lista["ja3"], [JA3])
        self.assertEqual(lista["correos"], ["persona@ejemplo.com"])
        self.assertEqual(lista["dominios"], ["ejemplo.com"])
        self.assertEqual(len(lista["descartados"]), 4)       # «ab», la IP, el JA3 y el correo mal formados
        tipos = {e["valor"]: e["tipo"] for e in vig.elementos(lista)}
        self.assertEqual(tipos["AcmeChecker"], "termino")
        self.assertEqual(tipos["203.0.113.10"], "ip")
        self.assertTrue(vig.vacia(vig.normalizar({})))
        self.assertTrue(vig.vacia(vig.normalizar("no es un diccionario")))

    def test_ejemplo_del_repositorio_es_valido(self):
        lista = vig.cargar(os.path.join(RAIZ, "vigilancia.example.json"))
        self.assertFalse(vig.vacia(lista))
        self.assertEqual(lista["descartados"], [])

    def test_aparece_palabra_completa(self):
        self.assertTrue(vig.aparece("vendo AcmeChecker actualizado", "acmechecker"))
        self.assertFalse(vig.aparece("superacmecheckerx", "acmechecker"))
        self.assertFalse(vig.aparece("otra cosa", "acmechecker"))

    def test_eco_de_la_consulta_no_es_hallazgo(self):
        self.assertTrue(vig.es_eco("AcmeChecker", "AcmeChecker"))
        self.assertTrue(vig.es_eco("No results found for AcmeChecker", "AcmeChecker"))
        self.assertTrue(vig.es_eco("Resultados para «AcmeChecker»: 0", "AcmeChecker"))
        self.assertTrue(vig.es_eco("Search results for “AcmeChecker” 2 onion services found Sponsored Buy Real Money "
                                   "Buy pre-shredded cash. 7.000+ Reviews http://ejemploanuncio.onion Otro anuncio largo "
                                   "con mucho texto de relleno que no nombra nada de lo buscado en ningún momento", "AcmeChecker"))
        self.assertFalse(vig.es_eco("Results for AcmeChecker: 1. AcmeChecker v3 cracked, descarga en el hilo 9", "AcmeChecker"))
        self.assertFalse(vig.es_eco("Vendo AcmeChecker con proxies incluidos y 2000 cuentas validadas ayer", "AcmeChecker"))


class TestVigilanciaSaneado(unittest.TestCase):
    def test_nunca_sale_la_contrasena_ni_correos_ajenos(self):
        texto = ("combo fresco app.ejemplo.com  cliente@ejemplo.com:Secreta123  "
                 "ajeno@otrodominio.net:OtraClave9 contacto vendedor@mercado.org")
        extracto, clave = vig.sanear(texto, ["ejemplo.com"])
        self.assertTrue(clave)
        for prohibido in ("Secreta123", "OtraClave9", "ajeno@otrodominio.net", "vendedor@mercado.org"):
            self.assertNotIn(prohibido, extracto)
        self.assertIn("cliente@ejemplo.com", extracto)
        self.assertIn("<contraseña oculta>", extracto)

    def test_clave_etiquetada(self):
        extracto, clave = vig.sanear("login en ejemplo.com user: pepe password: Hunter2xyz", ["ejemplo.com"])
        self.assertTrue(clave)
        self.assertNotIn("Hunter2xyz", extracto)

    def test_sin_credenciales(self):
        extracto, clave = vig.sanear("Se habla de AcmeChecker en el canal", ["AcmeChecker"])
        self.assertFalse(clave)
        self.assertIn("AcmeChecker", extracto)

    def test_no_se_ensena_la_direccion_de_un_volcado_con_claves(self):
        h = _coincidencia(texto="cliente@ejemplo.com:Secreta123 AcmeChecker", url="https://t.me/canal_a/55")
        self.assertTrue(h["incluye_contrasena"])
        self.assertNotIn("t.me", vig.donde(h))
        limpio = _coincidencia(url="https://t.me/canal_a/56")
        self.assertEqual(vig.donde(limpio), "https://t.me/canal_a/56")
        res = _resultado([h, limpio])
        for salida in (vig.a_markdown(res), vig.a_html(res)):
            self.assertNotIn("Secreta123", salida)
            self.assertNotIn("canal_a/55", salida)
            self.assertIn("canal_a/56", salida)

    def test_huella_estable(self):
        a, b = _coincidencia(url="https://t.me/canal_a/1"), _coincidencia(url="https://t.me/canal_a/1")
        self.assertEqual(a["id"], b["id"])
        self.assertNotEqual(a["id"], _coincidencia(url="https://t.me/canal_a/2")["id"])


class TestVigilanciaGrado(unittest.TestCase):
    def test_no_verificada_es_d_y_no_sube_a_las_demas(self):
        hits = [_coincidencia(fuente="IntelX", capa="intelx", verificado=False, url="u1")]
        resumen = vig.graduar(hits)
        self.assertEqual(hits[0]["grado"], "D")
        self.assertEqual(resumen[0]["grado"], "D")
        self.assertEqual(resumen[0]["verificadas"], 0)

    def test_varias_fuentes_independientes_mejoran_el_grado(self):
        una = [_coincidencia(url="u1")]
        vig.graduar(una)
        varias = [_coincidencia(url="u1"), _coincidencia(fuente="GitHub", capa="github", url="u2"),
                  _coincidencia(fuente="urlscan", capa="urlscan", url="u3")]
        resumen = vig.graduar(varias)
        self.assertLessEqual(varias[0]["grado"], una[0]["grado"])     # «A» < «B»
        self.assertEqual(resumen[0]["coincidencias"], 3)
        self.assertEqual(len(resumen[0]["fuentes"]), 3)

    def test_cobertura_distingue_sin_resultado_de_sin_buscar(self):
        c = vig.sin_resultado(_resultado([_coincidencia()]))[0]
        self.assertEqual(c["con_resultado"], ["AcmeChecker"])
        self.assertEqual(c["sin_resultado"], ["acme combo"])
        self.assertEqual(c["sin_buscar"], ["acme config"])


class TestVigilanciaNombreAmplio(unittest.TestCase):
    PROPIOS = ["ejemplo.com", "app.ejemplo.com"]

    def test_que_es_amplio(self):
        a = lambda v, t="termino": vig.es_amplio({"valor": v, "tipo": t}, self.PROPIOS)  # noqa: E731
        self.assertTrue(a("ejemplo.com", "dominio"))
        self.assertTrue(a("ejemplo"))
        self.assertTrue(a("app.ejemplo.com"))
        self.assertFalse(a("AcmeChecker"))
        self.assertFalse(a("ejemplo checker"))
        self.assertFalse(a("203.0.113.10", "ip"))

    def test_mencion_suelta_del_nombre_no_es_hallazgo(self):
        items = [{"valor": "ejemplo", "tipo": "termino"}, {"valor": "AcmeChecker", "tipo": "termino"}]
        suelta = _coincidencia(termino="ejemplo", texto="Tutorial: desplegar ejemplo en un servidor propio", url="u1")
        fraude = _coincidencia(termino="ejemplo", texto="ejemplo config OpenBullet 2025, 300 hits", url="u2")
        clave = _coincidencia(termino="ejemplo", texto="ejemplo cliente@ejemplo.com:Secreta123", url="u3")
        leak = _coincidencia(termino="ejemplo", texto="ejemplo — publicación en 5 días", url="u4", capa="leaksites")
        concreto = _coincidencia(texto="Tutorial de AcmeChecker", url="u5")
        vig.exigir_contexto([suelta, fraude, clave, leak, concreto], items, self.PROPIOS)
        self.assertFalse(suelta["verificado"])
        self.assertIn("sin contexto", suelta["nota"])
        for h in (fraude, clave, leak, concreto):
            self.assertTrue(h["verificado"])

    def test_el_propio_nombre_no_cuenta_como_contexto(self):
        items = [{"valor": "ejemplo accounts", "tipo": "termino"}, {"valor": "ejemplo.com", "tipo": "dominio"}]
        h = _coincidencia(termino="ejemplo.com", tipo="dominio", texto="Visita ejemplo.com para más información", url="u")
        vig.exigir_contexto([h], items, self.PROPIOS)
        self.assertFalse(h["verificado"])


    def test_en_codigo_abierto_una_palabra_suelta_no_basta(self):
        items = [{"valor": "ejemplo", "tipo": "termino"}, {"valor": "ejemplo config", "tipo": "termino"},
                 {"valor": "ejemplo.com", "tipo": "dominio"}]
        gh = dict(fuente="github:código", capa="github")
        cable = _coincidencia(termino="ejemplo", texto="Soldar el ejemplo de 0,3 mm. Cara Dump: conectar el chip", url="u1", **gh)
        muestra = _coincidencia(termino="ejemplo.com", tipo="dominio", url="u2", **gh,
                                texto="# username ana@ejemplo.com account_status ok generated_pwd_p 0 password_hint none")
        homonimo = _coincidencia(termino="ejemplo config", texto="See [ejemplo config](#ejemplo-config) for the config dir", url="u3", **gh)
        combo = _coincidencia(termino="ejemplo", texto="ejemplo combolist checker 2026", url="u4", **gh)
        dos = _coincidencia(termino="ejemplo.com", tipo="dominio", texto="ejemplo.com accounts leaked, 300 hits", url="u5", **gh)
        clave = _coincidencia(termino="ejemplo.com", tipo="dominio", texto="ana@ejemplo.com:Secreta123", url="u6", **gh)
        canal = _coincidencia(termino="ejemplo config", texto="ejemplo config, pedir por privado", url="u7")
        vig.exigir_contexto([cable, muestra, homonimo, combo, dos, clave, canal], items, self.PROPIOS)
        for h in (cable, muestra, homonimo):
            self.assertFalse(h["verificado"], h["extracto"])
        for h in (combo, dos, clave, canal):
            self.assertTrue(h["verificado"], h["extracto"])

    def test_que_es_compuesto(self):
        c = lambda v: vig.es_compuesto({"valor": v, "tipo": "termino"}, self.PROPIOS)  # noqa: E731
        self.assertTrue(c("ejemplo config"))
        self.assertTrue(c("ejemplo accounts"))
        self.assertFalse(c("ejemplo"))
        self.assertFalse(c("EjemploChecker"))
        self.assertFalse(c("ejemplo madrid"))


class TestCacheDeFuentes(unittest.TestCase):
    def test_foros_no_repite_lo_ya_contestado(self):
        from unittest import mock
        from scripts.modules import darkweb_forums as df
        llamadas = []

        def falso(foro, _d, terms):
            llamadas.append((foro["name"], terms[0]))
            return {"hits": [{"extracto": f"vendo {terms[0]} combolist barato hoy", "url": "http://foro.example/1"}],
                    "contestados": terms, "pendientes": {}}
        foros = [{"name": "ForoA", "clearnet": "https://foro.example", "method": "search"}]
        items = [{"valor": "AcmeChecker", "tipo": "termino"}]
        ctx = {"tor": False, "cache": vig.Cache(), "presupuestos": {"foros": 20}, "control": False}
        with mock.patch.object(df, "load_forum_targets", return_value=foros), mock.patch.object(df, "consultar_foro", falso):
            h1, e1 = vig.fuente_foros(items, [], ctx)
            h2, e2 = vig.fuente_foros(items, [], ctx)
        self.assertEqual(len(llamadas), 1)
        self.assertEqual((len(h1), len(h2)), (1, 1))
        self.assertEqual(e2["terminos_pendientes"], [])


class TestCacheSoloDelDia(unittest.TestCase):
    def test_lo_de_ayer_no_vale_hoy(self):
        import time as _t
        c = vig.Cache()
        c.guardar("github", "AcmeChecker", ["x"])
        self.assertEqual(c.leer("github", "acmechecker"), ["x"])
        c.datos["github|acmechecker"]["t"] = _t.time() - 86400     # ayer a esta hora: dentro de las 20 h no, y otro día
        self.assertIsNone(c.leer("github", "AcmeChecker"))
        ayer_tarde = _t.mktime(_t.localtime()[:3] + (0, 0, 0, 0, 0, -1)) - 60   # 23:59 de ayer: hace pocas horas, pero otro día
        c.datos["github|acmechecker"]["t"] = ayer_tarde
        if _t.time() - ayer_tarde < c.ttl:
            self.assertIsNone(c.leer("github", "AcmeChecker"))

    def test_sin_cache_fuerza_la_consulta(self):
        c = vig.Cache()
        c.guardar("github", "AcmeChecker", ["x"])
        with mock.patch.dict(os.environ, {"VIGILANCIA_SIN_CACHE": "1"}):
            self.assertIsNone(c.leer("github", "AcmeChecker"))


class TestPasadaParcial(unittest.TestCase):
    def test_fusionar_cambia_solo_las_fuentes_relanzadas(self):
        items = [{"valor": "AcmeChecker", "tipo": "termino"}]
        cob = lambda clave, estado, pend: {"fuente": clave, "clave": clave, "estado": estado, "motivo": "",  # noqa: E731
                                           "detalle": "", "terminos_buscados": [], "terminos_pendientes": pend}
        tg = _coincidencia(url="https://t.me/canal_a/1")
        foro_viejo = _coincidencia(fuente="foro:ForoA", capa="foros", url="http://foro.example/viejo")
        previo = _resultado([tg, foro_viejo], cobertura=[cob("telegram", "ok", []), cob("foros", "parcial", ["AcmeChecker"])])
        self.assertEqual(vig.fuentes_incompletas(previo), ["foros"])
        foro_nuevo = _coincidencia(fuente="foro:ForoA", capa="foros", url="http://foro.example/nuevo")
        parcial = _resultado([foro_nuevo], cobertura=[cob("foros", "ok", [])])
        r = vig.fusionar(previo, parcial, ["foros"], items, [])
        urls = sorted(h["url"] for h in r["coincidencias"])
        self.assertEqual(urls, ["http://foro.example/nuevo", "https://t.me/canal_a/1"])
        self.assertEqual([(c["clave"], c["estado"]) for c in r["cobertura"]], [("telegram", "ok"), ("foros", "ok")])
        self.assertEqual(vig.fuentes_incompletas(r), [])
        self.assertEqual(r["parcial"]["fuentes"], ["foros"])

    def test_validar_fuentes(self):
        self.assertEqual(vig.validar_fuentes("Foros, telegram ,inventada"), (["foros", "telegram"], ["inventada"]))


class TestResumenIp(unittest.TestCase):
    def test_no_afirma_red_movil_por_el_nombre_del_operador(self):
        r = vig.resumen_ip({"abuseipdb": {"uso": "Fixed Line ISP", "operador": "Operador Ejemplo, Calle Falsa 123", "pais": "ZZ"},
                            "ipdata": {"movil": "MarcaMóvil", "tipo_red": "isp", "operador": "Operador Ejemplo", "asn": "AS64500"},
                            "ipinfo": {"nombre": "dyn-10.banda-ancha.example"}})
        self.assertNotIn("red móvil", r["tipo"])
        self.assertIn("línea de operador", r["tipo"])
        self.assertEqual(r["operador"], "Operador Ejemplo")
        self.assertEqual(r["rdns"], "dyn-10.banda-ancha.example")
        movil = vig.resumen_ip({"abuseipdb": {"uso": "Mobile ISP"}})
        self.assertEqual(movil["tipo"], "red móvil")
        tor = vig.resumen_ip({"abuseipdb": {"tor": True, "uso": "Data Center/Web Hosting/Transit"}})
        self.assertIn("Tor", tor["tipo"])
        self.assertIn("centro de datos", tor["tipo"])


class TestIdentidad(unittest.TestCase):
    """Rastro público de un correo o alias: respuestas simuladas, sin red."""

    class _R:
        def __init__(self, codigo, cuerpo=None, texto=""):
            self.status_code, self._c, self.text = codigo, cuerpo, texto

        def json(self):
            if self._c is None:
                raise ValueError("sin JSON")
            return self._c

    def _get(self, url, cabeceras=None, timeout=12):
        R = self._R
        if "gravatar.com" in url:
            return R(200, {"entry": [{"displayName": "Persona Ejemplo", "profileUrl": "https://gravatar.com/personaejemplo",
                                      "accounts": [{"shortname": "red", "url": "https://red.example/persona"}]}]})
        if "search/users" in url:
            return R(200, {"items": []})
        if "search/commits" in url:
            return R(200, {"total_count": 1, "items": [{"html_url": "https://github.com/x/y/commit/abc",
                                                        "repository": {"full_name": "x/y"},
                                                        "commit": {"author": {"name": "Persona", "date": "2025-03-04T00:00:00Z"}}}]})
        if "api.github.com/users/" in url:
            return R(200, {"login": "alias_prueba", "html_url": "https://github.com/alias_prueba", "created_at": "2024-01-02T00:00:00Z", "public_repos": 3})
        if "gitlab.com" in url:
            return R(200, [])
        if "keybase.io" in url:
            return R(200, {"them": [None]})
        if "t.me/" in url:
            return R(200, texto='<div class="tgme_page_icon"></div><div class="tgme_page_description">contact @alias_prueba</div>')
        if "lichess.org" in url:
            return R(404)
        return None                      # el resto no responde

    def test_alias_de_un_correo(self):
        from scripts.modules import identidad
        self.assertEqual(identidad.alias_de("alias_prueba@ejemplo.com"), "alias_prueba")
        self.assertEqual(identidad.alias_de("12345@ejemplo.com"), "")
        self.assertEqual(identidad.alias_de("a@ejemplo.com"), "")

    def test_correo_es_b_alias_es_d_y_sin_respuesta_no_es_negativo(self):
        from scripts.modules import identidad
        with mock.patch.object(identidad, "_get", side_effect=self._get), mock.patch.object(identidad.time, "sleep"), \
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": "x"}):
            r = identidad.investigar(["alias_prueba@ejemplo.com"], ["nombre con espacios"])
        self.assertEqual([(o["valor"], o["tipo"]) for o in r["identidades"]],
                         [("alias_prueba@ejemplo.com", "correo"), ("alias_prueba", "alias")])
        correo = {f["sitio"]: f for f in r["identidades"][0]["filas"]}
        self.assertEqual(correo["Gravatar"]["grado"], "B")
        self.assertIn("red.example", correo["Gravatar"]["detalle"])
        self.assertEqual(correo["GitHub (perfil con ese correo)"]["estado"], "no existe")
        self.assertEqual(correo["GitHub (commits firmados con ese correo)"]["url"], "https://github.com/x/y/commit/abc")
        alias = {f["sitio"]: f for f in r["identidades"][1]["filas"]}
        self.assertEqual((alias["GitHub"]["estado"], alias["GitHub"]["grado"]), ("existe", "D"))
        self.assertEqual(alias["GitLab"]["estado"], "no existe")
        self.assertEqual(alias["Keybase"]["estado"], "no existe")
        self.assertEqual(alias["Telegram (nombre público)"]["estado"], "no existe")
        self.assertEqual(alias["Lichess"]["estado"], "no existe")
        self.assertEqual(alias["Docker Hub"]["estado"], "sin comprobar")     # no respondió: no se da por «no existe»
        self.assertEqual(alias["Docker Hub"]["url"], "")
        md, html = identidad.a_markdown(r), identidad.a_html(r)
        self.assertIn("[abrir](https://github.com/alias_prueba)", md)
        self.assertIn("href='https://gravatar.com/personaejemplo'", html)


class TestVigilanciaOrquestacion(unittest.TestCase):
    def test_fuentes_en_paralelo_orden_estable_y_fallo_aislado(self):
        def _ok(nombre):
            def fn(items, propios, ctx):
                return ([_coincidencia(fuente=nombre, capa=nombre, url=nombre)],
                        vig._estado(nombre, [i["valor"] for i in items]))
            return fn

        def _rota(items, propios, ctx):
            raise RuntimeError("fuente caída")

        falsas = {"uno": _ok("uno"), "rota": _rota, "dos": _ok("dos")}
        with mock.patch.dict(vig.FUENTES, falsas, clear=True), mock.patch.object(vig, "_tor_vivo", return_value=False):
            r = vig.buscar([{"valor": "AcmeChecker", "tipo": "termino"}], ["ejemplo.com"], cache=vig.Cache())
        self.assertEqual([c["clave"] for c in r["cobertura"]], ["uno", "rota", "dos"])
        self.assertEqual(r["cobertura"][1]["estado"], "error")
        self.assertEqual(r["cobertura"][1]["terminos_pendientes"], ["AcmeChecker"])
        self.assertEqual(len(r["coincidencias"]), 2)


class TestVigilanciaGrafo(unittest.TestCase):
    def _res(self):
        ja3 = _coincidencia(termino=JA3, tipo="ja3", fuente="GitHub", capa="github", texto=f"regla ja3 {JA3} checker", url="u9")
        return _resultado([_coincidencia(url="https://t.me/canal_a/1"), ja3],
                          ips={"fichas": {"203.0.113.10": {"fuentes": ["AbuseIPDB"],
                                                           "resumen": {"pais": "ZZ", "operador": "Red Ejemplo",
                                                                       "denuncias": 4, "campanas": [], "nombres": ["host.ejemplo.net"]}}},
                               "redes_comunes": []})

    def test_al_grafo_con_fuente_y_tipo(self):
        g = EntityGraph()
        vig.volcar_en_grafo(g, self._res())
        ents = {(e["type"], e["value"]): e for e in g.export()["entities"]}
        self.assertIn(("ja3", JA3), ents)
        self.assertIn(("ip", "203.0.113.10"), ents)
        self.assertTrue(any(t == "termino" and v.lower() == "acmechecker" for t, v in ents))
        self.assertIn(ents[("ja3", JA3)]["grade"], "ABCD")

    def test_sin_resultado_no_toca_el_grafo(self):
        g = EntityGraph()
        vig.volcar_en_grafo(g, {"status": "sin_lista"})
        self.assertEqual(g.export()["entities"], [])

    def test_registrar_marca_nueva_solo_la_primera_vez(self):
        with tempfile.TemporaryDirectory() as d:
            r1 = vig.registrar(self._res(), d, "2026-01-08 10:00:00")
            self.assertTrue(all(h["nueva"] for h in r1["coincidencias"]))
            self.assertEqual(r1["nuevas"], 2)
            r2 = vig.registrar(self._res(), d, "2026-01-09 10:00:00")
            self.assertFalse(any(h["nueva"] for h in r2["coincidencias"]))
            self.assertEqual(r2["coincidencias"][0]["primera_vez"][:10], "2026-01-08")
            self.assertEqual(r2["coincidencias"][0]["ultima_vez"][:10], "2026-01-09")

    def test_semillas_pivot_no_repite_lo_vigilado(self):
        h = _coincidencia(url="u1", iocs={"onion": [OTRO], "btc": ["bc1qejemplo"], "dominios": ["ejemplo.com", "otro.example"]})
        lista = vig.normalizar({"terminos": ["AcmeChecker"], "dominios": ["ejemplo.com"]})
        valores = [s["valor"] for s in vig.semillas_pivot(_resultado([h]), lista)]
        self.assertNotIn("ejemplo.com", valores)
        self.assertNotIn("AcmeChecker", valores)


class TestVigilanciaCambios(unittest.TestCase):
    def _inf(self, fecha, hits, denuncias=0):
        d = _informe(fecha)
        d["threat_intel"]["vigilancia"] = _resultado(hits, ips={"fichas": {"203.0.113.10": {
            "resumen": {"denuncias": denuncias, "campanas": []}}}})
        return d

    def test_coincidencia_nueva_avisa_y_la_repetida_no(self):
        vieja = _coincidencia(url="u1")
        nueva = _coincidencia(fuente="GitHub", capa="github", url="u2")
        r = cambios_amenazas.comparar(self._inf("2026-01-08", [vieja, nueva]), [self._inf("2026-01-07", [vieja])])
        cs = [c for c in r["cambios"] if c["categoria"] == "Lista de vigilancia"]
        self.assertEqual(len(cs), 1)
        self.assertEqual(cs[0]["severidad"], "alta")
        self.assertIn("1 sitio", cs[0]["titulo"])
        igual = cambios_amenazas.comparar(self._inf("2026-01-08", [vieja]), [self._inf("2026-01-07", [vieja])])
        self.assertEqual(igual["cambios"], [])

    def test_con_contrasena_es_critica_y_sin_verificar_no_avisa(self):
        clave = _coincidencia(texto="AcmeChecker cliente@ejemplo.com:Secreta123", url="u3")
        pista = _coincidencia(fuente="IntelX", capa="intelx", verificado=False, url="u4")
        r = cambios_amenazas.comparar(self._inf("2026-01-08", [clave, pista]), [self._inf("2026-01-07", [])])
        cs = [c for c in r["cambios"] if c["categoria"] == "Lista de vigilancia"]
        self.assertEqual([c["severidad"] for c in cs], ["critica"])
        self.assertNotIn("Secreta123", json.dumps(r, ensure_ascii=False))

    def test_sin_lista_antes_no_inventa_cambios(self):
        r = cambios_amenazas.comparar(self._inf("2026-01-08", [_coincidencia(url="u1")]), [_informe("2026-01-07")])
        self.assertIn("Lista de vigilancia", r["sin_referencia"])
        self.assertEqual([c for c in r["cambios"] if c["categoria"] == "Lista de vigilancia"], [])


class TestInfostealerPorAcceso(unittest.TestCase):
    def test_punto_de_acceso(self):
        self.assertEqual(dw.punto_de_acceso("https://app.ejemplo.com/api/mobile/auth/login"), "app.ejemplo.com/api/mobile")
        self.assertEqual(dw.punto_de_acceso("https://app.ejemplo.com/login?x=1"), "app.ejemplo.com")
        self.assertEqual(dw.punto_de_acceso("app.ejemplo.com/admin/entrar"), "app.ejemplo.com/admin/entrar")
        self.assertTrue(dw.punto_de_acceso("android://hash==@com.ejemplo.app/").startswith("app Android: com.ejemplo.app"))

    def test_agrupar(self):
        g = dw.agrupar_por_acceso([{"url": "https://app.ejemplo.com/login", "ocurrencias": 5},
                                   {"url": "https://app.ejemplo.com/registro", "ocurrencias": 2},
                                   {"url": "https://app.ejemplo.com/api/mobile/auth", "ocurrencias": 9}])
        self.assertEqual(g[0], {"acceso": "app.ejemplo.com/api/mobile", "ocurrencias": 9, "urls": 1, "tipos": []})
        self.assertEqual(g[1]["ocurrencias"], 7)

    def _inf(self, fecha, urls, completa=True):
        d = _informe(fecha)
        info = d["threat_intel"]["darkweb"]["dark_sources"]["infostealer"]
        total = info["users"]
        info["urls"] = urls[:30]
        if completa:
            info["urls_todas"] = urls
        info["users"] = total
        return d

    def test_url_nueva_con_el_mismo_total(self):
        ant = self._inf("2026-01-01", [{"url": "https://app.ejemplo.com/login", "ocurrencias": 5}])
        act = self._inf("2026-01-08", [{"url": "https://app.ejemplo.com/login", "ocurrencias": 3},
                                       {"url": "https://app.ejemplo.com/api/mobile/auth", "ocurrencias": 2}])
        cs = [c for c in cambios_amenazas.comparar(act, [ant])["cambios"] if c.get("clave") == "infostealer_urls"]
        self.assertEqual(len(cs), 1)
        self.assertIn("api/mobile", " ".join(cs[0]["evidencia"]))

    def test_url_nueva_no_cuenta_si_antes_solo_habia_las_30_primeras(self):
        ant = self._inf("2026-01-01", [{"url": "https://app.ejemplo.com/login", "ocurrencias": 5}], completa=False)
        act = self._inf("2026-01-08", [{"url": "https://app.ejemplo.com/login", "ocurrencias": 5},
                                       {"url": "https://app.ejemplo.com/api/mobile/auth", "ocurrencias": 2}])
        cs = [c for c in cambios_amenazas.comparar(act, [ant])["cambios"] if c.get("clave") == "infostealer_urls"]
        self.assertEqual(cs, [])


class TestMotorOnionReutilizable(unittest.TestCase):
    def test_resultado_real_si_eco_no(self):
        html = (f"<input value='AcmeChecker'><p>Resultados para AcmeChecker</p>"
                f"<a href='http://{MOTOR}/search?q=AcmeChecker'>AcmeChecker</a>"
                f"<div><a href='http://{OTRO}/hilo/9'>Vendo AcmeChecker con configuraciones</a></div>")
        hits = dw._resultados_de_motor(html, "MotorX", PLANTILLA, ["acmechecker"], "AcmeChecker")
        self.assertEqual(len(hits), 1)
        self.assertIn(OTRO, json.dumps(hits))

    def test_solo_eco(self):
        html = f"<p>No results for AcmeChecker</p><a href='http://{MOTOR}/search?q=AcmeChecker&p=2'>AcmeChecker</a>"
        self.assertEqual(dw._resultados_de_motor(html, "MotorX", PLANTILLA, ["acmechecker"], "AcmeChecker"), [])


class TestComprobarCorreos(unittest.TestCase):
    CORTE = cc.parsear_fecha("15/01/2026")

    def test_fechas(self):
        self.assertEqual(str(self.CORTE), "2026-01-15")
        self.assertEqual(str(cc.parsear_fecha("2026-01-15")), "2026-01-15")
        self.assertIsNone(cc.parsear_fecha("ayer"))

    def test_relacion_con_corte_no_supone(self):
        r = cc.relacion_con_corte
        self.assertEqual(r("2025-11-02", self.CORTE), "anterior")
        self.assertEqual(r("2026-01-14", self.CORTE), "anterior")
        self.assertEqual(r("2026-01-16", self.CORTE), "posterior")
        self.assertEqual(r("2026-02", self.CORTE), "posterior")
        self.assertEqual(r("2026", self.CORTE), "mismo periodo (sin precisar)")
        self.assertEqual(r("2026-01", self.CORTE), "mismo periodo (sin precisar)")
        self.assertEqual(r("", self.CORTE), "sin fecha")
        self.assertEqual(r("2020-01-01", None), "")

    def test_leer_csv_con_cabecera_y_texto_plano(self):
        with tempfile.TemporaryDirectory() as d:
            ruta = os.path.join(d, "lista.csv")
            with open(ruta, "w", encoding="utf-8") as fh:
                fh.write("id;nombre_en_panel;correo;grupo\n1;Ana Prueba;Ana@Ejemplo.com;afectada\n"
                         "2;Luis Prueba;luis@ejemplo.com;dudosa\n3;Repe;ana@ejemplo.com;afectada\n4;sin correo;;x\n")
            filas = cc.leer_fichero(ruta)
            self.assertEqual([f["correo"] for f in filas], ["ana@ejemplo.com", "luis@ejemplo.com"])
            self.assertEqual(filas[0]["nombre_en_panel"], "Ana Prueba")
            self.assertEqual(filas[1]["grupo"], "dudosa")
            plano = os.path.join(d, "lista.txt")
            with open(plano, "w", encoding="utf-8") as fh:
                fh.write("# comentario\nuno@ejemplo.com\n\ndos@ejemplo.com\n")
            self.assertEqual([f["correo"] for f in cc.leer_fichero(plano)], ["uno@ejemplo.com", "dos@ejemplo.com"])

    def test_clasificar_gana_lo_mas_grave(self):
        h = [cc._hallazgo("brecha", "Brecha X", "2024-05-01"),
             cc._hallazgo("infostealer", "Hudson Rock", "2026-02-01", clave=True),
             cc._hallazgo("credencial_publicada", "Lista Y", "2025-12-20", clave=True)]
        r = cc.clasificar(h, self.CORTE)
        self.assertTrue(r["comprometido"])
        self.assertEqual(r["tipo"], "infostealer")
        self.assertEqual(r["antes_del_corte"], "sí")
        self.assertTrue(r["con_contrasena_antes_del_corte"])
        self.assertEqual(r["fecha_mas_antigua"], "2024-05-01")

    def test_clasificar_posterior_dudoso_y_vacio(self):
        self.assertEqual(cc.clasificar([cc._hallazgo("brecha", "B", "2026-03-01")], self.CORTE)["antes_del_corte"], "no")
        self.assertEqual(cc.clasificar([cc._hallazgo("brecha", "B", "2026")], self.CORTE)["antes_del_corte"],
                         "no se puede precisar")
        self.assertFalse(cc.clasificar([], self.CORTE)["comprometido"])

    def _res(self):
        h = [cc._hallazgo("credencial_publicada", "Lista Y", "2025-12-20", clave=True)]
        fila = {"correo": "ana@ejemplo.com", "nombre_en_panel": "Ana Prueba", "grupo": "afectada", "hallazgos": h,
                "sin_comprobar_en": []}
        fila.update(cc.clasificar(h, self.CORTE))
        limpia = {"correo": "luis@ejemplo.com", "hallazgos": [], "sin_comprobar_en": []}
        limpia.update(cc.clasificar([], self.CORTE))
        return {"status": "ok", "corte": "15/01/2026", "total": 2, "comprometidos": 1, "antes_del_corte": 1,
                "filas": [fila, limpia]}

    def test_personas_y_recomendacion_de_lista(self):
        res = self._res()
        personas = cc.personas_de_lista(res)
        self.assertEqual([p["correo"] for p in personas], ["ana@ejemplo.com"])
        self.assertEqual(personas[0]["antes_del_corte"], "sí")
        recs = rec.fusionar([rec.desde_comprobacion(res)])
        self.assertEqual([r["tipo"] for r in recs], ["cuentas_clientes_comprobadas"])
        self.assertIn("1 de 2", recs[0]["resumen"])
        md = rec.personas_markdown([], [], {}, "08-01-2026", de_lista=personas)
        self.assertIn("ana@ejemplo.com", md)
        self.assertIn("Clientes de la lista comprobada", md)
        self.assertNotIn("luis@ejemplo.com", md)
        self.assertEqual(rec.desde_comprobacion({"status": "ok", "filas": [res["filas"][1]]}), [])


class TestOrigenYPruebas(unittest.TestCase):
    """Cada hallazgo de una cuenta lleva de dónde sale y un enlace para verlo."""

    def test_infostealer_con_enlace_y_lectura_respecto_al_alta(self):
        equipos = {"ana@ejemplo.com": [{"fecha": "2026-01-10", "equipo": "PC-ANA", "sistema": "Windows 11", "malware": "",
                                        "antivirus": "Not Found", "servicios_corporativos": 1, "servicios_personales": 40}]}
        with mock.patch("scripts.modules.personas.infostealer_por_correo",
                        return_value={"infectados": equipos, "sin_comprobar": []}):
            res, sin = cc.fuente_infostealer(["ana@ejemplo.com", "luis@ejemplo.com"], None, 10)
        h = res["ana@ejemplo.com"][0]
        self.assertEqual(sin, [])
        self.assertEqual(res["luis@ejemplo.com"], [])
        self.assertIn("search-by-email?email=ana%40ejemplo.com", h["prueba"])
        self.assertIn("PC-ANA", h["detalle"])
        self.assertNotIn("Not Found", h["detalle"])
        self.assertTrue(h["como"])
        despues = cc.lectura_del_alta({"alta": "01/12/2025", "hallazgos": [h]})
        self.assertIn("después del alta", despues)
        antes = cc.lectura_del_alta({"alta": "01/02/2026", "hallazgos": [h]})
        self.assertIn("anterior al alta", antes)
        self.assertIn("reutilizada", antes)
        self.assertEqual(cc.lectura_del_alta({"hallazgos": [h]}), "")

    def test_la_recopilacion_con_contrasenas_no_se_enlaza(self):
        cache = vig.Cache()
        cache.guardar("comb", "ana@ejemplo.com", 2)
        res, _ = cc.fuente_comb(["ana@ejemplo.com"], cache, 5)
        self.assertEqual(res["ana@ejemplo.com"][0]["prueba"], "")
        self.assertTrue(res["ana@ejemplo.com"][0]["incluye_contrasena"])

    def test_registros_de_infostealer_de_una_agregadora_cuentan_como_infostealer(self):
        cache = vig.Cache()
        cache.guardar("leakcheck", "ana@ejemplo.com", {"found": 3, "fields": ["password", "username"],
                                                       "sources": [{"name": "Stealer Logs", "date": ""},
                                                                   {"name": "Tienda.example", "date": "2021-04"}]})
        res, _ = cc.fuente_leakcheck(["ana@ejemplo.com"], cache, 5)
        self.assertEqual([h["tipo"] for h in res["ana@ejemplo.com"]], ["infostealer", "credencial_publicada"])
        self.assertTrue(all(h["prueba"].startswith("https://") for h in res["ana@ejemplo.com"]))

    def test_informe_del_incidente_enlaza_y_no_filtra(self):
        from scripts import informe_incidente as inf
        h = cc._hallazgo("infostealer", "Hudson Rock", "2026-01-10", "equipo «PC-ANA»", True, "A",
                         prueba="https://fuente.example/consulta?email=ana%40ejemplo.com", como="x")
        fila = {"correo": "ana@ejemplo.com", "alta": "01/12/2025", "hallazgos": [h], "pistas": [], "sin_comprobar_en": []}
        fila.update(cc.clasificar([h], cc.parsear_fecha("15/01/2026")))
        fila["lectura"] = cc.lectura_del_alta(fila)
        limpia = {"correo": "luis@ejemplo.com", "hallazgos": [], "pistas": [], "sin_comprobar_en": []}
        limpia.update(cc.clasificar([], None))
        correos = {"status": "ok", "fecha": "2026-01-16 10:00:00", "corte": "2026-01-15", "filas": [fila, limpia],
                   "fuentes": ["Hudson Rock (infostealers)"], "cobertura": [], "total": 2, "comprometidos": 1, "antes_del_corte": 1}
        clave = _coincidencia(texto="AcmeChecker cliente@ejemplo.com:Secreta123", url="https://t.me/canal_a/55")
        v = _resultado([clave, _coincidencia(fuente="GitHub", capa="github", url="https://github.com/x/y")],
                       contexto="Texto de contexto escrito a mano.",
                       ips={"fichas": {"203.0.113.10": {"resumen": {"pais": "ZZ", "operador": "Red Ejemplo", "denuncias": 4}}},
                            "redes_comunes": []},
                       ja3={"comprobadas": [JA3], "coincidencias": {}, "tamano_lista": 97})
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "correos_16-01-2026"))
            os.makedirs(os.path.join(d, "vigilancia_16-01-2026"))
            with open(os.path.join(d, "correos_16-01-2026", "comprobacion_correos.json"), "w") as fh:
                json.dump(correos, fh)
            with open(os.path.join(d, "vigilancia_16-01-2026", "vigilancia_10h00.json"), "w") as fh:
                json.dump(v, fh)
            destino = inf.generar(d, "16-01-2026")
            with open(os.path.join(destino, "INFORME_INCIDENTE.html"), encoding="utf-8") as fh:
                html = fh.read()
            with open(os.path.join(destino, "INFORME_INCIDENTE.md"), encoding="utf-8") as fh:
                md = fh.read()
            self.assertIsNone(inf.generar(d, "17-01-2026"))
        for txt in (html, md):
            self.assertIn("fuente.example/consulta", txt)
            self.assertIn("abuseipdb.com/check/203.0.113.10", txt)
            self.assertIn("github.com/x/y", txt)
            self.assertIn("Texto de contexto escrito a mano.", txt)
            self.assertIn("después del alta", txt)
            self.assertNotIn("Secreta123", txt)
            self.assertNotIn("canal_a/55", txt)
        self.assertIn("<a href='https://fuente.example/consulta?email=ana%40ejemplo.com'", html)


class TestRecomendacionesVigilancia(unittest.TestCase):
    def test_guias_nuevas_completas(self):
        for tipo in ("vigilancia_hallazgo", "cuentas_clientes_comprobadas", "ip_actores", "relleno_credenciales"):
            g = rec.GUIAS[tipo]
            for campo in ("titulo", "equipo", "plazo", "por_que", "verificar", "contener", "corregir", "cerrado_cuando"):
                self.assertTrue(g[campo], f"{tipo}.{campo}")
            self.assertIn(g["equipo"], rec.EQUIPOS)
            self.assertIn(g["plazo"], rec.PLAZOS)

    def test_desde_vigilancia(self):
        clave = _coincidencia(texto="AcmeChecker cliente@ejemplo.com:Secreta123", url="https://t.me/canal_a/55",
                              fecha="2026-01-03")
        res = _resultado([clave, _coincidencia(fuente="GitHub", capa="github", url="https://github.com/x/y", fecha="2026-01-05")],
                         ips={"fichas": {"203.0.113.10": {"resumen": {"pais": "ZZ", "operador": "Red Ejemplo",
                                                                      "denuncias": 4, "nota": 30, "campanas": []}}},
                              "redes_comunes": []})
        recs = rec.fusionar([rec.desde_vigilancia(res)])
        tipos = [r["tipo"] for r in recs]
        self.assertEqual(sorted(tipos), ["ip_actores", "vigilancia_hallazgo"])
        hallazgo = next(r for r in recs if r["tipo"] == "vigilancia_hallazgo")
        self.assertIn("2026-01-03", hallazgo["resumen"])
        texto = json.dumps(recs, ensure_ascii=False) + rec.a_markdown(recs, "08-01-2026", ["ejemplo.com"])
        self.assertNotIn("Secreta123", texto)
        self.assertNotIn("canal_a/55", texto)
        self.assertEqual(rec.desde_vigilancia({"status": "sin_lista"}), [])

    def test_ip_de_actor_en_lista_de_bloqueo_no_es_accion_para_hoy(self):
        h = _coincidencia(termino="203.0.113.10", tipo="ip", fuente="github:código", capa="github",
                          texto="blocklist 203.0.113.10 # bruteforce", url="https://github.com/x/listas")
        recs = rec.fusionar([rec.desde_vigilancia(_resultado([h]))])
        self.assertEqual([r["tipo"] for r in recs], ["ip_actores"])
        self.assertIn("github:código", " ".join(recs[0]["evidencia"]))

    def test_dominio_en_ficheros_de_contrasenas_tiene_su_accion(self):
        p = dict(termino="app.ejemplo.com", tipo="dominio", fuente="intelx:volcado", capa="intelx", verificado=False)
        claves = _coincidencia(texto="volcado: ES_ABC.rar/passwords.txt (leaks.logs) app.ejemplo.com", fecha="2026-01-02", url="", **p)
        ulp = _coincidencia(texto="volcado: ULP 25KK.txt [Part 3 of 40] (leaks.private) app.ejemplo.com", fecha="2025-11-20", url="", **p)
        historial = _coincidencia(texto="volcado: ES_ABC.rar/Chrome/History.txt (leaks.logs) app.ejemplo.com", fecha="2026-01-02", url="", **p)
        recs = rec.desde_vigilancia(_resultado([claves, ulp, historial]))
        por_tipo = {r["tipo"]: r for r in recs}
        self.assertIn("al menos 3 fichero(s)", por_tipo["dominio_en_volcados"]["resumen"])
        self.assertIn("2 de contraseñas, 1 de historial u otros", por_tipo["dominio_en_volcados"]["resumen"])
        self.assertIn("2025-11-20", por_tipo["dominio_en_volcados"]["resumen"])
        self.assertEqual(por_tipo["dominio_en_volcados"]["plazo"], "ESTA SEMANA")
        self.assertNotIn("vigilancia_hallazgo", por_tipo)      # el historial va en la misma ficha, no como pista
        g = rec.GUIAS["dominio_en_volcados"]
        for campo in ("titulo", "equipo", "plazo", "por_que", "verificar", "contener", "corregir", "cerrado_cuando"):
            self.assertTrue(g[campo])

    def test_solo_pistas_no_es_para_hoy(self):
        recs = rec.desde_vigilancia(_resultado([_coincidencia(fuente="IntelX", capa="intelx", verificado=False, url="u")]))
        self.assertEqual([r["plazo"] for r in recs], ["ESTA SEMANA"])


class TestDiagnosticoPago(unittest.TestCase):
    def test_tabla_de_fuentes_de_pago(self):
        with mock.patch.dict(os.environ, {"HIBP_API_KEY": "", "DEHASHED_API_KEY": "x"}):
            filas = {f["fuente"]: f for f in diagnostics.fuentes_de_pago({})}
        self.assertEqual(filas["Have I Been Pwned"]["estado"], "sin clave")
        self.assertEqual(filas["Dehashed"]["estado"], "configurada")
        for f in filas.values():
            self.assertTrue(f["aporta"] and f["caso"] and f["coste"])
        self.assertIn("Dehashed", diagnostics.pago_markdown({"fuentes_pago": list(filas.values())}))
        self.assertIn("<table>", diagnostics.pago_html({"fuentes_pago": list(filas.values())}))
        self.assertEqual(diagnostics.pago_html({}), "")


class TestDiario(unittest.TestCase):
    def test_ips_propias_del_ultimo_inventario(self):
        with tempfile.TemporaryDirectory() as d:
            carpeta = os.path.join(d, "ejemplo_com_01-01-2026_10h00")
            os.makedirs(carpeta)
            with open(os.path.join(carpeta, "ejemplo_com_inventario_activos_01-01-2026_10h00.json"), "w") as fh:
                json.dump({"activos": [
                    {"host": "www.ejemplo.com", "ips": ["203.0.113.10"]},
                    {"host": "api.ejemplo.com", "ips": ["203.0.113.10", "10.0.0.5"]},
                    {"host": "tienda.ejemplo.com", "ips": ["198.51.100.7"], "es_tercero": True},
                    {"host": "cdn.ejemplo.com", "ips": ["198.51.100.8"], "tras_cdn": True}]}, fh)
            with mock.patch("ipaddress.IPv4Address.is_global", new_callable=mock.PropertyMock, return_value=True):
                ips = diario.ips_propias(d, "ejemplo.com")
            self.assertEqual(sorted(ips["203.0.113.10"]), ["api.ejemplo.com", "www.ejemplo.com"])
            self.assertNotIn("198.51.100.7", ips)
            self.assertNotIn("198.51.100.8", ips)
            self.assertEqual(diario.ips_propias(d, "otro.example"), {})

    def test_los_dominios_se_preguntan_antes_que_la_lista(self):
        orden = []
        hudson = {"status": "success", "employees": 0, "users": 0, "urls": [], "urls_todas": [], "por_acceso": []}
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(dw, "check_hudson_rock", side_effect=lambda dom: orden.append(dom) or dict(hudson)), \
                mock.patch.object(vig, "ejecutar", side_effect=lambda *a, **k: orden.append("lista") or _resultado([])), \
                mock.patch.object(diario, "reputacion", return_value={"status": "sin_ips"}):
            diario.ejecutar(["ejemplo.com", "ejemplo.org"], d, lista=vig.normalizar({"terminos": ["AcmeChecker"]}),
                            usar_tor=False, con_telegram=False)
        self.assertEqual(orden, ["ejemplo.com", "ejemplo.org", "lista"])

    def test_pasada_diaria_avisa_solo_de_lo_nuevo(self):
        hudson = {"status": "success", "employees": 0, "users": 3, "third_parties": 0,
                  "urls": [{"url": "https://app.ejemplo.com/login", "ocurrencias": 3}],
                  "urls_todas": [{"url": "https://app.ejemplo.com/login", "ocurrencias": 3}], "por_acceso": []}
        hits = [_coincidencia(url="https://t.me/canal_a/1")]
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(dw, "check_hudson_rock", side_effect=lambda dom: dict(hudson)), \
                mock.patch.object(dw, "search_telegram", return_value={"hits": [], "mode": "prueba"}), \
                mock.patch.object(vig, "ejecutar", side_effect=lambda *a, **k: _resultado(list(hits))), \
                mock.patch.object(diario, "reputacion", return_value={"status": "sin_ips"}):
            lista = vig.normalizar({"terminos": ["AcmeChecker"]})
            with mock.patch.object(diario.time, "strftime", side_effect=lambda f, *a: {
                    "%Y-%m-%d %H:%M:%S": "2026-01-07 07:30:00", "%d-%m-%Y": "07-01-2026", "%Hh%M": "07h30"}[f]):
                r1 = diario.ejecutar(["ejemplo.com"], d, lista=lista, usar_tor=False)
            self.assertEqual(r1["codigo_salida"], diario.SALIDA_SIN_NOVEDADES)      # primer día: sin referencia
            hits.append(_coincidencia(fuente="GitHub", capa="github", url="https://github.com/x/y"))
            hudson["users"] = 5
            with mock.patch.object(diario.time, "strftime", side_effect=lambda f, *a: {
                    "%Y-%m-%d %H:%M:%S": "2026-01-08 07:30:00", "%d-%m-%Y": "08-01-2026", "%Hh%M": "07h30"}[f]):
                r2 = diario.ejecutar(["ejemplo.com"], d, lista=lista, usar_tor=False)
            self.assertEqual(r2["codigo_salida"], diario.SALIDA_CON_NOVEDADES)
            titulos = " | ".join(c["titulo"] for c in r2["cambios"])
            self.assertIn("AcmeChecker", titulos)
            self.assertIn("3 → 5", titulos)
            self.assertTrue(os.path.isfile(os.path.join(d, "diario_08-01-2026", "NOVEDADES.txt")))
            self.assertIn("Comprobación diaria", diario.a_markdown(r2))


class TestNombresEnUso(unittest.TestCase):
    """Lo que la casa confirma en uso nunca se propone para borrar."""

    def _activo(self, host, **k):
        a = {"host": host, "ips": ["93.184.216.34"], "resuelve": True, "estado_web": "caido",
             "estado_web_detalle": "HTTP 500 500 Internal Server Error", "tls": {}}
        a.update(k)
        return a

    def test_caido_en_uso_no_ofrece_borrar(self):
        from scripts.modules import dns_hygiene
        activos = [self._activo("app-cliente.ejemplo.com"), self._activo("otro.ejemplo.com")]
        r = dns_hygiene.clasificar(activos, False, ["ejemplo.com"],
                                   en_uso={"app-cliente.ejemplo.com": "lo usa la app"})
        por = {x["host"]: x for x in r["arreglar"]}
        self.assertNotIn("borrar el DNS si", por["app-cliente.ejemplo.com"]["accion"])
        self.assertIn("NO borrar", por["app-cliente.ejemplo.com"]["accion"])
        self.assertIn("levantar el servicio", por["app-cliente.ejemplo.com"]["accion"])
        self.assertIn("borrar el DNS", por["otro.ejemplo.com"]["accion"])

    def test_borrar_en_uso_sale_de_borrar(self):
        from scripts.modules import dns_hygiene
        borrar = [{"host": "vpn.ejemplo.com", "motivo": "huérfano: responde la página por defecto", "accion": "borrar"},
                  {"host": "roto.ejemplo.com", "motivo": "CNAME colgante → x.ejemplo.net", "accion": "borrar el registro"},
                  {"host": "b.ejemplo.com", "motivo": "huérfano", "accion": "borrar el registro"}]
        arreglar, ok = [], []
        quedan = dns_hygiene._respetar_en_uso(borrar, arreglar, [], [],
                                              {"vpn.ejemplo.com": "acceso VPN", "roto.ejemplo.com": ""}, ok)
        self.assertEqual([x["host"] for x in quedan], ["b.ejemplo.com"])
        self.assertEqual([x["host"] for x in ok], ["vpn.ejemplo.com"])
        self.assertIn("acceso VPN", ok[0]["motivo"])
        self.assertEqual(arreglar[0]["host"], "roto.ejemplo.com")
        self.assertTrue(arreglar[0]["accion"].startswith("NO borrar"))

    def test_sin_borrar(self):
        from scripts.modules.dns_hygiene import sin_borrar
        self.assertEqual(sin_borrar("levantar el servicio o borrar el DNS si ya no existe"), "levantar el servicio")
        self.assertEqual(sin_borrar("confirmar si el nombre sigue en uso; si no, borrar"), "")
        self.assertEqual(sin_borrar("identificar la máquina; si es un servidor antiguo, apagar y borrar DNS"
                                    " · renovar/ajustar el certificado"),
                         "identificar la máquina · renovar/ajustar el certificado")

    def test_lista_en_uso_se_lee(self):
        import tempfile
        from scripts.modules.dns_zone import load_in_use
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "ejemplo.com.lista_en_uso.tsv"), "w", encoding="utf-8") as fh:
                fh.write("# comentario\napp-cliente.ejemplo.com\tlo usa la app\notro.net\tajeno\n")
            self.assertEqual(load_in_use("ejemplo.com", d), {"app-cliente.ejemplo.com": "lo usa la app"})



class TestDescribirPuerto(unittest.TestCase):
    """El número de puerto supone; solo una sonda confirmada afirma."""

    def test_sin_confirmacion_es_supuesto_y_neutro(self):
        from scripts.modules import asset_inventory as ai
        d = ai.describir_puerto("203.0.113.9", 15020)
        self.assertNotIn("Redis", d["servicio"])
        self.assertTrue(d["identificacion"].startswith("supuesto"))
        self.assertNotEqual(d["riesgo_base"], "critico")

    def test_la_confirmacion_manda_solo_en_su_ip(self):
        from scripts.modules import asset_inventory as ai, nmap_import
        conf = {("203.0.113.9", "tcp", 15020): {"producto": "Redis", "criticidad": "CRÍTICO"}}
        with mock.patch.object(nmap_import, "CONFIRMACIONES", conf):
            d = ai.describir_puerto("203.0.113.9", 15020)
            otra = ai.describir_puerto("203.0.113.10", 15020)
        self.assertEqual((d["servicio"], d["riesgo_base"], d["identificacion"]),
                         ("Redis", "critico", "confirmado"))
        self.assertNotIn("Redis", otra["servicio"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
