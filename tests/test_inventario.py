#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Pruebas del inventario, la higiene DNS y los informes unificados (sin red).

Cada prueba reproduce un fallo real ya corregido. El hilo común: no confundir «no
se ha mirado» con «no hay nada», y no proponer borrar un nombre que sigue en uso.
"""
import base64
import contextlib
import errno
import io
import json
import os
import re
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts import inventario_unificado as iu  # noqa: E402
from scripts import resumen_dns  # noqa: E402
from scripts.modules import (active_check, asset_inventory as ai, dns_hygiene as dh, estado,  # noqa: E402
                             hosting, mapa_dns, netlas_intel, nmap_import)

IP = "8.8.4.4"        # hace de máquina propia (tiene que ser pública)
IP2 = "8.8.8.8"
IP_M365 = "52.97.1.1"
# Certificado público autofirmado de prueba: *.ejemplo.com y panel.ejemplo.com.
CERT_DER = base64.b64decode(
    "MIIBkTCCATegAwIBAgIUfJbVcCMSde4iGiXdedCG7fmRTp0wCgYIKoZIzj0EAwIwGDEWMBQGA1UEAwwNKi5lamVtcGxvLmNvbTAe"
    "Fw0yNjEyMjQxMTI5NDJaFw0zNjEyMjExMTI5NDJaMBgxFjAUBgNVBAMMDSouZWplbXBsby5jb20wWTATBgcqhkjOPQIBBggqhkjO"
    "PQMBBwNCAARXmTFv6024Fu96i9ryv8XJuLLxbbCwBrmlvGDfAKSPU12F2V+6sdqKNYfnx1OQJ116iviD8I5hAD5ZFNqGUAFwo18w"
    "XTAdBgNVHQ4EFgQU9gvwDJ5nX9/0GokBqsm/UpgAK2IwDwYDVR0TAQH/BAUwAwEB/zArBgNVHREEJDAigg0qLmVqZW1wbG8uY29t"
    "ghFwYW5lbC5lamVtcGxvLmNvbTAKBggqhkjOPQQDAgNIADBFAiBDdwf9f8fK6XO6aFzN74UzY7wh3ydjaIxucQXPMCjLYgIhAMd0"
    "Xp3Xuvat2bjd3gjCVX27T8jVm/hxvDxRYRzS6yRY")


def resolucion(host, ips=(), cnames=(), estado_dns=""):
    return {"host": host, "cnames": list(cnames), "cadena_cname": list(cnames), "ips": list(ips), "ipv6": [],
            "nxdomain": estado_dns == "nxdomain",
            "estado_dns": estado_dns or ("resuelve" if ips else "nxdomain")}


def respuesta(status=200, cuerpo=b"", cabeceras=None, cookies=()):
    r = mock.Mock(status_code=status, headers=dict(cabeceras or {}), encoding="ISO-8859-1", content=cuerpo,
                  text=cuerpo.decode("latin-1"))
    r.iter_content = lambda n: iter([cuerpo])
    r.raw.headers.getlist = lambda _n: list(cookies)
    return r


def activo(host="a.ejemplo.com", **k):
    a = {"host": host, "ips": [IP], "ipv6": [], "cnames": [], "resuelve": True, "estado_dns": "resuelve",
         "estado_web": "sin_backend", "estado_web_detalle": "responde la página por defecto", "tls": {},
         "puertos_abiertos": [], "puertos_comprobados": True, "entorno_info": {"entorno": "produccion"},
         "proveedor": "AWS", "fuentes": ["crtsh"]}
    a.update(k)
    return a


class ConCarpeta(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = t.name

    def escribir(self, *ruta, texto):
        destino = os.path.join(self.dir, *ruta)
        os.makedirs(os.path.dirname(destino), exist_ok=True)
        with open(destino, "w", encoding="utf-8") as fh:
            fh.write(texto)
        return destino


# ============================================================
# Inventario
# ============================================================
class TestInventarioCompleto(ConCarpeta):
    """AssetInventory.run() con todo lo que sale a la red simulado."""

    def correr(self, resoluciones, abiertos=(), internetdb=None, infos=None, scan=None, **k):
        por_host = {r["host"]: r for r in resoluciones}
        self.barridos = []

        def _scan(ip, port, t):
            self.barridos.append((ip, port))
            return ai.describir_puerto(ip, port) if (ip, port) in abiertos else None

        def _clasificar(ip, rangos, ptr="", cname=""):
            base = {"ip": ip, "proveedor": "AWS", "servicio": "", "region": "", "asn": "", "as_name": "", "pais": "",
                    "rdns": "", "metodo": "rangos oficiales", "es_cdn": False, "prefijo": ""}
            return dict(base, **(infos or {}).get(ip, {}))

        parches = [
            mock.patch.object(ai, "resolve_host", side_effect=lambda h: dict(por_host[h])),
            mock.patch.object(ai, "scan_port", side_effect=scan or _scan),
            mock.patch.object(ai, "probe_http", return_value=None),
            mock.patch.object(ai, "probe_default_response", return_value=None),
            mock.patch.object(ai, "check_tls", return_value={"comprobado": False}),
            mock.patch.object(ai, "tls_names", return_value=[]),
            mock.patch.object(hosting.CloudRanges, "load", return_value=None),
            mock.patch.object(hosting, "classify_ip", side_effect=_clasificar)]
        if hasattr(hosting, "consultar_internetdb"):
            parches.append(mock.patch.object(hosting, "consultar_internetdb",
                                             side_effect=lambda ips, cache, **kw: internetdb or {}))
        with contextlib.ExitStack() as pila:
            for p in parches:
                pila.enter_context(p)
            inv = ai.AssetInventory("ejemplo.com", list(por_host), threads=4, cache_dir=self.dir, **k)
            res = inv.run()
        self.por_host = {a["host"]: a for a in res["activos"]}
        return res

    def test_no_se_barren_ips_de_terceros(self):
        res = self.correr(
            [resolucion("web.ejemplo.com", [IP]),
             resolucion("autodiscover.ejemplo.com", [IP_M365], ["autodiscover.outlook.com"]),
             resolucion("docs.ejemplo.com", ["52.216.0.1"], ["cubo.s3.amazonaws.com"]),
             resolucion("interno.ejemplo.com", ["100.64.0.9"])],
            infos={IP_M365: {"proveedor": "Azure"}})
        self.assertEqual({ip for ip, _ in self.barridos}, {IP})
        auto = self.por_host["autodiscover.ejemplo.com"]
        self.assertFalse(auto["puertos_comprobados"])
        self.assertIn("tercero", auto["barrido_motivo"])
        self.assertIn(IP_M365, res["barrido"]["ips_no_barridas"])
        self.assertTrue(self.por_host["web.ejemplo.com"]["puertos_comprobados"])

    def test_el_cname_de_un_saas_manda_sobre_el_rango(self):
        self.correr([resolucion("enterpriseenrollment.ejemplo.com", [IP], ["x.manage.microsoft.com"])],
                    infos={IP: {"proveedor": "GitHub", "servicio": "actions"}})
        a = self.por_host["enterpriseenrollment.ejemplo.com"]
        self.assertEqual((a["proveedor"], a["es_tercero"]), ("Microsoft 365", True))

    def test_frontal_compartido_sin_cname_tampoco_se_barre(self):
        """Dominio raíz en GitHub Pages (registro A) o ALIAS a un bucket: no hay CNAME que lo diga."""
        ips = {"8.8.1.1": ("GitHub", "pages"), "8.8.1.2": ("GitHub", "web"), "8.8.1.3": ("AWS", "S3"),
               "8.8.1.4": ("AWS", "API_GATEWAY"), "8.8.1.5": ("Azure", "AzureStorage"),
               "8.8.2.1": ("AWS", "EC2"), "8.8.2.2": ("AWS", "GLOBALACCELERATOR")}
        res = self.correr([resolucion(f"n{i}.ejemplo.com", [ip]) for i, ip in enumerate(ips)],
                          infos={ip: {"proveedor": p, "servicio": s} for ip, (p, s) in ips.items()})
        # Una EC2 y un acelerador (IP fijas de un solo cliente) sí son nuestros.
        self.assertEqual({ip for ip, _ in self.barridos}, {"8.8.2.1", "8.8.2.2"})
        self.assertIn("AWS · S3", res["barrido"]["ips_no_barridas"]["8.8.1.3"])

    def test_google_por_asn_no_se_da_por_ajeno(self):
        self.correr([resolucion("vm.ejemplo.com", [IP]), resolucion("g.ejemplo.com", [IP2])],
                    infos={IP: {"proveedor": "Google", "metodo": "ASN AS15169"}, IP2: {"proveedor": "Google"}})
        self.assertEqual({ip for ip, _ in self.barridos}, {IP})

    def test_puerto_visto_por_otros_se_comprueba_y_se_cuenta(self):
        self.correr([resolucion("vpn.ejemplo.com", [IP])], abiertos={(IP, 47001)},
                    internetdb={IP: {"puertos": [80, 47001], "vulns": ["CVE-2020-0001"], "consultado": True}},
                    puertos_conocidos={IP: {47002: ["Netlas"]}})
        a = self.por_host["vpn.ejemplo.com"]
        self.assertIn((IP, 47001), self.barridos)
        self.assertIn((IP, 47002), self.barridos)
        self.assertEqual([p["puerto"] for p in a["puertos_abiertos"]], [47001])
        sin = {p["puerto"]: p for p in a["puertos_externos"] if not p["confirmado"]}
        self.assertEqual(sin[47002]["fuentes"], ["Netlas"])
        self.assertEqual(a["cve_sin_confirmar"], ["CVE-2020-0001"])
        self.assertNotIn(a["riesgo"]["nivel"], ("CRÍTICO", "ALTO"))     # un CVE por versión no sube el riesgo

    def _historico(self, host="api.ejemplo.com"):
        with contextlib.closing(sqlite3.connect(os.path.join(self.dir, "intel.db"))) as c:
            c.execute("CREATE TABLE assets(host TEXT, domain TEXT, ips TEXT)")
            c.execute("CREATE TABLE asset_ports(host TEXT, port INT, service TEXT, first_seen TEXT, last_seen TEXT)")
            c.execute("INSERT INTO assets VALUES (?, 'ejemplo.com', ?)", (host, IP))
            c.execute("INSERT INTO asset_ports VALUES (?, 6379, 'Redis', '2026-01-01', '2026-01-08 10:00:00')", (host,))
            c.commit()

    def test_sin_barrido_no_baja_el_riesgo(self):
        self._historico()
        res = self.correr([resolucion("api.ejemplo.com", [IP]), resolucion("nuevo.ejemplo.com", [IP2])],
                          scan_ports=False)
        a = self.por_host["api.ejemplo.com"]
        self.assertEqual(a["riesgo"]["nivel"], "CRÍTICO")
        self.assertTrue(any("08-01-2026" in m and "no comprobado hoy" in m for m in a["riesgo"]["motivos"]))
        self.assertEqual(a["puertos_abiertos"], [])          # no se hace pasar por visto hoy
        self.assertEqual(self.por_host["nuevo.ejemplo.com"]["riesgo"]["nivel"], "SIN EVALUAR")
        # El dominio principal no contestó al DNS: tampoco se sabe nada de él.
        self.assertEqual(res["sin_evaluar"], ["nuevo.ejemplo.com", "ejemplo.com"])
        self.assertEqual(res["cobertura"]["puertos"]["estado"], estado.OMITIDO)

    def test_un_error_local_no_es_un_puerto_cerrado(self):
        def _falla(ip, port, t):
            if port == 443:
                raise ai.SondeoFallido("EMFILE")
        res = self.correr([resolucion("web.ejemplo.com", [IP])], scan=_falla)
        self.assertFalse(self.por_host["web.ejemplo.com"]["puertos_comprobados"])
        self.assertEqual(res["consulta"]["estado"], estado.PARCIAL)

    def test_un_puerto_critico_que_no_se_pudo_mirar_sigue_contando(self):
        self._historico()

        def _a_medias(ip, port, t):
            if port == 6379:
                raise ai.SondeoFallido("EMFILE")
            return ai.describir_puerto(ip, port) if port == 443 else None
        self.correr([resolucion("api.ejemplo.com", [IP])], scan=_a_medias)
        a = self.por_host["api.ejemplo.com"]
        self.assertEqual([p["puerto"] for p in a["puertos_abiertos"]], [443])
        self.assertEqual(a["riesgo"]["nivel"], "CRÍTICO")
        self.assertTrue(any("6379" in m and "no comprobado hoy" in m for m in a["riesgo"]["motivos"]))
        self.assertFalse(any("sin histórico" in m for m in a["riesgo"]["motivos"]))

    def test_un_puerto_cerrado_hoy_no_vuelve_por_el_fallo_de_otro(self):
        self._historico()

        def _otro(ip, port, t):
            if port == 8080:
                raise ai.SondeoFallido("EMFILE")
            return ai.describir_puerto(ip, port) if port == 443 else None
        self.correr([resolucion("api.ejemplo.com", [IP])], scan=_otro)
        a = self.por_host["api.ejemplo.com"]
        self.assertFalse(a["puertos_comprobados"])
        self.assertEqual(a["puertos_historicos"], [])          # el 6379 se miró hoy y está cerrado
        self.assertNotEqual(a["riesgo"]["nivel"], "CRÍTICO")

    def _nmap(self, *puertos):
        """Un nmap -sV guardado: (puerto, servicio, producto, method)."""
        filas = "".join(f'<port protocol="tcp" portid="{n}"><state state="open" reason="syn-ack"/>'
                        f'<service name="{s}" product="{p}" method="{m}"/></port>' for n, s, p, m in puertos)
        self.escribir("nmap_05-01-2026", "tcp_1.xml", texto=(
            f'<nmaprun args="nmap -sV" start="1"><scaninfo protocol="tcp" services="1-65535"/><host><status state="up"/>'
            f'<address addr="{IP}" addrtype="ipv4"/><ports>{filas}</ports></host></nmaprun>'))

    def test_servicio_critico_identificado_por_nmap_en_un_puerto_sin_catalogar(self):
        from scripts.modules import recomendaciones
        self._nmap((16379, "redis", "Redis key-value store", "probed"), (33060, "mysqlx", "MySQL", "probed"),
                   (15020, "modbus", "", "probed"), (47001, "winrm", "", "table"), (47002, "tcpwrapped", "", "probed"),
                   (443, "http-proxy", "HAProxy http proxy", "probed"), (3306, "http", "nginx", "probed"))
        puertos = (16379, 33060, 15020, 47001, 47002, 443, 3306)
        res = self.correr([resolucion("api.ejemplo.com", [IP])], abiertos={(IP, n) for n in puertos})
        a = self.por_host["api.ejemplo.com"]
        p = {x["puerto"]: x for x in a["puertos_abiertos"]}
        for n, nombre in ((16379, "Redis"), (33060, "MySQL"), (15020, "modbus")):
            self.assertEqual((p[n]["riesgo_base"], p[n]["identificacion"]), ("critico", "confirmado"), n)
            self.assertIn(nombre, p[n]["servicio"])
            self.assertIn("05-01-2026", p[n]["motivo"])
        for n in (47001, 47002, 443, 3306):         # sin sonda, sin identificar, o nada peor que lo del catálogo
            self.assertEqual(p[n], dict(ai.describir_puerto(IP, n), ip=IP), n)
        self.assertEqual(a["riesgo"]["nivel"], "CRÍTICO")
        fichas = recomendaciones._de_puertos({"inventario": res}, "ejemplo.com")
        self.assertEqual({n for f in fichas for n, x in f["puertos"].items() if x["riesgo"] == "critico"},
                         {"16379", "33060", "15020", "3306"})

    def test_nmap_no_pisa_la_confirmacion_a_mano(self):
        self._nmap((16379, "redis", "Redis", "probed"))
        conf = {(IP, "tcp", 16379): {"producto": "Panel propio", "criticidad": "BAJO"}}
        with mock.patch.object(nmap_import, "CONFIRMACIONES", conf):
            self.correr([resolucion("api.ejemplo.com", [IP])], abiertos={(IP, 16379)})
        p = self.por_host["api.ejemplo.com"]["puertos_abiertos"][0]
        self.assertEqual((p["servicio"], p["riesgo_base"]), ("Panel propio", "bajo"))

    def test_dns_mudo_no_es_nxdomain(self):
        res = self.correr([resolucion("a.ejemplo.com", estado_dns="sin_respuesta"), resolucion("b.ejemplo.com", [IP])])
        self.assertEqual(self.por_host["a.ejemplo.com"]["estado_dns"], "sin_respuesta")
        self.assertEqual(res["cobertura"]["dns"]["hechas"], 1)

    def test_internetdb_se_puede_apagar(self):
        with mock.patch.dict(os.environ, {"INVENTARIO_INTERNETDB": "0"}):
            res = self.correr([resolucion("a.ejemplo.com", [IP])], internetdb={IP: {"puertos": [47001]}})
        self.assertNotIn((IP, 47001), self.barridos)
        self.assertEqual(res["cobertura"]["internetdb"]["estado"], estado.OMITIDO)


class TestPiezasInventario(ConCarpeta):
    def test_puertos_de_vpn_en_el_perfil(self):
        for p in (10443, 8444, 4433):
            self.assertIn(p, ai.PORT_PROFILES["estandar"])
            self.assertIn(p, ai.PORT_CATALOG)

    def test_scan_port_distingue_error_local(self):
        with mock.patch.object(ai.socket, "socket") as s:
            sock = s.return_value.__enter__.return_value
            sock.connect_ex.return_value = errno.ECONNREFUSED
            self.assertIsNone(ai.scan_port(IP, 80))
            sock.connect_ex.return_value = errno.ENETUNREACH
            with self.assertRaises(ai.SondeoFallido):
                ai.scan_port(IP, 80)

    def test_tls_names_lee_el_certificado_sin_validar(self):
        with mock.patch.object(ai.socket, "create_connection"), mock.patch.object(ai.ssl, "create_default_context") as c:
            ssock = c.return_value.wrap_socket.return_value.__enter__.return_value
            # Como Python: sin validar, el diccionario va vacío y solo hay binario.
            ssock.getpeercert.side_effect = lambda binary_form=False: CERT_DER if binary_form else {}
            self.assertEqual(ai.tls_names(IP), ["ejemplo.com", "panel.ejemplo.com"])

    def test_cname_colgante_exige_acuerdo(self):
        import dns.resolver
        respuestas = {}

        class Falso:
            nameservers = ["192.0.2.1", "192.0.2.2"]

            def resolve(self, nombre, tipo):
                raise respuestas[self.nameservers[0]]
        with mock.patch.object(ai, "_resolver", side_effect=Falso):
            respuestas.update({"192.0.2.1": dns.resolver.NXDOMAIN(), "192.0.2.2": dns.resolver.NoAnswer()})
            self.assertFalse(ai.check_dangling_cname("x.ejemplo.net"))
            respuestas["192.0.2.2"] = TimeoutError()
            self.assertFalse(ai.check_dangling_cname("x.ejemplo.net"))
            respuestas["192.0.2.2"] = dns.resolver.NXDOMAIN()
            self.assertTrue(ai.check_dangling_cname("x.ejemplo.net"))

    def test_443_que_solo_habla_http_no_es_una_web_correcta(self):
        s = mock.Mock()

        def get(url, **k):
            if url.startswith("https"):
                raise OSError("handshake")
            return respuesta(400, b"The plain HTTP request was sent to HTTPS port")
        s.get.side_effect = get
        self.assertIsNone(ai.probe_http("a.ejemplo.com", 443, session=s))
        self.assertIsNone(ai.probe_http("a.ejemplo.com", 8443, session=s))

    def test_titulo_utf8_cabeceras_y_cookies_sin_valor(self):
        s = mock.Mock()
        s.get.return_value = respuesta(
            200, "<title>Gestión</title>".encode(), {"Content-Type": "text/html", "Strict-Transport-Security": "max-age=1"},
            ["sesion=SECRETO123; Path=/; HttpOnly"])
        h = ai.probe_http("a.ejemplo.com", 443, session=s)
        self.assertEqual(h["titulo"], "Gestión")
        self.assertEqual(h["cabeceras"]["hsts"], "max-age=1")
        self.assertEqual(h["cookies"], [{"nombre": "sesion", "secure": False, "httponly": True, "samesite": False}])
        self.assertNotIn("SECRETO123", json.dumps(h))
        r = ai.resumen_cabeceras([activo("a.ejemplo.com", http=[h]), activo("b.ejemplo.com", http=[h])])
        self.assertEqual(len(r), 1)                          # por aplicación, no por nombre
        self.assertNotIn("Strict-Transport-Security", r[0]["faltan"])
        self.assertIn("Content-Security-Policy", r[0]["faltan"])

    def test_panel_como_palabra_entera(self):
        def nivel(titulo):
            return ai.evaluar_riesgo(activo(http=[{"url": "https://a.ejemplo.com:443/", "titulo": titulo, "status": 200,
                                                   "auth": False, "server": "", "powered_by": ""}]))["nivel"]
        self.assertEqual(nivel("Consulta tu factura"), "BAJO")
        self.assertEqual(nivel("Cargo a domicilio"), "BAJO")
        self.assertEqual(nivel("Argo CD"), "ALTO")

    def test_accion_segun_el_fallo_del_certificado(self):
        for problema, dice, no_dice in (
                ("cadena incompleta o CA no reconocida (falta el intermedio)", "intermedios", "borrar"),
                ("autofirmado", "autoridad reconocida", "borrar"),
                ("no cubre el nombre (certificado para *.ejemplo.net)", "incluya este nombre", "intermedios")):
            c = mapa_dns.certificado({"resuelve": True, "tls": {"comprobado": True, "problema": problema}})
            self.assertIn(dice, mapa_dns._accion_cert(c))
            self.assertNotIn(no_dice, mapa_dns._accion_cert(c))

    def test_recurso_reclamable_que_resuelve(self):
        a = activo(cnames=["cubo.s3.eu-west-1.amazonaws.com"], http=[{"firma": "NoSuchBucket"}])
        self.assertEqual(ai.servicio_reclamable(a)["servicio"], "Amazon S3")
        self.assertEqual(ai.servicio_reclamable(dict(a, cnames=["lb.ejemplo.net"])), {})
        # Google exige demostrar la propiedad del dominio: registro muerto, no secuestro.
        g = dict(a, cnames=["c.storage.googleapis.com"])
        self.assertEqual((ai.servicio_reclamable(g), ai.servicio_abandonado(g)["reclamable"]), ({}, "no"))
        a["cname_reclamable"] = ai.servicio_reclamable(a)
        ac = dh.clasificar([a], False, ["ejemplo.com"], declarados={})
        self.assertIn("secuestro", ac["arreglar"][0]["motivo"])
        fila = mapa_dns.construir({"activos": [a]}, {"acciones": ac}, "ejemplo.com")[0]
        self.assertEqual((fila["codigo"], fila["prioridad"]), ("ARREGLAR", "URGENTE"))

    def test_solo_consta_como_mirado_lo_que_contesto(self):
        inv = ai.AssetInventory.__new__(ai.AssetInventory)
        inv.cobertura = {}
        activos = [{"host": h, "ips": [ip], "estado_web": "ok", "http": [
            {"url": f"https://{h}:443/", "status": 200, "titulo": "", "redirect": ""}]}
            for h, ip in (("a.ejemplo.com", "8.8.8.8"), ("b.ejemplo.com", "8.8.4.4"))]

        class S:
            def get(self, url, **_):
                if "//b." in url:
                    raise OSError("caído")
                return mock.Mock(status_code=404)
        with mock.patch.dict(os.environ, {"INVENTARIO_FICHEROS_EXPUESTOS": "1"}), mock.patch.object(ai, "probe_session", S), \
                mock.patch.object(ai, "_leer_cuerpo", return_value=b""), mock.patch.object(ai, "_texto_cuerpo", return_value=""):
            inv._ficheros_expuestos(activos)
        self.assertEqual([a["ficheros_mirados"] for a in activos], [True, False])

    def test_ficheros_expuestos_por_contenido(self):
        s = mock.Mock()
        s.get.return_value = respuesta(200, b"<html>portada</html>")
        self.assertEqual(ai.buscar_ficheros_expuestos("a.ejemplo.com", session=s), [])
        s.get.side_effect = lambda url, **k: respuesta(
            200, b"ref: refs/heads/main\n" if url.endswith("HEAD") else b"CLAVE_API=abc123\nDB_PASS=xyz\n")
        r = ai.buscar_ficheros_expuestos("a.ejemplo.com", session=s)
        self.assertEqual(len(r), 2)
        self.assertNotIn("abc123", json.dumps(r))

    def _ficheros(self, *webs):
        inv = ai.AssetInventory("ejemplo.com", [], cache_dir=self.dir)
        acts = [activo(f"{n}.ejemplo.com", estado_web="ok", http=[web(f"{n}.ejemplo.com", 443, st, cuerpo, **k)])
                for n, st, cuerpo, k in webs]
        vistas = []
        with mock.patch.dict(os.environ, {"INVENTARIO_FICHEROS_EXPUESTOS": "1"}), \
                mock.patch.object(ai, "buscar_ficheros_expuestos", side_effect=lambda h, *_: vistas.append(h) or []):
            inv._ficheros_expuestos(acts)
        return sorted(v.split(".")[0] for v in vistas), inv.cobertura["ficheros"]

    def test_ficheros_expuestos_no_junta_aplicaciones_distintas(self):
        api = '{"detail":"Not Found"}'
        vistas, c = self._ficheros(("api", 404, api, {}), ("otra", 404, api, {}), ("facturas", 404, "x" * 1800, {}),
                                   ("w1", 200, "p" * 900, {}), ("w2", 200, "p" * 900, {}), ("w3", 200, "p" * 5000, {}))
        # Un error no dice qué aplicación hay detrás; dos portadas idénticas, sí.
        self.assertEqual(vistas, ["api", "facturas", "otra", "w1", "w3"])
        self.assertEqual((c["hechas"], c["previstas"], c["equivalentes"]), (5, 5, 1))

    def _webs(self, activos, contesta=lambda url: respuesta(404)):
        """Pasa la fase con el opt-in puesto y devuelve (urls pedidas, inventario)."""
        inv, pedidas, s = ai.AssetInventory("ejemplo.com", [], cache_dir=self.dir), [], mock.Mock()
        s.get.side_effect = lambda url, **k: pedidas.append(url) or contesta(url)
        with mock.patch.dict(os.environ, {"INVENTARIO_FICHEROS_EXPUESTOS": "1"}), \
                mock.patch.object(ai, "probe_session", return_value=s):
            inv._ficheros_expuestos(activos)
        return pedidas, inv

    def test_ficheros_expuestos_en_webs_que_no_usan_el_443(self):
        def contesta(url):
            return respuesta(200, b"ref: refs/heads/main\n") if url.endswith("HEAD") else respuesta(404)
        acts = [activo("solo80.ejemplo.com", estado_web="solo_http", http=[web("solo80.ejemplo.com", 80, 200, "uno")]),
                activo("panel.ejemplo.com", estado_web="", http=[web("panel.ejemplo.com", 8080, 200, "otro texto")]),
                activo("www.ejemplo.com", estado_web="ok", http=[
                    web("www.ejemplo.com", 443, 200, "portada"), web("www.ejemplo.com", 80, 301, redirect="https://www.ejemplo.com/")])]
        pedidas, inv = self._webs(acts, contesta)
        self.assertEqual([a["ficheros_expuestos"][0]["url"] for a in acts],
                         ["http://solo80.ejemplo.com/.git/HEAD", "http://panel.ejemplo.com:8080/.git/HEAD",
                          "https://www.ejemplo.com/.git/HEAD"])
        self.assertFalse([u for u in pedidas if u.startswith("http://www.")])     # el 80 de una web con HTTPS no se repite
        self.assertEqual([a["ficheros_mirados"] for a in acts], [True] * 3)
        self.assertEqual((inv.cobertura["ficheros"]["hechas"], inv.cobertura["ficheros"]["previstas"]), (3, 3))

    def test_ficheros_expuestos_apagado_no_pide_nada(self):
        s = mock.Mock()
        inv = ai.AssetInventory("ejemplo.com", [], cache_dir=self.dir)
        a = activo("a.ejemplo.com", http=[web("a.ejemplo.com", 80, 200, "x")])
        with mock.patch.dict(os.environ, {"INVENTARIO_FICHEROS_EXPUESTOS": "0"}), mock.patch.object(ai, "probe_session", return_value=s):
            inv._ficheros_expuestos([a])
        s.get.assert_not_called()
        self.assertEqual(inv.cobertura["ficheros"]["estado"], estado.OMITIDO)
        self.assertNotIn("security_txt", a)

    def test_ficheros_a_medias_no_se_dan_por_mirados(self):
        def contesta(url):
            if ":8080/" in url:
                raise OSError("sin tiempo")
            return respuesta(404)
        a = activo("a.ejemplo.com", estado_web="ok", http=[
            web("a.ejemplo.com", 443, 200, "uno"), web("a.ejemplo.com", 8080, 200, "otra")])
        # Un puerto web abierto que no contestó a la portada tampoco se ha mirado.
        b = activo("b.ejemplo.com", estado_web="ok", http=[web("b.ejemplo.com", 443, 200, "tercera")],
                   puertos_abiertos=[{"puerto": 443}, {"puerto": 9000}])
        _, inv = self._webs([a, b], contesta)
        self.assertEqual((a["ficheros_mirados"], b["ficheros_mirados"]), (False, False))
        self.assertEqual((inv.cobertura["ficheros"]["hechas"], inv.cobertura["ficheros"]["previstas"]), (2, 3))
        self.assertEqual(inv.cobertura["ficheros"]["estado"], estado.PARCIAL)

    def test_un_hilo_abandonado_no_toca_el_activo(self):
        """Al agotarse la fase el hilo sigue: si escribe en el activo, revienta a quien lo está guardando."""
        a = activo("a.ejemplo.com", estado_web="ok", http=[web("a.ejemplo.com", 443, 200, "uno")])
        tarde = []

        def _sin_tiempo(fn, lista, **_):
            tarde.extend((fn, x) for x in lista)
            return []
        with mock.patch.object(ai, "run_parallel", _sin_tiempo):
            _, inv = self._webs([a])
        antes = json.dumps(a, sort_keys=True, default=str)
        self.assertEqual(len(tarde), 1)
        for fn, x in tarde:
            fn(x)
        self.assertEqual(json.dumps(a, sort_keys=True, default=str), antes)
        self.assertFalse(a["ficheros_mirados"])
        self.assertNotEqual(inv.cobertura["ficheros"]["estado"], estado.OK)

    def test_security_txt(self):
        bueno = b"# contacto\nContact: mailto:seguridad@ejemplo.com\nExpires: 2099-01-01T00:00:00Z\n"
        casos = {"bien": respuesta(200, bueno), "viejo": respuesta(200, bueno.replace(b"2099", b"2020")),
                 "sinfecha": respuesta(200, b"Contact: https://ejemplo.com/x\n"), "falta": respuesta(404),
                 "portada": respuesta(200, b"<html>Contact: nosotros</html>"), "waf": respuesta(403),
                 "lleva": respuesta(301, cabeceras={"Location": "https://www.ejemplo.com/.well-known/security.txt"})}

        def contesta(url):
            nombre = url.split("//")[1].split(".")[0]
            if not url.endswith("/.well-known/security.txt"):
                return respuesta(404)
            if nombre == "cae":
                raise OSError("corte")
            return casos[nombre]
        acts = [activo(f"{n}.ejemplo.com", estado_web="ok", http=[web(f"{n}.ejemplo.com", 443, 200, "x" * i)])
                for i, n in enumerate([*casos, "cae"])]
        acts.append(activo("plano.ejemplo.com", estado_web="solo_http", http=[web("plano.ejemplo.com", 80, 200, "plano")]))
        pedidas, _ = self._webs(acts, contesta)
        r = {a["host"].split(".")[0]: (a.get("security_txt") or {}).get("estado") for a in acts}
        self.assertEqual(r, {"bien": "publicado", "viejo": "caducado", "sinfecha": "sin fecha de caducidad", "falta": "falta",
                             "portada": "falta", "waf": "sin comprobar", "lleva": "redirige", "cae": "sin comprobar", "plano": None})
        self.assertFalse([u for u in pedidas if "plano." in u and "security" in u])      # la norma exige HTTPS
        self.assertEqual(acts[0]["security_txt"]["caduca"], "2099-01-01")
        self.assertTrue(all(a["ficheros_mirados"] for a in acts[:-2]))
        self.assertNotIn("security.txt", json.dumps([a.get("ficheros_expuestos") for a in acts]))    # no es una fuga

    def test_certificados_agrupados(self):
        tls = {"comprobado": True, "huella": "aa", "cn": "*.ejemplo.com", "caduca_el": "2026-02-01",
               "dias_restantes": 12, "cubre_nombre": True}
        g = ai.agrupar_certificados([
            activo("a.ejemplo.com", tls=tls), activo("b.ejemplo.com", tls=tls),
            activo("c.b.ejemplo.com", tls=dict(tls, cubre_nombre=False)),
            activo("d.ejemplo.com", tls=dict(tls, huella="bb", dias_restantes=80))])
        self.assertEqual([(x["dias_restantes"], x["total_hosts"], x["dependen"]) for x in g], [(12, 3, 2), (80, 1, 1)])

    def test_detalle_http_no_repite_el_codigo(self):
        d = ai.classify_web_state(activo(puertos_abiertos=[], http=[{
            "url": "https://a.ejemplo.com:443/", "status": 500, "titulo": "500 Internal Server Error", "redirect": "",
            "longitud": 10, "server": "", "auth": False}]), {}, ["ejemplo.com"])["detalle"]
        self.assertNotIn("500 500", d)


def web(host, puerto, status, cuerpo="", titulo="", server="", redirect="", **k):
    """Lo que guarda probe_http de una respuesta."""
    datos = cuerpo.encode()
    return {"url": f"{'https' if puerto == 443 else 'http'}://{host}:{puerto}/", "status": status, "titulo": titulo,
            "server": server, "powered_by": "", "redirect": redirect, "auth": False, "longitud": len(datos), "via": "",
            "cuerpo": ai._cuerpo_breve(status, datos, cuerpo), "cookies": [], "cabeceras": {}, "firma": "", **k}


def huella(status, cuerpo="", cabeceras=None, puerto=443):
    s = mock.Mock()
    s.get.return_value = respuesta(status, cuerpo.encode(), cabeceras)
    return {f"{IP}:{puerto}": ai.probe_default_response(IP, "ejemplo.com", puerto, session=s)}


class TestHuerfanoODudoso(unittest.TestCase):
    """De la respuesta HTTP a la acción: solo se borra lo que se puede afirmar."""
    TLS = {"comprobado": True, "valido": True, "problema": ""}
    API = '{"detail":"Not Found"}'
    SIN_BACKEND = "unconditional drop overload"

    def juzgar(self, activos, huellas, balanceadores=(), declarados=None):
        for a in activos:
            w = ai.classify_web_state(a, huellas, ["ejemplo.com"])
            a["estado_web"], a["estado_web_detalle"] = w["estado"], w["detalle"]
        ai._ajustar_sitios_unicos(activos, huellas, balanceadores)
        ac = dh.clasificar(activos, False, ["ejemplo.com"], declarados=declarados or {})
        return {x["host"].split(".")[0]: cat for cat, l in ac.items() if cat != "inventariar" for x in l}, ac

    def nombre(self, n, *respuestas, **k):
        h = f"{n}.ejemplo.com"
        return activo(h, http=[web(h, *r) for r in respuestas], **{"tls": self.TLS, **k})

    def test_el_huerfano_de_verdad_se_sigue_borrando(self):
        acts = [self.nombre("www", (443, 200, "x" * 5000)), self.nombre("viejo", (443, 404, "404 page not found"))]
        self.assertEqual(self.juzgar(acts, huella(404, "404 page not found"))[0], {"www": "ok", "viejo": "borrar"})
        # En un balanceador declarado basta con la huella, aunque no haya otro nombre con que comparar.
        self.assertEqual(self.juzgar([self.nombre("viejo", (443, 403, "no"))], huella(403, "no"), {IP})[0],
                         {"viejo": "borrar"})

    def test_backend_apagado_no_es_huerfano(self):
        for entorno, cat in (({"no_productivo": True}, "ok"), ({}, "arreglar")):
            acts = [self.nombre(f"n{i}", (443, 503, self.SIN_BACKEND), entorno_info=entorno) for i in range(6)]
            r, _ = self.juzgar(acts, huella(503, self.SIN_BACKEND), {IP})
            self.assertEqual({a["estado_web"] for a in acts}, {"backend_apagado"})
            self.assertEqual(set(r.values()), {cat})

    def test_un_5xx_general_es_una_caida(self):
        for puerto in (443, 80):
            acts = [self.nombre("www", (puerto, 502, "Bad Gateway"), tls={}), self.nombre("b", (puerto, 200, "hola"), tls={})]
            r, ac = self.juzgar(acts, huella(502, "Bad Gateway", puerto=puerto), {IP})
            self.assertEqual(r["www"], "arreglar")
            self.assertIn("nombre inventado", next(x for x in ac["arreglar"] if x["host"].startswith("www"))["motivo"])

    def test_servidor_de_un_solo_sitio_que_responde_con_error(self):
        for st, cuerpo, cat in ((404, self.API, "revisar"), (401, "Unauthorized", "ok"), (403, "Forbidden", "revisar"),
                                (404, "", "revisar"), (502, "502 Bad Gateway", "arreglar")):
            r, ac = self.juzgar([self.nombre("api", (443, st, cuerpo))], huella(st, cuerpo))
            self.assertEqual(r, {"api": cat}, st)
            if cat == "revisar":
                self.assertIn("cualquier nombre", ac[cat][0]["motivo"])
        # Otro nombre que no contestó no demuestra que el servidor distinga nombres.
        r, _ = self.juzgar([self.nombre("api", (443, 404, self.API)), self.nombre("mudo", puertos_abiertos=[{"puerto": 443}])],
                           huella(404, self.API))
        self.assertEqual(r["api"], "revisar")

    def test_un_solo_sitio_declarado_en_la_configuracion_es_correcto(self):
        r, ac = self.juzgar([self.nombre("api", (443, 404, self.API))], huella(404, self.API),
                            declarados={"api.ejemplo.com": ["infra:prod/lb/terragrunt.hcl"]})
        self.assertEqual(r, {"api": "ok"})
        self.assertIn("en uso", ac["ok"][0]["motivo"])

    def test_el_404_de_una_api_no_es_el_del_servidor(self):
        def caso(cuerpo, h, server=""):
            return self.juzgar([self.nombre("www", (443, 200, "x" * 5000)),
                                self.nombre("api", (443, 404, cuerpo, "", server))], h)[0]["api"]
        self.assertEqual(caso(self.API, huella(404, "Not Found")), "revisar")
        self.assertEqual(caso("Not Found", huella(404, "Not Found", {"Server": "nginx"}), server="gunicorn"), "revisar")
        # La misma página con el nombre pedido dentro sí es la del servidor.
        s = mock.Mock()
        s.get.side_effect = lambda _u, headers, **_k: respuesta(404, f"No existe {headers['Host']}".encode())
        h = {f"{IP}:443": ai.probe_default_response(IP, "ejemplo.com", 443, session=s)}
        self.assertEqual(caso("No existe api.ejemplo.com", h), "borrar")

    def test_https_valido_manda_sobre_la_pagina_del_80(self):
        h = huella(404, "404 page not found", puerto=80)
        otro = self.nombre("www", (80, 200, "hola"), tls={})
        r, _ = self.juzgar([self.nombre("files", (80, 404, "404 page not found")), otro], h)
        self.assertEqual(r["files"], "ok")
        # Sin certificado válido, pero con un 443 abierto que no contestó: hay algo sin mirar.
        r, ac = self.juzgar([self.nombre("files", (80, 404, "404 page not found"), tls={},
                                         puertos_abiertos=[{"puerto": 80}, {"puerto": 443}]), otro], h)
        self.assertEqual(r["files"], "revisar")
        self.assertIn("443", ac["revisar"][0]["motivo"])


class TestHosting(ConCarpeta):
    def test_github_actions_no_es_github(self):
        r = hosting.CloudRanges(self.dir)
        feed = json.dumps({"actions": ["20.1.0.0/16"], "pages": ["185.199.108.0/22"]})
        with mock.patch.object(r, "_fetch", return_value=feed):
            getattr(r, next(n for n in dir(r) if "github" in n.lower()))()
        self.assertIsNone(r.lookup("20.1.2.3"))
        self.assertEqual(r.lookup("185.199.108.5")[0], "GitHub")

    def test_mismo_prefijo_no_depende_del_orden(self):
        for orden in (("", "CLOUDFRONT"), ("CLOUDFRONT", "")):
            r = hosting.CloudRanges(self.dir)
            for servicio in orden:
                r._add("13.32.0.0/15", "AWS", servicio, "")
            self.assertEqual(r.lookup("13.32.0.1")[1], "CLOUDFRONT")

    def _internetdb(self, *respuestas):
        s = mock.Mock()
        s.get.side_effect = list(respuestas)
        with mock.patch.object(hosting, "make_session", return_value=s), mock.patch.object(hosting.time, "sleep"):
            return hosting.consultar_internetdb([IP], os.path.join(self.dir, "c.json"))[IP], s

    def test_internetdb_un_429_no_es_sin_puertos(self):
        limite = mock.Mock(status_code=429, headers={})
        d, _ = self._internetdb(limite, limite)
        self.assertFalse(d["consultado"])
        buena = mock.Mock(status_code=200, json=lambda: {"ports": [443, 10443], "vulns": ["CVE-2020-0001"]})
        d, s = self._internetdb(buena)                       # el error no quedó en la caché
        self.assertTrue(d["consultado"])
        self.assertEqual((d["puertos"], d["vulns"]), ([443, 10443], ["CVE-2020-0001"]))
        d, s = self._internetdb()                            # lo bueno sí: no se repite la petición
        s.get.assert_not_called()

    def test_internetdb_conserva_lo_ultimo_bueno_si_hoy_falla(self):
        self.escribir("c.json", texto=json.dumps({IP: {"fecha": "2026-01-01", "puertos": [10443], "error": ""}}))
        d, _ = self._internetdb(OSError(), OSError())
        self.assertEqual((d["consultado"], d["puertos"], d["fecha"]), (False, [10443], "2026-01-01"))


# ============================================================
# Higiene DNS
# ============================================================
class TestConfirmarHuerfanos(unittest.TestCase):
    """/robots.txt distingue un nombre sin dar de alta de una API que no sirve web en la raíz."""

    def _estado(self, suya, inventada):
        a = activo("api.ejemplo.com", estado_web="sin_backend", estado_web_detalle="x", http=[web("api.ejemplo.com", 443, 403, "no")])
        s = mock.Mock()
        s.get.side_effect = lambda url, headers, **k: (
            self.assertTrue(url.endswith(":443/robots.txt")), respuesta(*(suya if headers["Host"] == "api.ejemplo.com" else inventada)))[1]
        ai.confirmar_huerfanos([a], "ejemplo.com", session=s)
        return a["estado_web"], bool(a.get("sin_alta_confirmado"))

    def test_dado_de_alta_sin_alta_y_sin_respuesta_util(self):
        no, robots = (403, b"no", {}), (200, b"User-agent: *", {})
        self.assertEqual(self._estado(robots, no), ("ok", False))
        self.assertEqual(self._estado(no, no), ("sin_backend", True))
        for raro in ((503, b"", {}), (429, b"", {})):          # caído o limitado: no demuestra nada
            self.assertEqual(self._estado(raro, no), ("sin_backend", False))


class TestNoBorrarLoQueSeUsa(unittest.TestCase):
    def test_www_de_una_web_viva_no_es_basura(self):
        bueno = activo("app.ejemplo.com", estado_web="ok")
        def cat(*acts, **k):
            ac = dh.clasificar(list(acts), False, ["ejemplo.com"], declarados={}, **k)
            return next((c, x) for c, l in ac.items() if c != "inventariar" for x in l if x["host"] == "www.app.ejemplo.com")
        c, x = cat(bueno, activo("www.app.ejemplo.com"))
        self.assertEqual((c, x["www_de"]), ("arreglar", "app.ejemplo.com"))
        self.assertIn("certificado", x["accion"])
        self.assertEqual(cat(activo("app.ejemplo.com"), activo("www.app.ejemplo.com"))[0], "borrar")     # sin web buena, sí sobra

    def test_en_el_codigo_pero_sin_alta_es_revisar(self):
        decl = {"a.ejemplo.com": ["infra:prod/lb/terragrunt.hcl"]}
        self.assertEqual(self.veredicto(activo(), decl)[0], "ok")
        cat, x = self.veredicto(activo(sin_alta_confirmado=True), decl)
        self.assertEqual(cat, "revisar")
        self.assertIn("infra:prod/lb/terragrunt.hcl", x["motivo"])

    def test_el_motivo_explica_el_error(self):
        _, x = self.veredicto(activo(sin_alta_confirmado=True))
        self.assertIn("nombre inventado, también en /robots.txt", x["motivo"])
        self.assertIn("sigue publicado en el DNS", x["motivo"])

    def veredicto(self, a, declarados=None, **k):
        ac = dh.clasificar([a], False, ["ejemplo.com"], declarados={} if declarados is None else declarados, **k)
        cat = next(c for c, l in ac.items() if c != "inventariar" and l)
        return cat, ac[cat][0]

    def test_huerfano_sin_nada_en_contra_se_borra(self):
        self.assertEqual(self.veredicto(activo())[0], "borrar")

    def test_otro_puerto_abierto_es_revisar(self):
        cat, x = self.veredicto(activo(puertos_abiertos=[{"puerto": 80}, {"puerto": 10443}]))
        self.assertEqual(cat, "revisar")
        self.assertIn("10443", x["motivo"])
        self.assertIn("no borrar", x["accion"])

    def test_puerto_visto_por_shodan_o_nmap_es_revisar(self):
        for fuente in ("Shodan InternetDB", "Netlas (2026-01-01)", "nmap del 01-01-2026"):
            cat, x = self.veredicto(activo(puertos_externos=[
                {"ip": IP, "puerto": 10443, "fuentes": [fuente], "confirmado": False}]))
            self.assertEqual(cat, "revisar")
            self.assertIn(fuente, x["motivo"])

    def test_sin_barrido_o_sin_contraste_es_revisar(self):
        self.assertEqual(self.veredicto(activo(puertos_comprobados=False))[0], "revisar")
        self.assertEqual(self.veredicto(activo(vista_externa="fallo"))[0], "revisar")
        viejo = activo()
        del viejo["puertos_comprobados"]                     # inventario anterior: no lo dice
        self.assertEqual(self.veredicto(viejo)[0], "revisar")
        self.assertEqual(self.veredicto(viejo, barrido_hecho=True)[0], "borrar")

    def test_codigo_sin_consultar_es_revisar(self):
        ac = dh.clasificar([activo()], False, ["ejemplo.com"], declarados=None)
        self.assertEqual((len(ac["borrar"]), len(ac["revisar"])), (0, 1))

    def test_destino_de_otro_registro_es_revisar(self):
        zona = mock.Mock(records=[{"name": "ejemplo.com", "type": "MX", "values": ["10 a.ejemplo.com."]}])
        ap = dh.apuntados_por_otros([], zona)
        cat, x = self.veredicto(activo(), apuntados=ap)
        self.assertEqual(cat, "revisar")
        self.assertIn("MX de ejemplo.com", x["motivo"])

    def test_confirmado_en_uso_sigue_siendo_ok(self):
        cat, _ = self.veredicto(activo(puertos_abiertos=[{"puerto": 10443}]), en_uso={"a.ejemplo.com": "VPN"})
        self.assertEqual(cat, "ok")

    def test_el_mapa_lo_explica(self):
        a = activo(puertos_abiertos=[{"puerto": 10443}])
        ac = dh.clasificar([a], False, ["ejemplo.com"], declarados={})
        f = mapa_dns.construir({"activos": [a]}, {"acciones": ac}, "ejemplo.com")[0]
        self.assertEqual(f["codigo"], "REVISAR")
        self.assertIn("VPN", f["frase"])

    def test_cgnat_no_es_publica(self):
        self.assertTrue(dh._es_privada("100.64.0.9"))


class TestComparativa(ConCarpeta):
    def comparar(self, antes, ahora, vivo=None):
        self.escribir("ejemplo_com_10-01-2026_08h00", "ejemplo_com_inventario_activos_10-01-2026_08h00.json",
                      texto=json.dumps({"activos": antes}))
        with mock.patch.object(dh, "resolve_host", side_effect=lambda h: (vivo or {})[h]):
            return dh.comparar_con_anterior(ahora, self.dir, "ejemplo.com", fecha_actual="17-01-2026")

    def test_un_nombre_que_no_existe_no_es_nuevo(self):
        c = self.comparar([], [activo("alta.ejemplo.com", primera_vez="2026-01-17 08:00:00"),
                               activo("vieja.ejemplo.com", primera_vez="2025-09-18 08:00:00"),
                               activo("resto.ejemplo.com", resuelve=False, ips=[], estado_dns="nxdomain")])
        self.assertEqual(c["nuevos"], ["alta.ejemplo.com"])
        self.assertEqual(c["redescubiertos"], ["vieja.ejemplo.com"])
        self.assertEqual(c["nuevos_sin_dns"], ["resto.ejemplo.com"])

    def test_un_timeout_no_es_un_borrado(self):
        c = self.comparar([activo("mudo.ejemplo.com"), activo("ido.ejemplo.com")], [],
                          {"mudo.ejemplo.com": resolucion("mudo.ejemplo.com", estado_dns="sin_respuesta"),
                           "ido.ejemplo.com": resolucion("ido.ejemplo.com")})
        self.assertEqual([x["host"] for x in c["borrados"]], ["ido.ejemplo.com"])
        self.assertEqual([x["host"] for x in c["sin_comprobar"]], ["mudo.ejemplo.com"])


# ============================================================
# nmap
# ============================================================
def xml_nmap(ip=IP, puertos=(), args="nmap", servicios="1-1000", inicio="1", extra=""):
    filas = "".join(f'<port protocol="{proto}" portid="{n}"><state state="{st}" reason="x"/>{srv}</port>'
                    for proto, n, st, srv in puertos)
    return (f'<nmaprun start="{inicio}" args="{args}"><scaninfo protocol="tcp" services="{servicios}"/>'
            f'<host {extra}><status state="up"/><address addr="{ip}" addrtype="ipv4"/><ports>{filas}</ports></host></nmaprun>')


class TestNmap(ConCarpeta):
    def test_se_lee_cualquier_nombre_y_se_avisa_de_lo_que_no_vale(self):
        self.escribir("grupo1.xml", texto=xml_nmap(puertos=[("tcp", 10443, "open", "")]))
        self.escribir("roto.xml", texto="<nmaprun><host>")
        self.assertIn(10443, nmap_import.cargar_directorio(self.dir)[IP]["tcp"])
        _, parte = nmap_import.cargar_con_informe(self.dir)
        self.assertEqual((parte["leidos"], [d["fichero"] for d in parte["descartados"]]), (["grupo1.xml"], ["roto.xml"]))

    def test_el_nombre_por_tabla_no_identifica(self):
        tabla = '<service name="http-proxy" method="table"/>'
        sonda = '<service name="redis" product="Redis" method="probed"/>'
        self.escribir("tcp_x.xml", texto=xml_nmap(puertos=[("tcp", 8080, "open", tabla), ("tcp", 9999, "open", sonda)]))
        tcp = nmap_import.cargar_directorio(self.dir)[IP]["tcp"]
        self.assertNotIn("proxy abierto", tcp[8080]["motivo"])
        self.assertEqual(tcp[9999]["criticidad"], "CRÍTICO")

    def test_udp_sin_respuesta_no_se_cuenta_como_abierto(self):
        self.escribir("udp_x.xml", texto=xml_nmap(puertos=[("udp", 53, "open|filtered", ""), ("udp", 123, "open", "")]))
        self.assertIn("1 UDP abierto(s)", nmap_import.cargar_directorio(self.dir)[IP]["postura"])

    def test_ultimo_directorio_por_fecha_real(self):
        for d in ("nmap_05-02-2026", "nmap_20-01-2026", "nmap_01-03-2026"):
            self.escribir(d, "a.xml", texto=xml_nmap())
        self.assertEqual(nmap_import.ultimo_directorio(self.dir)[1], "01-03-2026")
        self.assertEqual(nmap_import.ultimo_directorio(self.dir, "10-02-2026")[1], "05-02-2026")


# ============================================================
# Informes unificados
# ============================================================
class TestUnificado(ConCarpeta):
    def preparar(self, activos, nmap="", **datos):
        datos = {"dominio": "ejemplo.com", "perfil_puertos": "estandar", "puertos_barridos": 4,
                 "puertos_lista": [80, 443, 6379, 5000], "activos": activos, **datos}
        carpeta = "ejemplo_com_17-01-2026_08h00"
        self.escribir(carpeta, "ejemplo_com_inventario_activos_17-01-2026_08h00.json", texto=json.dumps(datos))
        ac = dh.clasificar(activos, False, ["ejemplo.com"], declarados={}, barrido_hecho=True)
        self.escribir(carpeta, "ejemplo_com_higiene_dns_17-01-2026_08h00.json", texto=json.dumps(
            {"status": "success", "dominio": "ejemplo.com", "acciones": ac, "comparativa": {},
             "resumen": {k: len(v) for k, v in ac.items()} | {"total": len(activos), "resuelven": len(activos)}}))
        self.escribir(carpeta, "ejemplo_com_higiene_dns_17-01-2026_08h00.txt", texto="HIGIENE\n")
        if nmap:
            self.escribir("nmap_10-01-2026", "g.xml", texto=nmap)

    def ejecutar(self, internetdb=None):
        salida = io.StringIO()
        with mock.patch.object(iu, "OUTPUTS", self.dir), contextlib.redirect_stdout(salida), \
                mock.patch.object(sys, "argv", ["x", "--fecha", "17-01-2026"]), \
                mock.patch.object(iu, "consultar_internetdb", side_effect=lambda ips, c: internetdb or {}):
            self.assertEqual(iu.main(), 0)
        d = os.path.join(self.dir, "inventario_unificado_17-01-2026")
        self.salida = salida.getvalue()
        ficheros = {}
        for n in os.listdir(d):
            with open(os.path.join(d, n), encoding="utf-8") as fh:
                ficheros[n] = fh.read()
        return ficheros

    @staticmethod
    def tarjeta(html, texto):
        return next(v for v, t in re.findall(r"<div class='kpi'><b>(.*?)</b><span>(.*?)</span>", html) if texto in t)

    PUERTOS = [{"ip": IP, "puerto": 443, "servicio": "HTTPS", "riesgo_base": "bajo", "banner": ""},
               {"ip": IP, "puerto": 6379, "servicio": "Redis", "riesgo_base": "critico", "banner": ""}]

    def test_sin_nmap_no_hay_cero_puertos(self):
        self.preparar([activo(puertos_abiertos=self.PUERTOS)])
        f = self.ejecutar()
        html = f["inventario_unificado_17-01-2026.html"]
        self.assertEqual(self.tarjeta(html, "puertos TCP"), "2")
        self.assertEqual(self.tarjeta(html, "puertos UDP"), "-")       # no mirado, no «0»
        self.assertIn("6379", f["puertos_servicios_17-01-2026.csv"])
        numeros = [int(n) for n in re.findall(r"<h2>(\d+) ·", html)]
        self.assertEqual(numeros, list(range(1, len(numeros) + 1)))

    def test_nmap_anterior_con_su_fecha(self):
        self.preparar([activo(puertos_abiertos=self.PUERTOS)],
                      nmap=xml_nmap(puertos=[("tcp", 10443, "open", ""), ("tcp", 5000, "open", ""), ("tcp", 443, "open", "")]))
        f = self.ejecutar()
        csv_ = {l.split(";")[5]: l for l in f["puertos_servicios_17-01-2026.csv"].splitlines()}
        self.assertIn("visto el 10-01-2026", csv_["10443"])
        self.assertTrue(csv_["443"].endswith("hoy"))
        self.assertNotIn("5000", csv_)                       # hoy se ha mirado y está cerrado

    def test_nombre_supuesto_no_es_critico(self):
        self.preparar([activo(puertos_abiertos=[{"ip": IP, "puerto": 5000, "servicio": "Docker Registry / dev server",
                                                 "riesgo_base": "alto", "banner": ""}])])
        linea = next(l for l in self.ejecutar()["puertos_servicios_17-01-2026.csv"].splitlines() if ";5000;" in l)
        self.assertNotIn("CRÍTICO", linea)

    def test_lo_que_ve_shodan_llega_al_informe(self):
        self.preparar([activo(puertos_abiertos=self.PUERTOS)])
        f = self.ejecutar({IP: {"puertos": [443, 10443], "vulns": ["CVE-2020-0001"], "consultado": True}})
        for n in ("inventario_unificado_17-01-2026.html", "inventario_unificado_17-01-2026.md",
                  "inventario_unificado_17-01-2026.csv"):
            self.assertIn("10443", f[n])
            self.assertIn("CVE-2020-0001", f[n])
        self.assertIn("NO fallos confirmados", f["inventario_unificado_17-01-2026.html"])
        self.assertRegex(self.salida, r"\[!\].*10443")

    def test_puertos_de_una_pasada_anterior_del_mismo_dia(self):
        def pasada(hora, *activos, **k):
            return {"dir": f"ejemplo_com_17-01-2026_{hora}", "hora": hora, "datos": {
                "puertos_barridos": 4, "puertos_lista": [80, 443, 6379], "activos": list(activos), **k}}

        def p(ip, *puertos):
            return [{"ip": ip, "puerto": n, "servicio": "x", "riesgo_base": "critico"} for n in puertos]
        a1 = activo("es.ejemplo.com", puertos_abiertos=p(IP, 6379))
        b1 = activo("www.ejemplo.com", ips=[IP2], puertos_abiertos=p(IP2, 443, 6379, 9200), puertos_extra_mirados=[9200])
        b2 = activo("www.ejemplo.com", ips=[IP2], puertos_abiertos=p(IP2, 443))
        sin = activo("www.ejemplo.com", ips=[IP2], puertos_comprobados=False)
        todas = [pasada("08h00", a1, b1), pasada("10h00", b2), pasada("12h00", sin, puertos_barridos=0, puertos_lista=[])]
        _, mapa, meta = iu.fusionar({"ejemplo.com": {"todas": todas, "base": todas[2], "puertos": todas[1]}})
        self.assertEqual([x["puerto"] for x in mapa[IP]["tcp"]], [6379])
        self.assertIn(6379, mapa[IP]["mirados"]["tcp"])
        self.assertEqual(mapa[IP]["estado_perfil"], "barrido · 1 abierto(s)")
        # El 6379 se ha vuelto a mirar y está cerrado; el 9200 no se ha vuelto a mirar.
        self.assertEqual([x["puerto"] for x in mapa[IP2]["tcp"]], [443, 9200])
        self.assertEqual(sorted(o[-5:] for o in meta["origenes"]), ["08h00", "10h00", "12h00"])

    def test_incidente_sin_mirar_no_es_cerrado(self):
        self.preparar([activo(puertos_abiertos=self.PUERTOS)])
        inc = {"ip": IP, "puertos_verificar": [(6379, "tcp", ""), (5000, "tcp", ""), (47001, "tcp", ""), (53, "udp", "")]}
        with mock.patch.object(iu, "OUTPUTS", self.dir), mock.patch.object(iu, "INCIDENTE", inc):
            _, mapa, _ = iu.fusionar(iu.descubrir_ejecuciones("17-01-2026"))
            estados = [f["estado"] for f in iu.verificar_incidente(mapa)]
        self.assertEqual(estados, ["ABIERTO", "no accesible", "sin comprobar hoy", "sin comprobar hoy"])

    def test_exchange_por_red_y_no_por_texto(self):
        self.assertTrue(iu.es_de_tercero("40.101.1.1", "", [], "Azure"))
        self.assertFalse(iu.es_de_tercero("52.90.1.1", "", [], "Azure"))

    def test_un_solo_veredicto_en_todos_los_ficheros(self):
        caduca = {"comprobado": True, "cn": "*.ejemplo.com", "caduca_el": "2026-01-29", "dias_restantes": 12,
                  "problema": "caduca en 12 días (2026-01-29)", "nombres": ["*.ejemplo.com"], "huella": "aa"}
        acts = [activo(f"n{i}.ejemplo.com", estado_web="ok", tls=caduca) for i in range(5)]
        acts += [activo("muerto.ejemplo.com"),
                 activo("mudo.ejemplo.com", resuelve=False, ips=[], estado_dns="sin_respuesta", estado_web="no_resuelve")]
        self.preparar(acts)
        with mock.patch.object(resumen_dns, "OUTPUTS", self.dir):
            d = resumen_dns.construir(resumen_dns.descubrir_ejecuciones("17-01-2026"))
        accionables = {f["host"] for f in d["mapa"] if f["codigo"] in mapa_dns.ACCIONABLES}
        self.assertEqual({f[2] for f in d["sistemas"]}, accionables)
        cifras = {p.strip(): v["ejemplo.com"] for p, v, _ in resumen_dns.preguntas(d)}
        self.assertEqual(sum(v for p, v in cifras.items() if p.startswith("Para Sistemas")), len(accionables))
        self.assertEqual(next(v for p, v in cifras.items() if p.startswith("TAREAS")), 3)
        c = mapa_dns.resumen(d["mapa"])["certificados"]
        self.assertEqual((c["nombres"], c["a_corregir"], c["tareas"]), (5, 5, 1))


# ============================================================
# Netlas y comprobación de actividad
# ============================================================
class TestNetlas(ConCarpeta):
    def cliente(self, *respuestas, **k):
        n = netlas_intel.Netlas("clave", cache_dir=self.dir, **k)
        n.session = mock.Mock()
        n.session.get.side_effect = list(respuestas)
        return n

    def correr(self, n):
        with mock.patch.object(netlas_intel.time, "sleep"):
            return n.run_descubrimiento("ejemplo.com")

    @staticmethod
    def resp(status, datos=None):
        return mock.Mock(status_code=status, headers={}, text="", json=lambda: datos)

    def test_si_no_responde_nadie_no_son_cero_servicios(self):
        n = self.cliente(*[self.resp(503)] * 4)
        r = self.correr(n)
        self.assertEqual((r["status"], r["consulta"]["estado"]), ("error", estado.NO_COMPROBADO))
        self.assertEqual(n.requests_made, 4)                 # los reintentos también cuentan

    def test_consulta_no_permitida_es_parcial(self):
        r = self.correr(self.cliente(self.resp(200, {"items": []}), self.resp(403)))
        self.assertEqual((r["status"], r["consulta"]["estado"]), ("success", estado.PARCIAL))
        self.assertIn("403", r["consulta"]["motivo"])

    def test_sin_reintentos_ocultos(self):
        n = netlas_intel.Netlas("clave", cache_dir=self.dir)
        self.assertEqual(n.session.get_adapter("https://x").max_retries.total, 0)

    def test_las_ips_se_van_rotando(self):
        ips = ["8.8.4.4", "8.8.8.8", "9.9.9.9"]
        n = self.cliente(*[self.resp(200, {"ports": [{"port": 443}]})] * 2)
        n.max_hosts = 2
        self.assertEqual(len(n.run_ips(ips)), 2)
        self.assertEqual((n.consulta_hosts["hechas"], n.consulta_hosts["previstas"]), (2, 3))
        with open(os.path.join(self.dir, "ultima_ficha.json"), encoding="utf-8") as fh:
            vistas = json.load(fh)
        with open(os.path.join(self.dir, "ultima_ficha.json"), "w", encoding="utf-8") as fh:
            json.dump({k: "2026-01-01" for k in vistas}, fh)
        n = self.cliente(self.resp(200, {"ports": [{"port": 443}]}))
        n.max_hosts = 1
        self.assertEqual(n.run_ips(ips)[0]["ip"], "9.9.9.9")

    def test_puertos_por_ip(self):
        p = netlas_intel.puertos_por_ip({"servicios": [{"ip": IP, "port": 10443, "fecha": "2026-01-01"}],
                                         "hosts": [{"ip": IP, "puertos": [443]}]})
        self.assertEqual(p, {IP: {10443: ["Netlas (2026-01-01)"], 443: ["Netlas"]}})
        self.assertEqual(netlas_intel.puertos_por_ip(None), {})


class TestActividad(unittest.TestCase):
    def test_un_rst_demuestra_que_hay_maquina(self):
        c = active_check.ActiveChecker()
        destino = [(active_check.socket.AF_INET, active_check.socket.SOCK_STREAM, 6, "", (IP, 80))]
        with mock.patch.object(c, "check_icmp", return_value=(False, "")), \
                mock.patch.object(active_check.socket, "getaddrinfo", return_value=destino), \
                mock.patch.object(active_check.socket, "socket") as s:
            s.return_value.__enter__.return_value.connect_ex.return_value = errno.ECONNREFUSED
            r = c.check_host("a.ejemplo.com")
        self.assertEqual((r["estado"], r["puertos_abiertos"]), ("ACTIVA", []))

    def test_ping_en_mac_va_en_milisegundos(self):
        c = active_check.ActiveChecker()
        c.sistema = "darwin"
        with mock.patch.object(active_check.subprocess, "run", return_value=mock.Mock(returncode=0)) as run:
            c.check_icmp("a.ejemplo.com")
        self.assertIn("2000", run.call_args[0][0])


if __name__ == "__main__":
    unittest.main()
