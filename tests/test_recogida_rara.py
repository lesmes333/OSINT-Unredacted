#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Respuestas raras de las fuentes, del DNS y de las webs: una página de mantenimiento con código 200, un campo
a null, una IP privada publicada, un título con códigos de terminal. Sin red y con datos inventados."""

import datetime as dt
import io
import logging
import os
import sys
import tempfile
import types
import unittest
from unittest import mock

import dns.resolver
import requests
from urllib3.response import HTTPResponse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.modules import (active_check, asset_inventory as ai, certificados, cve_exploit, discovery, entornos, estado,  # noqa: E402
                             fingerprint, hosting, incibe, netlas_intel, nmap_import, recomendaciones, shodan_intel,
                             threat_intel, tor_utils, utils)

DOM, IP, PRIVADA = "ejemplo.com", "8.8.8.8", "192.168.1.1"
RETO = "<html>Un momento, por favor, estamos comprobando tu navegador</html>"


def _resp(texto="", status=200, datos=None):
    def json():
        if datos is None:
            raise ValueError("no es JSON")
        return datos
    return types.SimpleNamespace(status_code=status, text=texto, headers={}, json=json)


def _activo(host="www.ejemplo.com", ips=(IP,), **kw):
    return {"host": host, "ips": list(ips), "ipv6": [], "resuelve": True, "puertos_abiertos": [], "http": [], "tls": {}, **kw}


def _direcciones(*ips):
    return [(2, 1, 6, "", (ip, 0)) for ip in ips]


class ConCarpeta(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = t.name


# ============================================================
# Fuentes de nombres
# ============================================================
class TestFuentes(ConCarpeta):
    def _fuente(self, nombre, metodo, *respuestas):
        d = discovery.PassiveDiscovery(DOM)
        d.output_dir = self.d
        s = requests.Session()
        s.request = mock.Mock(side_effect=list(respuestas))
        d.session = d._vigilar(s)
        with mock.patch.dict(os.environ, {"BEVIGIL_API_KEY": "x"}), \
                mock.patch("scripts.modules.bevigil.make_session", return_value=s):
            d.source_counts[nombre] = d._con_fuente(nombre, getattr(d, metodo))()
        return d, d._resumen_fuentes()[nombre]

    def test_una_pagina_de_reto_no_es_cero(self):
        indice = _resp(datos=[{"cdx-api": "https://indice.example/"}])
        for nombre, metodo, *r in (("thc", "query_thc", _resp(RETO)), ("hackertarget", "query_hackertarget", _resp(RETO)),
                                   ("rapiddns", "query_rapiddns", _resp(RETO)), ("bevigil", "query_bevigil", _resp(RETO)),
                                   ("commoncrawl", "query_commoncrawl", indice, _resp(RETO))):
            self.assertEqual(self._fuente(nombre, metodo, *r)[1]["estado"], estado.NO_COMPROBADO, nombre)

    def test_un_cero_de_verdad_sigue_siendo_cero(self):
        indice = _resp(datos=[{"cdx-api": "https://indice.example/"}])
        for nombre, metodo, *r in (("thc", "query_thc", _resp(";; 0 resultados\n")),
                                   ("rapiddns", "query_rapiddns", _resp("<html><table></table></html>")),
                                   ("bevigil", "query_bevigil", _resp(status=404)),
                                   ("commoncrawl", "query_commoncrawl", indice, _resp(""))):
            self.assertEqual(self._fuente(nombre, metodo, *r)[1]["estado"], estado.OK, nombre)

    def test_otx_dice_que_hay_mas(self):
        lista = [{"hostname": f"h{i}.ejemplo.com"} for i in range(3)]
        for extra, motivo in (({"actual_size": 4210}, "leídas 3 de 4210 URL"), ({}, "leídas 3 URL y hay más")):
            _, c = self._fuente("otx", "query_otx", _resp(datos={"passive_dns": []}),
                                _resp(datos={"url_list": lista, "has_next": True, **extra}))
            self.assertEqual((c["estado"], c["motivo"]), (estado.PARCIAL, motivo))
        _, c = self._fuente("otx", "query_otx", _resp(status=500), _resp(datos={"url_list": lista, "has_next": True}))
        self.assertIn("hay más; una de las dos", c["motivo"])

    def test_nombres_imposibles(self):
        for crudo, sale in (("a..ejemplo.com", None), ("<b>.ejemplo.com", None), ("Ejemplo SL vpn.ejemplo.com", None),
                            ("=1+1.ejemplo.com", None), ("a\nb.ejemplo.com", None), ("%c3%b1.ejemplo.com", None),
                            ("%20www.ejemplo.com", "www.ejemplo.com"), ("*.ejemplo.com", DOM), ("_dmarc.ejemplo.com",) * 2,
                            ("ñandú.ejemplo.com",) * 2, ("https://a-b.ejemplo.com:8443/x", "a-b.ejemplo.com")):
            self.assertEqual(utils.clean_subdomain(crudo, DOM), sale, crudo)

    def test_whois_con_dos_fechas(self):
        utc = dt.timezone.utc
        caduca = [dt.datetime(2027, 1, 10, 4, tzinfo=utc), dt.datetime(2027, 1, 10, 0, tzinfo=utc)]
        for fechas, sale, aviso in ((caduca, "2027-01-10", "2027-01-10"), (caduca[0], "2027-01-10", "2027-01-10"),
                                    ([*caduca, dt.datetime(2028, 1, 10)], "2027-01-10, 2028-01-10", "2028-01-10"),
                                    (None, "No disponible", "")):
            w = types.SimpleNamespace(registrar="R", creation_date=fechas, expiration_date=fechas, name_servers=["ns.ejemplo.com"])
            with mock.patch.dict(sys.modules, whois=mock.Mock(whois=lambda _d, w=w: w)):
                r = discovery.PassiveDiscovery(DOM).query_whois()
            self.assertEqual((r["creation_date"], r["expiration_date"]), (sale, sale))
            self.assertEqual(recomendaciones._caducidad_dominio({"whois": r}), aviso)


# ============================================================
# Inventario: DNS e IP privadas
# ============================================================
class TestInventario(ConCarpeta):
    def _inv(self, *hosts, **kw):
        return ai.AssetInventory(DOM, hosts, cache_dir=self.d, **kw)

    def test_no_se_pide_la_huella_a_la_red_local(self):
        activos = [_activo("router.ejemplo.com", (PRIVADA,)), _activo("localhost.ejemplo.com", ("127.0.0.1",)), _activo()]
        with mock.patch.object(ai, "probe_default_response", return_value=None) as pedir:
            self._inv()._default_fingerprints(activos)
        self.assertEqual({c.args[0] for c in pedir.call_args_list}, {IP})

    def test_la_a_sin_respuesta_no_es_solo_ipv6(self):
        class R:
            def resolve(self, _host, tipo):
                if tipo == "AAAA":
                    return ["2001:4860::1"]
                raise dns.resolver.NoAnswer() if tipo == "CNAME" else dns.resolver.LifetimeTimeout(timeout=1, errors=[])
        with mock.patch.object(ai, "_resolver", return_value=R()):
            inv = self._inv()
            r = inv._resolve_all()[DOM]
        self.assertEqual((r["estado_dns"], inv.cobertura["dns"]["estado"]), ("resuelve", estado.NO_COMPROBADO))
        a = _activo(ips=(), ipv6=r["ipv6"], ipv4_sin_comprobar=True)
        inv._anotar_puertos(a)
        self.assertEqual(a["barrido_motivo"], "el DNS no contestó por su IPv4")

    def test_el_segundo_intento_no_pierde_la_ipv6(self):
        base = {"host": DOM, "cnames": [], "cadena_cname": [], "ips": [], "ipv6": [], "nxdomain": False}
        primero = {**base, "ipv6": ["2001:4860::1"], "estado_dns": "resuelve", "sin_contestar": ["A"]}
        for segundo, ips in (({**base, "estado_dns": "sin_respuesta", "sin_contestar": ["A", "AAAA"]}, []),
                             ({**base, "ips": [IP], "estado_dns": "resuelve", "sin_contestar": ["AAAA"]}, [IP])):
            with mock.patch.object(ai, "resolve_host", side_effect=[dict(primero), dict(segundo)]):
                inv = self._inv()
                r = inv._resolve_all()[DOM]
            self.assertEqual((r["ips"], r["ipv6"]), (ips, ["2001:4860::1"]))
            self.assertEqual(estado.comprobado({"consulta": inv.cobertura["dns"]}), bool(ips))

    def test_una_ip_publica_y_otra_privada_queda_sin_comprobar(self):
        for puertos in ([], [{"puerto": 443}]):
            mixto, inv = _activo("mixto.ejemplo.com", (IP, PRIVADA), puertos_abiertos=puertos), self._inv()
            with mock.patch.object(ai, "probe_http", return_value=None) as pedir, \
                    mock.patch.object(ai, "check_tls", return_value=dict(ai._TLS_VACIO, comprobado=True)):
                inv._http_fingerprint([mixto, _activo()])
                inv._check_certs([mixto, _activo()])
            self.assertEqual({c.args[0] for c in pedir.call_args_list}, {"www.ejemplo.com"})
            web = ai.classify_web_state(mixto, {})
            self.assertEqual(web["estado"], "")
            self.assertIn("sin comprobar", web["detalle"])
            for fase in ("http", "tls"):
                self.assertEqual(inv.cobertura[fase]["estado"], estado.PARCIAL, fase)
                self.assertIn("IP privada", inv.cobertura[fase]["motivo"])
        self.assertEqual(ai.classify_web_state(_activo(), {})["estado"], "sin_web")

    def test_sin_certificados_se_dice(self):
        inv = self._inv(check_certs=False)
        inv._check_certs([_activo()])
        self.assertEqual(estado.de_certificados({"status": "success", "cobertura": inv.cobertura})["estado"], estado.OMITIDO)

    def test_actividad_de_un_nombre_con_ip_privada(self):
        c = active_check.ActiveChecker()
        with mock.patch.object(c, "check_icmp", return_value=(True, "")) as ping, mock.patch.object(
                active_check.socket, "getaddrinfo", side_effect=lambda h, *a, **k: _direcciones("127.0.0.1" if h.startswith("local") else IP)):
            r = c.check_multiple_hosts(["localhost.ejemplo.com", "www.ejemplo.com"])
        self.assertEqual([x["estado"] for x in r], ["ACTIVA", ""])
        ping.assert_called_once_with("www.ejemplo.com")
        s = c.generar_resumen(r)
        self.assertEqual((s["activos"], s["no_activos"], s["sin_comprobar"], s["porcentaje_actividad"]), (1, 0, 1, 100.0))


# ============================================================
# Lo que contesta una web
# ============================================================
class _Goteo(io.BytesIO):
    """Un byte cada medio segundo de un reloj inventado. `read` espera a llenar lo que se pide, como http.client."""
    def __init__(self, reloj, n):
        super().__init__(b"a" * n)
        self.reloj = reloj

    def read1(self, _n=-1):
        self.reloj[0] += 0.5
        return super().read(1)

    def read(self, n=-1):
        return b"".join(iter(self.read1, b""))


class TestDiasDeUnCertificado(unittest.TestCase):
    def test_se_cuentan_por_fecha_y_no_por_hora(self):
        for hora in (8, 23):
            reloj = mock.Mock(wraps=certificados._dt.datetime)
            reloj.now.return_value = dt.datetime(2026, 12, 28, hora, 0, tzinfo=dt.timezone.utc)
            for fecha, dias in (("Dec  3 14:00:00 2026", -25), ("Feb 11 12:00:00 2027", 45), ("Dec 28 01:00:00 2026", -1),
                                ("Dec 28 23:30:00 2026", 0), ("Dec 27 23:59:00 2026", -1)):
                out = {}
                with mock.patch.object(certificados._dt, "datetime", reloj):
                    certificados._fill_cert_fields(out, {"notAfter": fecha + " GMT"}, "www.ejemplo.com")
                self.assertEqual(out["dias_restantes"], dias, (hora, fecha))


class TestNombresMuertos(unittest.TestCase):
    def test_sin_dns_no_se_hace_ping_y_si_no_contesta_no_se_sabe(self):
        s = active_check.socket
        for fallo, sale in ((s.gaierror(s.EAI_NONAME, "no existe"), "NO ACTIVA"), (s.gaierror(s.EAI_AGAIN, "fallo temporal"), "")):
            c = active_check.ActiveChecker()
            with mock.patch.object(s, "getaddrinfo", side_effect=fallo) as dns_, mock.patch.object(active_check.subprocess, "run") as ping:
                r = c.check_multiple_hosts(["old.ejemplo.com"])
            self.assertEqual((r[0]["estado"], dns_.call_count, ping.called), (sale, 1, False))
            self.assertEqual(c.generar_resumen(r)["sin_comprobar"], int(not sale))


class TestPasosLargos(unittest.TestCase):
    def test_un_paso_largo_dice_por_donde_va(self):
        for cada, avisa in ((0.0, True), (30.0, False)):
            with mock.patch.object(utils, "CADA_CUANTO_AVISAR", cada), mock.patch.object(utils, "get_logger") as log:
                self.assertEqual(sorted(utils.run_parallel(lambda x: x * 2, [1, 2, 3])), [(1, 2), (2, 4), (3, 6)])
            dicho = " ".join(str(c.args[0]) for c in log.return_value.info.call_args_list)
            self.assertEqual("sigue en marcha: 2 de 3" in dicho, avisa)


class TestWeb(unittest.TestCase):
    def test_una_web_que_gotea_se_corta(self):
        def tor(r):
            tor_utils.leer_con_tope(r, 3)

        def huella(r):
            with mock.patch("requests.get", return_value=r):
                fingerprint.Fingerprinter._sondear_url("http://www.ejemplo.com", (IP,), 1)
        for leer in (lambda r: ai._leer_cuerpo(r, 3), tor, huella):
            reloj, r = [0.0], requests.Response()
            r.status_code, r.url = 200, "http://www.ejemplo.com/"
            r.raw = HTTPResponse(_Goteo(reloj, 400), preload_content=False)
            with mock.patch("time.monotonic", lambda reloj=reloj: reloj[0]):
                leer(r)
            self.assertLess(reloj[0], 5)

    def test_un_corte_a_mitad_es_un_error_de_requests(self):
        r = requests.Response()
        r.raw = HTTPResponse(io.BytesIO(b"abc"), headers={"Content-Length": "10"}, preload_content=False, request_method="GET")
        with self.assertRaises(requests.exceptions.RequestException):
            list(utils.trozos(r))

    def test_titulos(self):
        utf = "<title>Gestión de años".encode()
        for datos, titulo in ((b"<title>Iniciar sesi&oacute;n &amp; Gesti&#243;n</title>", "Iniciar sesión & Gestión"),
                              (utf + b"</title>\xff", "Gestión de años"),
                              ("<title>Gestión de años</title>".encode("latin-1"), "Gestión de años"),
                              (b"<title>\x1b[2J\x07Todo  OK&#27;</title>", "[2J Todo OK")):
            self.assertEqual(ai._titulo(ai._texto_cuerpo(_resp(), datos)), titulo)

    def test_redireccion_fuera_escrita_de_otra_manera(self):
        for destino, sale in (("//otro.example/", "redirige_fuera"), ("HTTPS://Otro.example/", "redirige_fuera"),
                              ("/login", "redirige"), ("//www.ejemplo.com/", "redirige")):
            a = _activo(_dominio=DOM, http=[{"url": "https://www.ejemplo.com:443/", "status": 302, "redirect": destino}])
            self.assertEqual(ai.classify_web_state(a, {})["estado"], sale, destino)

    def test_el_registro_no_lleva_codigos_de_terminal(self):
        salida, log = io.StringIO(), logging.getLogger("osint")
        antes = log.handlers[:], log.level, log.propagate
        try:
            with mock.patch.object(sys, "stdout", salida):
                utils.setup_logging()
                log.info("\n«%s»\tfin", "\x1b]0;PWN\x07\x1b[2J\x9bTodo OK")
        finally:
            log.handlers[:], log.level, log.propagate = antes
        self.assertIn("\n«]0;PWN[2JTodo OK»\tfin\n", salida.getvalue())

    def test_una_web_no_lleva_a_la_red_local(self):
        ips = {"www.ejemplo.com": IP, "otro.example": "8.8.4.4", "red.example": "127.0.0.1", "intranet.ejemplo.com": PRIVADA}

        class Adaptador(requests.adapters.BaseAdapter):
            pedidas = []

            def send(self, req, **_kw):
                self.pedidas.append(req.url)
                r = requests.Response()
                r.status_code, r.url, r.request, r.raw = 200, req.url, req, HTTPResponse(io.BytesIO(b"hola"), preload_content=False)
                if req.url.endswith("/ini"):
                    r.status_code, r.headers["Location"] = 302, self.destino
                return r

            def close(self):
                pass
        for origen, destino, sigue in (("www.ejemplo.com", "http://red.example/admin", False), ("www.ejemplo.com", "//otro.example/", True),
                                       ("www.ejemplo.com", "/login", True), ("intranet.ejemplo.com", "http://red.example/", True)):
            Adaptador.pedidas, Adaptador.destino = [], destino
            with mock.patch.object(requests.Session, "get_adapter", return_value=Adaptador()), \
                    mock.patch.object(fingerprint.socket, "getaddrinfo", side_effect=lambda h, *_a: _direcciones(ips[h])):
                r = fingerprint.Fingerprinter._sondear_url(f"http://{origen}/ini", (IP,), 1)
            self.assertEqual((len(Adaptador.pedidas), r["status"]), (2, 200) if sigue else (1, 302), destino)


# ============================================================
# De quién es y qué es cada nombre
# ============================================================
class TestClasificar(ConCarpeta):
    def test_proveedor_por_el_nombre(self):
        s3 = ("AWS", "S3")
        for nombre, sale in (("mi.s3.eu-west-1.amazonaws.com", s3), ("mi.s3-eu-west-1.amazonaws.com", s3),
                             ("mi.s3.dualstack.eu-west-1.amazonaws.com", s3), ("mi.s3.amazonaws.com", s3),
                             ("mi.s3-website-eu-west-1.amazonaws.com", ("AWS", "S3 Website")),
                             ("mi.s3-website.eu-central-1.amazonaws.com", ("AWS", "S3 Website")),
                             ("x.execute-api.eu-west-1.amazonaws.com", ("AWS", "API Gateway")),
                             ("ec2-8-8-8-8.eu-west-1.compute.amazonaws.com", ("AWS", "AWS (genérico)")),
                             ("ec2-8-8-8-8.cn-north-1.compute.amazonaws.com.cn", ("AWS", "AWS (genérico)")),
                             ("www.web.apps.ejemplo.com", None), ("lb.office.compras.ejemplo.com", None),
                             ("www.office.com.ejemplo.com", None), ("ghs.google.com", ("Google", "Google Sites/Workspace")),
                             ("x.web.app.", ("Google", "Firebase Hosting")), ("vps1.ovh.net", ("OVH", "OVHcloud"))):
            self.assertEqual(hosting.provider_from_name(nombre), sale, nombre)

    def test_una_pagina_de_mantenimiento_no_se_guarda_como_rangos(self):
        azure = "https://download.microsoft.com/download/x/ServiceTags_Public_20260101.json"
        bien = {"details.aspx": f'<a href="{azure}">', "ServiceTags": '{"values": [{"properties": {"addressPrefixes": ["20.0.0.0/24"]}}]}',
                "ips-v4": "203.0.113.0/24\n", "ips-v6": "2001:db8::/32\n", "google.csv": "198.51.100.0/24,ES,ES-MD,Madrid,\n",
                "geoip.linode": "# nota\n192.0.2.0/24,ES,ES-MD,Madrid,\n"}
        espera = {"azure": 1, "cloudflare": 2, "digitalocean": 1, "linode": 1}
        caduca = 8 * 86400
        for dias in (("mal", "bien"), ("bien", "mal")):       # el segundo caso: caducada la buena, mejor vieja que ninguna
            with tempfile.TemporaryDirectory() as d:
                for n, dia in enumerate(dias):
                    r = hosting.CloudRanges(d)
                    r.session = mock.Mock()
                    r.session.get.side_effect = lambda url, timeout, dia=dia: _resp(
                        "<html>\nVuelve/luego\n</html>\n<a/b>,x\n" if dia == "mal" and "ServiceTags" not in url else next(v for k, v in bien.items() if k in url))
                    with mock.patch.object(hosting.time, "time", return_value=__import__("time").time() + (n * caduca if dias[0] == "bien" else 0)):
                        cargados = {k: getattr(r, f"_load_{k}")() for k in espera}
                    self.assertEqual(cargados, dict.fromkeys(espera, 0) if (n, dia) == (0, "mal") else espera, (dias, n))

    def test_entorno_tras_una_palabra_corriente(self):
        for host, dominio, sale in (("productstest.ejemplo.com", DOM, "desarrollo"), ("productdev.ejemplo.com", DOM, "desarrollo"),
                                    ("producttest.ejemplo.com", DOM, "desarrollo"), ("latesttest2.ejemplo.com", DOM, "desarrollo"),
                                    ("productosdemo.ejemplo.com", DOM, "desarrollo"), ("detestqa.ejemplo.com", DOM, "desarrollo"),
                                    ("contest.ejemplo.com", DOM, "produccion"), ("productlatest.ejemplo.com", DOM, "produccion"),
                                    ("productos.ejemplo.com", DOM, "produccion"), ("demo-ejemplo.com.mx",) * 2 + ("produccion",),
                                    ("demo.com.uy",) * 2 + ("produccion",), ("www.mi-test.co.id", "mi-test.co.id", "produccion"),
                                    ("staging.ejemplo.com",) * 2 + ("preproduccion",),
                                    ("api.staging.ejemplo.com", "staging.ejemplo.com", "preproduccion")):
            self.assertEqual(entornos.classify_environment(host, dominio)["entorno"], sale, host)

    def test_paquetes_de_una_distribucion(self):
        for cabecera, distro in (("PHP/8.1.2-1ubuntu2.14", "Ubuntu"), ("PHP/7.4.33-1+deb11u5", "Debian"),
                                 ("Apache/2.4.52 (Ubuntu)", "Ubuntu"), ("Apache/2.4.6 (CentOS)", "CentOS"), ("nginx/1.18.0", None),
                                 ("PHP/8.1.2", None), ("PHP/8.1.27-1+ubuntu22.04.1+deb.sury.org+1", None),
                                 ("PHP/7.4.33-1+0~20221108.73+debian11~1.gbp6efb0e", None)):
            t = cve_exploit.tecnologias_de_cabeceras({"activos": [_activo(http=[{"powered_by": cabecera}])]})
            self.assertEqual([x.get("distribucion") for x in t], [distro], cabecera)


# ============================================================
# Fuentes de amenazas y ficheros importados
# ============================================================
class TestAmenazas(ConCarpeta):
    def test_virustotal_conserva_la_reputacion(self):
        t = threat_intel.ThreatIntel.__new__(threat_intel.ThreatIntel)
        t.domain, t.session = DOM, mock.Mock()
        t.session.get.return_value = _resp(RETO)
        self.assertEqual(t._subdominios_virustotal({}), ([], 0, "subdominios: respuesta ilegible"))

    def test_netlas_con_campos_a_null(self):
        n = netlas_intel.Netlas.__new__(netlas_intel.Netlas)
        for ficha, org in (({"whois": {"net": None}}, ""), ({"whois": None, "organization": "O"}, "O"),
                           ({"whois": {"net": {"organization": "R"}}}, "R")):
            with mock.patch.object(n, "_get", return_value={"ports": [{"port": 443}], **ficha}):
                self.assertEqual(n.host(IP)["organizacion"], org)

    def test_incibe_en_mantenimiento(self):
        i = incibe.IncibeCert.__new__(incibe.IncibeCert)
        i.session = mock.Mock()
        for texto, hay in (("Estamos en mantenimiento", None), ("Página no encontrada", False), ("Ficha de CVE-2025-0001", True)):
            i.session.get.return_value = _resp(texto)
            self.assertIs(i._page_exists("CVE-2025-0001"), hay, texto)

    def test_shodan_con_campos_a_null(self):
        info = {"status": "ok", "query_credits": 1}
        for datos, est, encontrados in (({"matches": None, "total": 0}, "ok", 0), ({"matches": None}, "error", None),
                                        ({"matches": [{"ip_str": IP, "ssl": {"cert": None}}, {"ip_str": IP, "ssl": {"cert": {"subject": None}}}],
                                          "total": 2}, "ok", 2)):
            s = shodan_intel.ShodanIntel("x", session=mock.Mock())
            s.unlocked = True
            with mock.patch.object(s, "api_info", return_value=info), mock.patch.object(s, "_get", return_value=_resp(datos=datos)), \
                    mock.patch.object(s, "host_lookup", return_value={"status": "ok", "ip": IP}), \
                    mock.patch.object(shodan_intel.socket, "gethostbyname", return_value=IP):
                r = s.run_domain(DOM)
            f = next(iter(r["search"]["facetas"].values()))
            self.assertEqual((f["estado"], len(f["encontrados"]) if "encontrados" in f else None), (est, encontrados))
            self.assertEqual(estado.comprobado(r), est == "ok")

    def test_un_filtrado_posterior_no_tapa_un_abierto(self):
        def xml(inicio, puerto_estado, servicio=""):
            with open(os.path.join(self.d, f"{inicio}.xml"), "w", encoding="utf-8") as fh:
                fh.write(f"<nmaprun start='{inicio}'><host><status state='up'/><address addr='{IP}' addrtype='ipv4'/><ports>"
                         f"<port protocol='tcp' portid='6379'><state state='{puerto_estado}'/>{servicio}</port></ports></host></nmaprun>")
        xml(1, "filtered")
        xml(2, "open", "<service name='redis' method='probed'/>")
        for despues, queda in (("filtered", "open"), ("closed", "closed")):
            xml(3, despues)
            p = nmap_import.cargar_directorio(self.d)[IP]["tcp"][6379]
            self.assertEqual((p["estado"], p["servicio"]), (queda, "redis"))


if __name__ == "__main__":
    unittest.main()
