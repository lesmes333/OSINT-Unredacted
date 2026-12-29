"""Pruebas del área de descubrimiento: resolución DNS, fuentes, zona, correo y BeVigil.

Ninguna sale a Internet: el DNS masivo se prueba contra un servidor falso en
127.0.0.1 y lo demás con dobles.
"""
import base64
import datetime as dt
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.resolver
import dns.rrset

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.modules import bevigil, correo_dns, discovery, dns_async, dns_zone, estado  # noqa: E402
from scripts.modules.correo_dns import AUSENTE, PRESENTE, SIN_RESPUESTA, Respuesta  # noqa: E402

DOM = "ejemplo.com"
IP = "203.0.113.10"
SOA = "ns.ejemplo.com. admin.ejemplo.com. 1 2 3 4 5"


# ============================================================
# Criba asíncrona contra un servidor DNS falso
# ============================================================
class ServidorFalso(threading.Thread):
    """DNS por UDP en 127.0.0.1. `regla(nombre, tipo, nº de veces)` decide la respuesta."""

    def __init__(self, regla):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.puerto = self.sock.getsockname()[1]
        self.regla, self.veces, self.puertos_origen = regla, {}, set()
        self.start()

    def run(self):
        while True:
            try:
                datos, origen = self.sock.recvfrom(2048)
            except OSError:
                return
            q = dns.message.from_wire(datos)
            nombre = q.question[0].name.to_text().rstrip(".").lower()
            tipo = dns.rdatatype.to_text(q.question[0].rdtype)
            self.puertos_origen.add(origen[1])
            self.veces[nombre] = self.veces.get(nombre, 0) + 1
            for r in self.regla(q, nombre, tipo, self.veces[nombre]) or []:
                self.sock.sendto(r, origen)

    def cerrar(self):
        self.sock.close()


def respuesta(q, rcode="NOERROR", ip="", cname="", soa=True, truncada=False):
    r = dns.message.make_response(q)
    r.set_rcode(dns.rcode.from_text(rcode))
    if cname:
        r.answer.append(dns.rrset.from_text(q.question[0].name, 60, "IN", "CNAME", cname))
    if ip:
        r.answer.append(dns.rrset.from_text(q.question[0].name, 60, "IN", "A", ip))
    if soa and not ip:
        r.authority.append(dns.rrset.from_text(DOM + ".", 60, "IN", "SOA", SOA))
    if truncada:
        r.flags |= dns.flags.TC
    return r.to_wire()


class TestCriba(unittest.TestCase):
    def cribar(self, regla, nombres, **kw):
        srv = ServidorFalso(regla)
        self.addCleanup(srv.cerrar)
        kw = {"timeout": 0.2, "qps": 20000, **kw}
        return dns_async.cribar(nombres, ["127.0.0.1"], puerto=srv.puerto, **kw), srv

    def test_solo_descarta_lo_que_seguro_no_existe(self):
        def regla(q, nombre, tipo, n):
            caso = nombre.split(".")[0]
            if caso == "vivo":
                return [respuesta(q, ip=IP)]
            if caso == "colgante":
                return [respuesta(q, "NXDOMAIN", cname="borrado.ejemplo.net.")]
            if caso == "truncada":
                return [respuesta(q, truncada=True, soa=False)]
            if caso == "servfail":
                return [respuesta(q, "SERVFAIL", soa=False)]
            if caso == "mudo":
                return []
            if caso == "vacio":
                return [respuesta(q)]
            if caso == "solo6":
                return [respuesta(q) if tipo == "A" else respuesta(q, ip="", cname="x.ejemplo.net.")]
            return [respuesta(q, "NXDOMAIN")]

        casos = ["vivo", "colgante", "truncada", "servfail", "mudo", "vacio", "solo6", "nada1", "nada2"]
        c, srv = self.cribar(regla, [f"{x}.{DOM}" for x in casos])
        corto = lambda xs: sorted(x.split(".")[0] for x in xs)  # noqa: E731
        self.assertEqual(corto(c.inexistentes), ["nada1", "nada2", "vacio"])
        self.assertEqual(corto(c.por_confirmar), ["colgante", "solo6", "truncada", "vivo"])
        self.assertEqual(corto(c.sin_respuesta), ["mudo", "servfail"])
        self.assertGreater(len(srv.puertos_origen), 1)

    def test_reintenta_lo_que_se_pierde(self):
        c, _ = self.cribar(lambda q, nombre, t, n: [] if n == 1 else [respuesta(q, "NXDOMAIN")],
                           [f"a{i}.{DOM}" for i in range(50)])
        self.assertEqual(len(c.inexistentes), 50)
        self.assertEqual(c.sin_respuesta, [])

    def test_ignora_respuestas_que_no_corresponden(self):
        """Un NXDOMAIN de otra pregunta, o con otro ID, no descarta el nombre."""
        def regla(q, nombre, tipo, n):
            otra = dns.message.make_query("otro.ejemplo.com", "A")
            otra.id = q.id
            mal_id = bytearray(respuesta(q, "NXDOMAIN"))
            mal_id[0] ^= 0xFF
            return [respuesta(otra, "NXDOMAIN"), bytes(mal_id), b"\x00", respuesta(q, ip=IP)]

        c, _ = self.cribar(regla, [f"vivo.{DOM}"])
        self.assertEqual(c.por_confirmar, [f"vivo.{DOM}"])

    def test_una_negativa_sin_soa_necesita_corroborarse(self):
        """Quad9 contesta así a los dominios que bloquea."""
        servidores = [mock.Mock(ip=ip, vivo=True) for ip in ("192.0.2.1", "192.0.2.2")]
        q = dns.message.make_query(f"bloqueado.{DOM}", "A")
        bloqueo, vivo = respuesta(q, "NXDOMAIN", soa=False), respuesta(q, ip=IP)

        def correr(por_ip):
            import asyncio
            for s in servidores:
                async def preguntar(p, t, _ip=s.ip):
                    return por_ip[_ip]
                s.preguntar = preguntar
            return asyncio.run(dns_async._consultar(f"bloqueado.{DOM}", servidores, 1, 3, False))

        for _ in range(8):  # el orden de los resolutores es aleatorio
            self.assertEqual(correr({"192.0.2.1": bloqueo, "192.0.2.2": vivo}), "confirmar")
            self.assertEqual(correr({"192.0.2.1": bloqueo, "192.0.2.2": None}), "confirmar")
        self.assertEqual(correr({"192.0.2.1": bloqueo, "192.0.2.2": bloqueo}), "inexistente")

    def test_si_nadie_contesta_lo_dice(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        puerto = s.getsockname()[1]
        s.close()
        with self.assertRaises(dns_async.CribaNoDisponible):
            dns_async.cribar([f"a.{DOM}"], ["127.0.0.1"], puerto=puerto, timeout=0.1)
        with self.assertRaises(dns_async.CribaNoDisponible):
            dns_async.cribar([f"a.{DOM}"], ["https://dns.ejemplo.net/dns-query"])

    def test_sin_tiempo_no_es_inexistente(self):
        c, _ = self.cribar(lambda q, nombre, t, n: [respuesta(q, "NXDOMAIN")],
                           [f"a{i}.{DOM}" for i in range(300)], qps=100, concurrencia=1, limite_s=0.3)
        self.assertGreater(len(c.sin_respuesta), 200)
        self.assertEqual(len(c.inexistentes) + len(c.sin_respuesta), 300)

    def test_nombres_imposibles_y_con_tildes(self):
        c = dns_async.cribar(["a..ejemplo.com", "x" * 64 + ".ejemplo.com", "ñu.ejemplo.com"], ["127.0.0.1"])
        self.assertEqual(len(c.inexistentes), 2)
        self.assertEqual(c.por_confirmar, ["ñu.ejemplo.com"])


# ============================================================
# Segunda pasada DNS con un resolutor de mentira
# ============================================================
class ResolutorFalso:
    """Imita dns.resolver.Resolver. `tabla(nombre)` → IPs, 'nx', 'mudo', 'bloqueo' o ('cname', destino, IPs)."""
    nameservers = ["192.0.2.1"]

    def __init__(self, tabla):
        self.tabla = tabla
        self.preguntas = []

    def resolve(self, nombre, tipo="A"):
        nombre = str(nombre).rstrip(".")
        self.preguntas.append(nombre)
        r = self.tabla(nombre)
        if r == "mudo":
            raise dns.resolver.LifetimeTimeout(timeout=1, errors=[])
        q = dns.message.make_query(nombre, tipo)
        m = dns.message.make_response(q)
        destino = ""
        if isinstance(r, tuple):
            _, destino, r = r
            m.answer.append(dns.rrset.from_text(nombre + ".", 60, "IN", "CNAME", destino + "."))
        if r in ("nx", "bloqueo"):
            m.set_rcode(dns.rcode.NXDOMAIN)
            if r == "nx":
                m.authority.append(dns.rrset.from_text(DOM + ".", 60, "IN", "SOA", SOA))
            qn = q.question[0].name
            m = dns.message.from_wire(m.to_wire())  # como llega de la red
            raise dns.resolver.NXDOMAIN(qnames=[qn], responses={qn: m})
        if tipo != "A" or not r:
            raise dns.resolver.NoAnswer(response=m)
        ans = mock.MagicMock()
        ans.__iter__.side_effect = lambda: iter(r)
        ans.canonical_name = (destino or nombre) + "."
        return ans


class BaseDescubrimiento(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        limpio = {k: v for k, v in os.environ.items()
                  if not k.startswith(("DNS_", "BEVIGIL", "CERTSPOTTER", "AWS_", "ROUTE53"))}
        p = mock.patch.dict(os.environ, {**limpio, "DNS_ASYNC": "0", "DNS_THREADS": "10",
                                          "DNS_PERMUTATIONS_MAX": "40", "DNS_PLANTILLAS_MAX": "40"}, clear=True)
        p.start()
        self.addCleanup(p.stop)

    def descubridor(self, tabla=None, **kw):
        d = discovery.PassiveDiscovery(DOM, **kw)
        if tabla:
            falso = d.falso = ResolutorFalso(tabla)
            d._thread_resolver = d._make_resolver = lambda: falso
        return d


class TestSegundaPasada(BaseDescubrimiento):
    def test_comodin_que_es_un_cname_colgante(self):
        """`*.ejemplo.com` hacia un destino borrado: antes entraba el diccionario entero."""
        d = self.descubridor(lambda n: ("cname", "borrado.ejemplo.net", "nx"))
        self.assertEqual(d._resolve_labels(["a", "b", "c"], "dns_bruteforce"), 0)
        self.assertEqual(d.subdomains, set())
        self.assertIn(DOM, d.wildcards)

    def test_comodin_que_reparte_ips(self):
        """Las IPs del comodín cambian en cada consulta: se reconoce por el destino."""
        n = iter(range(1, 10 ** 6))
        d = self.descubridor(lambda x: ("cname", "cdn.ejemplo.net", [f"198.51.100.{next(n) % 250}"]))
        self.assertEqual(d._resolve_labels([f"a{i}" for i in range(20)], "dns_bruteforce"), 0)

    def test_nombre_propio_bajo_un_comodin_se_conserva(self):
        d = self.descubridor(lambda x: [IP] if x == f"real.{DOM}" else ["198.51.100.1"])
        self.assertEqual(d._resolve_labels(["real", "inventado"], "dns_bruteforce"), 1)
        self.assertEqual(d.subdomains, {f"real.{DOM}"})

    def test_cname_colgante_bajo_un_comodin_se_conserva(self):
        """Sin IPs no hay nada que comparar con el comodín: es justo el nombre secuestrable."""
        viejo = f"viejo.{DOM}"
        tabla = lambda x: ("cname", "borrado.ejemplo.net", "nx") if x == viejo else ["198.51.100.1"]  # noqa: E731
        self.assertEqual(self.descubridor(tabla, historico=[viejo]).query_historico(), (1, 1))
        d = self.descubridor(tabla, codigo=[viejo, f"inventado.{DOM}"])
        self.assertEqual(d.query_codigo(), (2, 1))
        self.assertEqual((d.subdomains, d.codigo_sin_resolver), ({viejo}, []))

    def test_sin_saber_si_hay_comodin_no_se_afirma(self):
        """La zona no contesta a los nombres inventados (16 letras) pero sí al candidato."""
        d = self.descubridor(lambda x: "mudo" if len(x.split(".")[0]) == 16 else [IP])
        self.assertEqual(d._resolve_labels(["app"], "dns_bruteforce"), 0)
        self.assertEqual(d.consulta_pasos["dns_bruteforce"]["estado"], estado.NO_COMPROBADO)
        # Un nombre ya visto en otro escaneo sí se conserva.
        d.historico = [f"app.{DOM}"]
        self.assertEqual(d.query_historico(), (1, 1))

    def test_bloqueo_de_un_resolutor_no_es_inexistente(self):
        d = self.descubridor(lambda x: "bloqueo")
        d.falso.nameservers = ["192.0.2.9", "192.0.2.1"]

        class Otro(ResolutorFalso):
            def __init__(self, configure=True):
                super().__init__(lambda x: "nx" if len(x.split(".")[0]) == 16
                                 else "bloqueo" if self.nameservers == ["192.0.2.9"] else [IP])

        with mock.patch.object(discovery.dns.resolver, "Resolver", Otro):
            self.assertEqual(d._resolve_labels(["comprometido"], "historico"), 1)

    def test_bloqueo_de_un_nombre_que_solo_tiene_ipv6(self):
        d = self.descubridor(lambda x: "bloqueo")
        d.falso.nameservers = ["192.0.2.9", "192.0.2.1"]

        class Otro(ResolutorFalso):
            def __init__(self, configure=True):
                super().__init__(lambda x: "bloqueo" if self.nameservers == ["192.0.2.9"] else [])

            def resolve(self, nombre, tipo="A"):
                if tipo == "AAAA" and nombre == f"solo6.{DOM}":
                    self.tabla = lambda x: ["2001:db8::1"]
                    return super().resolve(nombre, "A")
                return super().resolve(nombre, tipo)

        with mock.patch.object(discovery.dns.resolver, "Resolver", Otro):
            self.assertEqual(d._resolve_one(f"solo6.{DOM}"), discovery.Resolucion(discovery.EXISTE, ("2001:db8::1",)))
            self.assertEqual(d._resolve_one(f"nada.{DOM}").estado, discovery.NO_EXISTE)

    def test_historico_sin_respuesta_queda_a_la_vista(self):
        d = self.descubridor(lambda x: "mudo" if x == f"b.{DOM}" else "nx" if len(x) > 20 else [IP],
                             historico=[f"a.{DOM}", f"b.{DOM}"])
        self.assertEqual(d.query_historico(), (2, 1))
        self.assertEqual(d.consulta_pasos["historico"]["estado"], estado.PARCIAL)
        self.assertIn("historico", d.source_status)

    def test_codigo_sin_respuesta_no_se_declara_muerto(self):
        d = self.descubridor(lambda x: "mudo" if x.startswith("lento") else "nx",
                             codigo=[f"lento.{DOM}", f"borrado.{DOM}"])
        d.query_codigo()
        self.assertEqual(d.codigo_sin_resolver, [f"borrado.{DOM}"])
        self.assertEqual(d.codigo_sin_comprobar, [f"lento.{DOM}"])

    def test_segundo_nivel_salta_zonas_mudas_y_no_va_en_serie(self):
        cerrojo, a_la_vez, tope = threading.Lock(), 0, 0

        def tabla(x):
            nonlocal a_la_vez, tope
            if x.endswith("mudo.ejemplo.com"):
                return "mudo"
            if len(x.split(".")[0]) == 16:             # la pregunta por un nombre inventado, una por zona
                with cerrojo:
                    a_la_vez += 1
                    tope = max(tope, a_la_vez)
                time.sleep(0.05)
                with cerrojo:
                    a_la_vez -= 1
            return [IP] if x == f"api.z1.{DOM}" else "nx"
        d = self.descubridor(tabla)
        for i in range(12):
            d._add(f"x.z{i}.{DOM}", "crt.sh")
        d._add(f"x.mudo.{DOM}", "crt.sh")
        candidatos, nuevos = d.query_segundo_nivel()
        self.assertEqual(nuevos, 1)
        self.assertGreater(tope, 1)   # en serie sería 1; contar no depende de lo cargada que esté la máquina
        self.assertFalse([p for p in d.falso.preguntas if p == f"www.mudo.{DOM}"])
        self.assertEqual(d.consulta_pasos["segundo_nivel"]["estado"], estado.PARCIAL)
        self.assertIn("mudo.ejemplo.com", d.source_status["segundo_nivel"])

    def test_dns_caido_no_se_queda_insistiendo(self):
        d = self.descubridor(lambda x: "mudo")
        d._resolve_labels([f"a{i}" for i in range(3000)], "dns_bruteforce")
        self.assertLess(len(d.falso.preguntas), 1500)
        self.assertEqual(d.consulta_pasos["dns_bruteforce"]["estado"], estado.NO_COMPROBADO)

    def test_la_criba_no_quita_nombres_y_tiene_respaldo(self):
        os.environ["DNS_ASYNC"] = "1"
        vivos = {f"a7.{DOM}", f"a9.{DOM}"}
        labels = [f"a{i}" for i in range(250)]
        tabla = lambda x: [IP] if x in vivos else "nx"  # noqa: E731
        criba = dns_async.Criba(inexistentes={f"{l}.{DOM}" for l in labels} - vivos,
                                por_confirmar=sorted(vivos))
        with mock.patch.object(dns_async, "cribar", return_value=criba):
            d = self.descubridor(tabla)
            self.assertEqual(d._resolve_labels(labels, "dns_bruteforce"), 2)
            self.assertLess(len(d.falso.preguntas), 20)
        with mock.patch.object(dns_async, "cribar", side_effect=dns_async.CribaNoDisponible("UDP cerrado")):
            d = self.descubridor(tabla)
            self.assertEqual(d._resolve_labels(labels, "dns_bruteforce"), 2)

    def test_registros_del_dominio_sin_respuesta(self):
        d = self.descubridor()

        class Falso(ResolutorFalso):
            def __init__(self, *a, **k):
                super().__init__(lambda x: "mudo")

        with mock.patch.object(discovery.dns.resolver, "Resolver", Falso):
            reg = d.query_dns_records()
        self.assertEqual(reg["MX"], [])            # el contrato no cambia
        self.assertIn("MX", d.dns_records_fallidos)


# ============================================================
# Fuentes externas
# ============================================================
class R:
    def __init__(self, status=200, texto="", datos=None):
        self.status_code, self._d = status, datos
        self.text = texto if datos is None else json.dumps(datos)

    def json(self):
        return json.loads(self.text)


class TestFuentes(BaseDescubrimiento):
    def con(self, *respuestas, **kw):
        """Descubridor cuya sesión devuelve esas respuestas por orden."""
        cola = list(respuestas)
        self.urls = []

        def request(method, url, **k):
            self.urls.append((url, k))
            r = cola.pop(0) if len(cola) > 1 else cola[0]
            if isinstance(r, Exception):
                raise r
            return r

        sesion = lambda *a, **k: types.SimpleNamespace(  # noqa: E731
            request=request, get=None)
        with mock.patch.object(discovery, "make_session", side_effect=sesion):
            d = discovery.PassiveDiscovery(DOM, **kw)
        for s in (d.session, d.session_sin_reintentos):
            s.get = lambda url, _s=s, **k: _s.request("GET", url, **k)
        return d

    def lanzar(self, d, fuente, fn):
        return d._con_fuente(fuente, fn)()

    def test_una_pagina_web_con_codigo_200_no_es_cero(self):
        with mock.patch.object(discovery.time, "sleep"):
            for fuente, metodo in (("crt.sh", "query_crtsh"), ("wayback", "query_wayback"),
                                   ("urlscan", "query_urlscan_search"), ("certspotter", "query_certspotter"),
                                   ("subdomain.center", "query_subdomain_center")):
                d = self.con(R(200, "<html>Temporarily Offline</html>"))
                self.lanzar(d, fuente, getattr(d, metodo))
                self.assertIn(fuente, d.source_status, fuente)

    def test_rapiddns_no_corta_nombres_ajenos(self):
        d = self.con(R(200, "<td>a.ejemplo.com</td><td>b.ejemplo.com.otro.net</td><td>c.ejemplo.com.</td>"
                            "<td>d.ejemplo.community</td>"))
        d.query_rapiddns()
        self.assertEqual(d.subdomains, {"a.ejemplo.com", "c.ejemplo.com"})

    def test_otx_a_medias(self):
        d = self.con(R(200, datos={"passive_dns": [{"hostname": "a.ejemplo.com"}]}), R(429))
        self.lanzar(d, "otx", d.query_otx)
        self.assertNotIn("otx", d.source_status)
        self.assertIn("429", d.source_partial["otx"])

    def test_wayback_recortado(self):
        filas = [["original"]] + [[f"http://a.ejemplo.com/{i}"] for i in range(10000)]
        d = self.con(R(200, datos=filas))
        self.lanzar(d, "wayback", d.query_wayback)
        self.assertIn("wayback", d.source_partial)

    def test_subfinder_con_error_y_con_salida_a_medias(self):
        d = self.descubridor()
        with mock.patch.object(discovery.subprocess, "run",
                               return_value=types.SimpleNamespace(stdout="", stderr="config error", returncode=1)):
            d.query_subfinder()
        self.assertIn("config error", d.source_status["subfinder"])
        d = self.descubridor()
        with mock.patch.object(discovery.subprocess, "run",
                               side_effect=subprocess.TimeoutExpired("subfinder", 90, output=b"a.ejemplo.com\n")):
            d.query_subfinder()
        self.assertEqual(d.subdomains, {"a.ejemplo.com"})
        self.assertIn("subfinder", d.source_partial)

    # ---------- certspotter ----------
    @staticmethod
    def cert(i, nombre, emisor="CA Uno", hasta="2099-01-01T00:00:00Z"):
        return {"id": str(i), "dns_names": [nombre], "issuer": {"friendly_name": emisor},
                "not_before": "2026-01-01T00:00:00Z", "not_after": hasta}

    def test_certspotter_recorre_todas_las_paginas(self):
        d = self.con(R(datos=[self.cert(1, "a.ejemplo.com")]), R(datos=[self.cert(2, "b.ejemplo.com")]), R(datos=[]))
        self.lanzar(d, "certspotter", d.query_certspotter)
        self.assertEqual(d.subdomains, {"a.ejemplo.com", "b.ejemplo.com"})
        self.assertEqual([k["params"].get("after") for _, k in self.urls], [None, "1", "2"])
        self.assertEqual(d.certificados_ct["consulta"]["estado"], estado.OK)

    def test_certspotter_avisa_solo_de_lo_nuevo(self):
        os.environ["CERTSPOTTER_API_KEY"] = "clave-de-prueba"
        d = self.con(R(datos=[self.cert(1, "a.ejemplo.com")]), R(datos=[]), output_dir=self.dir.name)
        self.lanzar(d, "certspotter", d.query_certspotter)
        self.assertEqual(d.certificados_ct["nuevos"], [])      # la primera foto no es novedad
        self.assertEqual(self.urls[0][1]["headers"]["Authorization"], "Bearer clave-de-prueba")
        d = self.con(R(datos=[self.cert(2, "b.ejemplo.com", "CA Rara")]), R(datos=[]), output_dir=self.dir.name)
        self.lanzar(d, "certspotter", d.query_certspotter)
        self.assertEqual(self.urls[0][1]["params"]["after"], "1")
        self.assertEqual([(n["nombres"], n["emisor_nuevo"]) for n in d.certificados_ct["nuevos"]],
                         [(["b.ejemplo.com"], True)])
        self.assertIn("a.ejemplo.com", d.subdomains)           # lo recordado sigue contando

    def test_certspotter_cortado_a_mitad(self):
        d = self.con(R(datos=[self.cert(1, "a.ejemplo.com")]), R(429), output_dir=self.dir.name)
        self.lanzar(d, "certspotter", d.query_certspotter)
        self.assertEqual(d.certificados_ct["consulta"]["estado"], estado.PARCIAL)
        self.assertIn("429", d.source_partial["certspotter"])
        # La foto no estaba completa: lo que llega después no se vende como nuevo.
        d = self.con(R(datos=[self.cert(2, "b.ejemplo.com")]), R(datos=[]), output_dir=self.dir.name)
        self.lanzar(d, "certspotter", d.query_certspotter)
        self.assertEqual(d.certificados_ct["nuevos"], [])

    # ---------- certificado del propio servidor ----------
    PEM = """-----BEGIN CERTIFICATE-----
MIIBizCCATKgAwIBAgIUTgPqNH/nDM/Gak1jL4v5S4SO2l8wCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLZWplbXBsby5jb20wHhcNMjYxMjI0MTEyNTEzWhcNMzYxMjIx
MTEyNTEzWjAWMRQwEgYDVQQDDAtlamVtcGxvLmNvbTBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABJup63gvk8Ad+SfqtWKFBMuN6kXwZAP/lS0I3vflVxOsrUISwCsT
S1H5+z4tuL8PG5aMFiQNl+wn31BoPeDRLG+jXjBcMB0GA1UdDgQWBBTXS58pehHI
se9GR6rTSQIrwb+LHzAPBgNVHRMBAf8EBTADAQH/MCoGA1UdEQQjMCGCC2VqZW1w
bG8uY29tghJvY3VsdG8uZWplbXBsby5jb20wCgYIKoZIzj0EAwIDRwAwRAIgGrCt
WcPe2BmfgJLpJM9kjK2LFTnVSM1cKGKNkEVfsk0CIDdWTVGfY2tt0khrF0aV9QkF
uEfGegRRV9MLUYO+34T6
-----END CERTIFICATE-----
"""

    def test_tls_san_lee_el_certificado_sin_verificar(self):
        der = ssl.PEM_cert_to_DER_cert(self.PEM)
        ssock = mock.MagicMock()
        ssock.__enter__.return_value = ssock
        # Lo que hace Python con CERT_NONE: {} salvo que se pida en binario.
        ssock.getpeercert.side_effect = lambda binary_form=False: der if binary_form else {}
        ctx = mock.MagicMock()
        ctx.wrap_socket.return_value = ssock
        with mock.patch("ssl.create_default_context", return_value=ctx), mock.patch("socket.create_connection"):
            d = self.descubridor()
            d.query_tls_san()
        self.assertEqual(d.subdomains, {"oculto.ejemplo.com"})

    def test_tls_san_sin_conexion_no_es_cero(self):
        with mock.patch("socket.create_connection", side_effect=OSError):
            d = self.descubridor()
            d.query_tls_san()
        self.assertIn("tls_san", d.source_status)

    def test_bevigil_no_gasta_un_credito_en_cada_escaneo(self):
        os.environ["BEVIGIL_API_KEY"] = "x"
        ses = mock.Mock()
        ses.get.return_value = R(datos={"subdomains": ["app.ejemplo.com"]})
        with mock.patch.object(bevigil, "make_session", return_value=ses):
            for _ in range(2):
                d = self.descubridor(output_dir=self.dir.name)
                self.assertEqual(self.lanzar(d, "bevigil", d.query_bevigil), 1)
        self.assertEqual(ses.get.call_count, 1)

    def test_whois_con_un_solo_servidor(self):
        w = types.SimpleNamespace(registrar="R", creation_date=None, expiration_date=None,
                                  name_servers="ns1.ejemplo.net", emails=None)
        with mock.patch.dict(sys.modules, {"whois": types.SimpleNamespace(whois=lambda d: w)}):
            self.assertEqual(self.descubridor().query_whois()["name_servers"], ["ns1.ejemplo.net"])


class TestDescubrimientoCompleto(BaseDescubrimiento):
    FUENTES = ("query_crtsh", "query_certspotter", "query_hackertarget", "query_rapiddns", "query_thc", "query_otx",
               "query_wayback", "query_commoncrawl", "query_dnsdumpster", "query_subfinder", "query_netlas",
               "query_bevigil", "query_urlscan_search", "query_subdomain_center", "query_tls_san")

    def preparar(self, tabla=lambda x: "nx", **kw):
        d = self.descubridor(tabla, **kw)
        for f in self.FUENTES:
            setattr(d, f, lambda: 0)
        d.query_dns_records = lambda: {}
        d.query_whois = lambda: {}
        d._correo_dns = lambda: {}
        d._load_wordlist = lambda: ["www", "vpn"]
        return d

    def test_el_diccionario_va_a_la_vez_que_las_fuentes(self):
        d = self.preparar(lambda x: [IP] if x == f"vpn.{DOM}" else "nx", historico=[f"vpn.{DOM}"])
        orden = []
        d._load_wordlist = lambda: orden.append("diccionario") or ["vpn"]

        def lenta():
            time.sleep(0.3)
            orden.append("fuente")
            return 0
        d.query_crtsh = lenta
        d.discover_subdomains()
        self.assertEqual(orden, ["diccionario", "fuente"])
        # El reparto de méritos no cambia: lo que ya conocía el histórico es suyo.
        self.assertEqual(d.sources[f"vpn.{DOM}"], {"historico"})
        self.assertEqual(d.source_counts["dns_bruteforce"], 0)

    def test_un_fallo_general_no_se_lee_como_cero_subdominios(self):
        d = self.preparar()
        d.discover_subdomains = mock.Mock(side_effect=RuntimeError("roto"))
        r = d.run_all(verificar_actividad=False)
        self.assertFalse(estado.comprobado(r))

    def test_consulta_por_fuente(self):
        d = self.preparar()
        d.query_crtsh = lambda: d._fallo("crt.sh", "HTTP 502") or 0
        d.query_netlas = lambda: d._fallo("netlas", "sin clave (NETLAS_API_KEY)") or 0
        r = d.run_all(verificar_actividad=False)
        self.assertEqual(r["consulta_fuentes"]["crt.sh"]["estado"], estado.NO_COMPROBADO)
        self.assertEqual(r["consulta_fuentes"]["netlas"]["estado"], estado.NO_CONFIGURADO)
        self.assertEqual(r["consulta_fuentes"]["thc"]["estado"], estado.OK)
        self.assertEqual(r["consulta"]["estado"], estado.PARCIAL)
        self.assertIn("crt.sh", r["consulta"]["motivo"])
        self.assertNotIn("netlas", r["consulta"]["motivo"])

    def test_una_fuente_fuera_de_plazo_no_toca_los_resultados(self):
        os.environ["DISCOVERY_BUDGET_S"] = "0.2"
        seguir = threading.Event()
        d = self.preparar()
        acabada = threading.Event()

        def tardona():
            seguir.wait(5)
            d._add("tarde.ejemplo.com", "crt.sh")
            d._fallo("crt.sh", "otra cosa")
            acabada.set()
            return 1
        d.query_crtsh = tardona
        r = d.run_all(verificar_actividad=False)
        seguir.set()
        self.assertTrue(acabada.wait(5))
        self.assertEqual(r["subdomains"], [])
        self.assertEqual(d.subdomains, set())
        self.assertIn("no terminó", d.source_status["crt.sh"])

    def test_fuente_que_nunca_trae_nada(self):
        for i in range(discovery._ESCANEOS_A_CERO):
            d = self.preparar(output_dir=self.dir.name)
            d.query_thc = lambda _d=d: _d._add("a.ejemplo.com", "thc") or 1
            r = d.run_all(verificar_actividad=False)
        fuentes = {x["fuente"]: x["escaneos"] for x in r["fuentes_a_cero"]}
        self.assertEqual(fuentes["tls_san"], discovery._ESCANEOS_A_CERO)
        self.assertNotIn("thc", fuentes)


class TestServicioAbandonado(unittest.TestCase):
    def test_hacen_falta_destino_y_texto(self):
        h = discovery.huella_servicio_abandonado(404, "<Code>NoSuchBucket</Code>")
        r = discovery.servicio_abandonado(["fotos.ejemplo.com.s3.eu-west-1.amazonaws.com."], h)
        self.assertEqual((r["servicio"], r["reclamable"]), ("Amazon S3", "si"))
        self.assertEqual(discovery.servicio_abandonado(["c.storage.googleapis.com"], h)["reclamable"], "no")
        self.assertIsNone(discovery.servicio_abandonado(["lb.eu-west-1.elb.amazonaws.com"], h))
        self.assertIsNone(discovery.servicio_abandonado(["acme.github.io"], h))
        self.assertIsNone(discovery.servicio_abandonado(["acme.github.io"], ""))
        # Un artículo publicado con normalidad que cita el texto no cuenta.
        self.assertEqual(discovery.huella_servicio_abandonado(200, "NoSuchBucket"), "")


# ============================================================
# Zona DNS
# ============================================================
class TestZona(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = d.name

    def fichero(self, nombre, contenido):
        ruta = os.path.join(self.dir, nombre)
        with open(ruta, "wb") as fh:
            fh.write(contenido if isinstance(contenido, bytes) else contenido.encode())
        return ruta

    def test_comodin_de_route53(self):
        z = dns_zone.load_zone(self.fichero("ejemplo.com.json", json.dumps({"ResourceRecordSets": [
            {"Name": "\\052.ejemplo.com.", "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": IP}]},
            {"Name": "a.ejemplo.com.", "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": IP}]}]})), DOM)
        self.assertEqual(z.hosts(), ["a.ejemplo.com"])
        self.assertEqual(z.summary()["comodines"], ["*.ejemplo.com"])
        self.assertFalse(z.summary()["parcial"])

    def test_listado_cortado(self):
        z = dns_zone.load_zone(self.fichero("ejemplo.com.json", json.dumps({"IsTruncated": True, "ResourceRecordSets": [
            {"Name": "a.ejemplo.com.", "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": IP}]}]})), DOM)
        self.assertTrue(z.summary()["parcial"])

    def test_bind(self):
        z = dns_zone.load_zone(self.fichero("ejemplo.com.txt", """$ORIGIN ejemplo.com.
$TTL 3600
@   IN SOA ns1 admin (
        1 ; serie
        2h 3 4 5 )
@   IN MX 10 mail
a   IN A 203.0.113.1
    IN A 203.0.113.2
www 1h IN CNAME a
s1._domainkey IN TXT "v=DKIM1; k=rsa; p=AAAA"
cdn 60 AWS ALIAS A d111.cloudfront.net. ZONA false
"""), DOM)
        self.assertEqual(z.hosts(), ["a.ejemplo.com", "cdn.ejemplo.com", "www.ejemplo.com"])
        self.assertEqual(z.expected("a.ejemplo.com")["ips"], ["203.0.113.1", "203.0.113.2"])
        self.assertEqual(z.expected("www.ejemplo.com")["cnames"], ["a.ejemplo.com"])
        self.assertEqual(z.expected("cdn.ejemplo.com")["alias"], ["d111.cloudfront.net"])
        self.assertEqual(z.mail_hosts(), ["mail.ejemplo.com"])
        txt = [r for r in z.records if r["type"] == "TXT"][0]
        self.assertEqual(txt["values"], ["v=DKIM1; k=rsa; p=AAAA"])
        self.assertEqual([r["ttl"] for r in z.records if r["name"] == "www.ejemplo.com"], [3600])

    def test_csv_con_varios_valores(self):
        z = dns_zone.load_zone(self.fichero(
            "ejemplo.com.csv", 'Record name,Record type,Value/Route traffic to,TTL\n'
                               'a.ejemplo.com,A,"203.0.113.1\n203.0.113.2",300\n'), DOM)
        self.assertEqual(z.expected("a.ejemplo.com")["ips"], ["203.0.113.1", "203.0.113.2"])

    def test_json_cortado_de_la_cli(self):
        entero = json.dumps({"ResourceRecordSets": [
            {"Name": f"a{i}.ejemplo.com.", "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": IP}]}
            for i in range(3)]}, indent=1)
        z = dns_zone.load_zone(self.fichero("ejemplo.com.json", entero[:-60]), DOM)
        self.assertEqual(z.hosts(), ["a0.ejemplo.com", "a1.ejemplo.com"])
        self.assertTrue(z.summary()["parcial"])

    def test_ficheros_de_windows(self):
        datos = json.dumps([{"name": "a.ejemplo.com.", "type": "A", "ttl": "1", "value": IP}])
        for cod in ("utf-8-sig", "utf-16"):
            z = dns_zone.load_zone(self.fichero("ejemplo.com.json", datos.encode(cod)), DOM)
            self.assertEqual((z.hosts(), z.formato), (["a.ejemplo.com"], "route53-consola"))
        ruta = self.fichero("ejemplo.com.lista_x.tsv", "primero.ejemplo.com\n".encode("utf-8-sig"))
        self.assertEqual(dns_zone.load_host_list(ruta, DOM), ["primero.ejemplo.com"])

    def test_lista_no_pierde_nombres_que_parecen_cabecera(self):
        ruta = self.fichero("ejemplo.com.lista_x.tsv", "nombre\testado\nnames.ejemplo.com\tok\nnombre.ejemplo.com\tok\n")
        self.assertEqual(dns_zone.load_host_list(ruta, DOM), ["names.ejemplo.com", "nombre.ejemplo.com"])

    def test_no_coge_la_zona_de_otro_dominio(self):
        self.fichero("ejemplo.com.json", "[]")
        self.fichero("ejemplo.com.ar.json", "[]")
        self.assertIsNone(dns_zone.find_zone_file("ejemplo.co", self.dir))
        os.utime(os.path.join(self.dir, "ejemplo.com.json"), (1, 1))
        self.assertTrue(dns_zone.find_zone_file(DOM, self.dir).endswith("/ejemplo.com.json"))
        self.fichero("ejemplo.com.route53.json", "[]")
        self.assertTrue(dns_zone.find_zone_file(DOM, self.dir).endswith("route53.json"))


class TestRoute53(unittest.TestCase):
    NS = 'xmlns="https://route53.amazonaws.com/doc/2013-04-01/"'

    def test_firma_oficial_de_aws(self):
        """Vector «get-vanilla» del juego de pruebas público de Signature v4."""
        _, cab = dns_zone.firmar_sigv4(
            "GET", "example.amazonaws.com", "/", {}, {}, "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "us-east-1", "service",
            dt.datetime(2015, 8, 30, 12, 36, tzinfo=dt.timezone.utc))
        self.assertTrue(cab["authorization"].endswith(
            "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"))

    def cliente(self, respuestas):
        self.pedidas = []

        def get(url, headers=None, timeout=None):
            self.pedidas.append(url.split("amazonaws.com", 1)[1])
            r = respuestas(self.pedidas[-1])
            status, xml = r if isinstance(r, tuple) else (200, r)
            return types.SimpleNamespace(status_code=status, text=xml, content=xml.encode())
        return dns_zone.Route53("AK", "secreto", session=types.SimpleNamespace(get=get), pausa=0)

    @staticmethod
    def rr(nombre, tipo, *valores):
        return (f"<ResourceRecordSet><Name>{nombre}.</Name><Type>{tipo}</Type><TTL>60</TTL><ResourceRecords>"
                + "".join(f"<ResourceRecord><Value>{v}</Value></ResourceRecord>" for v in valores)
                + "</ResourceRecords></ResourceRecordSet>")

    def _api(self, url):
        zona = lambda i, n, privada="false": (  # noqa: E731
            f"<HostedZone><Id>/hostedzone/{i}</Id><Name>{n}.</Name>"
            f"<Config><PrivateZone>{privada}</PrivateZone></Config></HostedZone>")
        if "/rrset" not in url:
            if "marker=" not in url:
                return (f"<R {self.NS}><HostedZones>{zona('ZPRIV', DOM, 'true')}{zona('Z1', DOM)}</HostedZones>"
                        "<IsTruncated>true</IsTruncated><NextMarker>Z2</NextMarker></R>")
            return (f"<R {self.NS}><HostedZones>{zona('Z2', 'dev.' + DOM)}{zona('Z3', 'vieja.' + DOM)}"
                    "</HostedZones><IsTruncated>false</IsTruncated></R>")
        if "/Z2/" in url:
            cuerpo = self.rr("dev." + DOM, "NS", "ns-dev.ejemplo.net.") + self.rr("api.dev." + DOM, "A", IP)
        elif "/Z3/" in url:
            cuerpo = self.rr("vieja." + DOM, "NS", "ns-otro.ejemplo.net.") + self.rr("x.vieja." + DOM, "A", IP)
        elif "name=" not in url:
            cuerpo = (self.rr("\\052." + DOM, "A", IP) + self.rr("dev." + DOM, "NS", "ns-dev.ejemplo.net.")
                      + self.rr("vieja." + DOM, "NS", "ns-cambiado.ejemplo.net."))
            return (f"<R {self.NS}><ResourceRecordSets>{cuerpo}</ResourceRecordSets><IsTruncated>true</IsTruncated>"
                    f"<NextRecordName>w.{DOM}.</NextRecordName><NextRecordType>A</NextRecordType></R>")
        else:
            cuerpo = (f"<ResourceRecordSet><Name>w.{DOM}.</Name><Type>A</Type><AliasTarget><HostedZoneId>Z</HostedZoneId>"
                      "<DNSName>lb.ejemplo.net.</DNSName><EvaluateTargetHealth>false</EvaluateTargetHealth>"
                      "</AliasTarget></ResourceRecordSet>")
        return f"<R {self.NS}><ResourceRecordSets>{cuerpo}</ResourceRecordSets><IsTruncated>false</IsTruncated></R>"

    def test_descarga_paginada_y_subzonas_delegadas(self):
        with tempfile.TemporaryDirectory() as d:
            r = dns_zone.actualizar_zona_route53(DOM, d, self.cliente(self._api))
            self.assertEqual(r["consulta"]["estado"], estado.OK)
            self.assertEqual(os.stat(r["ruta"]).st_mode & 0o777, 0o600)
            z = dns_zone.load_zone(dns_zone.find_zone_file(DOM, d), DOM)
        self.assertEqual(z.hosts(), ["api.dev.ejemplo.com", "w.ejemplo.com"])
        self.assertEqual(z.expected("w.ejemplo.com")["alias"], ["lb.ejemplo.net"])
        self.assertTrue(any("name=w.ejemplo.com.&type=A" in u for u in self.pedidas))

    def test_un_fallo_no_borra_la_copia_anterior(self):
        def api(url):
            if "/rrset" in url and "name=" in url:
                return 403, "<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>"
            return self._api(url)
        with tempfile.TemporaryDirectory() as d:
            ruta = os.path.join(d, "ejemplo.com.route53.json")
            with open(ruta, "w") as fh:
                fh.write("anterior")
            r = dns_zone.actualizar_zona_route53(DOM, d, self.cliente(api))
            with open(ruta) as fh:
                self.assertEqual(fh.read(), "anterior")
        self.assertEqual(r["consulta"]["estado"], estado.NO_COMPROBADO)
        self.assertIn("AccessDenied", r["consulta"]["motivo"])

    def test_apagado_por_defecto(self):
        with mock.patch.dict(os.environ, {"ROUTE53_ZONAS": ""}), \
                mock.patch.object(dns_zone, "make_session", side_effect=AssertionError("no debe conectar")):
            self.assertEqual(dns_zone.actualizar_zona_route53(DOM)["consulta"]["estado"], estado.OMITIDO)


# ============================================================
# BeVigil
# ============================================================
class TestBeVigil(BaseDescubrimiento):
    def lanzar(self, api, **kw):
        ses = mock.Mock()
        ses.get.side_effect = lambda url, **k: api(url)
        with mock.patch.object(bevigil, "make_session", return_value=ses):
            b = bevigil.BeVigil(DOM, "clave", cache_dir=os.path.join(self.dir.name, "c"), max_credits=9, **kw)
            return b.run_all()

    def test_lee_los_activos_de_la_app(self):
        activos = {"package_id": "x", "assets": {
            "host": ["api.ejemplo.com", "pagos.ejemplo.net", "8.8.8.8", "10.0.0.1"],
            "rest_api": ["https://api.ejemplo.com/v1"], "url": ["https://pagos.ejemplo.net/"],
            "email": ["soporte@ejemplo.net"], "firebase_url": ["https://acme.firebaseio.com"]}}

        def api(url):
            if url.endswith("/apps/"):
                return R(datos={"packages": [{"package_id": "com.ejemplo.app"}, {"package_id": "net.mapas.tiendas"}]})
            return R(datos=activos) if "all-assets" in url else R(404)
        r = self.lanzar(api)
        propia, ajena = r["apps"]
        self.assertEqual(r["hosts_propios"], ["api.ejemplo.com"])
        self.assertEqual(r["hosts_terceros"], ["pagos.ejemplo.net"])
        self.assertEqual((r["ips"], r["firebase"]), (["8.8.8.8"], ["https://acme.firebaseio.com"]))
        # Una app ajena que nos menciona no nos carga sus hosts ni sus correos.
        self.assertTrue(propia["propia"] and not ajena["propia"])
        self.assertEqual((ajena["hosts"], ajena["emails"], ajena["urls"]), (["api.ejemplo.com"], [], []))
        self.assertEqual(r["consulta"]["estado"], estado.OK)

    def test_error_de_red_no_es_cero_apps(self):
        def api(url):
            raise ConnectionError("sin red")
        r = self.lanzar(api)
        self.assertEqual(r["status"], "error")
        self.assertEqual(r["consulta"]["estado"], estado.NO_COMPROBADO)

    def test_sin_creditos_es_parcial(self):
        r = self.lanzar(lambda url: R(datos={"packages": []}) if url.endswith("/apps/") else R(402))
        self.assertEqual(r["consulta"]["estado"], estado.PARCIAL)
        self.assertIn("402", r["consulta"]["motivo"])

    def test_dominios_com_mx_no_hacen_propia_cualquier_app(self):
        with mock.patch.object(bevigil, "make_session"):
            b = bevigil.BeVigil("acme.com.mx", "x", cache_dir=self.dir.name)
        self.assertFalse(b._es_app_propia({"package_id": "com.otra.app"}))
        self.assertTrue(b._es_app_propia({"package_id": "com.acme.app"}))


# ============================================================
# Protección del correo
# ============================================================
def rsa_publica(bits):
    """Clave pública RSA con la forma correcta y un módulo de relleno."""
    def tlv(t, b):
        n = len(b)
        return bytes([t]) + (bytes([n]) if n < 128 else bytes([0x82]) + struct.pack("!H", n)) + b

    def entero(v):
        return tlv(2, v.to_bytes(v.bit_length() // 8 + 1, "big"))
    clave = tlv(0x30, entero((1 << (bits - 1)) | 1) + entero(65537))
    return base64.b64encode(tlv(0x30, bytes.fromhex("300d06092a864886f70d0101010500")
                                + tlv(3, b"\0" + clave))).decode()


class TestCorreo(unittest.TestCase):
    def analizar(self, registros, politica=(None, "HTTP 404"), selectores=("s1", "s2")):
        def consultar(nombre, tipo):
            v = registros.get((nombre, tipo))
            if v is None:
                return Respuesta(AUSENTE)
            if v == SIN_RESPUESTA:
                return Respuesta(SIN_RESPUESTA)
            return Respuesta(PRESENTE, tuple([v] if isinstance(v, str) else v))
        return correo_dns.analizar_correo_dns(DOM, consultar, selectores, lambda d: politica)

    def base(self, **extra):
        r = {(DOM, "MX"): "10 mail.ejemplo.com.", (DOM, "TXT"): ["otra cosa", "v=spf1 ip4:203.0.113.0/24 -all"],
             (f"_dmarc.{DOM}", "TXT"): "v=DMARC1; p=reject; rua=mailto:d@ejemplo.com"}
        r.update(extra.pop("mas", {}))
        return r

    def avisos(self, r, control):
        return [p["prioridad"] for p in r["problemas"] if p["control"] == control]

    def test_protegido(self):
        r = self.analizar(self.base())
        self.assertEqual(r["suplantable"], "no")
        self.assertEqual(self.avisos(r, "DMARC") + self.avisos(r, "SPF"), [])
        self.assertEqual(r["consulta"]["estado"], estado.OK)

    def test_dmarc_que_no_protege(self):
        casos = {"v=DMARC1; p=none; rua=mailto:a@ejemplo.com": "solo_vigila",
                 "v=DMARC1; rua=mailto:a@ejemplo.com": "solo_vigila",          # sin p equivale a none
                 "v=DMARC1; p=quarantine; t=y; rua=mailto:a@ejemplo.com": "solo_vigila",
                 "p=reject; v=DMARC1": "falta"}                                # v tiene que ir primero
        for registro, esperado in casos.items():
            r = self.analizar(self.base(mas={(f"_dmarc.{DOM}", "TXT"): registro}))
            self.assertEqual((r["controles"]["dmarc"]["estado"], r["suplantable"]), (esperado, "si"), registro)
            self.assertIn("Alta", self.avisos(r, "DMARC"))
        r = self.analizar(self.base(mas={(f"_dmarc.{DOM}", "TXT"): ["v=DMARC1; p=reject", "v=DMARC1; p=none"]}))
        self.assertEqual(r["controles"]["dmarc"]["estado"], "error")

    def test_dmarc_en_pruebas_baja_un_nivel(self):
        r = self.analizar(self.base(mas={(f"_dmarc.{DOM}", "TXT"): "v=DMARC1; p=reject; t=y; rua=mailto:a@ejemplo.com"}))
        self.assertEqual((r["controles"]["dmarc"]["politica_efectiva"], r["suplantable"]), ("quarantine", "en_parte"))

    def test_sin_respuesta_no_genera_avisos(self):
        r = self.analizar({k: SIN_RESPUESTA for k in
                           [(DOM, t) for t in ("MX", "TXT", "DS", "DNSKEY", "CAA")]
                           + [(f"{n}.{DOM}", "TXT") for n in ("_dmarc", "_mta-sts", "_smtp._tls",
                                                              "s1._domainkey", "s2._domainkey")]})
        self.assertEqual(r["problemas"], [])
        self.assertEqual(r["suplantable"], "sin_comprobar")
        self.assertFalse(estado.comprobado(r))

    def test_informes_a_otro_dominio_sin_permiso(self):
        registro = {(f"_dmarc.{DOM}", "TXT"): "v=DMARC1; p=reject; rua=mailto:x@informes.example"}
        r = self.analizar(self.base(mas=registro))
        self.assertEqual(r["controles"]["dmarc"]["informes_sin_permiso"], ["informes.example"])
        registro[(f"{DOM}._report._dmarc.informes.example", "TXT")] = "v=DMARC1"
        self.assertEqual(self.analizar(self.base(mas=registro))["controles"]["dmarc"]["informes_sin_permiso"], [])

    def spf(self, texto, **mas):
        return self.analizar(self.base(mas={(DOM, "TXT"): texto, **mas.get("mas", {})}))

    def test_spf(self):
        for texto, est in (("v=spf1 +all", "abierto"), ("v=spf1 all", "abierto"), ("v=spf1 ip4:203.0.113.1", "debil"),
                           ("v=spf1 a mx ~all", "ok"), (["v=spf1 -all", "v=spf1 ~all"], "error"),
                           ("v=spf10 -all", "falta")):
            self.assertEqual(self.spf(texto)["controles"]["spf"]["estado"], est, texto)
        r = self.spf("v=spf1 +all")
        self.assertEqual((r["suplantable"], self.avisos(r, "SPF")), ("si", ["Crítica"]))

    def test_spf_cuenta_las_consultas_de_los_include(self):
        mas = {("inc.example", "TXT"): "v=spf1 " + " ".join(f"a:h{i}.example" for i in range(10)) + " -all"}
        s = self.spf("v=spf1 include:inc.example -all", mas=mas)["controles"]["spf"]
        self.assertEqual((s["consultas_dns"], s["limite_superado"], s["estado"]), (11, True, "error"))
        # Lo que va detrás de «all» no se evalúa.
        s = self.spf("v=spf1 -all include:inc.example", mas=mas)["controles"]["spf"]
        self.assertEqual((s["consultas_dns"], s["estado"]), (0, "ok"))

    def test_spf_con_include_roto_abierto_o_mudo(self):
        self.assertEqual(self.spf("v=spf1 include:nada.example -all")["controles"]["spf"]["includes_rotos"], ["nada.example"])
        s = self.spf("v=spf1 include:x.example -all", mas={("x.example", "TXT"): "v=spf1 +all"})
        self.assertEqual(s["suplantable"], "si")
        s = self.spf("v=spf1 include:x.example -all", mas={("x.example", "TXT"): SIN_RESPUESTA})["controles"]["spf"]
        self.assertEqual((s["estado"], s["consulta"]["estado"]), ("ok", estado.PARCIAL))
        s = self.spf("v=spf1 include:ejemplo.com -all")["controles"]["spf"]     # se incluye a sí mismo
        self.assertEqual(s["estado"], "error")

    def test_spf_que_abre_por_rangos(self):
        inc = {("p.example", "TXT"): "v=spf1 ip4:0.0.0.0/0 -all"}
        for texto in ("v=spf1 ip4:0.0.0.0/0 -all", "v=spf1 ip4:0.0.0.0/1 ip4:128.0.0.0/1 -all", "v=spf1 ip6:::/0 -all",
                      "v=spf1 ip6:2000::/3 ~all", "v=spf1 include:p.example -all", "v=spf1 redirect=p.example"):
            r = self.spf(texto, mas=inc)
            self.assertEqual((r["controles"]["spf"]["estado"], r["suplantable"]), ("abierto", "si"), texto)
        for texto in ("v=spf1 ip4:203.0.113.0/24 ip4:198.51.100.7 ip6:2001:db8::/32 -all", "v=spf1 -ip4:0.0.0.0/0 ~all",
                      "v=spf1 -all ip4:0.0.0.0/0", "v=spf1 ?include:p.example -all"):
            self.assertEqual(self.spf(texto, mas=inc)["controles"]["spf"]["estado"], "ok", texto)
        self.assertNotIn("+all", next(p["texto"] for p in self.spf("v=spf1 ip4:0.0.0.0/0 -all")["problemas"]
                                      if p["control"] == "SPF"))

    def test_spf_con_un_termino_mal_escrito_no_vale(self):
        """RFC 7208, 4.6: un error de sintaxis en cualquier sitio invalida el registro entero."""
        for malo in ("ipv4:192.0.2.1", "ip4:192.0.2.300", "ip4:192.0.2.0/33", "ip6:192.0.2.1", "ip4:", "192.0.2.1"):
            s = self.spf(f"v=spf1 {malo} -all")["controles"]["spf"]
            self.assertEqual(s["estado"], "error", malo)
            self.assertIn(malo, s["detalle"])
        self.assertEqual(self.spf("v=spf1 -all ipv4:192.0.2.1")["controles"]["spf"]["estado"], "error")
        self.assertEqual(self.spf("v=spf1 include:x.example -all", mas={("x.example", "TXT"): "v=spf1 foo -all"})
                         ["controles"]["spf"]["estado"], "error")
        # Un modificador desconocido (nombre=valor) se ignora: no es un error.
        self.assertEqual(self.spf("v=spf1 mx exp=e.example otro=1 a/24 MX//64 -all")["controles"]["spf"]["estado"], "ok")

    def test_dkim(self):
        r = self.analizar(self.base(mas={(f"s1._domainkey.{DOM}", "TXT"): "v=DKIM1; k=rsa; p=" + rsa_publica(2048),
                                         (f"s2._domainkey.{DOM}", "TXT"): "v=DKIM1; p="}))
        s1, s2 = r["controles"]["dkim"]["selectores"]
        self.assertEqual((s1["bits"], s1["revocada"], s2["revocada"]), (2048, False, True))
        r = self.analizar(self.base(mas={(f"s1._domainkey.{DOM}", "TXT"): "k=rsa; p=" + rsa_publica(512)}))
        self.assertEqual(self.avisos(r, "DKIM"), ["Alta"])

    def test_dkim_no_encontrado_no_es_un_problema(self):
        r = self.analizar(self.base())
        self.assertEqual(r["controles"]["dkim"]["estado"], "no_encontrado")
        self.assertEqual(self.avisos(r, "DKIM"), [])

    def test_dkim_con_comodin(self):
        """`*._domainkey` contesta a todo: no demuestra que ese selector exista."""
        def consultar(nombre, tipo):
            return (Respuesta(PRESENTE, ("v=DKIM1; p=" + rsa_publica(1024),)) if "_domainkey" in nombre
                    else Respuesta(AUSENTE))
        r = correo_dns._dkim(DOM, consultar, ["s1"])
        self.assertEqual(r["selectores"], [])

    def test_mta_sts_dnssec_caa(self):
        mas = {(f"_mta-sts.{DOM}", "TXT"): "v=STSv1; id=1", (f"_smtp._tls.{DOM}", "TXT"): "v=TLSRPTv1; rua=mailto:a@ejemplo.com",
               (DOM, "DNSKEY"): "257 3 13 AAAA", (DOM, "CAA"): ['0 issue "ca.example"', '0 iodef "mailto:a@ejemplo.com"']}
        c = self.analizar(self.base(mas=mas), politica=("version: STSv1\r\nmode: testing\r\nmx: *.ejemplo.com\r\nmax_age: 86400\r\n", ""))["controles"]
        self.assertEqual([c[k]["estado"] for k in ("mta_sts", "tls_rpt", "dnssec", "caa")], ["debil", "ok", "debil", "ok"])
        self.assertEqual(c["caa"]["emisores"], ["ca.example"])
        mas[(DOM, "DS")] = "1 13 2 AA"
        c = self.analizar(self.base(mas=mas), politica=(None, "HTTP 404"))["controles"]
        self.assertEqual((c["dnssec"]["estado"], c["mta_sts"]["estado"]), ("ok", "error"))


if __name__ == "__main__":
    unittest.main()
