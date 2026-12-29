#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tercera revisión, ficheros escritos a mano y mapa DNS: una fila mala que tiraba el resto, lo que se
ignoraba sin decirlo, lo no comprobado contado como roto y el certificado con dos urgencias. Sin red."""

import contextlib
import datetime as dt
import io
import json
import os
import random
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts import resumen_dns  # noqa: E402
from scripts.modules import (ajustes_locales, dns_hygiene as dh, dns_zone, mapa_dns, nmap_import,  # noqa: E402
                             recomendaciones, utils)

DOM, IP, HOY = "ejemplo.com", "203.0.113.5", dt.date(2027, 1, 1)


def _activo(host, dias=None, emisor="Autoridad SA", **kw):
    """Un nombre que funciona; con `dias`, los que le quedan a su certificado."""
    cuando = str(HOY + dt.timedelta(dias or 0))
    tls = {} if dias is None else {
        "comprobado": True, "valido": dias >= 0, "cn": host, "nombres": [host], "caduca_el": cuando, "dias_restantes": dias,
        "emisor": emisor, "cubre_nombre": True,
        "problema": f"CADUCADO el {cuando}" if dias < 0 else f"caduca en {dias} días ({cuando})" if dias <= 15 else ""}
    return {"host": host, "ips": ["8.8.8.8"], "ipv6": [], "cnames": [], "resuelve": True, "estado_dns": "resuelve", "estado_web": "ok",
            "proveedor": "X", "puertos_abiertos": [], "entorno_info": {"entorno": "produccion"}, "tls": tls, **kw}


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = t.name

    def escribe(self, nombre, datos):
        ruta = os.path.join(self.d, nombre)
        os.makedirs(os.path.dirname(ruta), exist_ok=True)
        with open(ruta, "wb") as fh:
            fh.write(datos if isinstance(datos, bytes) else datos.encode("utf-8"))
        return ruta

    @contextlib.contextmanager
    def avisos(self, modulo):
        """Lista con lo que el módulo avisa, ya montado."""
        dicho = []
        with mock.patch.object(modulo.log, "warning", side_effect=lambda m, *a: dicho.append(m % a if a else m)):
            yield dicho


class TestZona(Base):
    def zona(self, texto):
        with self.avisos(dns_zone) as dicho:
            z = dns_zone.load_zone(self.escribe("ejemplo.com.txt", texto), DOM)
        return z, " ".join(dicho)

    def test_una_fila_mala_no_tira_las_demas(self):
        rr = {"Name": "www.ejemplo.com.", "Type": "A", "ResourceRecords": [{"Value": IP}]}
        for caso, texto, hosts in (
                ("csv sin TTL", f"name,type,value,ttl\nwww.ejemplo.com,A,{IP},300\napi.ejemplo.com,A,{IP}\n", ["api", "www"]),
                ("csv sin alias", f"Record name,Record type,Value/Route traffic to,Alias,TTL\nwww.ejemplo.com,A,{IP}\n", ["www"]),
                ("bind con una comilla", f"$ORIGIN ejemplo.com.\nwww IN A {IP}\n\"\napi IN A {IP}\n", ["api", "www"]),
                ("aws con null", json.dumps({"ResourceRecordSets": [dict(rr, Name="x", ResourceRecords=None), None, rr]}), ["www"]),
                ("json con un número", json.dumps([{"name": 5, "type": "A", "value": [7]}, {"name": "www.ejemplo.com", "type": "A", "value": IP}]), ["www"])):
            with self.subTest(caso):
                z, _ = self.zona(texto)
                self.assertEqual([h for h in z.hosts() if h.endswith(DOM) and h[0] != "5"], [f"{h}.ejemplo.com" for h in hosts])
        self.assertIn("1 fila(s) del CSV", self.zona(f"name,type,value\nwww.ejemplo.com,A,{IP}\napi.ejemplo.com,A\n,,\n")[1])

    def test_csv_con_punto_y_coma_o_tabulador(self):
        for sep in ";\t":
            with self.subTest(sep):
                filas = ("nombre", "tipo", "ttl", "valor"), ("www.ejemplo.com", "A", "300", IP), ("ejemplo.com", "TXT", "300", '"v=DMARC1; p=none"')
                z, dicho = self.zona("\r\n".join(sep.join(f) for f in filas))
                self.assertEqual((z.hosts(), z.records[1]["values"], dicho), (["www.ejemplo.com"], ["v=DMARC1; p=none"], ""))
        # Con comas, los «;» de un TXT no cambian el separador.
        z, _ = self.zona(f'name,type,value\nejemplo.com,TXT,"v=DMARC1; p=none; rua=mailto:a@ejemplo.com; pct=100"\nwww.ejemplo.com,A,{IP}\n')
        self.assertEqual(len(z.records), 2)

    def test_ningun_fichero_estropeado_corta_el_escaneo(self):
        buenos = (f"name,type,value,alias,ttl\nwww.ejemplo.com,A,{IP},no,300\n", '$ORIGIN ejemplo.com.\n@ 1h IN TXT "a;b"\nwww AWS ALIAS A x.net. Z no\n',
                  json.dumps({"ResourceRecordSets": [{"Name": "a.ejemplo.com.", "Type": "A", "TTL": 5, "ResourceRecords": [{"Value": IP}]}]}))
        azar = random.Random(7)
        with self.avisos(dns_zone):
            for i in range(1500):
                texto = list(buenos[i % 3])
                for _ in range(azar.randint(1, 4)):
                    texto[azar.randrange(len(texto))] = azar.choice(["", '"', ",", "\n", ";", " ", "null", "{", "\x00"])
                dns_zone.load_zone(self.escribe("ejemplo.com.txt", "".join(texto)), DOM)
        with mock.patch.object(dns_zone, "_reconocer", side_effect=IndexError("raro"), create=True):
            z, dicho = self.zona("x")
        self.assertIsNone(z)
        self.assertIn("ejemplo.com.txt", dicho)

    def test_la_zona_que_no_se_pudo_leer_no_es_una_zona_sin_cargar(self):
        self.escribe("ejemplo.com.csv", "esto no es una zona")
        for carpeta, ilegible in ((self.d, "ejemplo.com.csv"), (os.path.join(self.d, "otra"), None)):
            with self.subTest(ilegible), mock.patch.dict(os.environ, {"DNS_ZONE_DIR": carpeta}):
                h = dh.analizar({"activos": [], "puertos_barridos": 1}, DOM, self.d, self.d, declarados={})
                with open(dh.escribir_txt(h, self.d, DOM, "x"), encoding="utf-8") as fh:
                    txt = fh.read()
                self.assertEqual((h["zona"].get("ilegible"), "SIN COMPARAR. El fichero ejemplo.com.csv" in txt, "zona DNS" in h["consulta"]["motivo"]),
                                 (ilegible, bool(ilegible), bool(ilegible)))

    def test_lo_que_el_dns_no_contesto_no_cuenta_como_roto(self):
        def reg(h):
            return {"name": f"{h}.ejemplo.com", "type": "A", "ttl": 60, "values": [IP], "alias": False, "set_id": "", "absoluto": True}

        def mudo(h, est):
            return _activo(f"{h}.ejemplo.com", ips=[], resuelve=False, estado_dns=est, estado_web="no_resuelve")
        z = dns_zone.DnsZone(DOM, [reg(h) for h in ("api", "nada", "viejo")])
        h = dh.analizar({"activos": [mudo("api", "sin_respuesta"), mudo("viejo", "nxdomain"), mudo("ct", "nxdomain"), mudo("ct2", "sin_respuesta")]},
                        DOM, self.d, self.d, zone=z)
        nombres = {k: [x["host"] if isinstance(x, dict) else x for x in h["zona"].get(k, [])]
                   for k in ("zona_no_resuelve", "zona_sin_comprobar", "fuera_de_zona_muertos", "fuera_de_zona_sin_comprobar")}
        self.assertEqual(nombres, {"zona_no_resuelve": ["viejo.ejemplo.com"], "zona_sin_comprobar": ["api.ejemplo.com", "nada.ejemplo.com"],
                                   "fuera_de_zona_muertos": ["ct.ejemplo.com"], "fuera_de_zona_sin_comprobar": ["ct2.ejemplo.com"]})
        with open(dh.escribir_txt(h, self.d, DOM, "x"), encoding="utf-8") as fh:
            self.assertRegex(fh.read(), r"NO resuelven en vivo +: 1\n.*viejo[^\n]*\n.*SIN COMPROBAR \(no se sabe\) +: 2\n")


class TestListasYConfiguracion(Base):
    def test_en_uso_con_cualquier_separador(self):
        self.escribe("ejemplo.com.lista_en_uso.tsv", "nombre motivo\n# api.ejemplo.net\napi.ejemplo.com\tlo usa la app\npagos.ejemplo.com  lo usa la app\n"
                     "web.ejemplo.com, lo usa\n\"tpv.ejemplo.com\";\"cajas; dos\"\nhttps://tienda.ejemplo.com/ alta\nsolo.ejemplo.com\n"
                     "otro.example\tajeno\nusa la app: vpn.ejemplo.com\n")
        with self.avisos(dns_zone) as dicho:
            en_uso = dns_zone.load_in_use(DOM, self.d)
        self.assertEqual(en_uso, {"api.ejemplo.com": "lo usa la app", "pagos.ejemplo.com": "lo usa la app", "web.ejemplo.com": "lo usa",
                                  "tpv.ejemplo.com": "cajas; dos", "tienda.ejemplo.com": "alta", "solo.ejemplo.com": ""})
        self.assertEqual([d.split("línea ")[1][:2] for d in dicho], ["9:", "10"])

    def test_varios_nombres_en_una_linea_de_en_uso(self):
        self.escribe("ejemplo.com.lista_en_uso.tsv", "app.ejemplo.com, web2.ejemplo.com\nvpn.ejemplo.com  la usa web2.ejemplo.com\n\"tpv.ejemplo.com\";\"\";\"\"\n")
        with self.avisos(dns_zone) as dicho:
            en_uso = dns_zone.load_in_use(DOM, self.d)
        self.assertEqual(set(en_uso), {"app.ejemplo.com", "vpn.ejemplo.com", "tpv.ejemplo.com"})
        self.assertEqual(len(dicho), 1, dicho)
        self.assertIn("línea 1: solo se protege app.ejemplo.com", dicho[0])

    def test_manda_el_rango_mas_concreto(self):
        k = dns_zone.KnownInfra({"ips": {"192.0.2.0/24": {"nombre": "amplio"}}, "rangos": {"192.0.2.0/29": {"nombre": "estrecho"}}})
        self.assertEqual([k.lookup(ip)["nombre"] for ip in ("192.0.2.5", "192.0.2.99")], ["estrecho", "amplio"])

    def test_lo_declarado_en_ips_se_encuentra_o_se_avisa(self):
        for clave, pide, balancea, avisa in (("203.0.113.0/24", IP, False, False), (f"{IP}/32", IP, True, False), ("2001:DB8::10", "2001:db8::10", True, False),
                                             ("2001:db8::10", "2001:DB8:0::10", True, False), ("203.0.113.300", IP, False, True)):
            with self.subTest(clave):
                ruta = self.escribe("infra.json", json.dumps({"ips": {clave: {"nombre": "LB", "tipo": "balanceador"}}}))
                with self.avisos(dns_zone) as dicho:
                    k = dns_zone.load_known_infra(ruta)
                self.assertEqual((bool(k), bool(k.lookup(pide)), bool(k.balancers()), clave in " ".join(dicho)), (not avisa, not avisa, balancea, avisa))

    def _confirma(self, texto):
        ruta = self.escribe("confirmaciones.json", texto) if texto is not None else os.path.join(self.d, "no.json")
        with mock.patch.dict(os.environ, {"CONFIRMACIONES_NMAP": ruta}), self.avisos(nmap_import) as dicho:
            return nmap_import._cargar_confirmaciones(), dicho

    def test_una_confirmacion_mala_no_anula_las_demas(self):
        buena = {"ip": IP, "puerto": 16379, "servicio": "redis", "criticidad": "CRÍTICO"}
        sale = {(IP, "tcp", 16379): {"servicio": "redis", "criticidad": "CRÍTICO"}}
        for mala in ({"ip": IP, "puerto": "161/udp", "nota": "privado"}, {"ip": IP}, {"ip": "x", "puerto": 1}, "suelto", {"ip": IP, "puerto": 70000}):
            with self.subTest(mala):
                conf, dicho = self._confirma(json.dumps([mala, buena]))
                self.assertEqual((conf, len(dicho)), (sale, 1))
                self.assertIn("la fila 1 no se usa", dicho[0])
                self.assertNotIn("privado", dicho[0])
        for texto, espera, avisa in ((json.dumps([buena]).encode("utf-8-sig"), sale, ""), (json.dumps([buena]).encode("utf-16"), sale, ""), (None, {}, "no existe"),
                                     ('[\n{"ip": "x"},\n]', {}, "línea"), ("{}", {}, "lista")):
            with self.subTest(texto):
                conf, dicho = self._confirma(texto)
                self.assertEqual((conf, len(dicho)), (espera, int(bool(avisa))))
                self.assertIn(avisa, " ".join(dicho))

    def test_ajustes_locales_con_bom_o_con_otra_forma(self):
        self.addCleanup(ajustes_locales._leer.cache_clear)
        bueno = '{"puertos": {"9999": ["x", "alto"]}}'
        for texto, puertos, avisa in ((bueno.encode("utf-8-sig"), {9999: ("x", "alto")}, ""), ("[1]", {}, "tiene que ser un objeto"),
                                      ('{"puertos": [9999]}', {}, "«puertos»"), ("{\n\n", {}, "línea"), ("{}", {}, "")):
            with self.subTest(texto), mock.patch.dict(os.environ, {"AJUSTES_LOCALES": self.escribe("a.json", texto)}), self.avisos(ajustes_locales) as dicho:
                ajustes_locales._leer.cache_clear()
                self.assertEqual((ajustes_locales.puertos(), len(dicho)), (puertos, int(bool(avisa))))
                self.assertIn(avisa, " ".join(dicho))

    def test_www_no_es_todo_el_dominio(self):
        for pide, sale, dice in (("www.ejemplo.com", DOM, "en vez de www.ejemplo.com"), (DOM, DOM, ""), ("www.ejemplo.com.es", "ejemplo.com.es", "en vez de"),
                                 ("www.gob.es", "www.gob.es", ""), ("www.es", "www.es", ""), ("vpn.ejemplo.com", "vpn.ejemplo.com", "también administras ejemplo.com")):
            with self.subTest(pide):
                dominio, aviso = utils.dominio_a_analizar(pide)
                self.assertEqual((dominio, bool(aviso)), (sale, bool(dice)))
                self.assertIn(dice, aviso)


class TestCertificados(Base):
    def _mapa(self, acts, **k):
        acciones = dh.clasificar(acts, False, [DOM], declarados={}, barrido_hecho=True, **k)
        return {f["host"]: f for f in mapa_dns.construir({"activos": acts}, {"acciones": acciones}, DOM)}

    def test_la_misma_prisa_que_la_tarea_de_sistemas(self):
        """0 días valía por 99, a 18 días decía «Nada» y lo demás tenía otra urgencia que el Excel de tareas."""
        le = "Let's Encrypt"
        casos = {"hoy": (0, ""), "siete": (7, ""), "trece": (13, ""), "dieciocho": (18, ""), "cuarenta": (40, ""), "sesenta": (60, ""), "solo": (40, le),
                 "tarde": (18, le), "ayer": (-1, ""), "semana": (-7, ""), "viejo": (-18, "")}
        for entorno in ("produccion", "desarrollo"):
            acts = [_activo(f"{h}.ejemplo.com", d, em or "Autoridad SA", entorno_info={"entorno": entorno}) for h, (d, em) in casos.items()]
            inv = {"activos": acts, "dominio": DOM, "certificados_con_problemas": [
                {"host": a["host"], "problema": a["tls"]["problema"]} for a in acts if a["tls"]["problema"]]}
            tareas = {h: r["plazo"] for r in recomendaciones._de_certificados({"inventario": inv}, DOM, str(HOY)) for h in r["hosts"]}
            mapa = {h: f["prioridad"] for h, f in self._mapa(acts).items() if f["codigo"] == "CERT"}
            self.assertEqual(mapa, {h: {"HOY": "URGENTE", "ESTA SEMANA": "ALTA", "ESTE MES": "MEDIA"}[p] for h, p in tareas.items()}, entorno)
            self.assertEqual({casos[h.split(".")[0]][0]: p for h, p in mapa.items() if h != "tarde.ejemplo.com"},
                             {0: "URGENTE", 7: "URGENTE", 13: "ALTA", 18: "ALTA", 40: "MEDIA", -1: "URGENTE", -7: "URGENTE", -18: "ALTA"})

    def test_textos(self):
        acts = [_activo("hoy.ejemplo.com", 0), _activo("tienda.ejemplo.com", 18), _activo("interno.ejemplo.com", ips=["10.0.0.9"]),
                _activo("alias.ejemplo.com", tls=_activo("x.proveedor.example", 18)["tls"])]
        mapa = self._mapa(acts)
        self.assertIn("(hoy)", mapa["hoy.ejemplo.com"]["frase"])
        self.assertEqual((mapa["tienda.ejemplo.com"]["que_hacer"], mapa["alias.ejemplo.com"]["codigo"]), ("Renovar certificado", "OK"))
        self.assertEqual(mapa["interno.ejemplo.com"]["prioridad"], "MEDIA")
        filas = list(mapa.values())
        self.assertIn("3 funcionan hoy", " ".join(mapa_dns.resumen(filas)["frases"]))
        self.assertEqual({c["cn"]: c["estado"] for c in mapa_dns.inventario_certificados(filas)}["tienda.ejemplo.com"], "Caduca pronto")
        html = mapa_dns.html_bloque(filas)
        self.assertIn(">Crítica</span>", html)
        self.assertNotIn(">URGENTE<", html)
        notas = {x["host"]: x.get("nota", "") for x in dh.clasificar(acts, False, [DOM], declarados={})["ok"]}
        self.assertEqual(["renovar" in notas[f"{h}.ejemplo.com"] for h in ("tienda", "alias")], [True, False])

    def test_el_nombre_apagado_sin_nadie_detras_no_corre_prisa(self):
        a = _activo("api.ejemplo.com", -2, estado_web="sin_backend")
        f = self._mapa([a], en_uso={"api.ejemplo.com": "app"})["api.ejemplo.com"]
        self.assertEqual((f["codigo"], f["prioridad"]), ("CERT", "MEDIA"))
        f = self._mapa([_activo("api.ejemplo.com", 60, estado_web="caido"), _activo("web.ejemplo.com", 3, estado_web="caido")])
        self.assertEqual([x["prioridad"] for x in f.values()], ["URGENTE", "ALTA"])     # caído y además caduca en 3 días

    def test_resumen_dns(self):
        acts = [_activo("hoy.ejemplo.com", 0), _activo("tienda.ejemplo.com", 18)]
        h = dh.analizar({"activos": acts, "puertos_barridos": 1}, DOM, self.d, "")
        for que, datos in (("inventario_activos", {"activos": acts}), ("higiene_dns", h)):
            self.escribe(f"ejemplo_com_17-01-2026_08h00/ejemplo_com_{que}_17-01-2026_08h00.json", json.dumps(datos))
        with mock.patch.object(resumen_dns, "OUTPUTS", self.d), contextlib.redirect_stdout(io.StringIO()):
            d = resumen_dns.construir(resumen_dns.descubrir_ejecuciones("17-01-2026"))
            resumen_dns.escribir_txt(os.path.join(self.d, "r.txt"), d, "17-01-2026")
        with open(os.path.join(self.d, "r.txt"), encoding="utf-8") as fh:
            txt = fh.read()
        self.assertIn("[Crítica] RENOVAR CERTIFICADO — hoy.ejemplo.com", txt)
        self.assertNotIn("URGENTE", txt)
        self.assertEqual([(c[1], c[8]) for c in d["certs"]], [("hoy.ejemplo.com", "CERTIFICADO"), ("tienda.ejemplo.com", "CERTIFICADO")])


if __name__ == "__main__":
    unittest.main()
