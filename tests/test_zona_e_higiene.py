#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Zona DNS, infraestructura conocida, higiene y mapa: lo que se perdía sin decirlo, lo que se daba por
comprobado sin estarlo y el registro equivocado que se mandaba borrar. Sin red y con datos inventados."""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts import resumen_dns  # noqa: E402
from scripts.modules import dns_hygiene as dh, dns_zone, estado, mapa_dns  # noqa: E402

DOM, IP = "ejemplo.com", "203.0.113.1"
VACIO = {"ips": [], "ipv6": [], "cnames": [], "estado_dns": "nxdomain", "nxdomain": True}


def _activo(host="www.ejemplo.com", ips=("8.8.8.8",), **kw):
    return {"host": host, "ips": list(ips), "ipv6": [], "resuelve": bool(ips), "estado_dns": "resuelve" if ips else "nxdomain",
            "proveedor": "X", "puertos_abiertos": [], "tls": {}, "estado_web": "ok" if ips else "no_resuelve", "cnames": [],
            "fuentes": ["crt.sh"], **kw}


def _colgante(host, destino):
    return _activo(host, (), cnames=[destino], cname_colgante=True, estado_dns="cname_colgante")


class ConCarpeta(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = t.name

    def _escribe(self, *ruta, datos):
        ruta = os.path.join(self.d, *ruta)
        os.makedirs(os.path.dirname(ruta), exist_ok=True)
        with open(ruta, "wb") as fh:
            fh.write(datos if isinstance(datos, bytes) else datos.encode("utf-8"))
        return ruta


class TestZona(ConCarpeta):
    def _zona(self, texto, avisa=None):
        """La zona cargada. `avisa`: lo que tiene que decir el aviso ("" = ninguno)."""
        ruta = self._escribe("ejemplo.com.txt", datos=texto)
        with mock.patch.object(dns_zone.log, "warning") as w:
            z = dns_zone.load_zone(ruta, DOM)
        dicho = " ".join(str(c.args[0]) for c in w.call_args_list)
        if avisa is not None:
            self.assertTrue(avisa in dicho if avisa else not dicho, dicho)
        return z

    def test_nombres_sin_el_dominio(self):
        csv = "name,type,ttl,value\n"
        for texto, hosts in (
                (csv + f"@,A,300,{IP}\nwww,A,300,{IP}\napi.dev,A,300,{IP}\n", ["api.dev.ejemplo.com", DOM, "www.ejemplo.com"]),
                (json.dumps([{"name": "www", "type": "A", "value": IP}, {"name": "@", "type": "A", "value": IP}]), [DOM, "www.ejemplo.com"]),
                (csv + f"ejemplo.com,A,300,{IP}\nwww,A,300,{IP}\n", [DOM, "www.ejemplo.com"])):
            z = self._zona(texto, avisa="")
            self.assertEqual((z.hosts(), z.summary()["parcial"]), (hosts, False), texto)
        z = self._zona(csv + "@,MX,300,10 mail\nmail,A,300,203.0.113.3\nwww,CNAME,300,@\nviejo,CNAME,300,x.azurewebsites.net\n")
        self.assertEqual([z.expected(f"{h}.ejemplo.com")["cnames"] for h in ("www", "viejo")], [[DOM], ["x.azurewebsites.net"]])
        self.assertEqual(z.mail_hosts(), ["mail.ejemplo.com"])
        # Un nombre que la zona trae no puede salir como «gestionado en otro DNS».
        self.assertEqual(dh.cruzar_con_zona([_activo()], z, {})["fuera_de_zona_vivos"], [])

    def test_la_zona_de_otro_dominio_no_se_da_por_buena(self):
        for nombres in (("www.ejemplo.net", "ejemplo.net"), ("www.ejemplo.net.", "ejemplo.net.")):
            z = self._zona("name,type,value\n" + "".join(f"{n},A,{IP}\n" for n in nombres), avisa="otro dominio")
            self.assertEqual((z.hosts(), z.summary()["parcial"]), ([], True))

    def test_bind_con_lineas_que_no_se_leen_es_parcial(self):
        base = f"$ORIGIN ejemplo.com.\n@ IN A {IP}\n"
        for extra, parcial in (("$INCLUDE otros.zone\n", True), ("$GENERATE 1-3 nodo$ A 203.0.113.$\n", True), ("$TTL 300\n", False),
                               ('t IN TXT "usa $INCLUDE otros"\n', False)):
            z = self._zona(base + extra, avisa="$INCLUDE" if parcial else "")
            self.assertEqual(z.summary()["parcial"], parcial, extra)

    def test_bind_el_registro_sin_nombre_es_del_ultimo_que_salio(self):
        z = self._zona(f"$ORIGIN ejemplo.com.\nwww IN A {IP}\napp IN DNAME otro.example.\n    IN A 203.0.113.9\n"
                       "b IN TYPE65534 \\# 1 00\n  IN A 203.0.113.7\n")
        self.assertEqual({h: z.expected(h)["ips"] for h in z.hosts()},
                         {"www.ejemplo.com": [IP], "app.ejemplo.com": ["203.0.113.9"], "b.ejemplo.com": ["203.0.113.7"]})

    def test_bind_sin_clase_o_en_minusculas(self):
        for texto, hosts in ((f"@ A {IP}\nwww 300 A 203.0.113.2\n", [DOM, "www.ejemplo.com"]), (f"www in a {IP}\n", ["www.ejemplo.com"]),
                             (f"www.ejemplo.com. 300 A {IP}\n", ["www.ejemplo.com"]),
                             ("$TTL 300\nwww CNAME ejemplo.net.\n", ["www.ejemplo.com"])):
            self.assertEqual(self._zona(texto, avisa="").hosts(), hosts, texto)
        for no_es in ("voy a casa\n", "mira el txt de ejemplo\nel txt de ejemplo\n", "www\tA\t300\t203.0.113.2\n", f"www.ejemplo.com\tA\t{IP}\n"):
            self.assertIsNone(self._zona(no_es, avisa="no se reconoció"), no_es)


class TestInfraConocida(ConCarpeta):
    def _infra(self, datos, avisa=""):
        ruta = self._escribe("i1.json", datos=datos)
        with mock.patch.object(dns_zone.log, "warning") as w:
            infra = dns_zone.load_known_infra(ruta)
        dicho = " ".join(str(c.args[0]) for c in w.call_args_list)
        self.assertTrue("i1.json" in dicho and avisa in dicho if avisa else not dicho, dicho)
        return infra

    def test_formas_de_escribirla(self):
        for datos, avisa in (('{"ips": ["203.0.113.1"]}', ""), ('{"rangos": ["203.0.113.0/24"]}', ""),
                             ('{"ips": {"203.0.113.1": {}, "_comentario": "mías"}}', ""),
                             ('{"ips": {"203.0.113.1": {}}}'.encode("utf-16"), ""), ('{"ips": {"203.0.113.1": {}}}'.encode("utf-8-sig"), ""),
                             ('{"ips": {"203.0.113.1": {}, "203.0.113.2": "LB"}}', "«ips»")):
            self.assertIsNotNone(self._infra(datos, avisa).lookup(IP), datos)

    def test_lo_que_no_vale_se_dice_y_no_corta_el_escaneo(self):
        for datos in ('[{"ip": "203.0.113.1"}]', '{"ips": "203.0.113.1"}', '{"203.0.113.1": {}}', "{", b"\xff\xfe\x00"):
            self.assertFalse(self._infra(datos, "infra conocida"), datos)

    def test_el_fichero_pedido_a_mano_que_no_existe(self):
        falta = os.path.join(self.d, "noexiste.json")
        with mock.patch.object(dns_zone.log, "warning") as w:
            self.assertFalse(dns_zone.load_known_infra(falta))
            self.assertIn(falta, w.call_args.args[0])
            w.reset_mock()
            with mock.patch.dict(os.environ, {"INFRA_CONOCIDA_FILE": falta}):   # que falte el de siempre es normal
                dns_zone.load_known_infra()
            w.assert_not_called()


class TestHigiene(ConCarpeta):
    def _analizar(self, *activos, vivo=None, **k):
        with mock.patch.object(dh, "resolve_host", side_effect=vivo or (lambda h: dict(VACIO, host=h))):
            return dh.analizar({"activos": list(activos), "puertos_barridos": 4}, DOM, self.d, os.path.join(self.d, "hoy"), **k)

    def test_cada_colgante_se_borra_en_su_registro(self):
        """El comodín apunta a nada.azurewebsites.net; lo que apunta a otro sitio tiene registro propio."""
        propio, suyo = _colgante("tienda.ejemplo.com", "mitienda.herokudns.com"), _colgante("x.ejemplo.com", "Nada.azurewebsites.net.")
        for contesta, de_tienda, de_x in ((["nada.azurewebsites.net"], None, "*.ejemplo.com"), ([], "*.ejemplo.com", "*.ejemplo.com")):
            h = self._analizar(propio, suyo, comodines={DOM: []}, vivo=lambda n: dict(VACIO, cnames=contesta))
            tienda, x = h["acciones"]["borrar"]
            self.assertEqual((tienda.get("comodin"), x.get("comodin")), (de_tienda, de_x))
            f = {f["host"]: f["accion"] for f in mapa_dns.construir({"activos": [propio, suyo]}, h, DOM)}
            for textos in ((tienda["accion"], x["accion"]), (f["tienda.ejemplo.com"], f["x.ejemplo.com"])):
                self.assertEqual("*.ejemplo.com" in textos[0], bool(de_tienda))
                self.assertIn("*.ejemplo.com", textos[1])
                if de_tienda:                       # no se sabe cuál es: se piden los dos
                    self.assertIn("registro propio, borrarlo también", textos[0])

    def test_lo_que_no_contesto_no_se_da_por_borrado(self):
        acts = [_activo(), _activo("mudo.ejemplo.com", (), estado_dns="sin_respuesta"), _activo("nada.ejemplo.com", ())]
        h = self._analizar(*acts)
        self.assertEqual([[x["host"] for x in h["acciones"][k]] for k in ("inactivos", "sin_comprobar")],
                         [["nada.ejemplo.com"], ["mudo.ejemplo.com"]])
        self.assertEqual((h["resumen"]["inactivos"], h["resumen"]["sin_comprobar"]), (1, 1))
        with open(dh.escribir_txt(h, self.d, DOM, "x"), encoding="utf-8") as fh:
            txt = fh.read()
        self.assertNotIn("mudo", txt.split("INACTIVOS — ya no están")[1])
        self.assertIn("mudo.ejemplo.com", txt.split("SIN COMPROBAR — el DNS no contestó")[1].split("INACTIVOS")[0])
        filas = mapa_dns.construir({"activos": acts}, h, DOM)
        self.assertEqual({f["host"]: f["web"] for f in filas if "www" not in f["host"]},
                         {"mudo.ejemplo.com": "No se sabe: el DNS no contestó", "nada.ejemplo.com": "No existe en DNS"})
        frases = " ".join(mapa_dns.resumen(filas)["frases"])
        self.assertIn("3 nombres: 1 existe hoy en el DNS y 1 ya estaba borrado. De 1 no se sabe", frases)
        self.assertNotIn("dudoso", frases)
        # Los JSON de antes los traían con los inactivos.
        h["acciones"]["inactivos"] += h["acciones"].pop("sin_comprobar")
        self.assertEqual(sum(f["sin_dns"] for f in mapa_dns.construir({"activos": acts}, h, DOM)), 1)

    def test_se_compara_con_el_ultimo_aunque_se_copie_la_carpeta(self):
        for i, (dia, hosts) in enumerate((("04-01-2027", ("a", "b")), ("31-12-2026", ("a",)), ("30-12-2026", ("a",)))):
            ruta = self._escribe(f"ejemplo_com_{dia}_09h00", f"ejemplo_com_inventario_activos_{dia}_09h00.json",
                                 datos=json.dumps({"activos": [_activo(f"{h}.ejemplo.com") for h in hosts]}))
            os.utime(ruta, (1_800_000_000 + i, 1_800_000_000 + i))
        c = dh.comparar_con_anterior([_activo("a.ejemplo.com"), _activo("b.ejemplo.com")], self.d, DOM, fecha_actual="05-01-2027")
        self.assertEqual((c["fecha_anterior"], c["nuevos"]), ("04-01-2027 09:00", []))

    def test_la_base_pedida_que_no_existe_se_dice(self):
        with mock.patch.object(dh.log, "warning") as w:
            h = self._analizar(_activo(), base="nobase.json")
        self.assertIn("nobase.json", w.call_args.args[0])
        with open(dh.escribir_txt(h, self.d, DOM, "x"), encoding="utf-8") as fh:
            self.assertIn("SIN COMPARAR: la base pedida (nobase.json)", fh.read())


class TestMapa(ConCarpeta):
    def _filas(self, *activos, consulta=None, dominio=DOM, **k):
        ac = dh.clasificar(list(activos), False, [DOM], declarados={}, barrido_hecho=True, **k)
        return mapa_dns.construir({"activos": list(activos)}, {"acciones": ac, **({"consulta": consulta} if consulta else {})}, dominio)

    def test_solo_se_afirma_que_no_queda_nada_muerto_si_se_comprobo_todo(self):
        ok, parcial = estado.consulta(estado.OK), estado.consulta(estado.PARCIAL, "sin barrido de puertos")
        bien, a_medias = self._filas(_activo(), consulta=ok), self._filas(_activo(), consulta=parcial, dominio="ejemplo.net")
        rotunda = "No queda ningún nombre muerto por borrar."
        for filas, espera in ((bien, rotunda), (a_medias, "que los haya: sin barrido de puertos."), (self._filas(_activo()), "no se puede descartar"),
                              (bien + a_medias, "que los haya: ejemplo.net (sin barrido de puertos).")):
            texto = " ".join(mapa_dns.resumen(filas)["frases"])
            self.assertIn(espera, texto)
            self.assertEqual(rotunda in texto, espera == rotunda)

    def test_lo_que_no_se_visito_no_funciona_con_normalidad(self):
        f, = self._filas(_activo("mixto.ejemplo.com", ("8.8.8.8", "10.0.0.5"), estado_web="", estado_web_detalle="sin comprobar"))
        self.assertNotIn("funcionando", json.dumps(f, ensure_ascii=False, default=str))
        ac = dh.clasificar([_activo("mixto.ejemplo.com", ("8.8.8.8", "10.0.0.5"), estado_web="")], False, [DOM], declarados={})
        self.assertIn("10.0.0.5", ac["revisar"][0]["motivo"])

    def test_la_tabla_de_otro_dominio_no_es_una_zona(self):
        self.assertEqual(dns_zone._parse_bind_sin_pistas("www.otro.example A 203.0.113.5\nmail.otro.example A 203.0.113.6\n", DOM), [])
        self.assertEqual(len(dns_zone._parse_bind_sin_pistas("www 300 A 203.0.113.5\n", DOM)), 1)

    def test_frases_en_singular_y_en_plural(self):
        caido = {"estado_web": "caido", "estado_web_detalle": "HTTP 502"}
        mal = {"tls": {"comprobado": True, "problema": "no cubre el nombre", "cn": "otro.example", "cubre_nombre": False}}
        for n, dice in ((1, ("1 ya estaba borrado", "Queda 1 nombre muerto por borrar: 1 seguro y", "1 servicio en uso tiene", "1 nombre es dudoso",
                             "se sigue usando", "1 nombre propio tiene un problema de certificado: 1 hay que corregirlo (1 tarea)")),
                        (2, ("2 ya estaban borrados", "Quedan 2 nombres muertos por borrar: 2 seguros y", "2 servicios en uso tienen",
                             "2 nombres son dudosos", "se siguen usando", "2 nombres propios tienen"))):
            filas = self._filas(*(a for i in range(n) for a in (
                _colgante(f"c{i}.ejemplo.com", "x.herokudns.com"), _activo(f"n{i}.ejemplo.com", ()), _activo(f"s{i}.ejemplo.com", **caido),
                _activo(f"d{i}.ejemplo.com", estado_web="sin_contenido"), _activo(f"t{i}.ejemplo.com", **mal))))
            r = mapa_dns.resumen(filas)
            for frase in dice:
                self.assertIn(frase, " ".join(r["frases"]) + r["certificados"]["texto"])

    def _escaneo(self, acts):
        h = dh.analizar({"activos": acts, "puertos_barridos": 4}, DOM, self.d, "")
        for que, datos in (("inventario_activos", {"activos": acts}), ("higiene_dns", h)):
            self._escribe("ejemplo_com_17-01-2026_08h00", f"ejemplo_com_{que}_17-01-2026_08h00.json", datos=json.dumps(datos))
        return h

    def test_un_caracter_raro_en_un_certificado_no_deja_sin_excel(self):
        import openpyxl
        raro = {"comprobado": True, "cn": "=1+1\x1b", "nombres": ["a\x1b.ejemplo.com"], "caduca_el": "2030-01-01", "dias_restantes": 900,
                "problema": "no cubre el nombre (es de a\x1b)", "emisor": "CA\x07", "cubre_nombre": False}
        h = self._escaneo([_activo(tls=raro)])
        ruta = os.path.join(self.d, "r.xlsx")
        mapa_dns.escribir_excel_dominio(ruta, {"activos": [_activo(tls=raro)]}, h, DOM, "17-01-2026")
        self.assertIn(("=1+1", "s"), [(c.value, c.data_type) for f in openpyxl.load_workbook(ruta)["Certificados"].iter_rows() for c in f])
        with mock.patch.object(resumen_dns, "OUTPUTS", self.d), mock.patch.object(sys, "argv", ["x", "--fecha", "17-01-2026", "--destino", self.d]), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(resumen_dns.main(), 0)
        self.assertTrue(os.path.isfile(os.path.join(self.d, "resumen_dns_17-01-2026.xlsx")))

    def test_resumen_dns_cuenta_aparte_lo_que_no_es_nxdomain(self):
        self._escaneo([_activo(), _activo("mudo.ejemplo.com", (), estado_dns="sin_respuesta"), _activo("nada.ejemplo.com", ()),
                       _activo("txt.ejemplo.com", (), estado_dns="sin_registro_a"), _colgante("old.ejemplo.com", "x.herokudns.com")])
        with mock.patch.object(resumen_dns, "OUTPUTS", self.d):
            d = resumen_dns.construir(resumen_dns.descubrir_ejecuciones("17-01-2026"))
        cifras = {p.strip(): v[DOM] for p, v, _ in resumen_dns.preguntas(d)}
        self.assertEqual([next(v for p, v in cifras.items() if p.startswith(que)) for que in (
            "de los que resuelven", "que ya no están", "que siguen en DNS", "sin comprobar")], [1, 1, 2, 1])
        self.assertEqual({f[1]: f[5] for f in d["activos"]}["mudo.ejemplo.com"], "No se sabe: el DNS no contestó")

    def test_resumen_dns_sin_mirar_los_certificados_no_dice_cero(self):
        self._escaneo([_activo()])
        ruta = ("ejemplo_com_17-01-2026_08h00", "ejemplo_com_inventario_activos_17-01-2026_08h00.json")
        for e, sale in ((estado.OMITIDO, "sin mirar"), (estado.OK, 0)):
            self._escribe(*ruta, datos=json.dumps({"activos": [_activo()], "cobertura": {"tls": estado.consulta(e, "no se pidió")}}))
            with mock.patch.object(resumen_dns, "OUTPUTS", self.d):
                d = resumen_dns.construir(resumen_dns.descubrir_ejecuciones("17-01-2026"))
            self.assertEqual({v[DOM] for p, v, _ in resumen_dns.preguntas(d) if "ertificado" in p and "TAREAS" not in p or "CADUCADOS" in p}, {sale})

    def test_sin_datos_no_se_aconseja_all(self):
        err = io.StringIO()
        with mock.patch.object(resumen_dns, "OUTPUTS", self.d), mock.patch.object(sys, "argv", ["x", "--fecha", "01-02-2026"]), \
                contextlib.redirect_stderr(err):
            self.assertEqual(resumen_dns.main(), 1)
        self.assertIn("--no-higiene", err.getvalue())
        self.assertNotIn("--all", err.getvalue())


if __name__ == "__main__":
    unittest.main()
