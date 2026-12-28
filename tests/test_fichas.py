#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Pruebas de que las fichas son pocas y ciertas: una por problema, con el plazo que
marcan los datos y «NUEVA» solo cuando consta que lo es.

Sin red y con datos inventados (ejemplo.com, 203.0.113.x, 198.51.100.x).
"""

import copy
import json
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_recomendaciones as tr  # noqa: E402
from scripts import recomendaciones as cli  # noqa: E402
from scripts.modules import cve_exploit, hallazgos as hz, recomendaciones as rec, report  # noqa: E402

DOM, OK = tr.DOM, tr.OK
_informe, _activo, _de = tr._informe, tr._activo, tr._de
FUENTES_OK = {k: OK for k in ("nvd", "kev", "exploitdb", "epss")}


def _volcado(ident, fecha, nueva=True, fichero="passwords.txt", termino=DOM, primera="2025-12-17 09:00:00"):
    return {"id": ident, "termino": termino, "tipo": "dominio", "capa": "intelx", "fuente": "intelx:volcado",
            "verificado": False, "extracto": f"volcado: ES_{ident}.rar/{fichero} (leaks.logs)", "url": "", "fecha": fecha,
            "grado": "D", "nota": "", "nueva": nueva, "primera_vez": primera}


def _vigilancia(*hits):
    return {"status": "ok", "coincidencias": list(hits)}


class TestVolcados(unittest.TestCase):
    """Un dominio en datos robados que no se pueden leer: una ficha, con cifras que cuadran."""

    def test_una_ficha_por_dominio_y_ninguna_pista_repetida(self):
        hits = [_volcado("1", "2025-01-02"), _volcado("2", "2025-02-02", fichero="Cookies/Chrome.txt"),
                _volcado("3", "2025-03-02", fichero="History.txt"), _volcado("4", "2025-03-02", termino="ejemplo.org")]
        recs = rec.desde_vigilancia(_vigilancia(*hits))
        self.assertEqual(sorted(r["clave"] for r in recs), ["volcados:ejemplo.com", "volcados:ejemplo.org"])
        r = next(x for x in recs if x["clave"] == "volcados:ejemplo.com")
        self.assertIn("al menos 3 fichero(s)", r["resumen"])
        self.assertIn("1 de contraseñas, 1 de cookies, 1 de historial u otros", r["resumen"])
        self.assertEqual(len(r["elementos"]), 3)

    def test_leer_mas_resultados_no_es_un_robo_nuevo(self):
        hits = [_volcado("1", "2025-01-02", nueva=False, primera="2025-12-11 09:00:00"), _volcado("2", "2025-02-02"),
                _volcado("3", "2025-12-14")]
        r, = rec.desde_vigilancia(_vigilancia(*hits))
        ev = "\n".join(r["evidencia"])
        self.assertIn("1 aparecido desde la búsqueda anterior", r["resumen"])
        self.assertIn("1 se ven hoy por primera vez pero son anteriores a esa fecha", ev)
        self.assertEqual([x for x in r["evidencia"] if x.startswith("RECIENTE")][0].split(" · ")[1], "2025-12-14")
        self.assertEqual(ev.count("RECIENTE"), 1)

    def test_solo_historial_no_corre_tanta_prisa(self):
        self.assertEqual(rec.desde_vigilancia(_vigilancia(_volcado("1", "2025-01-02", fichero="History.txt")))[0]["plazo"], "ESTE MES")
        self.assertEqual(rec.desde_vigilancia(_vigilancia(_volcado("1", "2025-01-02")))[0]["plazo"], "ESTA SEMANA")

    def test_un_primer_fichero_posterior_a_la_busqueda_anterior_si_es_nuevo(self):
        antes = {DOM: _informe(threat={"vigilancia": {**_vigilancia(), "cobertura": [
            {"clave": "intelx", "fuente": "IntelX", "estado": "ok", "terminos_buscados": [DOM], "terminos_pendientes": []}]}})}
        for fecha, nueva in (("2025-12-23", True), ("2025-02-02", False), ("", False)):
            with self.subTest(fecha):
                r, = rec.fusionar([rec.desde_vigilancia(_vigilancia(_volcado("1", fecha)))])
                self.assertEqual(rec.novedad(r, antes, {}, {}) == "", nueva, rec.novedad(r, antes, {}, {}))


class TestPlazoDelSoftware(unittest.TestCase):
    """El plazo sale de KEV, exploit, EPSS y de si la versión está confirmada."""

    def _ficha(self, cves=(), posibles=(), version="3.11.4", fuentes=None, **kw):
        t = {"technology": "Python", "version": version, "hosts": ["www.ejemplo.com"], "origen": ["cabecera HTTP"],
             "cves": list(cves), "cves_posibles": list(posibles), **kw}
        d = _informe([_activo()], {"vulnerabilities": {"status": "success", "results": [t],
                                                       "fuentes": FUENTES_OK if fuentes is None else fuentes}})
        return next(iter(_de(rec.desde_informe(d), "software_vulnerable")), None)

    @staticmethod
    def _cve(sev="HIGH", epss=0.002, **kw):
        return {"id": "CVE-2025-0001", "severity": sev, "score": 7.5, "epss": epss, **kw}

    def test_tabla(self):
        c = self._cve
        for caso, cves, version, plazo in (
                ("sin explotar y solo la rama", [c()], "3.11", "ESTE MES"),
                ("sin explotar, versión exacta", [c()], "3.11.4", "ESTE MES"),
                ("EPSS alto", [c(epss=0.2)], "3.11.4", "ESTA SEMANA"),
                ("crítico con versión exacta", [c("CRITICAL")], "3.11.4", "ESTA SEMANA"),
                ("exploit público, solo la rama", [c(exploit_available=True)], "3.11", "ESTA SEMANA"),
                ("se explota, solo la rama", [c(explotada_activamente=True)], "3.11", "ESTA SEMANA"),
                ("crítico que se explota", [c("CRITICAL", explotada_activamente=True)], "3.11.4", "HOY")):
            with self.subTest(caso):
                self.assertEqual(self._ficha(cves, version=version)["plazo"], plazo)

    def test_una_fuente_que_no_contesta_no_rebaja(self):
        r = self._ficha([self._cve()], version="3.11", fuentes={**FUENTES_OK, "kev": {"estado": "no_comprobado", "motivo": "HTTP 503"}})
        self.assertEqual(r["plazo"], "ESTA SEMANA")
        self.assertIn("CISA KEV sin comprobar", " ".join(r["evidencia"]))

    def test_dice_por_que_y_que_falta_la_version(self):
        r = self._ficha([self._cve()], version="3.11")
        self.assertIn("versión exacta sin confirmar", r["resumen"])
        self.assertIn("EPSS) es del 0.2 %", " ".join(r["evidencia"]))

    def test_lo_serio_que_depende_de_la_version_no_se_calla(self):
        self.assertIsNone(self._ficha(posibles=[self._cve("MEDIUM")], version="3.11"))
        r = self._ficha(posibles=[self._cve("MEDIUM", explotada_activamente=True)], version="3.11")
        self.assertEqual(r["plazo"], "ESTA SEMANA")
        self.assertIn("SE ESTÁ EXPLOTANDO", " ".join(r["evidencia"]))

    def test_no_niega_el_exploit_que_depende_de_la_version(self):
        dudoso = {**self._cve("CRITICAL", epss=0.27, exploit_available=True), "id": "CVE-2025-0002"}
        for cves in ([self._cve()], []):
            with self.subTest(cves=len(cves)):
                r = self._ficha(cves, [dudoso], version="3.11")
                plazo = next(e for e in r["evidencia"] if e.startswith("Plazo de"))
                self.assertNotIn("sin explotación conocida ni exploit público", r["resumen"])
                self.assertIn("1 con exploit público y EPSS del 27.0 %", plazo)
                self.assertNotIn("EPSS) es del 0.0 %", plazo)

    def test_una_ip_no_es_un_nombre_de_la_maquina(self):
        r = self._ficha([self._cve()], hosts=["203.0.113.5"])
        self.assertNotIn("máquina(s)", " ".join(r["evidencia"]))


class TestSoftwareVistoPorShodan(unittest.TestCase):
    """Lo que solo ve Shodan va por IP: se cierra cuando Shodan deja de verlo, no antes."""

    IP = "203.0.113.5"

    def _comprobar(self, threat):
        h = {"clave": "software:Python 3.11", "tipo": "software_vulnerable", "primera_vez": tr.M1,
             "origen": [{"fuente": "software", "dominio": DOM, "hosts": [self.IP]}]}
        return rec.comprobado_hoy(h, {DOM: _informe([_activo()], threat)}, {})[0]

    def _shodan(self, **servicio):
        return {"shodan_domain": {"status": "ok", "hosts": [{"ip": self.IP, "services": [
            {"port": 15090, "product": "Python", "version": "3.11", **servicio}]}]}}

    def test_se_cierra_solo_si_shodan_contesto_y_ya_no_lo_ve(self):
        self.assertIs(self._comprobar({}), False)
        self.assertIsNone(self._comprobar(self._shodan()))
        self.assertIs(self._comprobar(self._shodan(product="Otro", version="2.0")), True)

    def test_el_puerto_dice_lo_que_ve_shodan(self):
        a = _activo(puertos_abiertos=[tr._puerto(15090, "alto")])
        for threat, sale in ((self._shodan(), True), ({}, False)):
            ficha, = _de(rec.desde_informe(_informe([a], threat)), "puerto_expuesto")
            self.assertEqual("ve en el puerto 15090 de 203.0.113.5: «Python 3.11»" in " ".join(ficha["evidencia"]), sale)


def _alarma(ident, nombre, riesgo="MEDIUM", **kw):
    return tr._alarma(ident, nombre, riesgo, **kw)


class TestAlarmas(unittest.TestCase):
    TEXTO = ("Company Subdomain: {n} CVE: CVE-2025-0001 Affected Versions: 5.1.0-5.1.1 Patched Versions: 5.1.2")

    def _recs(self, techs, alarma):
        t = {"socradar": tr._socradar(alarma), "fingerprinting": {"status": "success", "results": [
            {"url": "https://www.ejemplo.com/", "technology": n, "version": v} for n, v in techs]}}
        return rec.desde_informe(_informe([_activo()], t))

    def test_varios_candidatos_fuera_del_rango_afectado(self):
        a = _alarma("1", "www.ejemplo.com", "CRITICAL", texto=self.TEXTO.format(n="www.ejemplo.com"),
                    alarm_type_details={"alarm_generic_title": "RCE"})
        for segunda, plazo in (("5.2.3", "ESTA SEMANA"), ("5.1.1", "HOY")):
            r = next(x for x in self._recs([("Gestor", "7.1.4"), ("Complemento", segunda)], a) if x["clave"] == "incidentes_criticos")
            self.assertEqual(r["plazo"], plazo, segunda)

    def test_un_rango_a_medio_entender_no_descarta(self):
        self.assertEqual(rec._rangos("5.1.0-5.1.1 y < 6.5"), [])
        self.assertFalse(rec._fuera_de_rango("7.1", []))

    def test_una_version_a_medias_no_descarta_la_alarma(self):
        """«7.0» puede ser la 7.0.0: decir «probablemente resuelta» quitaría la prisa a una alarma crítica."""
        rangos = rec._rangos("7.0.0-7.0.4 and 7.2.0-7.2.1")
        for version, fuera in (("7.0", False), ("7", False), ("7.0.0", False), ("7.0.4", False), ("7.0.5", True), ("7.1", True), ("7.2.1.3", False)):
            with self.subTest(version):
                self.assertEqual(rec._fuera_de_rango(version, rangos), fuera)
        self.assertEqual(rec._rangos("7.0.0-7.0.4, 8.x"), [], "queda una rama sin entender")
        a = _alarma("1", "www.ejemplo.com", "CRITICAL", texto=self.TEXTO.format(n="www.ejemplo.com"),
                    alarm_type_details={"alarm_generic_title": "RCE"})
        r = next(x for x in self._recs([("Gestor", "7.0"), ("Complemento", "7.1.3")], a) if x["clave"] == "incidentes_criticos")
        self.assertEqual(r["plazo"], "HOY")

    def test_manda_el_informe_que_conoce_el_nombre(self):
        """El de otro dominio no puede devolver la prisa a un nombre dado de baja."""
        t = {"socradar": tr._socradar(_alarma("1", "viejo.ejemplo.com", "HIGH", texto="Company Subdomain: viejo.ejemplo.com"))}
        suyo = _informe([_activo("viejo.ejemplo.com", ips=())], t)
        otro = _informe([_activo("www.ejemplo.org")], t, dominio="ejemplo.org")
        for orden in ((suyo, otro), (otro, suyo)):
            r = next(x for x in rec.fusionar([rec.desde_informe(d) for d in orden]) if x["clave"] == "incidentes_abiertos")
            self.assertEqual(r["plazo"], "ESTE MES")
            self.assertIn("1 ya no parece(n) un riesgo", r["resumen"])
        solo = next(x for x in rec.desde_informe(otro) if x["clave"] == "incidentes_abiertos")
        self.assertEqual(solo["plazo"], "ESTA SEMANA")       # nadie conoce el nombre: no se rebaja


class TestUnaFilaPorFuente(unittest.TestCase):
    VIEJAS = [
        {"clave": "tor", "fuente": "Ahmia", "estado": "ok", "motivo": ""},
        {"clave": "vigilancia:buscadores_onion", "fuente": "Buscadores .onion", "estado": "no_comprobado", "motivo": "tiempo agotado"},
        {"clave": "netlas", "fuente": "Netlas", "estado": "ok", "motivo": ""},
        {"clave": "netlas_hosts", "fuente": "Netlas (IP)", "estado": "parcial", "motivo": "tope", "hechas": 6, "previstas": 10}]

    def test_se_juntan_sin_tapar_el_fallo(self):
        t = {f["clave"]: f for f in rec.una_por_fuente(self.VIEJAS)}
        self.assertEqual(sorted(t), ["netlas", "tor"])
        self.assertEqual((t["tor"]["estado"], t["netlas"]["estado"]), ("parcial", "parcial"))
        self.assertIn("lista de vigilancia, sin comprobar: tiempo agotado", t["tor"]["motivo"])
        self.assertIn("6/10: tope", t["netlas"]["motivo"])

    def test_todas_mal_no_es_a_medias(self):
        filas = [{**f, "estado": "no_comprobado", "motivo": m} for f, m in zip(self.VIEJAS[:2], ("HTTP 500", "caído"))]
        self.assertEqual(rec.una_por_fuente(filas)[0]["estado"], "no_comprobado")

    def test_el_informe_tampoco_repite_las_guardadas(self):
        inf = report.Informe({"domain": DOM}, {"cobertura": [{**f, "estado": "no_comprobado"} for f in self.VIEJAS]}, {}, None, [])
        nombres = [x[0] for x in inf._sin_comprobar()]
        self.assertEqual(len(nombres), len(set(nombres)))
        self.assertEqual((len(nombres), sum("Netlas" in n for n in nombres)), (2, 1), nombres)

    def test_en_la_portada_cada_fuente_una_vez(self):
        """Aunque en cada dominio le haya pasado algo distinto, y sin callar ninguno."""
        inf = {d: _informe([_activo(f"www.{d}")], {"urlscan": {"status": "error", "message": m}}, dominio=d)
               for d, m in ((DOM, "HTTP 500"), ("ejemplo.org", "HTTP 429"))}
        filas = [f for f in rec.portada([], inf)["sin_comprobar"] if "HTTP 500" in f or "HTTP 429" in f]
        self.assertEqual(len(filas), 1)
        for t in ("HTTP 500", "[ejemplo.com]", "HTTP 429", "[ejemplo.org]"):
            self.assertIn(t, filas[0])


class TestDominiosSinVigilar(unittest.TestCase):
    def _ficha(self, *motivos, **kw):
        f = {"dominio": "equipo.example", "confianza": "alta", "motivos": list(motivos), "ejemplos": [], "donde": ["api:certs/a.pem"], **kw}
        otro = {"dominio": "propio.example", "confianza": "alta", "motivos": ["apunta a una IP nuestra"], "ejemplos": [], "donde": []}
        return _de(rec.desde_informe(_informe(threat={"dominios_sin_vigilar": [f, otro]})), "dominio_sin_vigilar")[0]

    def test_un_certificado_guardado_no_prueba_que_sea_nuestro(self):
        r = self._ficha("certificado con su clave en el código")
        self.assertEqual(r["elementos"], ["propio.example"])
        self.assertIn("No se cuenta equipo.example", " ".join(r["evidencia"]))

    def test_con_otra_prueba_si(self):
        self.assertEqual(len(self._ficha("certificado con su clave en el código", "comparte certificado con ejemplo.com")["elementos"]), 2)
        self.assertEqual(len(self._ficha("certificado con su clave en el código", ejemplos=["api.equipo.example"])["elementos"]), 2)


class TestNovedad(tr._ConCarpeta):
    """«NUEVA» exige que en el escaneo anterior se mirara y no estuviera."""

    AVISO = tr._correo(("DMARC", "Alta", "DMARC solo vigila."))

    def _segunda(self, antes, despues):
        self._guardar(_informe([_activo()], fecha=tr.M1, **antes))
        self.assertEqual(cli.generar(self.dir, "10-12-2025")["status"], "ok")
        self._guardar(_informe([_activo()], fecha=tr.M3, **despues))
        r = cli.generar(self.dir, "17-12-2025")
        return r, _de(r["recomendaciones"], "correo_dns")[0]

    def test_estrenar_una_comprobacion_no_es_novedad(self):
        r, f = self._segunda({}, {"threat": self.AVISO})
        self.assertEqual(f["seguimiento"]["texto"], "primera vez que se ve; no consta que sea nueva")
        self.assertIn("No se marca como nueva: en el escaneo anterior no se miró", " ".join(f["evidencia"]))
        self.assertEqual((r["seguimiento"]["nuevas"], r["seguimiento"]["primera_vista"]), (0, 1))

    def test_si_se_miro_y_no_estaba_es_nueva(self):
        bien = tr._correo()
        r, f = self._segunda({"threat": bien}, {"threat": self.AVISO})
        self.assertEqual((f["seguimiento"]["texto"], r["seguimiento"]["nuevas"]), ("NUEVA", 1))

    def test_regenerar_el_mismo_dia_no_cambia_la_etiqueta(self):
        _, f = self._segunda({}, {"threat": self.AVISO})
        otra = _de(cli.generar(self.dir, "17-12-2025")["recomendaciones"], "correo_dns")[0]
        self.assertEqual(otra["seguimiento"]["texto"], f["seguimiento"]["texto"])

    def test_los_datos_de_antes_ya_lo_traian(self):
        r = {"clave": "x", "origen": [{"fuente": "correo_dns", "dominio": DOM, "controles": ["DMARC"]}]}
        self.assertIn("ya lo traían", rec.novedad(r, {DOM: _informe()}, {}, {"x": "10-12-2025"}))
        self.assertIn("no hay un escaneo anterior", rec.novedad(r, {}, {}, {}))

    def test_nombres_encontrados_probando(self):
        def nuevos(*fuentes):
            d = _informe([_activo("a.ejemplo.com", fuentes=list(fuentes))])
            d["changes_since_last_scan"] = {"status": "ok", "criterio_nuevos": "inventario", "subdominios_nuevos": ["a.ejemplo.com"]}
            return _de(rec.desde_informe(d), "subdominio_nuevo")[0].get("no_nueva")
        self.assertTrue(nuevos("dns_bruteforce"))
        self.assertFalse(nuevos("dns_bruteforce", "crt.sh"))

    def test_la_portada_no_anuncia_como_novedad_lo_que_no_consta(self):
        ficha = {"tipo": "software_vulnerable", "clave": "software:Python 3.11", "elementos": ["CVE-2025-0001", "CVE-2025-0002"],
                 "seguimiento": {"no_consta_nueva": "los datos del 10-12-2025 ya lo traían"}}
        cierta = {"tipo": "software_vulnerable", "clave": "software:Gestor 1.1", "elementos": ["CVE-2025-0002"], "seguimiento": {}}
        self.assertEqual(rec.sin_constar([ficha, cierta]), {"software:python 3.11", "CVE-2025-0001"})
        d = _informe()
        d["changes_since_last_scan"] = {"status": "ok", "criterio_nuevos": "inventario", "cves_nuevos": ["CVE-2025-0001", "CVE-2025-0002"]}
        texto = str(rec._cambios_de(d, rec.sin_constar([ficha, cierta])))
        self.assertNotIn("CVE-2025-0001", texto)
        self.assertIn("CVE-2025-0002", texto)


class TestFichasQueSeJuntan(unittest.TestCase):
    """Las entradas de hallazgos.json de antes pasan a la ficha nueva sin perder nada."""

    def _vieja(self, clave, tipo, origen, **kw):
        return {"clave": clave, "tipo": tipo, "titulo": "t", "estado": "abierto", "alta": tr.M2, "primera_vez": tr.M2, "ultima_vez": tr.M2,
                "plazo": "ESTE MES", "equipo": "Sistemas", "resumen": "r", "evidencia": ["e"], "elementos": ["x"], "dominios": [DOM],
                "origen": [origen], **kw}

    def test_correo(self):
        o = {"fuente": "correo_dns", "dominio": DOM}
        est = {**hz.vacio(), "hallazgos": {
            f"correo_dns:{DOM}:DMARC": self._vieja(f"correo_dns:{DOM}:DMARC", "correo_dns", {**o, "controles": ["DMARC"]},
                                                  primera_vez=tr.M1, alta=tr.M1, plazo="HOY", responsable="Ana"),
            f"correo_dns_mejoras:{DOM}": self._vieja(f"correo_dns_mejoras:{DOM}", "correo_dns", {**o, "controles": ["CAA"]})}}
        recs = rec.desde_informe(_informe(threat=tr._correo(("DMARC", "Alta", "Solo vigila."), ("CAA", "Baja", "No hay."))))
        nuevo, act, seg = hz.actualizar(copy.deepcopy(est), recs, lambda h: (True, "ya no está"), tr.M3)
        self.assertEqual([k for k in nuevo["hallazgos"] if k.startswith("correo_dns")], [f"correo_dns:{DOM}"])
        h = nuevo["hallazgos"][f"correo_dns:{DOM}"]
        self.assertEqual((h["primera_vez"], h["responsable"], h["estado"]), (tr.M1, "Ana", "abierto"))
        self.assertEqual((seg["resueltas"], seg["nuevas"]), ([], 0))

    def test_un_control_que_hoy_no_contesta_no_se_da_por_arreglado(self):
        o = _informe(threat=tr._correo(("DMARC", "Alta", "Solo vigila."), ("CAA", "Baja", "No hay.")), fecha=tr.M2)
        est, _, _ = hz.actualizar(hz.vacio(), rec.desde_informe(o), lambda h: (True, ""), tr.M2)
        hoy = _informe(threat=tr._correo(("CAA", "Baja", "No hay."), dmarc={"estado": "error", "consulta": {"estado": "no_comprobado", "motivo": "sin DNS"}}),
                       fecha=tr.M3)
        est, act, seg = hz.actualizar(est, rec.desde_informe(hoy), lambda h: rec.comprobado_hoy(h, {DOM: hoy}, {}), tr.M3)
        r, = _de(act, "correo_dns")
        self.assertEqual((r["plazo"], r["elementos"], seg["resueltas"]), (rec._PLAZO_PRIORIDAD["Alta"], ["CAA", "DMARC"], []))
        self.assertIn("HOY NO SE HA COMPROBADO: DMARC", " ".join(r["evidencia"]))

    def test_lo_aceptado_no_tapa_lo_que_no_se_acepto(self):
        clave = f"correo_dns_mejoras:{DOM}"
        est = {**hz.vacio(), "hallazgos": {clave: self._vieja(clave, "correo_dns", {"fuente": "correo_dns", "dominio": DOM, "controles": ["CAA"]},
                                                              estado="aceptado", motivo="no compensa", caduca="31-12-2026", plazo="CUANDO SE PUEDA")}}
        for problemas, estado_ in (((("CAA", "Baja", "No hay."),), "aceptado"),
                                   ((("CAA", "Baja", "No hay."), ("DMARC", "Alta", "Solo vigila.")), "abierto")):
            recs = rec.desde_informe(_informe(threat=tr._correo(*problemas)))
            nuevo, _, _ = hz.actualizar(copy.deepcopy(est), recs, lambda h: (True, ""), tr.M3)
            self.assertEqual(nuevo["hallazgos"][f"correo_dns:{DOM}"]["estado"], estado_)

    def test_ip_sin_declarar(self):
        def d(dominio, *ips):
            return _informe(dominio=dominio, discovery={"higiene_dns": {"acciones": {"inventariar": [
                {"ip": ip, "hosts": [f"www.{dominio}"]} for ip in ips]}}})
        r, = _de(rec.fusionar([rec.desde_informe(d(DOM, "203.0.113.5")), rec.desde_informe(d("ejemplo.org", "203.0.113.5", "198.51.100.7"))]),
                 "ip_sin_declarar")
        self.assertTrue(r["resumen"].startswith("2 IP(s)"), r["resumen"])     # la compartida se cuenta una vez
        est = {**hz.vacio(), "hallazgos": {f"ip_sin_declarar:{x}": self._vieja(
            f"ip_sin_declarar:{x}", "ip_sin_declarar", {"fuente": "higiene", "dominio": x}, elementos=["203.0.113.5"]) for x in (DOM, "ejemplo.org")}}
        nuevo, act, seg = hz.actualizar(est, [], lambda h: (False, "sin mirar"), tr.M3)
        self.assertEqual(list(nuevo["hallazgos"]), ["ip_sin_declarar"])
        self.assertEqual((len(act), seg["resueltas"]), (1, []))


class TestMaticesDelRango(unittest.TestCase):
    """Que NVD diga «anteriores a 3.13.12» no dice si la 3.11 tiene ya su arreglo."""

    @staticmethod
    def _cve(tope, plataforma="", **kw):
        def m(cpe, vulnerable=True, **lim):
            return types.SimpleNamespace(criteria=cpe, vulnerable=vulnerable, **lim)
        nodos = [types.SimpleNamespace(cpeMatch=[m("cpe:2.3:a:python:python:*:*:*:*:*:*:*:*", versionEndExcluding=tope, **kw)])]
        if plataforma:
            nodos.append(types.SimpleNamespace(cpeMatch=[m(f"cpe:2.3:o:acme:{plataforma}:-:*:*:*:*:*:*:*", vulnerable=False)]))
        return types.SimpleNamespace(configurations=[types.SimpleNamespace(nodes=nodos, operator="AND" if plataforma else None)])

    def test_otra_rama_y_plataforma(self):
        f = cve_exploit.matices_del_rango
        self.assertIn("otra rama (3.13.12)", f(self._cve("3.13.12"), "python", "3.11.4")[0])
        self.assertEqual(f(self._cve("3.11.9"), "python", "3.11.4"), ("", ""))
        self.assertEqual(f(self._cve("3.11.9", "windows"), "python", "3.11.4")[1], "solo en windows")


if __name__ == "__main__":
    unittest.main()
