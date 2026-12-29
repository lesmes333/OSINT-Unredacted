#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Pruebas de recomendaciones, cambios, inventario histórico y seguimiento de hallazgos.

Sin red y con datos inventados (ejemplo.com, 203.0.113.x, 198.51.100.x).
"""

import contextlib
import copy
import io
import json
import os
import re
import sqlite3
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts import recomendaciones as cli  # noqa: E402
from scripts.modules import cambios_amenazas as ca, diffing, intel_store, recomendaciones as rec, recomendaciones_texto as rt  # noqa: E402

DOM = "ejemplo.com"
APACHE = "[Sat Nov 07 10:11:12.131415 2025] [:error] [pid 100] [client 203.0.113.5:40000] WAF: Access denied"


def _activo(host="www.ejemplo.com", ips=("203.0.113.5",), **kw):
    a = {"host": host, "ips": list(ips), "resuelve": bool(ips), "estado_dns": "resuelve" if ips else "nxdomain",
         "proveedor": "AWS", "region": "eu-west-1", "asn": "AS1", "puertos_abiertos": [], "tls": {}, "estado_web": "ok",
         "cnames": [], "fuentes": ["crt.sh"]}
    a.update(kw)
    return a


def _puerto(num=15020, riesgo="critico", ip="203.0.113.5", **kw):
    return {"puerto": num, "ip": ip, "servicio": "Redis", "riesgo_base": riesgo, "motivo": "sin autenticación", **kw}


def _informe(activos=(), threat=None, fecha="2025-12-17 09:00:00", inventario=None, discovery=None, dominio=DOM):
    inv = {"status": "success", "dominio": dominio, "dominios_propios": [dominio], "activos": list(activos),
           "puertos_lista": [443, 5432, 15020, 15030], "servicios_caidos": [], "certificados_con_problemas": []}
    inv.update(inventario or {})
    return {"dominio_analizado": dominio, "timestamp": fecha, "threat_intel": threat or {},
            "discovery": {"inventario": inv, **(discovery or {})}}


def _de(recs, tipo):
    return [r for r in recs if r["tipo"] == tipo]


def _tls(dias, emisor="Autoridad de pago", cn="*.ejemplo.com", caduca="2026-01-10", **kw):
    return {"comprobado": True, "valido": True, "cn": cn, "nombres": [cn], "emisor": emisor, "caduca_el": caduca,
            "dias_restantes": dias, "problema": "", **kw}


class TestPuertos(unittest.TestCase):
    """ACT-1 / INF-1: un activo crítico no puede faltar en la lista de acciones."""

    def test_agrupa_por_ip_y_no_por_nombre(self):
        activos = [_activo(f"n{i}.ejemplo.com", puertos_abiertos=[_puerto(15020), _puerto(15030)],
                           riesgo={"nivel": "CRÍTICO", "motivos": ["Redis (15020)"]}) for i in range(12)]
        recs = rec.fusionar([rec.desde_informe(_informe(activos))])
        fichas = _de(recs, "puerto_expuesto")
        self.assertEqual(len(fichas), 1)
        self.assertEqual((fichas[0]["clave"], fichas[0]["plazo"]), ("puerto:203.0.113.5", "HOY"))
        self.assertIn("12 nombre(s)", fichas[0]["resumen"])
        self.assertEqual(_de(recs, "panel_expuesto"), [])

    def test_dos_dominios_en_la_misma_ip_son_una_ficha(self):
        uno = _informe([_activo("a.ejemplo.com", puertos_abiertos=[_puerto(15020)])])
        dos = _informe([_activo("a.ejemplo.org", puertos_abiertos=[_puerto(15030)])], dominio="ejemplo.org")
        ficha, = _de(rec.fusionar([rec.desde_informe(uno), rec.desde_informe(dos)]), "puerto_expuesto")
        self.assertIn("2 nombre(s)", ficha["resumen"])
        self.assertEqual(ficha["elementos"], ["15020", "15030"])
        self.assertEqual(len([e for e in ficha["evidencia"] if e.startswith("Dónde está")]), 1)

    def test_dice_si_es_confirmado_o_supuesto(self):
        ps = [_puerto(15020, identificacion="confirmado"), _puerto(15030)]
        ficha, = _de(rec.desde_informe(_informe([_activo(puertos_abiertos=ps)])), "puerto_expuesto")
        self.assertIn("confirmado con una sonda", ficha["evidencia"][1])
        self.assertIn("supuesto por el número de puerto", ficha["evidencia"][2])

    def test_todo_activo_critico_tiene_ficha(self):
        a = _activo("panel.ejemplo.com", riesgo={"nivel": "CRÍTICO", "motivos": ["panel ‘Acme’ accesible"]})
        self.assertEqual(_de(rec.desde_informe(_informe([a])), "panel_expuesto")[0]["plazo"], "HOY")

    def test_puerto_alto_de_un_tercero_no_es_accion_nuestra(self):
        a = _activo(es_tercero=True, puertos_abiertos=[_puerto(8443, "alto")])
        self.assertEqual(_de(rec.desde_informe(_informe([a])), "puerto_expuesto"), [])


class TestCertificados(unittest.TestCase):
    """CRI-1: avisar antes de que caduquen, una vez por certificado."""

    def _recs(self, dias, **kw):
        acts = [_activo(f"n{i}.ejemplo.com", tls=_tls(dias, **kw)) for i in range(5)]
        return _de(rec.desde_informe(_informe(acts)), "cert_por_caducar")

    def test_tramos(self):
        for dias, plazo in ((46, None), (45, "ESTE MES"), (21, "ESTA SEMANA"), (7, "HOY"), (0, "HOY")):
            r = self._recs(dias)
            self.assertEqual([x["plazo"] for x in r], [plazo] if plazo else [], dias)
        self.assertIn("5 nombre(s)", self._recs(21)[0]["resumen"])

    def test_renovacion_automatica_no_avisa_a_45(self):
        self.assertEqual(self._recs(36, emisor="Let's Encrypt R3"), [])
        self.assertEqual(len(self._recs(20, emisor="Let's Encrypt R3")), 1)

    def test_certificado_ajeno_no_se_pide_renovar(self):
        self.assertEqual(self._recs(5, cn="*.plataforma-ajena.net"), [])

    def test_caducado_por_certificado(self):
        acts = [_activo(f"n{i}.ejemplo.com", tls=_tls(-3, caduca="2025-12-14")) for i in range(3)]
        inv = {"certificados_con_problemas": [{"host": a["host"], "problema": "CADUCADO el 2025-12-14", "dias_restantes": -3}
                                              for a in acts]}
        r = _de(rec.desde_informe(_informe(acts, inventario=inv)), "cert_caducado")
        self.assertEqual([x["clave"] for x in r], ["cert:*.ejemplo.com:2025-12-14"])

    def test_caducado_cuenta_todos_los_nombres_y_dice_a_quien_no_sirve_renovarlo(self):
        malo = dict(caduca="2025-12-14", problema="CADUCADO el 2025-12-14", cubre_nombre=True)
        acts = [_activo("a.ejemplo.com", tls=_tls(-3, **malo)), _activo("b.ejemplo.com", tls=_tls(200)),
                _activo("c.ejemplo.com", tls=_tls(-3, **malo), estado_web="sin_backend"),
                _activo("d.ejemplo.com", tls=_tls(-3, **malo), estado_web="sin_backend")]
        inv = {"certificados_con_problemas": [{"host": "a.ejemplo.com", "problema": "CADUCADO el 2025-12-14"}]}
        ajeno = _informe([_activo("x.ejemplo.org", ips=("198.51.100.9",), tls=_tls(-3, **{**malo, "cubre_nombre": False}))],
                         dominio="ejemplo.org", inventario={"certificados_con_problemas": [
                             {"host": "x.ejemplo.org", "problema": "CADUCADO el 2025-12-14"}]})
        r, = _de(rec.fusionar([rec.desde_informe(_informe(acts, inventario=inv)), rec.desde_informe(ajeno)]), "cert_caducado")
        self.assertIn("4 nombre(s)", r["resumen"])
        ev = "\n".join(r["evidencia"])
        self.assertRegex(ev, r"Sin servicio detrás \(2\).*c\.ejemplo\.com, d\.ejemplo\.com")
        self.assertRegex(ev, r"NO CUBIERTOS por ese certificado.*\(1\): x\.ejemplo\.org")
        self.assertIn("198.51.100.9 (1 nombre(s))", ev)
        solo_ajeno, = _de(rec.desde_informe(ajeno), "cert_caducado")
        self.assertNotIn("solo falta instalarlo", " ".join(solo_ajeno["evidencia"]))

    def test_las_listas_recortadas_dicen_donde_esta_el_resto(self):
        borrar = [{"host": f"n{i}.ejemplo.com", "motivo": "huérfano en el balanceador " + "palabra " * 40} for i in range(14)]
        r, = _de(rec.desde_informe(_informe(discovery={"higiene_dns": {"acciones": {"borrar": borrar}}})), "dns_borrar")
        self.assertTrue(r["evidencia"][0].endswith("palabra…"), r["evidencia"][0])
        self.assertIn("y 2 más (todos en ejemplo_com_higiene_dns_*.txt)", r["evidencia"][-1])

    def test_dominio_a_punto_de_caducar(self):
        d = _informe(discovery={"whois": {"expiration_date": "2025-12-22 10:00:00"}})
        self.assertEqual(_de(rec.desde_informe(d), "dominio_por_caducar")[0]["plazo"], "HOY")

    def test_cambio_avisa_al_cruzar_de_tramo_y_no_cada_dia(self):
        inf = lambda dias, f: _informe([_activo(tls=_tls(dias))], fecha=f)  # noqa: E731
        cruza = ca.comparar(inf(21, "2025-12-20"), [inf(22, "2025-12-19")])["cambios"]
        self.assertEqual([(c["severidad"], c["categoria"]) for c in cruza], [("media", "Certificados")])
        self.assertEqual(ca.comparar(inf(20, "2025-12-21"), [inf(21, "2025-12-20")])["cambios"], [])


def _alarma(ident="1", nombre="www.ejemplo.com", riesgo="CRITICAL", texto=None, **kw):
    return {"alarm_id": ident, "alarm_risk_level": riesgo, "date": "2025-07-18T00:00:00", "status": "OPEN",
            "alarm_text": texto or f"None {'relleno ' * 40} Company Subdomain: {nombre} CVE: CVE-2025-0001 "
                                   f"Affected Versions: 5.1.0-5.1.1 Patched Versions: 5.1.2 / 5.0.9",
            "alarm_type_details": {"alarm_generic_title": "WordPress RCE"}, **kw}


def _socradar(*alarmas):
    return {"status": "success", "incidents": {"status": "ok", "total": len(alarmas), "incidents": list(alarmas)}}


class TestAlarmas(unittest.TestCase):
    """CRI-5: la alarma crítica va aparte y dice a qué nombre, versión y desde cuándo."""

    def test_criticas_aparte_con_dominio_cve_y_version(self):
        recs = rec.fusionar([rec.desde_informe(_informe([_activo()], {"socradar": _socradar(
            _alarma("1"), _alarma("2", riesgo="MEDIUM", texto="Algo menor"))}))])
        criticas = next(r for r in recs if r["clave"] == "incidentes_criticos")
        self.assertEqual(criticas["plazo"], "HOY")
        linea = criticas["evidencia"][0]
        for trozo in ("www.ejemplo.com", "CVE-2025-0001", "5.1.2 / 5.0.9", "abierta hace 152 días"):
            self.assertIn(trozo, linea)
        self.assertIn("1 alarma(s) abierta(s)", next(r for r in recs if r["clave"] == "incidentes_abiertos")["resumen"])

    def test_cruza_con_la_version_que_se_ve_hoy(self):
        def linea(version):
            t = {"socradar": _socradar(_alarma()), "fingerprinting": {"status": "success", "results": [
                {"url": "https://www.ejemplo.com/", "technology": "WordPress", "version": version}]}}
            return next(r for r in rec.desde_informe(_informe([_activo()], t)) if r["clave"] == "incidentes_criticos")
        self.assertIn("ANTERIOR a la corregida", linea("5.1.1")["evidencia"][0])
        self.assertEqual(linea("5.1.1")["plazo"], "HOY")
        self.assertIn("no descarta que entraran antes", linea("5.1.2")["evidencia"][0])
        self.assertEqual(linea("5.1.2")["plazo"], "ESTA SEMANA")

    def test_alarma_cerrada_no_sale(self):
        d = _informe([_activo()], {"socradar": _socradar(_alarma(status="RESOLVED"))})
        self.assertEqual(_de(rec.desde_informe(d), "incidente_externo"), [])


def _abuse(n, reports, ip="203.0.113.5", nota=25):
    f = {"status": "ok", "ip": ip, "abuse_score": nota, "total_reports": n, "distinct_reporters": 2,
         "last_reported": "2025-12-16", "hosts": ["www.ejemplo.com"], "reports": reports}
    return {"abuseipdb": {"status": "ok", "ips": {ip: f}, "atacantes": [f] if n else []}}


def _den(fecha, comentario=APACHE):
    return {"fecha": fecha, "comentario": comentario}


class TestSucesos(unittest.TestCase):
    """INF-2: reenviar la misma línea de registro no es un ataque nuevo."""

    def test_reenvio_no_es_critico_y_suceso_nuevo_si(self):
        base = _informe(threat=_abuse(1, [_den("2025-12-02T01:00:00")]), fecha="2025-12-10 09:00:00")
        reenvio = _informe(threat=_abuse(3, [_den(f"2025-12-{d}T01:00:00") for d in (16, 11, "02")]))
        c, = ca.comparar(reenvio, [base])["cambios"]
        self.assertEqual(c["severidad"], "info")
        nuevo = _informe(threat=_abuse(2, [_den("2025-12-16T01:00:00", APACHE.replace("pid 100", "pid 901")
                                                .replace("Nov 07 10", "Dec 15 22")), _den("2025-12-02T01:00:00")]))
        c, = ca.comparar(nuevo, [base])["cambios"]
        self.assertEqual((c["severidad"], len(c["evidencia"])), ("critica", 1))

    def test_mas_denuncias_de_las_que_se_ven_no_se_descartan(self):
        base = _informe(threat=_abuse(1, [_den("2025-12-02T01:00:00")]), fecha="2025-12-10 09:00:00")
        c, = ca.comparar(_informe(threat=_abuse(40, [_den("2025-12-16T01:00:00")])), [base])["cambios"]
        self.assertEqual(c["severidad"], "critica")

    def test_la_ficha_cuenta_sucesos(self):
        d = _informe(threat=_abuse(3, [_den(f"2025-12-{x}T01:00:00") for x in (16, 11, "02")]))
        r = _de(rec.desde_informe(d), "ip_atacante")[0]
        self.assertIn("3 denuncia(s), 1 suceso(s) distinto(s), el último del 2025-11-07", r["resumen"])

    def test_ip_sin_consultar_no_es_ip_limpia(self):
        base = _informe(threat=_abuse(3, [_den("2025-12-02T01:00:00")]), fecha="2025-12-10 09:00:00")
        hoy = _informe(threat={"abuseipdb": {"status": "ok", "ips": {"203.0.113.5": {"status": "http_429"}}}})
        self.assertEqual(ca.comparar(hoy, [base])["cambios"], [])


class TestCambios(unittest.TestCase):
    """DET-4 / DET-8: lo que reaparece no es nuevo; lo no mirado no está resuelto."""

    def _tg(self, *textos, **kw):
        return {"darkweb": {"status": "success", "dark_sources": {"telegram_hits": [{"texto": t} for t in textos], **kw}}}

    def test_reaparecer_tras_un_fallo_no_es_nuevo(self):
        ant = [_informe(threat=self._tg(), fecha="2025-12-14"), _informe(threat=self._tg("hola ejemplo"), fecha="2025-12-11")]
        self.assertEqual(ca.comparar(_informe(threat=self._tg("hola ejemplo")), ant)["cambios"], [])
        self.assertEqual(len(ca.comparar(_informe(threat=self._tg("otra cosa")), ant)["cambios"]), 1)

    def test_parcial_no_da_mejoras(self):
        base = _informe([_activo()], {"socradar": _socradar(_alarma())}, fecha="2025-12-10")
        hoy = _socradar()
        hoy["incidents"]["consulta"] = {"estado": "parcial", "motivo": "HTTP 429"}
        res = ca.comparar(_informe([_activo()], {"socradar": hoy}), [base])
        self.assertEqual(res["cambios"], [])
        self.assertEqual(len(res["parciales"]), 1)

    def test_certificado_no_comprobado_no_esta_resuelto(self):
        inv = {"certificados_con_problemas": [{"host": "www.ejemplo.com", "problema": "CADUCADO", "dias_restantes": -3}]}
        base = _informe([_activo()], inventario=inv, fecha="2025-12-10")
        self.assertEqual(ca.comparar(_informe([_activo(tls={"comprobado": False})]), [base])["cambios"], [])
        self.assertEqual(ca.comparar(_informe([_activo(tls=_tls(300))]), [base])["cambios"][0]["severidad"], "mejora")

    def test_huella_ja3_no_identifica(self):
        hit = {"id": "x", "termino": "0" * 32, "tipo": "ja3", "fuente": "otx", "capa": "ips", "verificado": True, "grado": "C",
               "extracto": "e", "url": "https://ejemplo.org/pulso", "fecha": "2025-12-16"}
        v = lambda *h: {"vigilancia": {"status": "ok", "coincidencias": list(h)}}  # noqa: E731
        c, = ca.comparar(_informe(threat=v(hit)), [_informe(threat=v(), fecha="2025-12-10")])["cambios"]
        self.assertEqual(c["severidad"], "info")
        self.assertIn("no identifica a nadie", c["detalle"])
        self.assertIn("https://ejemplo.org/pulso", c["evidencia"][0])


class _ConCarpeta(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = t.name
        # El resumen del código sale de una caché en disco: aquí, vacía.
        p = mock.patch.dict(os.environ, {"DNS_ZONE_DIR": os.path.join(t.name, "zonas")})
        p.start()
        self.addCleanup(p.stop)

    def _guardar(self, data, texto=None, hora="09h00"):
        a, m, d = data["timestamp"][:10].split("-")
        slug = data["dominio_analizado"].replace(".", "_")
        nombre = f"{d}-{m}-{a}_{hora}"
        carpeta = os.path.join(self.dir, f"{slug}_{nombre}")
        os.makedirs(carpeta, exist_ok=True)
        ruta = os.path.join(carpeta, f"{slug}_activos_{nombre}.json")
        with open(ruta, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data) if texto is None else texto)
        return ruta


class TestDiffing(_ConCarpeta):
    def test_manda_la_fecha_del_nombre_y_no_la_de_modificacion(self):
        viejo = self._guardar(_informe(fecha="2025-12-03 09:00:00"))
        nuevo = self._guardar(_informe(fecha="2025-12-11 09:00:00"))
        os.utime(viejo, (2_000_000_000, 2_000_000_000))
        os.utime(nuevo, (1_000_000_000, 1_000_000_000))
        r = diffing.compute(_informe(), self.dir, "ejemplo_com")
        self.assertEqual(r["previo"], nuevo)

    def test_no_se_compara_con_el_mismo_dia(self):
        self._guardar(_informe(fecha="2025-12-17 08:00:00"), hora="08h00")
        self.assertEqual(diffing.compute(_informe(), self.dir, "ejemplo_com")["status"], "sin_referencia")

    def test_previo_ilegible_no_es_la_referencia(self):
        bueno = self._guardar(_informe(fecha="2025-12-03 09:00:00"))
        self._guardar(_informe(fecha="2025-12-11 09:00:00"), texto='{"a": ')
        self.assertEqual(diffing.compute(_informe(), self.dir, "ejemplo_com")["previo"], bueno)

    def test_deteccion_que_fallo_no_convierte_los_cve_en_nuevos(self):
        v = lambda st, *c: {"vulnerabilities": {"status": st, "results": [{"cves": [{"id": x} for x in c]}]}}  # noqa: E731
        self._guardar(_informe(threat=v("success", "CVE-2021-0001"), fecha="2025-12-03 09:00:00"))
        self._guardar(_informe(threat=v("error"), fecha="2025-12-11 09:00:00"))
        r = diffing.compute(_informe(threat=v("success", "CVE-2021-0001", "CVE-2021-0002")), self.dir, "ejemplo_com")
        self.assertEqual(r["cves_nuevos"], ["CVE-2021-0002"])

    def test_nuevos_y_desaparecidos_los_dice_el_inventario(self):
        self._guardar(_informe(fecha="2025-12-11 09:00:00", discovery={"subdomains": ["viejo.ejemplo.com"]}))
        d = _informe([_activo()], discovery={"subdomains": ["muerto.ejemplo.com", "www.ejemplo.com"], "inventario_cambios": {
            "activos_nuevos": [{"host": "www.ejemplo.com"}], "activos_desaparecidos": [],
            "informativos": {"nuevos_sin_resolver": ["muerto.ejemplo.com"]}}})
        r = diffing.compute(d, self.dir, "ejemplo_com")
        self.assertEqual((r["subdominios_nuevos"], r["subdominios_eliminados"]), (["www.ejemplo.com"], []))
        self.assertEqual(r["subdominios_nuevos_sin_resolver"], ["muerto.ejemplo.com"])

    def test_informe_antiguo_sin_falsos_nuevos(self):
        """ACT-6 / INF-4: la recomendación usa la misma definición de «nuevo» que el inventario."""
        d = _informe([_activo("muerto.ejemplo.com", ips=()), _activo("conocido.ejemplo.com", primera_vez="2025-09-18 10:00:00"),
                      _activo("real.ejemplo.com", es_nuevo=True, primera_vez="2025-12-17 09:00:00")])
        d["changes_since_last_scan"] = {"previo_timestamp": "2025-12-14 09:00:00", "subdominios_nuevos": [
            "muerto.ejemplo.com", "conocido.ejemplo.com", "real.ejemplo.com"]}
        self.assertEqual(_de(rec.desde_informe(d), "subdominio_nuevo")[0]["elementos"], ["real.ejemplo.com"])


class TestInventarioHistorico(_ConCarpeta):
    def _inv(self, *activos, puertos=True):
        return {"dominio": DOM, "activos": [copy.deepcopy(a) for a in activos], "puertos_lista": [443, 15020] if puertos else []}

    def test_calcular_no_graba(self):
        """ROB-4: si el informe no llega a escribirse, el cambio se vuelve a contar."""
        intel_store.confirmar_activos(self._inv(_activo("a.ejemplo.com")), self.dir, "2025-12-10 09:00:00")
        hoy = self._inv(_activo("a.ejemplo.com"), _activo("b.ejemplo.com"))
        for _ in range(2):
            c = intel_store.calcular_cambios_activos(hoy, self.dir, "2025-12-17 09:00:00")
            self.assertEqual([x["host"] for x in c["activos_nuevos"]], ["b.ejemplo.com"])
        intel_store.confirmar_activos(hoy, self.dir, "2025-12-17 09:00:00")
        self.assertEqual(intel_store.calcular_cambios_activos(hoy, self.dir, "2025-12-18 09:00:00")["activos_nuevos"], [])

    def test_repetir_el_mismo_dia_conserva_lo_nuevo(self):
        intel_store.persist_assets(self._inv(_activo("a.ejemplo.com")), self.dir, "2025-12-10 09:00:00")
        hoy = self._inv(_activo("a.ejemplo.com"), _activo("b.ejemplo.com"))
        intel_store.persist_assets(hoy, self.dir, "2025-12-17 09:00:00")
        c = intel_store.persist_assets(hoy, self.dir, "2025-12-17 12:00:00")
        self.assertEqual([x["host"] for x in c["activos_nuevos"]], ["b.ejemplo.com"])

    def test_sin_barrido_los_puertos_no_se_cierran(self):
        con = _activo(puertos_abiertos=[_puerto()])
        intel_store.persist_assets(self._inv(con), self.dir, "2025-12-10 09:00:00")
        c = intel_store.persist_assets(self._inv(_activo(), puertos=False), self.dir, "2025-12-14 09:00:00")
        self.assertEqual(c["puertos_cerrados"], [])
        c = intel_store.persist_assets(self._inv(con), self.dir, "2025-12-17 09:00:00")
        self.assertEqual(c["puertos_nuevos"], [])

    def test_un_activo_que_quedo_fuera_del_barrido_no_cierra_puertos(self):
        abierto = _activo(puertos_abiertos=[_puerto()], puertos_comprobados=True)
        fuera = _activo(puertos_comprobados=False)
        with intel_store.AssetStore(self.dir) as st:
            st.sync(self._inv(abierto), M1)
            self.assertEqual(st.sync(self._inv(fuera), M2)["puertos_cerrados"], [])
            # Y al volver a verlo abierto no es nuevo: no se había borrado.
            self.assertEqual(st.sync(self._inv(abierto), M3)["puertos_nuevos"], [])
            self.assertEqual(len(st.sync(self._inv(_activo(puertos_comprobados=True)), "2025-12-20 09:00:00")["puertos_cerrados"]), 1)

    def test_ip_que_rota_en_la_misma_nube_es_rutina(self):
        """ACT-5."""
        intel_store.persist_assets(self._inv(_activo(ips=("203.0.113.5", "203.0.113.6"))), self.dir, "2025-12-10 09:00:00")
        c = intel_store.persist_assets(self._inv(_activo(ips=("203.0.113.6", "203.0.113.5"))), self.dir, "2025-12-17 09:00:00")
        self.assertEqual((c["cambios_ip"], c["cambios_proveedor"]), ([], []))

    def test_migra_una_base_antigua(self):
        ruta = os.path.join(self.dir, "intel.db")
        db = sqlite3.connect(ruta)
        db.executescript("""
            CREATE TABLE assets (host TEXT PRIMARY KEY, domain TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                runs INTEGER NOT NULL DEFAULT 1, ips TEXT, cnames TEXT, provider TEXT, asn TEXT, country TEXT, environment TEXT, risk TEXT);
            CREATE TABLE asset_ports (host TEXT NOT NULL, port INTEGER NOT NULL, service TEXT, first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL, PRIMARY KEY (host, port));
            CREATE TABLE scan_meta (domain TEXT PRIMARY KEY, last_ports TEXT, last_run TEXT);
            INSERT INTO assets VALUES ('a.ejemplo.com','ejemplo.com','2025-10-01 09:00:00','2025-12-10 09:00:00',3,'203.0.113.5','',
                'AWS','AS1','','','');
            INSERT INTO asset_ports VALUES ('a.ejemplo.com',15020,'Redis','2025-10-22 09:00:00','2025-12-10 09:00:00');
            INSERT INTO scan_meta VALUES ('ejemplo.com','2025-12-10 09:00:00','2025-12-10 09:00:00');""")
        db.commit()
        db.close()
        inv = self._inv(_activo("a.ejemplo.com", puertos_abiertos=[_puerto()]), _activo("b.ejemplo.com"))
        c = intel_store.persist_assets(inv, self.dir, "2025-12-17 09:00:00")
        self.assertEqual([x["host"] for x in c["activos_nuevos"]], ["b.ejemplo.com"])
        self.assertEqual(c["puertos_nuevos"], [])
        db = sqlite3.connect(ruta)
        self.assertEqual(db.execute("SELECT COUNT(DISTINCT run_ts) FROM scan_runs").fetchone()[0], 2)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM assets").fetchone()[0], 2)
        db.close()
        # La fecha se conserva para el nombre; de su IP de octubre no hay foto, así que a la IP no se le apunta.
        self.assertEqual(inv["activos"][0]["puertos_abiertos"][0]["primera_vez"], "2025-10-22 09:00:00")
        self.assertEqual(intel_store.primera_vez_puertos(self.dir), {})
        self.assertEqual(stat.S_IMODE(os.stat(ruta).st_mode), 0o600)


class TestSoftwareYCodigo(unittest.TestCase):
    def _sw(self, *cves):
        return _de(rec.desde_informe(_informe([_activo()], {"vulnerabilities": {"status": "success", "results": [
            {"technology": "Nginx", "version": "1.1", "hosts": ["www.ejemplo.com"], "cves": list(cves)}]}})),
            "software_vulnerable")[0]

    def test_el_peor_es_el_peor(self):
        r = self._sw({"id": "CVE-2021-0001", "severity": "MEDIUM", "score": 5}, {"id": "CVE-2021-0002", "severity": "CRITICAL", "score": 9.8})
        self.assertIn("el peor CRITICAL", r["resumen"])

    def test_epss_ordena_y_se_muestra(self):
        """ACT-13."""
        r = self._sw({"id": "CVE-2021-0001", "severity": "HIGH", "score": 8.8, "epss": 0.01},
                     {"id": "CVE-2021-0002", "severity": "HIGH", "score": 7.5, "epss": 0.93, "condicion": "solo si se usa mod_acme"})
        linea = next(e for e in r["evidencia"] if e.startswith("CVE-"))
        for t in ("CVE-2021-0002", "93.0 %", "mod_acme"):
            self.assertIn(t, linea)

    def test_codigo_leido_hace_dias_se_dice(self):
        """CRI-3."""
        codigo = {"fecha": "2025-12-03 10:00:00", "secretos": [
            {"tipo": "clave de AWS", "donde": "api:config.py", "linea": 3, "gravedad": "alta"}]}
        r = _de(rec.desde_informe(_informe(), codigo=codigo), "secretos_en_codigo")[0]
        self.assertIn("2025-12-03 (hace 14 días)", r["evidencia"][0])
        codigo["fecha"] = "2025-12-17 08:00:00"
        r = _de(rec.desde_informe(_informe(), codigo=codigo), "secretos_en_codigo")[0]
        self.assertNotIn("Repetir la lectura", r["evidencia"][0])


class TestVigilancia(unittest.TestCase):
    """INF-7: ni el ruido es una pista ni las pistas se esconden detrás de un hallazgo."""

    def _hit(self, **kw):
        return {"id": "1", "termino": "acme", "tipo": "termino", "capa": "telegram", "fuente": "telegram/canal", "verificado": False,
                "extracto": "acme", "url": "https://t.me/s/canal/1", "fecha": "2025-12-10", "grado": "D", "nota": "", **kw}

    def _recs(self, *hits):
        return rec.desde_vigilancia({"status": "ok", "coincidencias": list(hits)})

    def test_ruido_no_es_pista(self):
        for h in (self._hit(), self._hit(tipo="dominio", nota="sin contexto: falta"), self._hit(tipo="dominio", clase="mencion"),
                  self._hit(tipo="dominio", nueva=False)):
            self.assertEqual(self._recs(h), [])

    def test_pista_util_sale_aunque_haya_hallazgos(self):
        r = self._recs(self._hit(verificado=True, id="2"), self._hit(tipo="correo", termino="ana@ejemplo.com"))
        self.assertIn("vigilancia:pistas", [x["clave"] for x in r])


class TestCobertura(unittest.TestCase):
    """DET-4: 0 resultados no es «limpio» si no se preguntó."""

    def test_fuentes_sin_consultar_salen_por_su_nombre(self):
        ds = {"infostealer": {"status": "http_429"}, "consulta": {"estado": "parcial", "motivo": ""},
              "cobertura": {"foros": {"estado": "no_comprobado", "motivo": "caídos"}, "hudson_rock": {"estado": "ok", "motivo": ""}}}
        d = _informe([_activo()], {"darkweb": {"status": "success", "dark_sources": ds, "breaches": {
            "results": [], "checked_emails": 1, "unchecked_emails": 9}},
            "fingerprinting": {"status": "success", "results": [], "urls_scanned": 25}})
        tabla = {c["clave"]: c["estado"] for c in rec.cobertura(d)}
        self.assertEqual((tabla["foros"], tabla["hudson_rock"], tabla["brechas"], tabla["fingerprinting"]),
                         ("no_comprobado", "ok", "parcial", "no_comprobado"))
        ev = " ".join(_de(rec.desde_informe(d), "claves_herramienta")[0]["evidencia"])
        for t in ("Foros", "caídos", "1/10", "Detección de tecnologías"):
            self.assertIn(t, ev)

    def test_cada_dominio_con_su_fallo_y_lo_que_no_tiene_arreglo_aparte(self):
        def informe(dominio, caidas, **threat):
            return _informe([_activo(f"www.{dominio}")], threat, dominio=dominio,
                            discovery={"source_status": caidas, "source_counts": {"a": 1, "b": 1, "c": 1, "d": 1}})
        plan = {"key": "censys", "name": "Censys", "label": "Clave inválida / caducada", "message": "401/403 (requiere plan de pago)"}
        uno = informe(DOM, {"crt.sh": "HTTP 404"}, diagnostics={"keys_to_fix": [plan]},
                      censys={"status": "error", "message": "401/403 (requiere plan de pago)"})
        dos = informe("ejemplo.org", {"bevigil": "HTTP 402"})
        r, = _de(rec.fusionar([rec.desde_informe(uno), rec.desde_informe(dos)]), "claves_herramienta")
        ev = "\n".join(r["evidencia"])
        self.assertRegex(ev, r"crt\.sh: HTTP 404.*\[ejemplo\.com\]")
        self.assertRegex(ev, r"bevigil: HTTP 402.*\[ejemplo\.org\].*no hay nada que arreglar")
        self.assertNotIn("Clave inválida", ev)
        self.assertEqual((r["plazo"], r["elementos"]), ("CUANDO SE PUEDA", ["Descubrimiento de nombres"]))
        self.assertEqual(_de(rec.fusionar([rec.desde_informe(dos)]), "claves_herramienta"), [])     # solo límites: no hay ficha que cerrar

    def _tabla(self, **kw):
        filas = rec.cobertura(_informe([_activo()], **kw))
        claves = [f["clave"] for f in filas]
        self.assertEqual(len(claves), len(set(claves)), "una fuente no puede salir dos veces")
        return {f["clave"]: (f["estado"], f["motivo"]) for f in filas}

    def test_fuentes_del_descubrimiento(self):
        mal = {"estado": "no_comprobado", "motivo": "HTTP 500"}
        t = self._tabla(discovery={
            "whois": {"error": "sin respuesta"}, "netlas": {"status": "ok", "consulta": {"estado": "ok", "motivo": ""},
                                                            "consulta_hosts": mal},
            "bevigil": {"status": "error", "message": "HTTP 503"}, "higiene_dns": {"status": "error", "message": "roto"},
            "github_consulta": mal, "dns_records_fallidos": {"TXT": "sin respuesta"},
            "route53": {"consulta": {"estado": "omitido", "motivo": "apagado"}}})
        self.assertEqual({k: t[k][0] for k in ("whois", "netlas", "bevigil", "higiene_dns", "github_org",
                                               "dns_records")},
                         {"whois": "no_comprobado", "netlas": "parcial",
                          "bevigil": "no_comprobado", "higiene_dns": "no_comprobado", "github_org": "no_comprobado",
                          "dns_records": "parcial"})
        self.assertIn("TXT: sin respuesta", t["dns_records"][1])
        self.assertIn("IP propias, sin comprobar: HTTP 500", t["netlas"][1])    # la parte que falló, por su nombre
        self.assertNotIn("route53", t)          # opción apagada: no es un fallo

    def test_informes_antiguos_no_se_llenan_de_avisos(self):
        t = self._tabla(threat={"hunter": {"emails": []}, "urlscan": {"status": "ok"}},
                        discovery={"whois": {"registrar": "x"}, "netlas": {}, "bevigil": {"apps": []}})
        self.assertFalse({"hunter", "urlscan", "whois", "netlas", "bevigil", "dns_records", "github_org"} & set(t))

    def test_una_api_con_error_sin_consulta_se_dice(self):
        t = self._tabla(threat={"urlscan": {"status": "error", "message": "HTTP 500"}, "vuln_rara": {"status": "error"}})
        self.assertEqual(t["urlscan"][0], "no_comprobado")
        self.assertNotIn("vuln_rara", t)

    def test_cve_sin_haber_detectado_las_tecnologias(self):
        fp = {"status": "error", "message": "Docker parado"}
        self.assertEqual(self._tabla(threat={"fingerprinting": fp, "vulnerabilities": {"status": "success", "results": []}})
                         ["vulnerabilities"][0], "no_comprobado")
        self.assertEqual(self._tabla(threat={"fingerprinting": fp, "vulnerabilities": {
            "status": "success", "results": [], "consulta": {"estado": "ok", "motivo": ""}}})["vulnerabilities"][0], "ok")

    def test_barrido_que_fallo_no_es_un_barrido_no_pedido(self):
        inv = {"status": "error", "message": "agotó su tiempo", "consulta": {"estado": "no_comprobado", "motivo": "agotó su tiempo"}}
        self.assertEqual(self._tabla(threat={"sin_portscan": True}, inventario=inv)["puertos"][0], "no_comprobado")


OK_ = {"estado": "ok", "motivo": ""}
M1, M2, M3 = "2025-12-10 09:00:00", "2025-12-14 09:00:00", "2025-12-17 09:00:00"


class TestHallazgos(_ConCarpeta):
    """INF-5: estado, antigüedad y responsable."""

    def setUp(self):
        super().setUp()
        from scripts.modules import hallazgos
        self.hz = hallazgos

    def _rec(self, clave="puerto:203.0.113.5", elementos=("15020",), **kw):
        return {"tipo": "puerto_expuesto", "clave": clave, "titulo": "t", "resumen": "r", "equipo": "Sistemas", "apoyo": "",
                "plazo": "HOY", "evidencia": ["e"], "dominios": [DOM], "elementos": list(elementos),
                "origen": [{"fuente": "puertos", "dominio": DOM, "ip": "203.0.113.5", "puertos": [15020]}], **kw}

    def _pasar(self, est, recs, momento, ok=True):
        return self.hz.actualizar(est, recs, lambda h: (ok, "motivo"), momento)

    def test_solo_se_resuelve_si_se_comprobo(self):
        est, act, _ = self._pasar(self.hz.vacio(), [self._rec()], M1)
        est2, act2, _ = self._pasar(est, [], M2, ok=False)
        self.assertEqual(est2["hallazgos"]["puerto:203.0.113.5"]["estado"], "abierto")
        self.assertIn("sin comprobar desde 10-12-2025", act2[0]["seguimiento"]["texto"])
        est3, act3, res = self._pasar(est2, [], M3)
        self.assertEqual((act3, len(res["resueltas"])), ([], 1))
        _, act4, _ = self._pasar(est3, [self._rec()], "2025-12-20 09:00:00")
        self.assertIn("REABIERTA", act4[0]["seguimiento"]["texto"])

    def test_antiguedad_y_nueva(self):
        est, _, _ = self._pasar(self.hz.vacio(), [self._rec()], M1)
        _, act, res = self._pasar(est, [self._rec(), self._rec("panel:x")], M3)
        self.assertIn("desde hace 7 día(s)", act[0]["seguimiento"]["texto"])
        self.assertEqual(act[1]["seguimiento"]["texto"], "NUEVA")
        self.assertEqual((res["abiertas"], res["nuevas"]), (2, 1))

    def test_aceptar_exige_motivo_y_fecha_y_caduca(self):
        est, _, _ = self._pasar(self.hz.vacio(), [self._rec()], M1)
        h = est["hallazgos"]["puerto:203.0.113.5"]
        h["estado"] = "aceptado"
        self.assertEqual(len(self._pasar(est, [self._rec()], M2)[1]), 1)           # sin motivo no vale
        h.update({"motivo": "lo usa un socio", "caduca": "2025-12-15"})
        est2, act, res = self._pasar(est, [self._rec()], M2)
        self.assertEqual((act, len(res["aceptadas"])), ([], 1))
        self.assertIn("caducó", self._pasar(est2, [self._rec()], M3)[1][0]["seguimiento"]["reabierto_por"])
        crece = self._pasar(est2, [self._rec(elementos=("15020", "5432"))], M2)[1]
        self.assertIn("5432", crece[0]["seguimiento"]["reabierto_por"])

    def test_cerrado_a_mano_despues_del_escaneo_no_se_reabre_con_datos_viejos(self):
        est, _, _ = self._pasar(self.hz.vacio(), [self._rec()], M1)
        est["hallazgos"]["puerto:203.0.113.5"].update({"estado": "resuelto", "resuelto_el": "2025-12-10 12:00:00"})
        self.assertEqual(self._pasar(est, [self._rec()], M1)[1], [])
        self.assertEqual(len(self._pasar(est, [self._rec()], M2)[1]), 1)

    def test_aviso_puntual_distinto_es_nuevo_y_no_reabierto(self):
        r = lambda n: self._rec("nuevos:ejemplo.com", (n,), origen=[{"fuente": "puntual"}])  # noqa: E731
        est, _, _ = self._pasar(self.hz.vacio(), [r("a")], M1)
        est, _, _ = self._pasar(est, [], M2)
        self.assertEqual(self._pasar(est, [r("b")], M3)[1][0]["seguimiento"]["texto"], "NUEVA")

    def test_fichero_ilegible_no_se_pisa(self):
        ruta = os.path.join(self.dir, "hallazgos.json")
        with open(ruta, "w", encoding="utf-8") as fh:
            fh.write('{"hallazgos": {,}}')
        self._guardar(_informe([_activo(puertos_abiertos=[_puerto()])]))
        r = cli.generar(self.dir, "17-12-2025")
        self.assertEqual((r["status"], r["total"]), ("ok", 1))
        self.assertIn("no se ha tocado", " ".join(r["avisos"]))
        with open(ruta, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), '{"hallazgos": {,}}')

    def test_informe_de_un_dominio(self):
        ok = lambda h: (False, "motivo")  # noqa: E731
        self.assertEqual(self.hz.para_informe([self._rec()], self.dir, ok, M1, DOM), [self._rec()])
        est, _, _ = self._pasar(self.hz.vacio(), [self._rec(), self._rec("otro", dominios=["ejemplo.org"])], M1)
        self.hz.guardar(self.dir, est)
        r = self.hz.para_informe([], self.dir, ok, M2, DOM)
        self.assertEqual([x["clave"] for x in r], ["puerto:203.0.113.5"])       # lo suyo, aunque hoy no se mirara
        self.assertEqual(self.hz.cargar(self.dir), {**est, "ayuda": self.hz.vacio()["ayuda"]})       # y sin grabar

    def test_consola(self):
        est, _, _ = self._pasar(self.hz.vacio(), [self._rec()], M1)
        self.hz.guardar(self.dir, est)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.hz.main(["--outputs", self.dir, "asignar", "203.0.113.5", "--a", "Ana"]), 0)
            self.hz.main(["--outputs", self.dir, "aceptar", "203.0.113.5", "--motivo", "socio", "--hasta", "31-12-2099"])
            with self.assertRaises(SystemExit):
                self.hz.main(["--outputs", self.dir, "aceptar", "203.0.113.5", "--motivo", "x", "--hasta", "01-01-2020"])
        h = self.hz.cargar(self.dir)["hallazgos"]["puerto:203.0.113.5"]
        self.assertEqual((h["estado"], h["responsable"], h["caduca"]), ("aceptado", "Ana", "2099-12-31"))
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.dir, "hallazgos.json")).st_mode), 0o600)


def _soft(dominio, *hosts, sev="HIGH", kev=False, fecha=M1, **kw):
    """Informe con nginx 1.18.6 vulnerable en `hosts` (si no se dan, sin nada)."""
    cve = {"id": "CVE-2026-1", "severity": sev, "description": "x", "explotada_activamente": kev}
    res = [{"technology": "Nginx", "version": "1.18.6", "origen": ["cabecera HTTP"], "hosts": list(hosts), "cves": [cve]}]
    acts = kw.pop("activos", None) or [_activo(h, http=[{"url": f"https://{h}:443/", "status": 200, "server": "nginx/1.18.6"}])
                                       for h in hosts] or [_activo(f"www.{dominio}")]
    return _informe(acts, {"fingerprinting": {"status": "success", "consulta": {"estado": "ok", "motivo": ""}, "results": []},
                           "vulnerabilities": {"status": "success", "consulta": {"estado": "ok", "motivo": ""},
                                               "results": res if hosts else []}}, fecha=fecha, dominio=dominio, **kw)


class TestPartes(_ConCarpeta):
    """Un hallazgo visto por varias fuentes o en varios dominios se sigue parte por parte."""

    def _dias(self, *dias):
        """Pasa varios días seguidos ({dominio: informe} cada uno); devuelve lo del último."""
        from scripts.modules import hallazgos as hz
        est = getattr(self, "est", None) or hz.vacio()
        for informes in dias:
            self.recs = rec.fusionar([rec.desde_informe(d) for d in informes])
            por_dom = {d["dominio_analizado"]: d for d in informes}
            est, act, res = hz.actualizar(est, self.recs, lambda h: rec.comprobado_hoy(h, por_dom),
                                          max(d["timestamp"] for d in informes))
        self.est = est
        return {r["clave"]: r for r in act}, {h["clave"]: h["resuelto_por"] for h in res["resueltas"]}

    def test_no_olvida_el_dominio_que_hoy_no_se_escanea(self):
        clave = "software:Nginx 1.18.6"
        uno = [_soft(DOM, "a.ejemplo.com"), _soft("ejemplo.org", "b.ejemplo.org")]
        act, _ = self._dias(uno, [_soft(DOM, "a.ejemplo.com", fecha=M2)])
        self.assertIn("2 host(s)", act[clave]["resumen"])
        self.assertEqual(act[clave]["dominios"], [DOM, "ejemplo.org"])
        self.assertIn("HOY NO SE HA COMPROBADO: b.ejemplo.org", act[clave]["evidencia"][0])
        self.assertIn("en parte sin comprobar desde 10-12-2025", act[clave]["seguimiento"]["texto"])
        act, res = self._dias([_soft(DOM, fecha=M3, activos=[_activo("a.ejemplo.com", http=[{"url": "x", "server": "nginx/1.30.0"}])])])
        self.assertEqual(res, {})
        self.assertEqual((act[clave]["dominios"], act[clave]["hosts"]), (["ejemplo.org"], ["b.ejemplo.org"]))
        # El otro dominio, ya limpio, lo cierra: el primero se comprobó el día anterior.
        act, res = self._dias([_soft("ejemplo.org", fecha="2025-12-20 09:00:00", activos=[_activo("b.ejemplo.org", ips=())])])
        self.assertEqual((list(act), list(res)), ([], [clave]))

    def test_no_olvida_la_fuente_que_hoy_no_contesta(self):
        alarma = {"socradar": _socradar(_alarma(texto="Credential leak Date: 2025-12-01",
                                                alarm_related_assets=[{"value": "ana@ejemplo.com"}]))}
        brecha = {"darkweb": {"status": "success", "breaches": {"consulta": OK_, "results": [
            {"email": "ana@ejemplo.com", "found": True, "breaches": ["Sitio"]}]}}}
        caida = {"darkweb": {"status": "success", "breaches": {"consulta": {"estado": "no_comprobado", "motivo": "HTTP 429"}, "results": [
            {"email": "ana@ejemplo.com", "no_comprobado": True}]}}}
        cerrada = {"socradar": _socradar()}
        act, _ = self._dias([_informe(threat={**alarma, **brecha}, fecha=M1)], [_informe(threat={**alarma, **caida}, fecha=M2)])
        evidencia = act["credencial:ana@ejemplo.com"]["evidencia"]
        self.assertTrue(any(e.startswith("Alarma 1") for e in evidencia), evidencia)
        self.assertTrue(any("Brechas: Sitio" in e for e in evidencia), evidencia)
        act, res = self._dias([_informe(threat={**cerrada, **caida}, fecha=M3)])
        self.assertIn("credencial:ana@ejemplo.com", act)
        self.assertNotIn("credencial:ana@ejemplo.com", res)

    def test_una_ip_de_dos_dominios_la_comprueba_cualquiera_de_ellos(self):
        def dia(dominio, fecha, *puertos):
            return _informe([_activo(f"a.{dominio}", puertos_abiertos=[_puerto(p) for p in puertos])], fecha=fecha, dominio=dominio)
        act, _ = self._dias([dia(DOM, M1, 15020), dia("ejemplo.org", M1, 15030)], [dia(DOM, M2, 15020)])
        self.assertNotIn("sin comprobar", act["puerto:203.0.113.5"]["seguimiento"]["texto"])
        self.assertEqual(act["puerto:203.0.113.5"]["elementos"], ["15020"])           # el 15030 se ha barrido y está cerrado
        act, res = self._dias([dia(DOM, M3)])
        self.assertEqual((list(act), list(res)), ([], ["puerto:203.0.113.5"]))

    def test_un_fichero_publicado_no_se_cierra_sin_volver_a_pedirlo(self):
        env = {"ficheros_expuestos": [{"url": "https://www.ejemplo.com/.env", "que": "/.env"}],
               "riesgo": {"nivel": "CRÍTICO", "motivos": ["fichero sensible publicado"]}}
        omitido = {"cobertura": {"ficheros": {"estado": "omitido", "motivo": "sin activar"}}}
        hecho = {"cobertura": {"ficheros": OK_}}
        act, _ = self._dias([_informe([_activo(**env)], fecha=M1, inventario=hecho)])
        clave, = act
        self.assertEqual(act[clave]["plazo"], "HOY")
        for inv, a in ((omitido, {}), (hecho, {}), (hecho, {"ficheros_mirados": False})):
            act, res = self._dias([_informe([_activo(**a)], fecha=M2, inventario=inv)])
            self.assertEqual((list(act), res), ([clave], {}))
        act, res = self._dias([_informe([_activo(ficheros_mirados=True)], fecha=M3, inventario=hecho)])
        self.assertEqual((list(act), list(res)), ([], [clave]))

    def test_certificado_caducado_en_un_nombre_sin_servicio(self):
        malo = _tls(-3, caduca="2025-12-07", problema="CADUCADO el 2025-12-07")
        inv = {"certificados_con_problemas": [{"host": "www.ejemplo.com", "problema": "CADUCADO el 2025-12-07"}]}
        act, _ = self._dias([_informe([_activo(tls=malo)], fecha=M1, inventario=inv)],
                            [_informe([_activo(tls=malo, estado_web="sin_backend")], fecha=M2)])
        r = act["cert:*.ejemplo.com:2025-12-07"]
        self.assertIn("1 no tiene(n) servicio detrás", r["resumen"])
        # Aunque deje de listarse, si sirve el mismo certificado no está resuelto.
        o = {"origen": r["origen"], "clave": r["clave"], "tipo": r["tipo"]}
        self.assertEqual(rec.comprobado_hoy(o, {DOM: _informe([_activo(tls=malo)])})[0], None)
        self.assertTrue(rec.comprobado_hoy(o, {DOM: _informe([_activo(tls=_tls(90))])})[0])

    def test_un_servicio_que_deja_de_contestar_no_esta_arreglado(self):
        act, _ = self._dias([_informe([_activo(estado_web="caido")], fecha=M1, inventario={"servicios_caidos": ["www.ejemplo.com"]})],
                            [_informe([_activo(estado_web="sin_web")], fecha=M2)])
        r = act["caidos:ejemplo.com"]
        self.assertIn("SIGUE SIN RESOLVER", r["evidencia"][0])
        self.assertNotIn("sin comprobar", r["seguimiento"]["texto"])
        act, res = self._dias([_informe([_activo()], fecha=M3)])
        self.assertEqual((list(act), list(res)), ([], ["caidos:ejemplo.com"]))

    def test_ocultar_la_version_no_cierra_el_software(self):
        def dia(server, fecha):
            return _soft(DOM, fecha=fecha, activos=[_activo("a.ejemplo.com", http=[{"url": "x", "server": server}])])
        act, _ = self._dias([_soft(DOM, "a.ejemplo.com")], [dia("nginx", M2)])
        self.assertIn("ya no dice su versión", act["software:Nginx 1.18.6"]["evidencia"][0])
        for server in ("nginx/1.30.0", "cloudflare", "nginx-ingress-otro"):
            estado = copy.deepcopy(self.est)
            self.assertEqual(list(self._dias([dia(server, M3)])[1]), ["software:Nginx 1.18.6"], server)
            self.est = estado

    def _aceptar(self, clave):
        self.est["hallazgos"][clave].update({"estado": "aceptado", "motivo": "x", "caduca": "2026-12-31"})

    def test_lo_aceptado_vuelve_si_empeora(self):
        clave = "software:Nginx 1.18.6"
        self._dias([_soft(DOM, "a.ejemplo.com")])
        self._aceptar(clave)
        self.assertEqual(self._dias([_soft(DOM, "a.ejemplo.com", sev="MEDIUM", fecha=M2)])[0], {})       # igual o mejor
        base = copy.deepcopy(self.est)
        for informe, texto in ((_soft(DOM, "a.ejemplo.com", sev="CRITICAL", fecha=M3), "de gravedad alto a crítico"),
                               (_soft(DOM, "a.ejemplo.com", kev=True, fecha=M3), "se está explotando"),
                               (_soft(DOM, "a.ejemplo.com", sev="CRITICAL", kev=True, fecha=M3), "de ESTA SEMANA a HOY"),
                               (_soft(DOM, "a.ejemplo.com", "pagos.ejemplo.com", fecha=M3), "afecta a pagos.ejemplo.com")):
            self.est = copy.deepcopy(base)
            act, _ = self._dias([informe])
            self.assertIn(texto, act[clave]["seguimiento"]["reabierto_por"])

    def test_un_puerto_aceptado_sin_confirmar_vuelve_al_confirmarse(self):
        def dia(riesgo, ident, fecha):
            return [_informe([_activo(puertos_abiertos=[_puerto(15020, riesgo, identificacion=ident)])], fecha=fecha)]
        self._dias(dia("alto", "supuesto", M1))
        self._aceptar("puerto:203.0.113.5")
        self.assertEqual(self._dias(dia("alto", "supuesto", M2))[0], {})
        porque = self._dias(dia("critico", "confirmado", M3))[0]["puerto:203.0.113.5"]["seguimiento"]["reabierto_por"]
        self.assertIn("15020 confirmado", porque)
        self.assertIn("a crítico", porque)

    def test_cerrado_a_mano_no_lo_reabre_el_escaneo_de_otro_dominio(self):
        d = _soft(DOM, "a.ejemplo.com", fecha="2025-12-10 08:00:00")
        self._dias([d])
        self.est["hallazgos"]["software:Nginx 1.18.6"].update({"estado": "resuelto", "resuelto_el": "2025-12-10 09:00:00"})
        self.assertEqual(self._dias([d, _soft("ejemplo.org", fecha="2025-12-10 10:00:00")])[0], {})
        act, _ = self._dias([_soft(DOM, "a.ejemplo.com", fecha="2025-12-10 11:00:00")])
        self.assertIn("vuelve a aparecer", act["software:Nginx 1.18.6"]["seguimiento"]["reabierto_por"])


class TestEditadoAMano(_ConCarpeta):
    """Un despiste en una entrada de hallazgos.json no deja sin tareas a todos los dominios."""

    def _con(self, **cambio):
        with contextlib.suppress(FileNotFoundError):
            os.remove(os.path.join(self.dir, "hallazgos.json"))
        self._guardar(_informe([_activo(puertos_abiertos=[_puerto()])], fecha=M1))
        cli.generar(self.dir, "10-12-2025")
        ruta = os.path.join(self.dir, "hallazgos.json")
        with open(ruta, encoding="utf-8") as fh:
            est = json.load(fh)
        est.update(cambio.pop("raiz", {}))
        est["hallazgos"].update(cambio.pop("otras", {}))
        est["hallazgos"]["puerto:203.0.113.5"].update(cambio)
        with open(ruta, "w", encoding="utf-8") as fh:
            json.dump(est, fh)
        self._guardar(_informe([_activo(puertos_abiertos=[_puerto()])], fecha=M3))
        r = cli.generar(self.dir, "17-12-2025")
        self.assertEqual((r["status"], len(_de(r["recomendaciones"], "puerto_expuesto"))), ("ok", 1), cambio)
        with open(ruta, encoding="utf-8") as fh:
            return r, json.load(fh)

    def test_entradas_rotas(self):
        for cambio in ({"otras": {"mia": {"tipo": "leaksite", "plazo": "HOY"}}}, {"raiz": {"escaneos": [1]}},
                       {"veces_reabierto": "dos", "estado": "resuelto"}, {"aceptado_con": None, "estado": "aceptado"},
                       {"evidencia": 3, "origen": ["x"], "partes": [{}]}):
            r, _ = self._con(**cambio)
            self.assertFalse(any("no se ha tocado" in a for a in r["avisos"]), (cambio, r["avisos"]))

    def test_a_una_entrada_a_mano_le_pone_lo_que_falta(self):
        r, _ = self._con(otras={"mia": {"tipo": "leaksite"}})
        mia, = _de(r["recomendaciones"], "leaksite")
        self.assertEqual((mia["equipo"], mia["plazo"]), (rec.GUIAS["leaksite"]["equipo"], rec.GUIAS["leaksite"]["plazo"]))

    def test_lo_ilegible_se_aparta_sin_perderlo(self):
        r, est = self._con(otras={"rara": "texto"})
        self.assertEqual(est["apartados"], {"rara": "texto"})
        self.assertTrue(any(a.startswith("rara:") for a in r["avisos"]))

    def test_una_fecha_que_no_se_entiende_se_dice(self):
        r, _ = self._con(estado="aceptado", motivo="x", caduca="31-03-27")
        self.assertIn("31-03-27", _de(r["recomendaciones"], "puerto_expuesto")[0]["seguimiento"]["reabierto_por"])
        self.assertTrue(any("usa DD-MM-AAAA" in a for a in r["avisos"]), r["avisos"])

    def test_si_el_seguimiento_revienta_hay_recomendaciones(self):
        self._guardar(_informe([_activo(puertos_abiertos=[_puerto()])]))
        from scripts.modules import hallazgos as hz
        with mock.patch.object(hz, "actualizar", side_effect=TypeError("raro")):
            r = cli.generar(self.dir, "17-12-2025")
        self.assertEqual(r["total"], 1)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "hallazgos.json")))


class TestComprobado(unittest.TestCase):
    """DET-1: qué cuenta como haber mirado, fuente por fuente."""

    def _ok(self, origen, informe, codigo=None):
        return rec.comprobado_hoy({"origen": [origen], "primera_vez": M1}, {DOM: informe} if informe else {}, codigo)[0]

    def test_puertos(self):
        o = {"fuente": "puertos", "dominio": DOM, "ip": "203.0.113.5", "puertos": [15020]}
        self.assertTrue(self._ok(o, _informe([_activo()])))
        self.assertFalse(self._ok(o, None))
        self.assertFalse(self._ok(o, _informe([_activo()], inventario={"puertos_lista": []})))       # --no-portscan
        self.assertFalse(self._ok(o, _informe([_activo()], inventario={"puertos_lista": [443]})))
        self.assertFalse(self._ok(o, _informe([_activo(ips=("198.51.100.1",))])))
        barrido = {"ips_barridas": ["203.0.113.5"], "errores": {"203.0.113.5": 3}}
        self.assertFalse(self._ok(o, _informe([_activo()], inventario={"barrido": barrido})))

    def test_otras_fuentes(self):
        self.assertFalse(self._ok({"fuente": "infostealer", "dominio": DOM}, _informe(threat={
            "darkweb": {"dark_sources": {"infostealer": {"status": "http_429"}}}})))
        self.assertFalse(self._ok({"fuente": "tls", "dominio": DOM, "hosts": ["www.ejemplo.com"]},
                                  _informe([_activo(tls={"comprobado": False})])))
        self.assertTrue(self._ok({"fuente": "tls", "dominio": DOM, "hosts": ["www.ejemplo.com"]}, _informe([_activo(ips=())])))
        self.assertFalse(self._ok({"fuente": "abuseipdb", "dominio": DOM, "ip": "203.0.113.5"}, _informe(threat={
            "abuseipdb": {"status": "ok", "ips": {"198.51.100.1": {"abuse_score": 0}}}})))
        self.assertFalse(self._ok({"fuente": "codigo"}, _informe(), {"fecha": "2025-12-03 10:00:00"}))
        self.assertTrue(self._ok({"fuente": "codigo"}, _informe(), {"fecha": "2025-12-16 10:00:00"}))
        vig = {"vigilancia": {"status": "ok", "cobertura": [{"clave": "intelx", "estado": "parcial",
                                                               "terminos_buscados": ["a"], "terminos_pendientes": ["b"]}]}}
        for termino, ok in (("A", True), ("b", False)):
            self.assertEqual(self._ok({"fuente": "vigilancia", "termino": termino, "capas": ["intelx"]}, _informe(threat=vig)), ok)


OK = {"estado": "ok", "motivo": ""}


def _correo(*problemas, **controles):
    return {"correo_dns": {"dominio": DOM, "veredicto": "Se puede suplantar.", "suplantable": "si", "consulta": OK,
                           "controles": {"dmarc": {"estado": "solo_vigila", "registro": "v=DMARC1; p=none", "consulta": OK},
                                         "spf": {"estado": "ok", "consulta": OK}, **controles},
                           "problemas": [{"control": c, "prioridad": p, "texto": t, "accion": "Cambiarlo."}
                                         for c, p, t in problemas]}}


class TestCorreoYSuplantacion(unittest.TestCase):
    """Fichas de protección del correo, dominios parecidos, abandonados y sin vigilar:
    solo con pruebas."""

    def test_correo(self):
        d = _informe(threat=_correo(("DMARC", "Crítica", "DMARC solo vigila (p=none)."), ("CAA", "Baja", "No hay CAA."),
                                    ("TLS-RPT", "Baja", "No hay TLS-RPT.")))
        fichas = _de(rec.desde_informe(d), "correo_dns")
        self.assertEqual([(r["clave"], r["plazo"]) for r in fichas], [("correo_dns:ejemplo.com", "HOY")])
        self.assertIn("p=none", " ".join(fichas[0]["evidencia"]))
        self.assertEqual(sorted(fichas[0]["elementos"]), ["CAA", "DMARC", "TLS-RPT"])
        leves = _de(rec.desde_informe(_informe(threat=_correo(("CAA", "Baja", "CAA: no hay.")))), "correo_dns")
        self.assertEqual([r["plazo"] for r in leves], ["CUANDO SE PUEDA"])
        self.assertNotIn("CAA: CAA:", " ".join(leves[0]["evidencia"]))

    def test_los_pasos_del_correo_son_los_del_dominio(self):
        def pasos(politica, est, *problemas):
            r, = _de(rec.desde_informe(_informe(threat=_correo(*problemas, dmarc={"estado": est, "politica_efectiva": politica, "consulta": OK}))), "correo_dns")
            return " ".join(r["pasos"]["corregir"]), r
        for politica in ("reject", "quarantine"):
            texto, r = pasos(politica, "ok", ("MTA-STS", "Baja", "No está."), ("TLS-RPT", "Baja", "No está."))
            self.assertNotIn("p=none", texto)
            self.assertIn(f"ya está en p={politica}", texto)
            self.assertIn("MTA-STS: Cambiarlo.", texto)
            md = rt._md_guia(r["tipo"], "", r["pasos"])
            self.assertNotIn("p=none", md)
            self.assertIn("Volver a leer", md)
        texto, _ = pasos("none", "solo_vigila", ("DMARC", "Alta", "Solo vigila."))
        self.assertEqual(texto, "DMARC: Cambiarlo.")

    def test_correo_tambien_en_discovery(self):
        d = _informe(discovery=_correo(("DMARC", "Alta", "No hay DMARC.")))
        self.assertEqual(len(_de(rec.desde_informe(d), "correo_dns")), 1)

    def test_una_politica_que_hoy_no_contesta_no_es_un_error_nuestro(self):
        aviso = ("MTA-STS", "Media", "La política no se puede leer.")
        for detalle, fichas in (("no se pudo leer (tiempo agotado)", 0), ("no se pudo leer (HTTP 404)", 1)):
            d = _informe(threat=_correo(aviso, mta_sts={"estado": "error", "detalle": detalle,
                                                        "consulta": {"estado": "parcial", "motivo": ""}}))
            self.assertEqual(len(_de(rec.desde_informe(d), "correo_dns")), fichas, detalle)

    def test_correo_se_resuelve_solo_si_se_leyo_ese_control(self):
        o = {"origen": [{"fuente": "correo_dns", "dominio": DOM, "controles": ["DMARC"]}], "primera_vez": M1}
        self.assertTrue(rec.comprobado_hoy(o, {DOM: _informe(threat=_correo())}, {})[0])
        caido = _correo(dmarc={"estado": "sin_comprobar", "consulta": {"estado": "no_comprobado", "motivo": "DNS"}})
        self.assertFalse(rec.comprobado_hoy(o, {DOM: _informe(threat=caido)}, {})[0])
        self.assertFalse(rec.comprobado_hoy(o, {DOM: _informe()}, {})[0])

    @staticmethod
    def _parecido(d, **kw):
        return {"dominio": d, "unicode": d, "mx": ["mx." + d], "ips": [], "aparcado": False, "ip_propia": False,
                "revisado": False, "prioridad": "alta", "motivos": ["tiene correo"], **kw}

    def test_parecidos_solo_con_correo_y_algo_mas(self):
        fs = [self._parecido("ejernplo.com"), self._parecido("sinmx.com", mx=[]), self._parecido("sinmirar.com", mx=None),
              self._parecido("visto.com", revisado=True), self._parecido("nuestro.com", ip_propia=True),
              self._parecido("viejo.com", prioridad="media"), self._parecido("reciente.com", prioridad="media")]
        res = {"dominio": DOM, "status": "success", "consulta": OK, "registrados": fs, "nuevos": ["reciente.com"]}
        r = _de(rec.desde_informe(_informe(threat={"dominios_parecidos": res})), "dominio_parecido")
        self.assertEqual(r[0]["elementos"], ["ejernplo.com", "reciente.com"])
        h = {"origen": r[0]["origen"], "primera_vez": M1}
        # Dejar de ser reciente no lo resuelve; revisarlo, sí.
        sin_novedad = {**res, "nuevos": [], "registrados": [self._parecido("reciente.com", prioridad="media")]}
        self.assertFalse(rec.comprobado_hoy(h, {DOM: _informe(threat={"dominios_parecidos": sin_novedad})}, {})[0])
        revisado = {**res, "registrados": [self._parecido("reciente.com", revisado=True)]}
        self.assertTrue(rec.comprobado_hoy(h, {DOM: _informe(threat={"dominios_parecidos": revisado})}, {})[0])

    def test_servicio_abandonado(self):
        muerto = _activo("viejo.ejemplo.com", servicio_abandonado={"servicio": "GCS", "cname": "c.example", "reclamable": "no"})
        inv = {"cnames_reclamables": [{"host": "tienda.ejemplo.com", "servicio": "Amazon S3", "cname": "x.s3.example",
                                       "reclamable": "si", "nota": ""}]}
        fichas = _de(rec.desde_informe(_informe([muerto], inventario=inv)), "servicio_abandonado")
        self.assertEqual({r["clave"]: r["plazo"] for r in fichas},
                         {"abandonado:tienda.ejemplo.com": "HOY", f"abandonado_muerto:{DOM}": "CUANDO SE PUEDA"})

    def test_sin_vigilar_solo_con_confianza(self):
        fs = [{"dominio": d, "confianza": c, "motivos": ["declarado como propio al leer el código"], "ejemplos": [], "donde": []}
              for d, c in (("otro.example", "alta"), ("cliente.example", "media"), ("proveedor.example", "baja"))]
        r = _de(rec.desde_informe(_informe(threat={"dominios_sin_vigilar": fs})), "dominio_sin_vigilar")
        self.assertEqual(sorted(r[0]["elementos"]), ["cliente.example", "otro.example"])
        self.assertTrue(r[0]["resumen"].startswith("2 dominio(s)"))
        self.assertNotIn("proveedor.example", json.dumps(r))

    def test_emisor_nuevo_solo_si_habia_con_que_comparar(self):
        ct = {"comparado": True, "consulta": OK, "nuevos": [
            {"id": "1", "nombres": [DOM], "emisor": "Otra CA", "desde": "2025-12-16", "emisor_nuevo": True},
            {"id": "2", "nombres": [DOM], "emisor": "La de siempre", "desde": "2025-12-16", "emisor_nuevo": False}]}
        for comparado, n in ((True, 1), (False, 0)):
            d = _informe(discovery={"certificados_ct": {**ct, "comparado": comparado}})
            self.assertEqual(len(_de(rec.desde_informe(d), "certificado_emisor_nuevo")), n)

    def test_historial_de_git(self):
        def h(**kw):
            return {"repo": "web", "ruta": "a.env", "tipo": "Clave", "gravedad": "alta", "commit": "abc", "fecha": "2025-01-01",
                    "retirado_el": "2025-02-01", "en_version_actual": False, **kw}
        cod = {"fecha": "2025-12-16 10:00:00", "historial": {"fecha": "2025-12-16", "consulta": OK, "hallazgos": [
            h(), h(ruta="b.env", en_version_actual=True), h(ruta="c.env", en_version_actual=None), h(ruta="d.env", gravedad="media")]}}
        r = _de(rec.desde_informe(_informe(), codigo=cod), "secretos_en_historial")
        self.assertEqual(r[0]["elementos"], ["web:a.env:Clave"])
        o = {"origen": r[0]["origen"], "primera_vez": "2025-12-16 11:00:00"}
        self.assertFalse(rec.comprobado_hoy(o, {DOM: _informe()}, cod)[0])       # la misma lectura no demuestra nada
        texto = rec.codigo_markdown(cod, "17-12-2025", [])
        self.assertIn("Historial de git (4)", texto)
        self.assertIn("sin comparar", texto)
        self.assertIn("Dominios que nadie vigila (0)", texto)


class TestPortada(_ConCarpeta):
    """La primera pantalla del día: qué hacer hoy, qué ha cambiado, qué no se miró."""

    def test_los_tres_bloques(self):
        cambios = {"status": "ok", "puertos_nuevos": ["203.0.113.5:15020"], "amenazas": {"cambios": [
            {"severidad": "media", "titulo": "Cambio medio"}, {"severidad": "critica", "titulo": "Cambio grave"}]}}
        d = _informe([_activo(puertos_abiertos=[_puerto()])], threat={
            "sin_portscan": True, "hunter": {"status": "error", "consulta": {"estado": "no_comprobado", "motivo": "HTTP 500"}}})
        d["changes_since_last_scan"] = cambios
        self._guardar(d)
        r = cli.generar(self.dir, "17-12-2025")
        p = r["portada"]
        self.assertEqual([h["n"] for h in p["hoy"]], [x["n"] for x in r["recomendaciones"] if x["plazo"] == "HOY"])
        self.assertLess(p["cambios"].index("[CRÍTICA] Cambio grave"), p["cambios"].index("[MEDIA] Cambio medio"))
        self.assertTrue(any("HTTP 500" in c for c in p["sin_comprobar"]), p["sin_comprobar"])
        self.assertTrue(any("sin barrido" in c for c in p["no_pedido"]), p["no_pedido"])
        for fichero in ("recomendaciones_17-12-2025.html", "00_TODAS.md"):
            with open(os.path.join(r["destino"], fichero), encoding="utf-8") as fh:
                texto = fh.read()
            sitios = [texto.index(t) for t in ("Qué hacer hoy", "Qué ha cambiado", "Qué no se ha podido comprobar", "15020")]
            self.assertEqual(sitios[:3], sorted(sitios[:3]), fichero)

    def test_sin_referencia_no_se_dice_que_no_hay_cambios(self):
        self._guardar(_informe())
        self.assertIn("no se sabe qué ha cambiado", " ".join(cli.generar(self.dir, "17-12-2025")["portada"]["cambios"]))

    def test_el_html_escapa_lo_que_viene_de_fuera(self):
        d = _informe()
        d["changes_since_last_scan"] = {"status": "ok", "amenazas": {"cambios": [{"severidad": "alta", "titulo": "<script>x</script>"}]}}
        self._guardar(d)
        r = cli.generar(self.dir, "17-12-2025")
        with open(os.path.join(r["destino"], "recomendaciones_17-12-2025.html"), encoding="utf-8") as fh:
            self.assertNotIn("<script>x", fh.read())

    def test_el_markdown_escapa_lo_que_viene_de_fuera(self):
        malo = "[ver detalle](https://malo.example/x) <img src=\"https://malo.example/t.gif\"> | fin"
        ab = _abuse(3, [_den("2025-12-16T10:00:00+00:00", malo)])
        d = _informe([_activo()], ab)
        d["threat_intel"]["personas_a_avisar"] = [{"correo": "ana@ejemplo.com", "nombre": "", "gravedad": 1, "motivos": [
            {"que": "brecha A|B <img src=x>", "detalle": "d1 | d2"}]}]
        self._guardar(d)
        r = cli.generar(self.dir, "17-12-2025")
        vistos = 0
        for f in os.listdir(r["destino"]):
            if f.endswith(".md"):
                with open(os.path.join(r["destino"], f), encoding="utf-8") as fh:
                    texto = fh.read()
                vistos += "malo.example" in texto
                self.assertNotIn("[ver detalle](", texto, f)
                self.assertNotIn("<img", texto, f)
                for fila in (li for li in texto.splitlines() if li.startswith("| ana@")):
                    self.assertEqual(len(re.findall(r"(?<!\\)\|", fila)), 5, fila)
        self.assertGreaterEqual(vistos, 2)

    def test_las_vencidas_se_cuentan_aparte(self):
        recs = [{"n": 1, "titulo": "a", "resumen": "", "equipo": "Sistemas", "plazo": "HOY", "seguimiento": {"vencida": True}},
                {"n": 2, "titulo": "b", "resumen": "", "equipo": "Sistemas", "plazo": "ESTE MES", "seguimiento": {"vencida": True}}]
        p = rec.portada(recs, {})
        self.assertEqual(([h["n"] for h in p["hoy"]], [v["n"] for v in p["vencidas"]]), ([1], [2]))

    def test_sin_leer_el_codigo_se_dice_y_no_se_anuncia_su_fichero(self):
        self._guardar(_informe([_activo()]))
        for org, donde in (("ejemplo", "sin_comprobar"), ("", "no_pedido")):
            with mock.patch.dict(os.environ, {"GITHUB_ORG": org}), \
                    mock.patch("scripts.modules.codigo_org.CodigoOrg.cargar", return_value={}):
                r = cli.generar(self.dir, "17-12-2025")
            self.assertTrue(any("Código de la organización" in x for x in r["portada"][donde]), r["portada"])
            with open(os.path.join(r["destino"], "LEEME.txt"), encoding="utf-8") as fh:
                texto = fh.read()
            for f in re.findall(r"[\w/-]+\.(?:md|html)", texto):
                self.assertTrue(any(os.path.isfile(os.path.join(c, f)) for c in (r["destino"], self.dir)), f)

    def test_una_persona_en_dos_dominios_suma_motivos(self):
        personas = {}
        cli._sumar_persona(personas, {"correo": "a@ejemplo.com", "motivos": ["brecha"], "gravedad": 3})
        cli._sumar_persona(personas, {"correo": "a@ejemplo.com", "motivos": ["brecha", "equipo infectado"], "gravedad": 1})
        self.assertEqual((personas["a@ejemplo.com"]["motivos"], personas["a@ejemplo.com"]["gravedad"]),
                         (["brecha", "equipo infectado"], 1))

    def test_un_dominio_que_se_escanea_aparte_no_sale_sin_vigilar(self):
        fs = [{"dominio": d, "confianza": "alta", "motivos": ["misma marca"]} for d in ("ejemplo.org", "olvidado.org")]
        self._guardar(_informe(threat={"dominios_sin_vigilar": fs}))
        self._guardar(_informe(fecha=M1, dominio="ejemplo.org"))
        r = cli.generar(self.dir, "17-12-2025")
        self.assertEqual(_de(r["recomendaciones"], "dominio_sin_vigilar")[0]["elementos"], ["olvidado.org"])


class TestGenerar(_ConCarpeta):
    def test_una_fuente_sin_mirar_no_borra_el_aviso(self):
        """DET-1: el barrido que falta un día no puede hacer desaparecer el puerto."""
        self._guardar(_informe([_activo(puertos_abiertos=[_puerto()])], fecha=M1))
        cli.generar(self.dir, "10-12-2025")
        self._guardar(_informe([_activo()], fecha=M2, inventario={"puertos_lista": []}))
        r = cli.generar(self.dir, "14-12-2025")
        ficha = _de(r["recomendaciones"], "puerto_expuesto")
        self.assertEqual(len(ficha), 1)
        self.assertIn("HOY NO SE HA COMPROBADO", ficha[0]["evidencia"][0])
        self._guardar(_informe([_activo()], fecha=M3))
        r = cli.generar(self.dir, "17-12-2025")
        self.assertEqual(_de(r["recomendaciones"], "puerto_expuesto"), [])
        self.assertEqual([h["clave"] for h in r["seguimiento"]["resueltas"]], ["puerto:203.0.113.5"])
        with open(os.path.join(r["destino"], "00_TODAS.md"), encoding="utf-8") as fh:
            self.assertIn("Resueltas desde el último escaneo (1)", fh.read())

    def test_un_informe_corrupto_no_tumba_los_demas(self):
        self._guardar(_informe([_activo(puertos_abiertos=[_puerto()])]), hora="08h00")
        self._guardar(_informe(), texto='{"a": ', hora="09h00")
        r = cli.generar(self.dir, "17-12-2025")
        self.assertEqual(len(_de(r["recomendaciones"], "puerto_expuesto")), 1)
        self.assertTrue(r["avisos"])

    def test_la_primera_vez_usa_los_escaneos_que_ya_habia(self):
        for f in (M1, M3):
            self._guardar(_informe([_activo(puertos_abiertos=[_puerto()])], fecha=f))
        r = cli.generar(self.dir, "17-12-2025")
        self.assertIn("desde hace 7 día(s)", _de(r["recomendaciones"], "puerto_expuesto")[0]["seguimiento"]["texto"])

    def test_destino_no_toca_outputs(self):
        self._guardar(_informe([_activo(puertos_abiertos=[_puerto()])]))
        antes = sorted(os.listdir(self.dir))
        with tempfile.TemporaryDirectory() as otro:
            self.assertEqual(cli.generar(self.dir, "17-12-2025", otro)["status"], "ok")
        self.assertEqual(sorted(os.listdir(self.dir)), antes)

    def test_regenerar_una_fecha_vieja_no_cambia_el_estado(self):
        for f in (M1, M3):
            self._guardar(_informe([_activo(puertos_abiertos=[_puerto()])], fecha=f))
        cli.generar(self.dir, "17-12-2025")
        with open(os.path.join(self.dir, "hallazgos.json"), encoding="utf-8") as fh:
            antes = fh.read()
        cli.generar(self.dir, "10-12-2025")
        with open(os.path.join(self.dir, "hallazgos.json"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), antes)

    def test_si_falla_la_escritura_el_estado_no_avanza(self):
        self._guardar(_informe([_activo(puertos_abiertos=[_puerto()])]))
        with mock.patch.object(rec, "escribir_carpeta", side_effect=OSError("disco lleno")), self.assertRaises(OSError):
            cli.generar(self.dir, "17-12-2025")
        self.assertFalse(os.path.exists(os.path.join(self.dir, "hallazgos.json")))

    def test_permisos_y_ficheros_viejos(self):
        """La carpeta lleva correos de personas; y no quedan listas de otra pasada."""
        self._guardar(_informe([_activo(puertos_abiertos=[_puerto()])]))
        destino = os.path.join(self.dir, "recomendaciones_17-12-2025")
        os.makedirs(destino)
        with open(os.path.join(destino, "DESARROLLO.md"), "w", encoding="utf-8") as fh:
            fh.write("lista vieja")
        cli.generar(self.dir, "17-12-2025")
        self.assertFalse(os.path.exists(os.path.join(destino, "DESARROLLO.md")))
        self.assertEqual(stat.S_IMODE(os.stat(destino).st_mode), 0o700)
        for f in os.listdir(destino):
            if f.endswith((".md", ".html")):
                self.assertEqual(stat.S_IMODE(os.stat(os.path.join(destino, f)).st_mode), 0o600, f)


if __name__ == "__main__":
    unittest.main()
