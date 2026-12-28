#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Fallos encontrados al revisar la herramienta entera. Casi todos eran el mismo: afirmar algo que no se
había comprobado, o dar un consejo que no valía para ese caso. Sin red y con datos inventados."""

import argparse
import contextlib
import csv
import io
import json
import os
import sys
import tempfile
import types
import unittest
from unittest import mock

import dns.resolver

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import main  # noqa: E402
from scripts import inventario_unificado as iunif  # noqa: E402
from scripts.modules import (argumentos, asset_inventory as ai, codigo_org, comprobar_correos as cc, correo_dns, cve_exploit as cve,  # noqa: E402
                             diario, discovery, dns_hygiene as dh, dominios_parecidos as dp, entornos, estado, excel_tareas as xt,
                             exposure, fase_vigilancia, fingerprint, hosting, identidad, informe_unico as iu, mapa_dns, nmap_import,
                             onion_selfheal, recomendaciones as rec, recomendaciones_texto as rt, utils, versiones, vigilancia)

DOM, IP = "ejemplo.com", "8.8.8.8"


def _activo(host="www.ejemplo.com", ips=(IP,), **kw):
    return {"host": host, "ips": list(ips), "ipv6": [], "resuelve": bool(ips), "estado_dns": "resuelve" if ips else "nxdomain",
            "proveedor": "X", "puertos_abiertos": [], "tls": {}, "estado_web": "ok", "cnames": [], "fuentes": ["crt.sh"], **kw}


def _informe(activos=(), threat=None, dominio=DOM, **disc):
    inv = {"status": "success", "dominio": dominio, "activos": list(activos), "total": len(activos), "total_resuelven": len(activos),
           "consulta": estado.consulta(estado.OK)}
    return {"dominio_analizado": dominio, "timestamp": "2026-01-02 09:00:00", "threat_intel": threat or {}, "discovery": {"inventario": inv, **disc}}


class ConCarpeta(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = t.name

    def _escribe(self, nombre, datos):
        ruta = os.path.join(self.d, nombre)
        with open(ruta, "wb") as fh:
            fh.write(datos if isinstance(datos, bytes) else datos.encode("utf-8"))
        return ruta


# ============================================================
# Lo que se escribe al lanzarla
# ============================================================
class TestEntrada(ConCarpeta):
    def test_un_dominio_pegado_de_cualquier_manera(self):
        for t in ("https://Ejemplo.com/ruta?a=1", "ejemplo.com.", "*.ejemplo.com", "ejemplo.com:8443", "\ufeffejemplo.com", '"ejemplo.com"',
                  "http://ana@ejemplo.com/"):
            self.assertEqual(utils.leer_dominio(t), DOM, t)
        self.assertTrue(utils.is_valid_domain("xn--and-6ma2c.es"))
        self.assertFalse(utils.is_valid_domain(utils.leer_dominio("esto no es")))

    def test_un_valor_que_no_sirve_se_dice_antes_de_empezar(self):
        for f, malos in ((argumentos._positivo, ("0", "-1", "x")), (argumentos._formatos, ("pdf", "", "json,pdf")),
                         (argumentos._puertos, ("99999", "abc", "0")), (argumentos._ruta, ("/no/existe.json",))):
            for m in malos:
                with self.assertRaises(argparse.ArgumentTypeError):
                    f(m)

    def test_lista_guardada_con_el_bloc_de_notas(self):
        ruta = self._escribe("l.txt", b"\xef\xbb\xbfejemplo.com\r\nhttps://ejemplo.net/  # el otro\r\n# nada\r\n")
        self.assertEqual(main._leer_lista(ruta), [DOM, "ejemplo.net"])

    def test_diario_no_mira_otra_cosa_si_lo_pedido_no_vale(self):
        args = types.SimpleNamespace(domain="no vale", domain_opt=None, file=None, output_dir=self.d, tor=False)
        with mock.patch.object(main, "collect_domains", return_value=[]), mock.patch.object(main, "_leer_lista", return_value=[DOM]), \
                mock.patch.object(diario, "ejecutar") as ej, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main.run_diario(args), 2)
        ej.assert_not_called()

    def test_csv_de_correos_no_se_queda_con_contrasenas(self):
        ruta = self._escribe("c.csv", "correo;contraseña;nombre\nana@ejemplo.com;Verano2024!;Ana\n")
        fila, = cc.leer_fichero(ruta)
        self.assertEqual(fila, {"correo": "ana@ejemplo.com", "nombre": "Ana"})

    def test_formula_en_un_csv(self):
        self.assertEqual(utils.celda_csv('=HYPERLINK("http://malo.example")'), '\'=HYPERLINK("http://malo.example")')
        for igual in ("-", "-3", "+1.5", "ejemplo.com", 7, None, "- texto"):
            self.assertEqual(utils.celda_csv(igual), igual)
        ruta = os.path.join(self.d, "x.csv")
        iunif._guardar_csv(ruta, [["=1+1", "@SUM(A1)", "ok"]])
        with open(ruta, encoding="utf-8") as fh:
            self.assertEqual(next(csv.reader(fh, delimiter=";")), ["'=1+1", "'@SUM(A1)", "ok"])
        self.assertEqual(iunif._md("a|b <img onerror=x>"), "a\\|b &lt;img onerror=x>")


# ============================================================
# DNS e inventario
# ============================================================
class _Resolutor:
    """`datos`: {(nombre, tipo): [valores] o una excepción}. Lo demás, NoAnswer."""
    def __init__(self, datos):
        self.datos = datos

    def resolve(self, nombre, tipo="A", **_):
        r = self.datos.get((str(nombre), tipo), dns.resolver.NoAnswer())
        if isinstance(r, Exception):
            raise r
        return [types.SimpleNamespace(target=v, __str__=lambda s: s.target) for v in r] if tipo == "CNAME" else r


class TestDns(unittest.TestCase):
    def _resuelve(self, **datos):
        with mock.patch.object(ai, "_resolver", return_value=_Resolutor({("a.ejemplo.com", k): v for k, v in datos.items()})):
            return ai.resolve_host("a.ejemplo.com")["estado_dns"]

    def test_un_alias_sin_respuesta_no_es_un_alias_sin_ip(self):
        corte = dns.resolver.LifetimeTimeout(timeout=1, errors=[])
        self.assertEqual(self._resuelve(CNAME=["x.ejemplo.net."], A=corte, AAAA=corte), "sin_respuesta")
        self.assertEqual(self._resuelve(CNAME=["x.ejemplo.net."]), "cname_sin_ip")
        for texto, sale in (("v=DKIM1; p=x", "sin_registro_a"), ("v=spf1 include:ejemplo.net ~all", "sin_registro_a"),
                            ("v=spf1 -all", "cname_sin_ip"), ("google-site-verification=x", "cname_sin_ip")):
            self.assertEqual(self._resuelve(CNAME=["dkim.ejemplo.net."], TXT=[texto]), sale, texto)

    def _clasifica(self, *activos, **k):
        k.setdefault("declarados", {})
        return dh.clasificar(list(activos), False, [DOM], **k)

    def test_un_alias_que_no_lleva_a_ninguna_parte_no_esta_bien(self):
        for e, texto in (("cname_sin_ip", "ninguna IP"), ("sin_respuesta", "no contestó")):
            ac = self._clasifica(_activo(ips=(), cnames=["x.ejemplo.net"], estado_dns=e, estado_web="no_resuelve"))
            self.assertEqual(ac["ok"], [])
            self.assertIn(texto, ac["revisar"][0]["motivo"])

    def test_un_alias_de_firma_de_correo_no_es_una_web_rota(self):
        ac = self._clasifica(_activo("dkim1.ejemplo.com", ips=(), cnames=["dkim.ejemplo.net"], estado_dns="sin_registro_a", estado_web="no_resuelve"))
        self.assertEqual((ac["revisar"], [x["host"] for x in ac["ok"]]), ([], ["dkim1.ejemplo.com"]))

    def test_sin_mirar_los_puertos_no_se_habla_de_borrar(self):
        a = _activo("smtp.ejemplo.com", estado_web="sin_web", puertos_comprobados=False)
        x, = self._clasifica(a)["revisar"]
        self.assertIn("no se han comprobado sus puertos", x["motivo"])
        self.assertNotIn("borrar", x["accion"])
        x, = self._clasifica(dict(a, puertos_comprobados=True, vista_externa="ok"))["revisar"]
        self.assertIn("no responde a nada", x["motivo"])

    def test_nunca_se_propone_borrar_el_dominio_principal(self):
        for e in ("sin_backend", "sin_web"):
            ac = self._clasifica(_activo(DOM, estado_web=e, puertos_comprobados=True, vista_externa="ok"), barrido_hecho=True)
            self.assertEqual(ac["borrar"], [], e)
            for f in mapa_dns.construir({"dominio": DOM, "activos": []}, {"dominio": DOM, "acciones": ac}, DOM):
                self.assertEqual(f["limpieza"], "")

    def test_comodin_colgante_es_un_solo_registro(self):
        cols = [_activo(f"{n}.ejemplo.com", ips=(), cnames=["fuera.azurewebsites.net"], cname_colgante=True) for n in ("a", "b")]
        for comodines, esperado in (({DOM: []}, "*.ejemplo.com"), ({DOM: [IP]}, None), ({}, None)):
            borrar = self._clasifica(*cols, comodines=comodines)["borrar"]
            self.assertEqual([x.get("comodin") for x in borrar], [esperado] * 2)
        ac = self._clasifica(*cols, comodines={DOM: []})
        for f in mapa_dns.construir({"dominio": DOM, "activos": cols}, {"dominio": DOM, "acciones": ac}, DOM):
            self.assertIn("*.ejemplo.com", f["accion"])

    def test_entorno_por_el_nombre(self):
        for host, dominio in (("ejemplo.dev", "ejemplo.dev"), ("demo-ejemplo.com", "demo-ejemplo.com"), ("testimonios.ejemplo.com", DOM),
                              ("latest.ejemplo.com", DOM), ("demografia.ejemplo.com", DOM)):
            self.assertFalse(entornos.classify_environment(host, dominio)["no_productivo"], host)
        for host in ("test.ejemplo.com", "apidev.ejemplo.com", "testweb.ejemplo.com", "demo2.ejemplo.com"):
            self.assertTrue(entornos.classify_environment(host, DOM)["no_productivo"], host)

    def test_no_se_visita_la_red_de_quien_lanza_el_analisis(self):
        self.assertTrue(ai._se_puede_visitar(_activo()))
        for ips in (("192.168.1.1",), ("127.0.0.1",), (IP, "10.0.0.1"), ()):
            self.assertFalse(ai._se_puede_visitar(_activo(ips=ips)), ips)

    def test_ipv6_escrita_de_dos_maneras(self):
        self.assertEqual(dh._ip_normal("2001:DB8:0:0:0:0:0:1"), dh._ip_normal("2001:db8::1"))

    def test_nmap_de_una_maquina_ipv6(self):
        xml = ("<nmaprun><scaninfo type='syn' protocol='tcp' services='443'/><host><status state='up'/><address addr='2001:db8::1' addrtype='ipv6'/>"
               "<ports><port protocol='tcp' portid='443'><state state='open'/></port></ports></host></nmaprun>")
        with tempfile.TemporaryDirectory() as d:
            ruta, destino = os.path.join(d, "a.xml"), {}
            with open(ruta, "w", encoding="utf-8") as fh:
                fh.write(xml)
            self.assertEqual(nmap_import.leer_xml(ruta, destino), "")
        self.assertIn("2001:db8::1", destino)

    def test_historico_bajo_comodin_queda_sin_comprobar(self):
        d = discovery.PassiveDiscovery(DOM, historico=["viejo.ejemplo.com"])
        with mock.patch.object(d, "_bajo_comodin", return_value=True):
            self.assertEqual(d._historicos_bajo_comodin(), {"viejo.ejemplo.com"})
        with mock.patch.object(d, "_bajo_comodin", return_value=False):
            self.assertEqual(d._historicos_bajo_comodin(), set())

    def test_parecidos_de_un_dominio_con_enie(self):
        vs = dp.variantes("xn--espaa-rta.com")
        self.assertTrue(any("españa" in v["unicode"] for v in vs))
        self.assertFalse([v for v in vs if "xn--" in v["unicode"]])

    def test_una_pagina_de_error_no_son_rangos_de_cloudflare(self):
        h = hosting.CloudRanges.__new__(hosting.CloudRanges)
        h._wide, h._buckets = [], {}
        with mock.patch.object(h, "_fetch", return_value="<html>\nerror\n</html>", create=True):
            self.assertEqual(h._load_cloudflare(), 0)
        with mock.patch.object(h, "_fetch", side_effect=["198.51.100.0/24\n", "2001:db8::/32\n"], create=True):
            self.assertEqual(h._load_cloudflare(), 2)


class TestCorreo(unittest.TestCase):
    def _dns(self, datos):
        def consultar(nombre, tipo):
            v = datos.get((nombre, tipo))
            return correo_dns.Respuesta(correo_dns.PRESENTE, tuple(v)) if v else correo_dns.Respuesta(correo_dns.AUSENTE)
        return consultar

    def test_un_subdominio_usa_la_firma_de_su_zona(self):
        r = correo_dns._dnssec("a.b.ejemplo.co.uk", self._dns({("ejemplo.co.uk", "DS"): ["x"], ("ejemplo.co.uk", "DNSKEY"): ["x"]}))
        self.assertEqual(r["estado"], "ok")
        self.assertEqual(correo_dns._dnssec("a.ejemplo.com", self._dns({}))["estado"], "falta")

    def test_co_uk_no_es_la_misma_casa(self):
        r = correo_dns._dmarc("ejemplo.co.uk", self._dns({("_dmarc.ejemplo.co.uk", "TXT"): [
            "v=DMARC1; p=reject; rua=mailto:a@otro.co.uk,mailto:b@info.ejemplo.co.uk"]}))
        self.assertEqual(r["informes_sin_permiso"], ["otro.co.uk"])

    def test_dominio_sin_correo_pasa_directo_a_reject(self):
        sin = {(DOM, "MX"): ["0 ."], (DOM, "TXT"): ["v=spf1 -all"]}
        for datos, esperado in ((sin, "p=reject"), ({(DOM, "MX"): ["10 mx.ejemplo.com."], (DOM, "TXT"): ["v=spf1 -all"]}, "p=none")):
            r = correo_dns.analizar_correo_dns(DOM, self._dns(datos), [], lambda d: ("", ""))
            accion = next(p["accion"] for p in r["problemas"] if p["control"] == "DMARC")
            self.assertIn(f"v=DMARC1; {esperado}", accion)

    def test_con_el_spf_abierto_dmarc_no_protege(self):
        dmarc = {"estado": "ok", "politica_efectiva": "reject"}
        self.assertEqual(rec._pasos_correo([], dmarc, {"estado": "abierto"}), [])
        self.assertIn("p=reject", rec._pasos_correo([], dmarc, {"estado": "ok"})[0])


# ============================================================
# Vulnerabilidades, claves y filtraciones
# ============================================================
def _ficha(*criterios, **rango):
    ms = [types.SimpleNamespace(criteria=c, vulnerable=True, **rango) for c in criterios]
    return types.SimpleNamespace(id="CVE-2025-0001", score=["V31", 7.5, ""], published="2025-01-01", descriptions=[],
                                 configurations=[types.SimpleNamespace(nodes=[types.SimpleNamespace(cpeMatch=ms)])])


class TestCve(unittest.TestCase):
    def test_el_parche_de_openssh_cuenta(self):
        self.assertEqual(cve.version_limpia("9.3p2 Ubuntu"), "9.3p2")
        ficha = _ficha("cpe:2.3:a:openbsd:openssh:9.3:p1:*:*:*:*:*:*", "cpe:2.3:a:openbsd:openssh:9.3:-:*:*:*:*:*:*")
        self.assertEqual(cve.afecta_a_version(ficha, "openssh", "9.3p1"), "si")
        self.assertEqual(cve.afecta_a_version(ficha, "openssh", "9.3p2"), "no")
        self.assertEqual(cve.afecta_a_version(ficha, "openssh", "9.3"), "si")       # sin saber el parche, se avisa
        tope = _ficha("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", versionEndExcluding="9.3p2")
        self.assertEqual([cve.afecta_a_version(tope, "openssh", v) for v in ("9.3p1", "9.3p2", "9.3p10")], ["si", "no", "no"])

    def test_una_beta_no_es_la_version_final(self):
        for fase, esperado in (("beta3", "no"), ("alpha1", "no"), ("rc2", "no"), ("*", "si"), ("-", "si")):
            ficha = _ficha(f"cpe:2.3:a:php:php:8.0.0:{fase}:*:*:*:*:*:*")
            self.assertEqual(cve.afecta_a_version(ficha, "php", "8.0.0"), esperado, fase)

    def test_cabeceras(self):
        self.assertEqual(cve.productos_de_cabecera("Apache-Coyote/1.1"), [])
        self.assertEqual(cve.productos_de_cabecera("Jetty(9.4.51.v20230217)"), [("Jetty", "9.4.51")])

    def test_el_mismo_cve_en_dos_programas_es_uno(self):
        falso = types.SimpleNamespace(searchCVE=lambda **kw: [_ficha(kw["cpeName"])])
        with tempfile.TemporaryDirectory() as d, mock.patch.object(cve, "NVDLIB_AVAILABLE", True), \
                mock.patch.object(cve, "nvdlib", falso, create=True), mock.patch.object(cve.time, "sleep"), \
                mock.patch.object(cve.CveExploitScanner, "_has_searchsploit", return_value=False), \
                mock.patch.object(cve.CveExploitScanner, "_fabricantes", return_value=["f5"]), \
                mock.patch.object(cve.CveExploitScanner, "_kev", return_value={"CVE-2025-0001"}):
            sc = cve.CveExploitScanner(use_incibe=False, cache_dir=d)
            sc.use_epss = False
            r = sc.scan({"results": [{"url": "https://a.ejemplo.com", "technology": t, "version": "1.18.0"} for t in ("nginx", "openresty")]})
        self.assertEqual((len(r["results"]), r["total_cves"], r["total_kev"]), (2, 1, 1))

    def test_nunca_se_propone_bajar_de_version(self):
        cache = {"nginx": {"fecha": "2026-01-01", "ramas": [{"cycle": "1.29", "latest": "1.29.4", "eol": False},
                                                             {"cycle": "1.28", "latest": "1.28.1", "eol": False}]}}
        self.assertEqual([versiones.objetivo("nginx", v, cache, "2026-01-02") for v in ("1.29.1", "1.29.4", "1.18.0", "1.31.0")],
                         ["1.29.4", "", "1.28.1", ""])

    def test_orden_y_exclusion_de_webs(self):
        self.assertFalse(fingerprint.Fingerprinter._excluida("https://media.co.uk/", ["media."]))
        self.assertTrue(fingerprint.Fingerprinter._excluida("https://media.ejemplo.co.uk/", ["media."]))
        inv = {"activos": [_activo("a.ejemplo.com", estado_web="sin_contenido")]}
        self.assertIn("a.ejemplo.com", fingerprint.ordenar_hosts(DOM, ["a.ejemplo.com"], inv))


class TestClavesEnCodigo(unittest.TestCase):
    def _tipos(self, ruta, texto):
        return [s["tipo"] for s in codigo_org.analizar_fichero("org/repo", ruta, texto, [DOM])["secretos"]
                if s["tipo"] == "contraseña o secreto en claro"]

    def test_sin_comillas_en_ficheros_de_configuracion(self):
        clave = "Verano" + "2024x"
        for ruta, linea in (("compose.yml", f"  - MYSQL_ROOT_PASSWORD={clave}"), ("a/app.yaml", f"  password: {clave}  # base"),
                            ("app.properties", f"spring.datasource.password={clave}"), ("run.sh", f"export DB_PASSWORD={clave}")):
            self.assertEqual(len(self._tipos(ruta, f"x: 1\n{linea}\ny: 2\n")), 1, linea)

    def test_lo_que_no_es_una_clave(self):
        for ruta, linea in (("a.yml", "password: ${DB_PASS1234}"), ("a.yml", "secret: credenciales-bd-2"), ("a.yml", "password_file: /run/secrets/bd1"),
                            ("a.yml", "password: {{ vault.clave1 }}"), ("a.sh", "PASSWORD=$(cat /x/y1)"), ("a.py", "password = calcular_clave1"),
                            ("a.yml", "password: changeme123")):
            self.assertEqual(self._tipos(ruta, linea + "\n"), [], linea)


class TestFiltraciones(unittest.TestCase):
    def _monitor(self, **claves):
        m = exposure.ExposureMonitor.__new__(exposure.ExposureMonitor)
        m.domain, m.dehashed_parcial, m.leakcheck_parcial, m.dehashed_total = DOM, "", "", 0
        m.dehashed_key, m.leakcheck_key = "x", "x"
        return m

    def test_mas_registros_de_los_leidos_es_a_medias(self):
        m = self._monitor()
        r = types.SimpleNamespace(status_code=200, text="", json=lambda: {"total": 900, "entries": [{"email": "a@ejemplo.com"}]})
        m.session = types.SimpleNamespace(post=lambda *a, **k: r)
        self.assertEqual(len(m._dehashed_domain()), 1)
        self.assertIn("900", m.dehashed_parcial)
        r = types.SimpleNamespace(status_code=200, json=lambda: {"success": True, "found": 5000, "result": [{"email": "a@ejemplo.com"}]})
        m.session = types.SimpleNamespace(get=lambda *a, **k: r)
        self.assertEqual(len(m._leakcheck_domain()), 1)
        self.assertIn("5000", m.leakcheck_parcial)

    def test_busqueda_de_github_cortada(self):
        r = types.SimpleNamespace(status_code=200, json=lambda: {"total_count": 0, "items": [], "incomplete_results": True})
        with mock.patch.object(identidad, "_get", return_value=r), mock.patch.object(identidad.time, "sleep"), \
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": "x"}):
            filas = identidad.github_por_correo("ana@ejemplo.com")
        self.assertEqual({f["estado"] for f in filas}, {identidad.SIN_COMPROBAR})


# ============================================================
# Lista de vigilancia
# ============================================================
class TestVigilancia(ConCarpeta):
    def test_ilegible_no_es_lo_mismo_que_no_tener(self):
        self.assertEqual(vigilancia.cargar(os.path.join(self.d, "no.json")), {})
        self.assertIn("ilegible", vigilancia.cargar(self._escribe("mal.json", "{no")))
        self.assertIn("ilegible", vigilancia.cargar(self._escribe("lista.json", "[]")))
        bien = vigilancia.cargar(self._escribe("bom.json", b"\xef\xbb\xbf" + json.dumps({"dominios": ["https://Ejemplo.com/"]}).encode()))
        self.assertEqual(bien["dominios"], [DOM])

    def test_pedir_una_lista_que_no_se_puede_usar_para(self):
        for ruta in (self._escribe("mal.json", "{no"), os.path.join(self.d, "no.json")):
            with self.assertRaises(argumentos.PeticionIncorrecta):
                fase_vigilancia._lista_vigilancia(types.SimpleNamespace(vigilancia=ruta, no_vigilancia=False))

    def test_correo_y_contrasena_no_es_un_eco(self):
        self.assertFalse(vigilancia.es_eco("ana@ejemplo.com:Verano24", "ana@ejemplo.com"))
        self.assertTrue(vigilancia.es_eco("ana@ejemplo.com", "ana@ejemplo.com"))

    def test_onion_se_prefiere_el_que_se_identifica(self):
        clave = next(iter(onion_selfheal.SERVICE_ALIASES))
        dirs = ["http://" + c * 56 + ".onion" for c in "ab"]

        def verificar(onion, aliases, timeout=20):
            return {"alive": True, "matches_alias": "b" * 56 in onion, "title": "t"}
        for semillas, esperado in ((dirs, dirs[1]), (dirs[:1], dirs[0])):
            with mock.patch.object(onion_selfheal, "load_forum_targets", return_value=[{"key": clave, "name": "Foro", "onion": ""}]), \
                    mock.patch.object(onion_selfheal, "_casa_alias", return_value=True), \
                    mock.patch.object(onion_selfheal, "onion_valida", return_value=True), \
                    mock.patch.object(onion_selfheal, "_verify_onion", side_effect=verificar), \
                    mock.patch.object(onion_selfheal, "_write_result", return_value=("x", False)):
                r = onion_selfheal.self_heal_onions([{"onion": o, "titulo": "Foro"} for o in semillas], [])
            self.assertEqual(r["healed"][0]["onion"], esperado)


# ============================================================
# Informes y tareas
# ============================================================
class TestInformes(unittest.TestCase):
    def _modelo(self, informes, recs=(), cobertura=lambda d: [{"clave": "shodan", "fuente": "Shodan", "estado": "ok"}]):
        recs = [{**r, "n": n, "seguimiento": {}} for n, r in enumerate(recs, 1)]
        return iu.construir(recs, informes, "02-01-2026", rec.GUIAS, rec.PLAZOS, cobertura)

    def test_sin_mirar_los_puertos_no_hay_riesgo_bajo(self):
        a = _activo(riesgo={"nivel": "SIN EVALUAR", "nivel_num": 0, "motivos": []}, puertos_comprobados=False)
        m = self._modelo({DOM: _informe([a])})
        self.assertEqual(m["maquinas"][0]["nivel"], "Sin evaluar")
        self.assertIsNone(m["por_dominio"][0]["nombres_en_riesgo"])
        self.assertIn("| Sin evaluar | X | sin mirar |", iu.para_ia_md(m))
        m = self._modelo({DOM: _informe([_activo(riesgo={"nivel": "BAJO", "nivel_num": 0}, puertos_comprobados=True)])})
        self.assertEqual((m["maquinas"][0]["nivel"], m["por_dominio"][0]["nombres_en_riesgo"]), ("Bajo", 0))
        self.assertIn("ninguno visto", iu.para_ia_md(m))

    def test_sin_haber_mirado_nada_no_parece_todo_bien(self):
        m = self._modelo({DOM: {"dominio_analizado": DOM, "discovery": {}, "threat_intel": {}}}, cobertura=lambda d: [])
        self.assertIn("No consta", m["titular"])
        self.assertIsNone(m["cifras"]["nombres"])
        self.assertIsNone(m["cifras"]["maquinas"])
        md = iu.para_ia_md(m)
        self.assertNotIn("Todas las fuentes", md)
        self.assertIn("No consta qué se ha consultado", md)

    def test_cada_dominio_con_sus_pasos(self):
        def tarea(dominio, paso):
            r = rec._rec("correo_dns", f"correo_dns:{dominio}", f"{dominio}: x", ["e"], dominio)
            return {**r, "pasos": {"corregir": [paso]}}
        m = self._modelo({DOM: _informe(), "ejemplo.net": _informe(dominio="ejemplo.net")}, [tarea(DOM, "PASO UNO"), tarea("ejemplo.net", "PASO DOS")])
        md = iu.para_ia_md(m)
        for t in ("PASO UNO", "PASO DOS", "### correo_dns (T1 de ejemplo.com)", "### correo_dns (T2 de ejemplo.net)"):
            self.assertIn(t, md)

    def test_el_certificado_de_un_proveedor_no_cuenta_como_nuestro(self):
        inf = _informe([_activo(), _activo("autodiscover.ejemplo.com", es_tercero=True)])
        inf["discovery"]["inventario"]["certificados_con_problemas"] = [{"host": "www.ejemplo.com"}, {"host": "autodiscover.ejemplo.com"}]
        self.assertEqual(self._modelo({DOM: inf})["por_dominio"][0]["certificados_con_problemas"], 1)

    def test_comparacion_desactivada(self):
        def frase(e):
            return rt._cambios_de({"dominio_analizado": DOM, "changes_since_last_scan": {"status": e}})[0][1]
        self.assertIn("se desactivó", frase("desactivado"))
        self.assertIn("falló", frase("error"))
        self.assertIn("no hay un escaneo de otro día", frase("sin_referencia"))


class TestTareas(unittest.TestCase):
    def _de(self, informe, tipo):
        return [r for r in rec.desde_informe(informe) if r["tipo"] == tipo]

    def test_un_fichero_publicado_no_es_un_panel(self):
        a = _activo(ficheros_expuestos=[{"que": ".env con credenciales", "url": "https://www.ejemplo.com/.env"}], riesgo={"nivel": "CRÍTICO", "nivel_num": 3})
        r, = self._de(_informe([a]), "fichero_expuesto")
        self.assertEqual((r["plazo"], r["clave"]), ("HOY", f"ficheros:{IP}"))
        self.assertTrue(any("Cambiar todas las claves" in p for p in rec.GUIAS["fichero_expuesto"]["contener"]))
        self.assertEqual(self._de(_informe([a]), "panel_expuesto"), [])

    def test_riesgo_alto_sin_panel(self):
        a = _activo(riesgo={"nivel": "ALTO", "nivel_num": 2, "motivos": ["servidor de producción con nombre de pruebas"]})
        self.assertEqual(len(self._de(_informe([a]), "activo_en_riesgo")), 1)
        self.assertEqual(self._de(_informe([a]), "panel_expuesto"), [])

    def test_estar_en_una_brecha_no_es_tener_la_clave_publicada(self):
        inf = _informe(threat={"darkweb": {"breaches": {"results": [{"email": "ana@ejemplo.com", "found": True, "breaches": ["Red2016"]}]}}})
        r, = self._de(inf, "credencial_empleado")
        self.assertIn("brecha de otra web", r["titulo"])
        self.assertIn("No consta", r["por_que"])
        self.assertFalse(any("alarma" in p for ps in r["pasos"].values() for p in ps))
        # Si además hay una contraseña publicada de verdad, manda esa.
        grave = rec._rec("credencial_empleado", r["clave"], "x", ["y"], DOM)
        f, = rec.fusionar([[r], [grave]])
        self.assertEqual(f["titulo"], rec.GUIAS["credencial_empleado"]["titulo"])
        self.assertNotIn("pasos", f)

    def test_puerto_en_la_maquina_de_un_proveedor(self):
        p = {"puerto": 3306, "ip": IP, "servicio": "MySQL", "riesgo_base": "critico", "motivo": "base de datos"}
        r, = self._de(_informe([_activo(es_tercero=True, puertos_abiertos=[p])]), "puerto_expuesto")
        self.assertIn("proveedor", r["titulo"])
        self.assertIn("proveedor", xt._corta(r["tipo"], r["titulo"], r)[1])
        r, = self._de(_informe([_activo(puertos_abiertos=[p])]), "puerto_expuesto")
        self.assertNotIn("corto", r)

    def test_registro_muerto_que_nadie_puede_reclamar(self):
        a = _activo(servicio_abandonado={"reclamable": "no", "servicio": "X", "cname": "x.ejemplo.net"})
        r, = self._de(_informe([a]), "servicio_abandonado")
        self.assertEqual(r["plazo"], "CUANDO SE PUEDA")
        self.assertIn("No corre prisa", xt._corta(r["tipo"], r["titulo"], r)[1])


if __name__ == "__main__":
    unittest.main()
