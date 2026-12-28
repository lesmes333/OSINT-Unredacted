# -*- coding: utf-8 -*-
"""Informes (report.py), sus piezas (informe_bloques.py) y la consola (ui.py).

Lo que se vigila aquí: que un fallo no salga nunca como un cero, que el texto ajeno
no se ejecute ni rompa el informe, y que lo primero sea lo que hay que hacer."""

import copy
import contextlib
import io
import json
import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from scripts.modules import estado, report, ui                                  # noqa: E402
from scripts.modules.informe_bloques import (Cod, Enl, Eti, Jun, Lin, Neg, P, Puntos, Tabla, grafo,  # noqa: E402
                                             md, url_segura)
from scripts.modules.report import ReportGenerator, cifra, consulta_de, frase    # noqa: E402

MAL = "<script>alert(1)</script>"
OK = estado.consulta(estado.OK)
FALLO = estado.consulta(estado.NO_COMPROBADO, "HTTP 429")
PARCIAL = estado.consulta(estado.PARCIAL, "límite del servicio", 1, 3)


def activo(host="www.ejemplo.com", **kw):
    return {"host": host, "resuelve": True, "ips": ["203.0.113.7"], "proveedor": "Proveedor A",
            "entorno_info": {"entorno": "produccion"},
            "riesgo": {"nivel": "BAJO", "motivos": []}, "puertos_abiertos": [], "estado_web": "ok", **kw}


def inventario(*activos, **kw):
    activos = activos or (activo(),)
    return {"status": "success", "dominio": "ejemplo.com", "consulta": OK, "total": len(activos),
            "total_resuelven": len(activos), "total_ips": 1,
            "expuestos": 0, "puertos_barridos": 80, "puertos_lista": [80, 443], "por_proveedor": {},
            "por_entorno": {}, "activos": list(activos), **kw}


def todo_falla():
    """Un escaneo en el que no contestó nadie: todos los recuentos a cero y ningún cero es verdad."""
    capa = {"status": "error", "message": "HTTP 429", "consulta": FALLO, "total": 0}
    disc = {"domain": "ejemplo.com", "total_subdomains": 0, "subdomains": [], "consulta": FALLO,
            "dns_records": {}, "dns_records_fallidos": {"MX": "SERVFAIL"}, "whois": {"error": "x", "consulta": FALLO},
            "bevigil": capa, "netlas": capa, "certificados_ct": {"consulta": FALLO, "nuevos": [], "comparado": True}}
    threat = {"fingerprinting": {"status": "error", "message": "sin docker", "consulta": FALLO,
                                 "total_technologies": 0, "results": []},
              "vulnerabilities": {"status": "error", "consulta": FALLO, "total_cves": 0, "total_exploits": 0,
                                  "results": []},
              "darkweb": {"status": "partial", "consulta": PARCIAL,
                          "summary": {"nivel_exposicion": "LOW", "nivel_incompleto": True, "cobertura": {},
                                      "sin_comprobar": ["Hudson Rock (HTTP 429)"]},
                          "breaches": {**capa, "checked_emails": 0, "unchecked_emails": 3, "results": []},
                          "ahmia": capa,
                          "pastes": {**capa, "urlscan_count": 0, "github_total": 0},
                          "ransomware": {**capa, "total_incidents": 0},
                          "dark_sources": {"cobertura": {k: FALLO
                                                         for k in ("leaksites", "ransomlook", "tor_engines", "foros",
                                                                   "hudson_rock", "pulsedive", "paste_sites",
                                                                   "telegram")},
                                           "infostealer": {"status": "http_429", "consulta": FALLO, "employees": 0,
                                                           "users": 0,
                                                           "ultimo_dato": {"fecha": "2026-01-03", "employees": 2,
                                                                   "users": 5}}}},
              "socradar": {"status": "success", "overview": {},
                           **{k: capa for k in ("asm", "dark_web", "vulnerabilities", "surface_web", "vip_protection",
                                                "incidents")}},
              "infostealer_correos": {"consultados": 0, "sin_comprobar": ["ana@ejemplo.com"], "consulta": FALLO},
              "personas_a_avisar": [],
              "correo_dns": {"consulta": FALLO, "controles": {}},
              "dominios_parecidos": {"status": "error", "consulta": FALLO},
              **{k: capa for k in ("virustotal", "shodan", "shodan_domain", "alienvault", "hunter", "urlscan",
                                   "github", "gitlab")},
              "abuseipdb": {**capa, "ips_consultadas": 0, "ips_sin_consultar": {"203.0.113.7": "HTTP 429"}}}
    return disc, threat


def completo(x="texto"):
    """Un escaneo con todas las claves que los informes saben leer. `x` se cuela en todo campo ajeno."""
    cve = {"id": "CVE-2024-0001", "severity": "HIGH", "description": x, "epss": 0.02, "exploit_available": False,
           "incibe": {"disponible": True, "url": x}}
    seg = {"texto": "abierto desde el 2026-01-01", "vencida": False, "responsable": x, "nota": x, "tique": "ABC-1"}
    disc = {"domain": "ejemplo.com", "total_subdomains": 2, "subdomains": ["www.ejemplo.com", x],
            "subdomain_sources": {"www.ejemplo.com": [x]}, "consulta": PARCIAL,
            "consulta_fuentes": {"crt.sh": FALLO, "otra": OK}, "source_counts": {"otra": 2},
            "fuentes_a_cero": [{"fuente": x, "escaneos": 4}],
            "activos": {"resumen": {"activos": 1, "total_hosts": 2},
                        "resultados_detallados": [{"host": "www.ejemplo.com", "estado": "ACTIVA",
                                                   "metodo_deteccion": "TCP"}]},
            "dns_records": {"A": ["203.0.113.7"], "TXT": [x], "MX": []}, "dns_records_fallidos": {"MX": "SERVFAIL"},
            "whois": {"registrar": x},
            "certificados_ct": {"consulta": OK, "comparado": True,
                                "nuevos": [{"nombres": [x], "emisor": x, "desde": "2026-01-01", "hasta": "2026-04-01",
                                            "emisor_nuevo": True}]},
            "inventario": inventario(
                activo(puertos_abiertos=[{"puerto": 8443, "servicio": x, "riesgo_base": "alto", "es_nuevo": True}],
                       http=[{"url": "https://www.ejemplo.com", "status": 200, "titulo": x}],
                       tls={"comprobado": True, "problema": x}, cve_sin_confirmar=["CVE-2020-0001"],
                       puertos_externos=[{"puerto": 22, "fuentes": ["shodan"], "confirmado": False}],
                       puertos_comprobados=True, riesgo={"nivel": "ALTO", "motivos": [x]}),
                activo("sin.ejemplo.com", puertos_comprobados=False, barrido_motivo=x,
                       riesgo={"nivel": "SIN EVALUAR", "motivos": []},
                       puertos_historicos=[{"puerto": 21, "servicio": "ftp", "visto_el": "2025-12-01"}]),
                expuestos=1, altos=["www.ejemplo.com"], sin_evaluar=["sin.ejemplo.com"],
                por_proveedor={x: {"activos": 2, "total_ips": 1, "hosts": [x], "paises": ["ES"]}},
                cnames_reclamables=[{"host": x, "servicio": x, "cname": x}],
                cnames_colgantes=[{"host": x, "cname": x}],
                ficheros_expuestos=[{"host": x, "url": "https://www.ejemplo.com/.git/config", "que": x}],
                cabeceras_web=[{"aplicacion": x, "ip": "203.0.113.7", "hosts": [x], "faltan": ["CSP"],
                                "cookies_sin_proteger": [x]}],
                puertos_externos_sin_confirmar=[{"ip": "203.0.113.7", "puerto": 22, "fuentes": x}],
                nombres_en_certificados=[x]),
            "inventario_cambios": {"total_cambios": 1, "activos_nuevos": [{"host": x, "proveedor": x,
                    "entorno": "produccion"}], "informativos": {"reaparecidos": [x], "no_vistos": []}},
            "higiene_dns": {"status": "success", "consulta": PARCIAL, "resumen": {"total": 2, "borrar": 1},
                            "acciones": {"borrar": [{"host": x, "motivo": x, "accion": x, "entorno": "produccion"}],
                                         "inventariar": [{"ip": "203.0.113.7", "hosts": [x], "certificado": x}]},
                            "comparativa": {"disponible": True, "fecha_anterior": "01-01-2026",
                                            "sin_comprobar": [{"host": x, "motivo": x}], "nuevos_sin_dns": [x],
                                            "redescubiertos": [x]},
                            "zona": {"disponible": True, "resumen": {"total_registros": 3},
                                     "zona_no_resuelve": [{"host": x, "tipo": "A", "destino_zona": x}]}},
            "bevigil": {"status": "partial", "consulta": PARCIAL,
                        "apps": [{"app_name": x, "package_id": "com.ejemplo", "hosts": [x]}], "recortes": [x],
                        "mensaje": x, "hosts_propios": [x]},
            "netlas": {"status": "partial", "consulta": PARCIAL, "consulta_hosts": FALLO, "ips": ["203.0.113.7"],
                       "servicios": [{"ip": "203.0.113.7", "port": 443, "host": x, "titulo": x, "tags": [x]}],
                       "servicios_sin_nombre": [{"ip": "203.0.113.7"}],
                       "hosts": [{"ip": "203.0.113.7", "puertos": [443], "software": [{"tags": [x]}], "ioc": x}]}}
    dark = {"infostealer": {"status": "success", "employees": 1, "users": 2, "stealers": [x],
                            "urls": [{"url": x, "tipo": "User", "ocurrencias": 2}]},
            "leaksites_scanned": 80, "leaksites_total": 90, "leaksites_hits": [{"grupo": x, "variante": x,
                    "contexto": x}], "forum_hits": [{"fuente": x, "variante": x, "extracto": x}],
            "telegram_hits": [{"fuente": x, "fecha": "2026-01-01", "variante": x, "extracto": x,
                               "url": "https://ejemplo.net/1"}],
            "tor_search_hits": [{"motor": x, "variante": x, "enlace": x}],
            "pulsedive": {"risk": "high", "feeds": [x]}, "onion_health": [{"servicio": x, "estado": "down",
                    "onion": x}], "onion_seeds": [{"onion": x, "titulo": x, "fuente": x}],
            "cobertura": {"leaksites": PARCIAL, "foros": OK, "tor_engines": OK, "hudson_rock": OK,
                          "ransomlook": FALLO, "telegram": PARCIAL, "pulsedive": OK, "paste_sites": OK}}
    threat = {"ip_address": "203.0.113.7", "sin_portscan": False,
              "cobertura": [{"clave": "brechas", "fuente": x, "estado": "no_comprobado", "motivo": x},
                            {"clave": "otra", "fuente": "Otra", "estado": "ok", "motivo": ""}],
              "personas_a_avisar": [{"correo": x, "nombre": x,
                                     "motivos": [{"tipo": "brecha", "que": x, "detalle": x, "que_hacer": x}]}],
              "clientes_sin_identificar": {"total": 3, "urls": [{"url": x, "cuentas": 3}]},
              "infostealer_correos": {"consultados": 1, "sin_comprobar": [x], "consulta": PARCIAL},
              "vigilancia": {"status": "ok", "nombre": x, "coincidencias": [], "cobertura": []},
              "fingerprinting": {"status": "partial", "consulta": PARCIAL, "total_technologies": 1, "message": x,
                                 "results": [{"url": "https://www.ejemplo.com", "technology": x, "version": "1.0"},
                                             {"url": "https://copia.ejemplo.com", "technology": "copia",
                                              "igual_que": "www.ejemplo.com"}],
                                 "grupos": [{"representante": "www.ejemplo.com", "hosts": ["copia.ejemplo.com"]}],
                                 "servicios_dominio": [{"dominio": "ejemplo.com", "technology": x, "evidencia": [x]}],
                                 "urls_no_analizadas": [{"url": x, "motivo": x}]},
              "vulnerabilities": {"status": "partial", "consulta": PARCIAL, "total_cves": 2, "total_exploits": 0,
                                  "total_kev": 0, "hosts_afectados": 1,
                                  "fuentes": {"exploitdb": FALLO, "epss": OK}, "incibe_feed_avisos": 50,
                                  "incibe_early_warning": [{"cve": x, "url": x, "gravedad_31": x}],
                                  "results": [{"technology": x, "version": "1.0", "hosts": [x],
                                               "hosts_por_ip": {"203.0.113.7": [x]}, "nota_version": x,
                                               "cves": [cve, {**cve, "id": "CVE-2024-0002", "severity": "LOW",
                                                              "epss": 0.9, "condicion": x, "rango": x}],
                                               "cves_posibles": [{**cve, "id": "CVE-2024-0003"}]}]},
              "darkweb": {"status": "partial", "consulta": PARCIAL,
                          "summary": {"nivel_exposicion": "HIGH", "nivel_incompleto": True, "sin_comprobar": [x],
                                      "cobertura": {}},
                          "breaches": {"status": "partial", "consulta": PARCIAL, "checked_emails": 1,
                                       "results": [{"email": x, "breaches": [x], "found": True}],
                                       "domain_breaches": {"count": 1, "breaches": [x]},
                                       "leakcheck": [{"email": x, "source": [x]}],
                                       "dehashed": [{"email": x, "username": x, "database": x}],
                                       "fuentes": {"leakcheck": OK}},
                          "ahmia": {"status": "success", "consulta": OK, "total": 1, "method": x,
                                    "links": [{"title": x, "onion": x, "source": x}]},
                          "pastes": {"status": "success", "consulta": OK, "urlscan_count": 0, "github_total": 1,
                                     "github_credenciales": 1, "notas": [x],
                                     "github_sample": [{"repo": x, "file": x, "url": "javascript:alert(1)",
                                                        "source": x}], "pastes": [{"tags": x, "url": x, "date": x}]},
                          "ransomware": {"status": "success", "consulta": OK, "nivel_riesgo": "HIGH",
                                         "total_incidents": 1, "victims": [{"grupo": x, "victima": x}],
                                         "cyberattacks": [{"titulo": x, "dominio": x}],
                                         "maltiverse": {"clasificacion": x, "blacklist": [x]},
                                         "infostealer": {"empleados_comprometidos": 1}},
                          "dark_sources": dark, "a_revisar": [{"tipo": x, "grupo": x, "victima": x, "contexto": x}],
                          "analyzed_threats": [{"url": x, "title": x, "threat_level": "HIGH"}],
                          "iocs": {"total": 1, "counts": {"credenciales": 1},
                                   "iocs": {"credenciales": ["ana@ejemplo.com:Secreta123"], "dominios": [x]}},
                          "pivoting": {"status": "success", "hits": [{"fuente": x, "variante": x, "extracto": x}]}},
              "correo_dns": {"consulta": OK, "veredicto": x, "suplantable": "si",
                             "controles": {"dmarc": {"estado": "falta", "detalle": x}},
                             "problemas": [{"control": "dmarc", "prioridad": "alta", "texto": x, "accion": x}]},
              "dominios_parecidos": {"status": "partial", "consulta": PARCIAL, "generadas": 9, "comprobadas": 5,
                                     "primera_pasada": False,
                                     "registrados": [{"dominio": "acme-login.com", "unicode": x, "prioridad": "alta",
                                                      "mx": None, "motivos": [x], "nuevo": True}]},
              "dominios_sin_vigilar": [{"dominio": x, "confianza": "alta", "motivos": [x], "ejemplos": [x],
                                        "propuesta": x}],
              "hallazgos": [{"titulo": x, "estado": "abierto", "primera_vez": "2026-01-01", "responsable": x}],
              "tiempos": {"total_s": 12, "fases": [{"fase": x, "segundos": 9, "nota": x}]},
              "abuseipdb": {"status": "error", "consulta": FALLO, "ips_consultadas": 1,
                            "ips_sin_consultar": {"203.0.113.8": x},
                            "atacantes": [{"ip": "203.0.113.7", "hosts": [x], "total_reports": 4,
                                           "reports": [{"fecha": "2026-01-01", "comentario": x}]}]},
              "shodan": {"status": "ok", "ports": [443], "vulnerabilities": ["CVE-2020-0001", "CVE-2020-0002"],
                         "vulns_verificadas": ["CVE-2020-0002"]},
              "shodan_domain": {"status": "ok", "domain": "ejemplo.com",
                                "resumen": {"puertos": [443], "vulnerabilidades_verificadas": [],
                                            "vulnerabilidades_sin_verificar": ["CVE-2020-0001"], "productos": [x]}},
              "socradar": {"status": "success", "overview": {"plan": x, "credits": {"a": 1}},
                           "asm": {"status": "ok", "total": 1, "domains": [x], "by_type": {x: 1}},
                           "dark_web": {"status": "ok", "total": 1, "findings": [x]},
                           "incidents": {"status": "ok", "total": 9, "abiertos": 2},
                           "identity_intelligence": {"status": "ok",
                                                     "results": [{"target": x, "status": "ok",
                                                                  "resumen": {"registros": 4}}]}},
              "entities": {"stats": {"total": 2, "by_grade": {"A": 2}, "by_type": {x: 2}, "relations": 1},
                           "entities": [{"type": "ip", "value": x, "grade": "A", "sources": [x], "n_sources": 1},
                                                                                                                      {"type": "dominio", "value": "ejemplo.com", "grade": "B", "sources": [x]}],
                           "relations": [{"from": {"type": "ip", "value": x},
                                          "to": {"type": "dominio", "value": "ejemplo.com"}, "rel": x}]}}
    diag = {"apis_ok": 1, "apis_total": 2, "apis": [{"name": x, "status": "parcial", "action": x}, {"name": "b",
            "status": "plan"}, {"name": "c", "status": "timeout"}],
            "tools": [{"tool": x, "ok": False, "impact": x, "fix": x}],
            "keys_to_fix": [{"name": x, "label": x, "action": x}]}
    cambios = {"status": "ok", "hay_cambios": True, "previo_timestamp": "2026-01-01", "subdominios_nuevos": [x],
               "subdominios_nuevos_sin_resolver": [x], "puertos_nuevos": [x],
               "amenazas": {"bases": {"a": "2026-01-01"}, "no_ejecutadas": ["Infostealers"], "sin_referencia": [],
                            "parciales": [],
                            "cambios": [{"severidad": "critica", "titulo": x, "detalle": x, "categoria": x,
                                         "evidencia": [x, x], "base": "2026-01-01"},
                                        {"severidad": "info", "titulo": "novedad menor", "evidencia": []}]}}
    recs = [{"plazo": "HOY", "titulo": x, "resumen": x, "equipo": x, "seguimiento": seg},
            {"plazo": "ESTE MES", "titulo": "vencida", "resumen": x, "equipo": x,
             "seguimiento": {**seg, "vencida": True}},
            {"plazo": "ESTA SEMANA", "titulo": "puede esperar", "resumen": x, "equipo": x, "seguimiento": seg}]
    return disc, threat, diag, cambios, recs


class ConCarpeta(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = t.name
        self.gen = ReportGenerator(self.d, "ejemplo.com", timestamp="01-01-2026_00h00")

    def generar(self, disc=None, threat=None, diag=None, cambios=None, recs=None):
        antes = copy.deepcopy((disc, threat))
        with contextlib.redirect_stdout(io.StringIO()):
            rutas = [f(disc or {}, threat or {}, diagnostics=diag, changes=cambios, recomendaciones=recs)
                     for f in (self.gen.to_markdown, self.gen.to_html)]
        self.assertEqual(antes, (disc, threat), "el informe no puede modificar los datos: se guardan en el JSON")
        out = []
        for r in rutas:
            self.assertEqual(os.stat(r).st_mode & 0o777, 0o600)
            with open(r, encoding="utf-8") as fh:
                out.append(fh.read())
        self.assertNotIn("no se pudo montar", out[0].lower().replace("la sección", ""), "alguna sección falló")
        return out


def visible(html):
    """Texto del HTML sin guiones, estilos ni etiquetas."""
    html = re.sub(r"<(script|style)\b.*?</\1>", " ", html, flags=re.S)
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html))


# ============================================================
# Cifras
# ============================================================
class TestCifras(unittest.TestCase):
    def test_un_cero_solo_si_se_comprobo(self):
        self.assertEqual(cifra(0, OK), "0")
        self.assertEqual(cifra(3, PARCIAL), "3 o más")
        for c in (FALLO, PARCIAL, estado.consulta(estado.OMITIDO), estado.consulta(estado.NO_CONFIGURADO)):
            self.assertNotIn("0", cifra(0, c))
            self.assertNotIn("ninguno", frase(0, c, "casos", "ninguno"))
        self.assertEqual(frase(0, OK, "casos", "ninguno"), "ninguno")
        self.assertIn("HTTP 429", frase(0, FALLO, "casos", "ninguno"))

    def test_sin_clave_no_es_un_fallo(self):
        self.assertEqual(consulta_de({"status": "no_api_key"})["estado"], estado.NO_CONFIGURADO)
        self.assertEqual(consulta_de({})["estado"], estado.NO_COMPROBADO)

    def test_orden_de_los_cve(self):
        cves = [{"id": "a", "severity": "CRITICAL", "epss": 0.01}, {"id": "b", "severity": "LOW", "epss": 0.9},
                {"id": "c", "severity": "MEDIUM", "explotada_activamente": True}, {"id": "d", "severity": "HIGH"},
                {"id": "e", "severity": "CRITICAL"}]
        self.assertEqual([c["id"] for c in sorted(cves, key=report.orden_cve)], ["c", "b", "a", "e", "d"])


# ============================================================
# Escapado
# ============================================================
class TestPiezas(unittest.TestCase):
    def test_enlaces_solo_http(self):
        for u in ("javascript:alert(1)", " JavaScript:alert(1)", "data:text/html,x", "https:", "http://a b",
                  "//ejemplo.com", "https://e.com/\nx", None):
            self.assertEqual(url_segura(u), "", u)
            self.assertNotIn("href", Enl(u, "x").html())
            self.assertNotIn("](", Enl(u, "x").md())
        self.assertIn("href='https://ejemplo.com/?a=1&amp;b=&#x27;'", Enl("https://ejemplo.com/?a=1&b='", "x").html())
        self.assertEqual(Enl("https://ejemplo.com/a)b|c", "x").md(), "[x](https://ejemplo.com/a%29b%7Cc)")

    def test_markdown_ajeno_no_da_formato(self):
        self.assertEqual(md("[pulsa](javascript:alert(1))"), r"\[pulsa\](javascript:alert(1))")
        self.assertNotIn("<", md("<img src=x onerror=alert(1)>"))
        self.assertEqual(md("a\nb  c"), "a b c")
        self.assertEqual(md("un_nombre_con_guiones"), "un_nombre_con_guiones")
        for t in ("# título", "- punto", "> cita", "1. uno"):
            self.assertNotRegex(P(t).md(), r"^(#|-|>|\d+\.)")

    def test_la_tabla_no_se_rompe(self):
        t = Tabla(["A", "B"], [["x|y\nz", Cod("a|b`c")], [Lin("uno", "dos"), ""]])
        lineas = t.md().split("\n")
        self.assertEqual(len(lineas), 4)
        for x in lineas:
            self.assertEqual(len(re.findall(r"(?<!\\)\|", x)), 3, x)
        self.assertIn("Se muestran 1 de 2", Tabla(["A"], [[1], [2]], tope=1, tope_md=1).html())
        self.assertIn("Se muestran 1 de 2", Tabla(["A"], [[1], [2]], tope=1, tope_md=1).md())

    def test_negrita_con_espacios(self):
        self.assertEqual(Jun(Neg("Total: 2. "), "sigue").md(), "**Total: 2.** sigue")

    def test_puntos_dice_lo_que_recorta(self):
        self.assertIn("y 2 más", Puntos(["a", "b", "c"], tope_md=1).md())

    def test_el_grafo_no_cierra_la_etiqueta(self):
        html = grafo([{"id": 0, "label": "</script>" + MAL}], []).html()
        self.assertNotIn(MAL, html)
        self.assertNotIn("https://unpkg", html)

    def test_etiqueta_con_clase_desconocida(self):
        self.assertIn("badge unk", Eti("x", "' onclick='").html())


# ============================================================
# Informe
# ============================================================
class TestInforme(ConCarpeta):
    def test_minimo(self):
        markdown, html = self.generar()
        for t in (markdown, visible(html)):
            self.assertIn("no se han calculado", t)
            self.assertIn("No consta qué fuentes se consultaron", t)
            self.assertNotRegex(t, r"(?i)\b0 (CVE|subdominios|activos)|sin menciones|ningún subdominio")

    def test_nada_contesto_y_nada_sale_a_cero(self):
        markdown, html = self.generar(*todo_falla(), recs=[])
        malos = re.compile(r"(?i)sin menciones|sin hallazgos|ningún motor|ninguna app|ningún servicio|ningún activo|sin credenciales robadas|"
                           r"no se encontr|no se detect|sin problemas|sin presencia|ninguno de los|\bninguna?\b(?! acción)|buena señal|✅")
        for t in (markdown, visible(html)):
            self.assertEqual(malos.findall(t), [])
            self.assertIn("HTTP 429", t)
        fila = {x.split("|")[1].strip(): x.split("|")[2].strip()
                for x in markdown.split("## Cifras")[1].split("## ")[0].split("\n") if x.startswith("| ")}
        for k in ("Subdominios", "Tecnologías", "CVE", "Con exploit público"):
            self.assertEqual(fila[k], "sin comprobar", k)
        self.assertIn("incompleto", fila["Nivel de exposición"])

    def test_hudson_rock_sin_respuesta_ensena_el_ultimo_dato(self):
        for t in self.generar(*todo_falla()):
            self.assertIn("Hudson Rock no ha contestado", t)
            self.assertRegex(t, r"del (2026-01-03: 2 empleado\(s\) y 5 usuario\(s\)|03/01/2026: 2 empleados y 5 usuarios)")

    def test_un_informe_antiguo_no_da_por_nuevos_nombres_que_no_existen(self):
        cambios = {"status": "ok", "previo_timestamp": "2026-01-01", "subdominios_nuevos": ["vivo.ejemplo.com", "muerto.ejemplo.com"]}
        disc = {"inventario": inventario(activo("vivo.ejemplo.com"), activo("muerto.ejemplo.com", resuelve=False, ips=[]))}
        for t in self.generar(disc, {}, None, cambios, []):
            self.assertIn("Subdominios nuevos: 1", t)

    def test_orden_de_la_portada(self):
        disc, threat, diag, cambios, recs = completo()
        markdown, html = self.generar(disc, threat, diag, cambios, recs)
        titulos = re.findall(r"^## (.+)$", markdown, re.M)
        # La misma cifra que la carpeta de recomendaciones; las vencidas, contadas aparte.
        self.assertEqual(titulos[0], "Qué hay que hacer hoy (1, y 1 más con el plazo vencido)")
        self.assertTrue(titulos[1].startswith("Qué ha cambiado"))
        self.assertTrue(titulos[2].startswith("Qué NO se pudo comprobar"))
        ids = re.findall(r"<(?:section|details class='sec')[^>]* ?id='([\w-]+)'", html)
        self.assertEqual(ids[:3], ["recomendaciones", "cambios", "sin-comprobar"])
        self.assertEqual(html.split("<details class='sec'")[0].count("<section id="), 3,
                         "solo la portada va desplegada")
        self.assertEqual(len(ids), len(set(ids)))
        for destino in set(re.findall(r"href='#([\w-]+)'", html)):
            self.assertIn(f"id='{destino}'", html, "enlace interno sin destino")
        hoy = markdown.split("#### Resto de acciones")[0]
        self.assertIn("vencida", hoy)
        self.assertNotIn("puede esperar", hoy)

    def test_todas_las_claves_salen_en_los_dos_formatos(self):
        markdown, html = self.generar(*completo("DatoAjeno"))
        for titulo in ("Personas a avisar", "Vigilancia e incidentes", "Protección del correo", "Dominios parecidos",
                       "Dominios propios sin vigilar", "Certificados nuevos",
                       "Seguimiento de los hallazgos", "Tiempos del escaneo", "Qué se ha buscado y qué no",
                       "Nombres que un tercero podría reclamar",
                       "Ficheros que no deberían estar publicados", "Cabeceras de seguridad que faltan",
                       "CVE posibles", "Webs sin analizar", "Menciones a revisar"):
            self.assertIn(titulo, markdown)
            self.assertIn(titulo, html)
        self.assertIn("AUTORIDAD NUEVA", markdown)
        self.assertIn("respuesta incompleta", markdown)
        self.assertIn("80 de 90 sitios consultados", markdown)
        self.assertNotIn("Secreta123", markdown + html)
        self.assertRegex(markdown, r"Incidentes abiertos \| 2 incidente")

    def test_contenido_hostil(self):
        for x in (MAL, "[x](javascript:alert(1))", "a|b|c", "'\"><img src=x onerror=alert(1)>",
                  "``` \n# Título\n| a |"):
            markdown, html = self.generar(*completo(x))
            fuera = re.sub(r"<(script|style)\b.*?</\1>", "", html, flags=re.S)
            self.assertNotIn(MAL, html)
            self.assertNotIn("<img", fuera)
            self.assertNotRegex(fuera, r"(href|src)='(?!https?://|#)")
            sin_codigo = re.sub(r"(?<!\\)`[^`\n]*`", "", markdown)
            self.assertIsNone(re.search(r"(?<!\\)\[[^\]\n]*\]\((?!https?://)", sin_codigo))
            self.assertIsNone(re.search(r"<(?!br>)\w", sin_codigo))
            self.assertNotRegex(markdown, r"(?m)^# Título")
            for bloque in re.findall(r"(?:^\|.*\n)+", markdown, re.M):
                columnas = {len(re.findall(r"(?<!\\)\|", f)) for f in bloque.strip().split("\n")}
                self.assertEqual(len(columnas), 1, bloque[:300])

    def test_tipos_inesperados_no_dejan_sin_informe(self):
        disc, threat, diag, cambios, _ = completo()
        for clave in list(threat):
            for raro in (None, "error", [], 7):
                with self.subTest(clave=clave, raro=raro):
                    self.generar(disc, {**threat, clave: raro}, diag, cambios, [])
        for clave in list(disc):
            with self.subTest(clave=clave):
                self.generar({**disc, clave: None}, threat, diag, cambios, [])

    def test_una_seccion_rota_se_dice(self):
        inf = report.Informe({}, {}, None, None, None)
        s = inf.seccion(lambda: 1 / 0, "cve", "Vulnerabilidades")
        self.assertIn("no se pudo montar", s.html())
        self.assertIn("no significa que no haya nada", s.md())


class TestSecciones(ConCarpeta):
    def test_sin_portscan(self):
        a = activo(riesgo={"nivel": "BAJO", "motivos": []})
        for disc, threat in (({"domain": "ejemplo.com", "inventario": inventario(a)}, {"sin_portscan": True}),
                             ({"domain": "ejemplo.com", "inventario": inventario(a, puertos_barridos=0,
                                     puertos_lista=[])}, {})):
            markdown, _ = self.generar(disc, threat, recs=[])
            self.assertIn("| Activos con puertos abiertos | sin barrer |", markdown)
            self.assertIn("no se barrieron puertos", markdown.split("## Cifras")[0])
            self.assertIn("puede ser mayor", markdown)
            self.assertNotIn("ninguno abierto", markdown)
        markdown, _ = self.generar({"domain": "ejemplo.com", "inventario": inventario(a)}, {}, recs=[])
        self.assertIn("| Activos con puertos abiertos | 0 |", markdown)
        self.assertIn("ninguno abierto", markdown)

    def test_los_cve_de_shodan_sin_verificar_no_van_en_rojo(self):
        _, html = self.generar({}, {"shodan": {"status": "ok", "ports": [], "vulnerabilities": ["CVE-2020-0001"]}})
        self.assertNotIn("CVE verificados", html)
        self.assertRegex(html, r"sin verificar \(1\): <a [^>]+>CVE-2020-0001")

    def test_cve_por_probabilidad_y_exploit_sin_comprobar(self):
        disc, threat, *_ = completo()
        markdown, _ = self.generar(disc, threat)
        self.assertLess(markdown.index("CVE-2024-0002"), markdown.index("CVE-2024-0001"))
        self.assertIn("90,0%", markdown)
        self.assertIn("sin comprobar", markdown.split("`CVE-2024-0001`")[1].split("\n")[0])
        self.assertIn("con exploit público: sin comprobar", markdown)

    def test_sin_cve_solo_si_se_buscaron(self):
        fp = {"status": "success", "consulta": OK, "total_technologies": 1,
              "results": [{"url": "https://www.ejemplo.com", "technology": "Nginx"}]}
        self.assertIn("No se encontraron CVE", self.generar({}, {"fingerprinting": fp,
                                                                 "vulnerabilities": {"status": "success",
                                                                         "consulta": OK, "results": []}})[0])
        # Informe antiguo: el análisis de tecnologías acabó «bien» con cero en todas las webs.
        viejo = {"fingerprinting": {"status": "success", "total_technologies": 0, "results": [], "urls_scanned": 9},
                 "vulnerabilities": {"status": "success", "total_cves": 0, "results": []}}
        self.assertNotIn("No se encontraron CVE", self.generar({}, viejo)[0])

    def test_tecnologias_repetidas_en_una_fila(self):
        disc, threat, *_ = completo()
        markdown, _ = self.generar(disc, threat)
        self.assertIn("mismo resultado en 1 nombre(s) más: copia.ejemplo.com", markdown)
        self.assertNotIn("https://copia.ejemplo.com", markdown)

    def test_certificados_primera_foto(self):
        markdown, _ = self.generar({"certificados_ct": {"consulta": OK, "comparado": False, "primera_vez": True,
                                                        "nuevos": [{"nombres": ["www.ejemplo.com"],
                                                                    "emisor_nuevo": True}]}})
        self.assertIn("aún no hay con qué comparar", markdown)
        self.assertNotIn("AUTORIDAD NUEVA", markdown)

    def test_dominio_parecido_sin_mx_comprobado(self):
        disc, threat, *_ = completo()
        markdown, html = self.generar(disc, threat)
        self.assertRegex(markdown, r"`acme-login\.com`.*\| sin comprobar \|")
        self.assertNotIn("href='https://acme-login.com", html)

    def test_cambios_sin_referencia_o_a_medias(self):
        self.assertIn("no hay uno anterior", self.generar(cambios={"status": "sin_referencia"})[0])
        markdown, _ = self.generar(cambios={"status": "ok", "amenazas": {"cambios": [],
                "no_ejecutadas": ["Infostealers"]}})
        self.assertIn("Sin cambios en lo que se ha podido comparar", markdown)
        self.assertIn("sin ejecutar en este escaneo: Infostealers", markdown)

    def test_nivel_incompleto_en_informes_antiguos(self):
        dw = {"status": "success", "summary": {"nivel_exposicion": "LOW"},
              "breaches": {"checked_emails": 1, "unchecked_emails": 4}}
        self.assertIn("| Nivel de exposición | Bajo (incompleto) |", self.generar({}, {"darkweb": dw})[0])

    def test_recomendaciones_vacias_no_es_todo_bien(self):
        self.assertIn("entre lo que se ha podido comprobar", self.generar(*todo_falla(), recs=[])[0])


class TestDatosQueNoSalian(ConCarpeta):
    """Claves que se recogían y ningún informe enseñaba."""

    def test_origen_de_los_nombres_del_codigo(self):
        for t in self.generar({"domain": "ejemplo.com", "github_org": {
                "origen": {"api.ejemplo.com": ["infra:red.tf"]}, "sin_resolver": {"vieja.ejemplo.com": ["web:nginx.conf"]}},
                "github_org_sin_comprobar": ["duda.ejemplo.com"]}, {}, recs=[]):
            for x in ("api.ejemplo.com", "red.tf", "vieja.ejemplo.com", "nginx.conf", "duda.ejemplo.com"):
                self.assertIn(x, t)

    def test_recurso_abandonado(self):
        inv = inventario(
            activo("a.ejemplo.com", servicio_abandonado={"servicio": "Nube A", "cname": "a.nube.example", "reclamable": "posible",
                                                         "nota": "depende de la región"}),
            activo("b.ejemplo.com", servicio_abandonado={"servicio": "Nube B", "cname": "b.nube.example", "reclamable": "no",
                                                         "nota": ""}),
            cnames_reclamables=[{"host": "a.ejemplo.com", "servicio": "Nube A", "cname": "a.nube.example",
                                 "reclamable": "posible", "nota": "depende de la región"}])
        for t in self.generar({"domain": "ejemplo.com", "inventario": inv}, {}, recs=[]):
            self.assertIn("depende de la región", t)
            self.assertIn("quizá", t)
            self.assertIn("b.nube.example", t)

    def test_foros_mudos_y_codigo_desfasado(self):
        threat = {"darkweb": {"status": "success", "dark_sources": {
            "status": "success", "foros_respondieron": ["Foro A"], "foros_sin_respuesta": {"Foro B": "captcha"}}},
            "dominios_sin_vigilar": [{"dominio": "ejemplo.net", "confianza": "alta", "motivos": ["x"]}]}
        disc = {"domain": "ejemplo.com", "codigo_frescura": {"caducada": True, "texto": "código leído el 2026-01-01"}}
        for t in self.generar(disc, threat, recs=[]):
            self.assertIn("Foro B", t)
            self.assertIn("captcha", t)
            self.assertRegex(t, "código leído el (2026-01-01|01/01/2026)")


class TestFicheros(ConCarpeta):
    def _csv(self, subs):
        with contextlib.redirect_stdout(io.StringIO()):
            return self.gen.to_csv(subs, sources={"a.ejemplo.com": ["otra"]})

    def test_csv_no_se_repite_si_el_inventario_lo_trae(self):
        inv = os.path.join(self.d, "ejemplo_com_inventario_activos_01-01-2026_00h00.csv")
        self.assertIn("subdominios", self._csv(["a.ejemplo.com"]))
        os.remove(os.path.join(self.d, "ejemplo_com_subdominios_01-01-2026_00h00.csv"))
        with open(inv, "w", encoding="utf-8-sig") as fh:
            fh.write("host;ips\na.ejemplo.com;203.0.113.7\n")
        self.assertEqual(self._csv(["A.ejemplo.com"]), inv)
        self.assertEqual(os.listdir(self.d), [os.path.basename(inv)])
        ruta = self._csv(["a.ejemplo.com", "b.ejemplo.com"])        # falta uno: se escribe
        with open(ruta, encoding="utf-8") as fh:
            self.assertEqual(fh.read().splitlines()[1:], ["a.ejemplo.com,01-01-2026_00h00,otra",
                                                          "b.ejemplo.com,01-01-2026_00h00,desconocida"])

    def test_json_completo_y_privado(self):
        with contextlib.redirect_stdout(io.StringIO()):
            ruta = self.gen.to_json({"ñ": {1}, "x": MAL})
        self.assertEqual(os.stat(ruta).st_mode & 0o777, 0o600)
        with open(ruta, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["x"], MAL)


# ============================================================
# Consola
# ============================================================
class TestConsola(unittest.TestCase):
    def consola(self, fn, *args):
        """Lo que se ve, con `rich` (si está) y sin él."""
        salidas = []
        for rico in ({True, False} if ui.enabled() else {False}):
            buf, antes, cons = io.StringIO(), ui._RICH, ui.console
            try:
                ui._RICH = rico
                if rico:
                    ui.console = ui.Console(file=buf, width=250, force_terminal=False)
                with contextlib.redirect_stdout(buf):
                    fn(*args)
            finally:
                ui._RICH, ui.console = antes, cons
            salidas.append(buf.getvalue())
        return salidas

    def todas(self, disc, threat, diag=None, cambios=None):
        def pintar():
            ui.table_subdomains(disc.get("subdomains"), disc.get("subdomain_sources"), disc.get("activos"))
            ui.table_inventory(disc.get("inventario"))
            ui.table_inventory_changes(disc.get("inventario_cambios"))
            ui.table_dns_hygiene(disc.get("higiene_dns"))
            ui.table_dns(disc.get("dns_records"), disc.get("dns_records_fallidos"))
            ui.table_correo_dns(threat.get("correo_dns"))
            ui.table_changes(cambios)
            ui.table_technologies(threat.get("fingerprinting"))
            ui.table_cves(threat.get("vulnerabilities"))
            ui.table_exposure(threat.get("darkweb"))
            ui.table_darkweb(threat.get("darkweb"))
            ui.table_socradar(threat.get("socradar"))
            ui.table_bevigil(disc.get("bevigil"))
            ui.table_netlas(disc.get("netlas"))
            ui.table_shodan_domain(threat.get("shodan_domain"))
            ui.summary("ejemplo.com", disc, threat, 1.0)
            ui.diagnostics(diag)
        return self.consola(pintar)

    def test_nada_contesto_y_nada_sale_a_cero(self):
        for t in self.todas(*todo_falla()):
            self.assertNotRegex(t,
                                r"(?i)sin menciones|sin hallazgos|\bninguna?\b|\bninguno\b|sin credenciales robadas|sin presencia|buena señal")
            self.assertRegex(t, r"Subdominios[ │:]+sin comprobar")
            self.assertRegex(t, r"CVE[ │:]+sin comprobar")
            self.assertIn("último dato del 2026-01-03: 2 empleados, 5 usuarios", t)
            self.assertRegex(t, r"MX.*sin comprobar \(SERVFAIL\)")
            self.assertIn("incompleto", t)

    def test_sin_datos_no_rompe(self):
        for nada in ({}, None):
            self.todas(nada or {}, nada or {}, nada, nada)
        self.consola(ui.summary, "ejemplo.com", None, None, 0.0)

    def test_texto_ajeno(self):
        disc, threat, diag, cambios, _ = completo("[bold red]x[/] [/] \x1b[2J\x07")
        for t in self.todas(disc, threat, diag, cambios):
            self.assertIn("[bold red]x[/]", t)          # se ve tal cual: no es formato
            self.assertNotIn("\x1b[2J", t)
            self.assertNotIn("\x07", t)

    def test_tecnologias_repetidas_y_cve(self):
        disc, threat, *_ = completo()
        for t in self.todas(disc, threat):
            self.assertIn("(+1 nombres con la misma aplicación)", t)
            self.assertNotIn("copia.ejemplo.com", t)
            self.assertLess(t.index("CVE-2024-0002"), t.index("CVE-2024-0001"))
            self.assertIn("sin verificar (1)", t)
            self.assertNotIn("CVE verificados", t)
            self.assertRegex(t, r"Incidentes abiertos[ │|]+2 incidente")
            self.assertIn("respuesta incompleta", " ".join(self.consola(ui.diagnostics, {"apis": [{"name": "a",
                    "status": "parcial"}]})))

    def test_puertos_sin_barrer(self):
        for t in self.consola(ui.table_inventory, inventario(puertos_barridos=0, puertos_lista=[])):
            self.assertIn("sin barrer", t)
            self.assertIn("no se sabe qué hay abierto", t)
        for t in self.consola(ui.summary, "ejemplo.com", {"inventario": inventario()}, {"sin_portscan": True}, 1.0):
            self.assertRegex(t, r"Activos con puertos abiertos[ │:]+sin barrer")

    def test_cambios_sin_calcular(self):
        for t in self.consola(ui.table_changes, {"status": "error", "message": "sin sitio"}):
            self.assertIn("no se sabe si hay cambios", t)
        for t in self.consola(ui.table_changes, {"status": "sin_referencia"}):
            self.assertIn("Sin un escaneo anterior", t)

    def test_inventario_sin_calcular(self):
        for t in self.consola(ui.table_inventory_changes, {"status": "error", "message": "sin sitio"}):
            self.assertIn("No se han podido calcular", t)


if __name__ == "__main__":
    unittest.main()
