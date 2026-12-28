"""Ensayo completo de main() con dos dominios de ejemplo y toda la red simulada.

Se sustituyen las clases que salen a Internet (descubrimiento, APIs, dark web…) y se deja
real todo lo demás: inventario, comparación, intel.db, higiene, recomendaciones e
informes. Cualquier intento de abrir una conexión hace fallar la prueba.
"""
import contextlib
import glob
import io
import json
import logging
import os
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import main  # noqa: E402
from scripts.modules import (asset_inventory, avisos, codigo_org, darkweb_sources, diagnostics, dns_hygiene,  # noqa: E402
                             dominios_parecidos, estado, exposure, hosting, personas, tiempos, utils, vigilancia)

A, B = "ejemplo.com", "ejemplo.net"
IPS = {A: "8.8.4.4", B: "8.8.8.8"}        # hacen de máquinas propias: tienen que ser públicas para barrerlas
OK = estado.consulta(estado.OK)
CLAVE = "clavesupersecreta99"


def resolucion(host):
    dominio = next((d for d in IPS if host == d or host.endswith("." + d)), None)
    vive = bool(dominio) and not host.startswith("viejo.")
    return {"host": host, "cnames": [], "cadena_cname": [], "ips": [IPS[dominio]] if vive else [], "ipv6": [],
            "nxdomain": not vive, "estado_dns": "resuelve" if vive else "nxdomain"}


class Descubrimiento:
    """Doble de PassiveDiscovery: www y api de cada dominio, más lo que traiga el código."""
    fallo = None          # excepción que lanza run_all
    nombres = ("www", "api")
    creados = []

    def __init__(self, domain, threads=0, semillas=None, historico=None, hermanos=None, codigo=None, output_dir=None):
        self.domain, self.codigo, self.hermanos, self.output_dir = domain, codigo or [], hermanos or {}, output_dir
        self.subdomains, self.sources = set(), {}
        self.source_status, self.source_counts, self.dns_records = {}, {}, {}
        type(self).creados.append(self)

    def add_subdomains_from_list(self, nombres, source="external"):
        for n in nombres or []:
            self.subdomains.add(n)
            self.sources.setdefault(n, set()).add(source)

    def run_all(self, verificar_actividad=True):
        self.add_subdomains_from_list([f"{n}.{self.domain}" for n in self.nombres], "crtsh")
        if self.fallo:
            raise self.fallo
        self.add_subdomains_from_list(list(self.codigo), "github_org")
        self.vistos_hermanos = {d: list(v) for d, v in self.hermanos.items()}
        return {"consulta": OK, "domain": self.domain, "subdomains": sorted(self.subdomains),
                "total_subdomains": len(self.subdomains),
                "subdomain_sources": {k: sorted(v) for k, v in self.sources.items()}, "source_status": {},
                "source_counts": {"crtsh": 2}, "dns_records": {"A": [IPS[self.domain]]}, "whois": {},
                "correo_dns": {"consulta": OK, "dominio": self.domain}, "activos": {}}


class Reputacion:
    """Doble de ThreatIntel."""
    fallo = None

    def __init__(self, domain):
        self.domain = domain

    def run_all(self):
        if self.fallo:
            raise self.fallo
        return {"domain": self.domain, "ip_address": IPS[self.domain],
                "virustotal": {"status": "ok", "consulta": OK},
                "shodan": {"status": "error", "message": "HTTP 429",
                           "consulta": estado.consulta(estado.NO_COMPROBADO, "HTTP 429")},
                "hunter": {"status": "ok", "consulta": OK, "emails": [{"value": f"ana@{self.domain}"}]},
                "urlscan": {"status": "ok", "consulta": OK,
                            "results": [{"domain": f"mi{self.domain}"}, {"domain": f"app.{self.domain}"}]},
                "subdomains_from_virustotal": [f"vt.{self.domain}"]}

    def ampliar_abuseipdb(self, ab, inventario):
        return ab


class Navegador:
    """Doble de Fingerprinter."""
    listo = True
    llamadas = []

    def __init__(self, threads=0):
        pass

    def is_ready(self):
        return self.listo

    def scan(self, urls, inventario=None, max_urls=None):
        type(self).llamadas.append((urls, bool(inventario), max_urls))
        return {"status": "success", "consulta": OK, "total_technologies": 1, "results": [
            {"url": urls[0], "technologies": [{"technology": "nginx", "version": "1.0"}]}]}


class Cves:
    """Doble de CveExploitScanner."""
    puerta = None
    limites = []

    def __init__(self, cache_dir=None):
        pass

    def scan(self, tec, extra, limite_nvd_s=None):
        type(self).limites.append(limite_nvd_s)
        if self.puerta:
            self.puerta.wait(20)
        c = OK if estado.comprobado(tec) else estado.consulta(estado.PARCIAL, "sin fingerprinting")
        return {"status": "success", "consulta": c, "results": [], "total_cves": 0, "total_exploits": 0}


def capa(**k):
    return {"status": "success", "consulta": OK, **k}


def capa_dark(telegram=None):
    cob = {f: OK for f in ("leaksites", "foros", "hudson_rock", "pulsedive", "paste_sites", "telegram")}
    cob["telegram"] = telegram or OK
    return capa(leaksites_hits=[], ransomlook_hits=[], forum_hits=[], tor_search_hits=[], paste_hits=[],
                telegram_hits=[], telegram_channels_discovered=[], telegram_mode="web" if telegram else "mtproto",
                intelx_hits=[], infostealer=capa(employees=0, users=0), pulsedive={"status": "ok", "risk": "none"},
                nivel_riesgo="LOW", nivel_incompleto=False, total_hits=0, fuentes_activas=[], cobertura=cob)


def vigilancia_ok(**k):
    return {"status": "ok", "nombre": "prueba", "fecha": time.strftime("%Y-%m-%d %H:%M:%S"), "segundos": 1.0,
            "elementos": [{"valor": "acme", "tipo": "termino"}], "descartados": [], "coincidencias": [], "resumen": [],
            "cobertura": [{"clave": "telegram", "fuente": "Telegram", "estado": "ok", "motivo": "", "consulta": OK,
                           "terminos_buscados": ["acme"], "terminos_pendientes": []}],
            "consulta": OK, **k}


class Ensayo(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = os.path.realpath(tmp.name)
        self.out = os.path.join(self.dir, "salidas")
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.dir)                       # sin targets.txt, vigilancia.json ni zonas del usuario
        self.addCleanup(os.umask, os.umask(0o022))
        self.addCleanup(logging.getLogger("osint").handlers.clear)
        self.pila = contextlib.ExitStack()
        self.addCleanup(self.pila.close)
        for doble in (Descubrimiento, Reputacion):
            doble.fallo = None
        Descubrimiento.nombres, Descubrimiento.creados = ("www", "api"), []
        Navegador.listo, Navegador.llamadas, Cves.puerta, Cves.limites = True, [], None, []
        self.conexiones = []

        def _sin_red(*a, **k):
            self.conexiones.append(a[-1] if a else k)
            raise OSError("red cortada en las pruebas")

        dark = capa_dark()
        limpio = {k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL") if k in os.environ}
        for p in (
            mock.patch.dict(os.environ, {**limpio, "SHODAN_API_KEY": CLAVE}, clear=True),
            mock.patch.object(socket.socket, "connect", _sin_red), mock.patch.object(socket, "getaddrinfo", _sin_red),
            mock.patch("scripts.modules.discovery.PassiveDiscovery", Descubrimiento),
            mock.patch("scripts.modules.threat_intel.ThreatIntel", Reputacion),
            mock.patch("scripts.modules.fingerprint.Fingerprinter", Navegador),
            mock.patch("scripts.modules.cve_exploit.CveExploitScanner", Cves),
            mock.patch.object(asset_inventory, "resolve_host", side_effect=resolucion),
            mock.patch.object(dns_hygiene, "resolve_host", side_effect=resolucion),
            mock.patch.object(asset_inventory, "scan_port", side_effect=lambda ip, puerto, t: (
                asset_inventory.describir_puerto(ip, puerto) if puerto == 443 else None)),
            mock.patch.object(asset_inventory, "probe_http", return_value=None),
            mock.patch.object(asset_inventory, "probe_default_response", return_value=None),
            mock.patch.object(asset_inventory, "check_tls", return_value={"comprobado": False}),
            mock.patch.object(asset_inventory, "tls_names", return_value=[]),
            mock.patch.object(hosting.CloudRanges, "load", return_value=None),
            mock.patch.object(hosting, "consultar_internetdb", side_effect=lambda ips, cache, **k: {}),
            mock.patch.object(hosting, "classify_ip", side_effect=lambda ip, *a, **k: {
                "ip": ip, "proveedor": "AWS", "servicio": "", "region": "", "asn": "", "as_name": "", "pais": "",
                "rdns": "", "metodo": "rangos oficiales", "es_cdn": False, "prefijo": ""}),
            mock.patch.object(exposure.ExposureMonitor, "layer_breaches", lambda s: capa(
                results=[], checked_emails=0, unchecked_emails=0, compromised_emails=0, domain_breaches=capa(breaches=[]))),
            mock.patch.object(exposure.ExposureMonitor, "layer_ahmia", lambda s: capa(total=0, links=[])),
            mock.patch.object(exposure.ExposureMonitor, "layer_pastes", lambda s: capa(total=0, pastes=[], consultas={})),
            mock.patch.object(exposure.ExposureMonitor, "layer_ransomware", lambda s: capa(total_incidents=0)),
            mock.patch.object(exposure.ExposureMonitor, "layer_darkweb_sources",
                              lambda s: json.loads(json.dumps(dark))),
            mock.patch.object(personas, "infostealer_por_correo", side_effect=self._infostealers),
            mock.patch.object(darkweb_sources, "check_hudson_rock", side_effect=self._hudson),
            mock.patch.object(diagnostics, "analyze_tools", return_value=[]),
            mock.patch("scripts.modules.salud.comprobar", return_value={"estado": "ok", "filas": [], "bloquea": False}),
            mock.patch.object(codigo_org.CodigoOrg, "cargar", lambda s: {}),
            mock.patch.object(vigilancia, "ejecutar", side_effect=lambda *a, **k: vigilancia_ok()),
        ):
            self.pila.enter_context(p)
        self.correos_mirados, self.orden_hudson = [], []

    def _hudson(self, dominio):
        self.orden_hudson.append(dominio)
        return capa(employees=0, users=0)

    def _infostealers(self, correos, cache_dir=None, **k):
        self.correos_mirados.append((sorted(correos), cache_dir))
        self.orden_hudson.append("correos")
        return {"consultados": len(correos), "sin_comprobar": [], "infectados": {}, "consulta": OK}

    def lista(self):
        with open("vigilancia.json", "w", encoding="utf-8") as fh:
            json.dump({"terminos": ["acme"]}, fh)

    def correr(self, *extra, dominios=(A, B)):
        with open("lote.txt", "w", encoding="utf-8") as fh:
            fh.write("\n".join(dominios))
        base = [] if "--reanudar" in extra else ["-f", "lote.txt", "--fingerprint", "--darkweb"]
        texto = io.StringIO()
        with contextlib.redirect_stdout(texto), contextlib.ExitStack() as p:
            if main.ui.enabled():
                from rich.console import Console
                p.enter_context(mock.patch.object(main.ui, "console", Console(file=texto, width=400)))
            codigo = main.main([*base, "-y", "-o", self.out, *extra])
        self.salida = texto.getvalue()
        return codigo

    def informe(self, dominio):
        rutas = glob.glob(os.path.join(self.out, dominio.replace(".", "_") + "_*", "*_activos_*.json"))
        rutas = [r for r in rutas if "inventario" not in os.path.basename(r)]
        self.assertEqual(len(rutas), 1, f"{dominio}: {rutas}\n{self.salida[-3000:]}")
        with open(rutas[0], encoding="utf-8") as fh:
            return json.load(fh)

    def comprobar_ficheros(self):
        """JSON legibles, nada accesible para otros usuarios y ningún resto a medias."""
        n = 0
        for base, dirs, ficheros in os.walk(self.out):
            for nombre in dirs + ficheros:
                ruta = os.path.join(base, nombre)
                self.assertFalse(stat.S_IMODE(os.stat(ruta).st_mode) & 0o077, ruta)
            for nombre in ficheros:
                ruta = os.path.join(base, nombre)
                self.assertFalse(nombre.startswith(".tmp_"), ruta)
                if nombre.endswith(".json"):
                    n += 1
                    with open(ruta, encoding="utf-8") as fh:
                        json.load(fh)
                if nombre.endswith((".json", ".md", ".html", ".csv", ".txt")):
                    with open(ruta, encoding="utf-8", errors="replace") as fh:
                        self.assertNotIn(CLAVE, fh.read(), ruta)
        self.assertGreater(n, 4)
        self.assertNotIn(CLAVE, self.salida)

    def envejecer(self, dias=2):
        """Convierte la pasada recién hecha en una de hace unos días."""
        antes = time.localtime(time.time() - dias * 86400)
        sello, hoy = time.strftime("%Y-%m-%d %H:%M:%S", antes), time.strftime("%d-%m-%Y")
        with contextlib.closing(sqlite3.connect(os.path.join(self.out, "intel.db"))) as c:
            for tabla, campo in (("scan_runs", "run_ts"), ("run_assets", "run_ts"), ("run_ports", "run_ts"),
                                 ("assets", "first_seen"), ("asset_ports", "first_seen")):
                c.execute(f"UPDATE {tabla} SET {campo}=?", (sello,))
            c.commit()
        viejo = time.strftime("%d-%m-%Y", antes)
        for ruta in glob.glob(os.path.join(self.out, "ejemplo_*", "*")) + glob.glob(os.path.join(self.out, "ejemplo_*")):
            os.rename(ruta, os.path.join(os.path.dirname(ruta), os.path.basename(ruta).replace(hoy, viejo)))
        self.viejo = viejo

    def de_hoy(self, dominio):
        ruta, = [r for r in glob.glob(os.path.join(self.out, dominio.replace(".", "_") + "_*", "*_activos_*.json"))
                 if "inventario" not in os.path.basename(r) and self.viejo not in r]
        with open(ruta, encoding="utf-8") as fh:
            return json.load(fh)

    def sql(self, consulta):
        with contextlib.closing(sqlite3.connect(os.path.join(self.out, "intel.db"))) as c:
            return c.execute(consulta).fetchall()


class TestEscaneoCompleto(Ensayo):
    def test_dos_dominios_y_vigilancia(self):
        self.lista()
        self.assertEqual(self.correr(), 0, self.salida[-4000:])
        self.comprobar_ficheros()
        self.assertEqual(self.conexiones, [], "ninguna pieza debe salir a la red en este ensayo")
        for d in (A, B):
            datos = self.informe(d)
            disc, thr = datos["discovery"], datos["threat_intel"]
            self.assertEqual(disc["inventario"]["status"], "success")
            self.assertIn(f"app.{d}", disc["subdomains"])
            self.assertNotIn(f"mi{d}", disc["subdomains"])         # otro dominio que acaba igual
            self.assertEqual(thr["vigilancia"]["status"], "ok")
            self.assertEqual(thr["correo_dns"]["dominio"], d)
            self.assertFalse(thr.get("sin_portscan"))
            self.assertIsInstance(thr["hallazgos"], list)
            cobertura = {f["clave"]: f["estado"] for f in thr["cobertura"]}
            self.assertEqual(cobertura["shodan"], estado.NO_COMPROBADO)
            self.assertEqual(cobertura["puertos"], estado.OK)
            fases = {f["fase"] for f in thr["tiempos"]["fases"]}
            self.assertLessEqual({"descubrimiento", "inventario", "threat intel", "exposición"}, fases)
            self.assertTrue(all(f["dominio"] == d for f in thr["tiempos"]["fases"]))
            carpeta = glob.glob(os.path.join(self.out, d.replace(".", "_") + "_*"))[0]
            for trozo in ("informe_*.md", "informe_*.html", "subdominios_*.csv", "higiene_dns_*.json",
                          "inventario_activos_*.csv"):
                self.assertTrue(glob.glob(os.path.join(carpeta, "*" + trozo)), trozo)
            self.assertFalse(os.path.exists(os.path.join(carpeta, main.RECOGIDO)))
        self.assertEqual([r[0] for r in self.sql("SELECT domain FROM scan_runs ORDER BY domain")], [A, B])
        self.assertTrue(glob.glob(os.path.join(self.out, "recomendaciones_*", "*")))
        self.assertTrue(glob.glob(os.path.join(self.out, "vigilancia_*", "vigilancia_*.json")))
        self.assertTrue(glob.glob(os.path.join(self.out, "copias_intel", "intel_*.db")))
        with open(os.path.join(self.out, "tiempos.json"), encoding="utf-8") as fh:
            nombres = {f["fase"] for f in json.load(fh)["fases"]}
        self.assertLessEqual({"lista de vigilancia", "recomendaciones", "informes", "personas a avisar"}, nombres)
        self.assertIn("Tiempo total", self.salida)
        # Con inventario se pasan todas las direcciones y el máximo cuenta aplicaciones.
        self.assertTrue(all(inv and tope == 25 for _, inv, tope in Navegador.llamadas))
        self.assertTrue(all(c == self.out for _, c in self.correos_mirados))
        self.assertEqual({d.output_dir for d in Descubrimiento.creados}, {self.out})

    def test_sin_vigilancia_cada_dominio_se_informa_al_recogerlo(self):
        orden = []
        rec, inf = main.recoger, main.informar
        with mock.patch.object(main, "recoger", side_effect=lambda r, *a: (orden.append(("r", r["domain"])), rec(r, *a))), \
                mock.patch.object(main, "informar", side_effect=lambda r, *a: (orden.append(("i", r["domain"])), inf(r, *a))):
            self.assertEqual(self.correr("--no-fingerprint", "--no-darkweb"), 0)
        self.assertEqual(orden, [("r", A), ("i", A), ("r", B), ("i", B)])
        thr = self.informe(A)["threat_intel"]
        self.assertEqual({thr[k]["status"] for k in ("fingerprinting", "vulnerabilities", "darkweb", "socradar")}, {"skipped"})
        self.assertNotIn("vigilancia", thr)
        self.assertEqual(self.correos_mirados, [])

    def test_compara_con_la_pasada_de_otro_dia(self):
        self.assertEqual(self.correr("--no-darkweb", dominios=(A,)), 0)
        self.envejecer()
        Descubrimiento.nombres = ("www", "nuevo")
        self.assertEqual(self.correr("--no-darkweb", dominios=(A,)), 0)
        datos = self.de_hoy(A)
        cambios = datos["discovery"]["inventario_cambios"]
        self.assertEqual([c["host"] for c in cambios["activos_nuevos"]], [f"nuevo.{A}"])
        self.assertEqual(cambios["activos_desaparecidos"], [f"api.{A}"])
        self.assertEqual(datos["changes_since_last_scan"]["subdominios_nuevos"], [f"nuevo.{A}"])
        self.assertEqual(self.sql("SELECT COUNT(*) FROM scan_runs"), [(2,)])

    def test_un_descubrimiento_roto_no_inventa_bajas(self):
        self.assertEqual(self.correr("--no-darkweb", dominios=(A,)), 0)
        self.envejecer()
        Descubrimiento.nombres, Descubrimiento.fallo = (), RuntimeError("DNS caído")
        with mock.patch("scripts.modules.intel_store.known_hosts", return_value=[]):
            self.assertEqual(self.correr("--no-darkweb", dominios=(A,)), 1)
        datos = self.de_hoy(A)
        cambios = datos["discovery"]["inventario_cambios"]
        self.assertEqual(cambios["activos_desaparecidos"], [])
        self.assertEqual(sorted(cambios["informativos"]["no_vistos"]), [f"api.{A}", f"www.{A}"])
        self.assertEqual(datos["changes_since_last_scan"]["subdominios_eliminados"], [])
        self.assertEqual(self.sql("SELECT COUNT(*) FROM scan_runs"), [(1,)])

    def test_sin_barrido_de_puertos_se_dice(self):
        self.assertEqual(self.correr("--no-portscan", "--no-darkweb", dominios=(A,)), 0)
        self.assertIs(self.informe(A)["threat_intel"]["sin_portscan"], True)


class TestCasiTodoFalla(Ensayo):
    def test_fallan_casi_todas_las_fuentes(self):
        self.lista()
        Descubrimiento.fallo = RuntimeError(f"https://api.ejemplo.org/?key={CLAVE} [/roto] HTTP 500")
        Reputacion.fallo = RuntimeError("sin conexión")
        Navegador.listo = False

        def _cae(*a, **k):
            raise RuntimeError("caído")

        with mock.patch.object(exposure.ExposureMonitor, "run_all", _cae), \
                mock.patch.object(vigilancia, "ejecutar", _cae), \
                mock.patch.object(personas, "infostealer_por_correo", _cae), \
                mock.patch.object(dns_hygiene, "analizar", _cae), \
                mock.patch("scripts.modules.netlas_intel.Netlas", _cae), \
                mock.patch("scripts.modules.bevigil.BeVigil", _cae), \
                mock.patch("scripts.modules.entities.build_entity_graph", _cae), \
                mock.patch("scripts.modules.salud.copiar_intel", _cae), \
                mock.patch.object(avisos, "notificar", _cae):
            self.assertEqual(self.correr(), 1)
        self.comprobar_ficheros()
        for d in (A, B):
            datos = self.informe(d)
            disc, thr = datos["discovery"], datos["threat_intel"]
            # Lo que se había encontrado antes del fallo no se pierde…
            self.assertIn(f"www.{d}", disc["subdomains"])
            self.assertEqual(disc["inventario"]["status"], "success")
            # …y nada de lo que falló pasa por comprobado.
            self.assertIn("descubrimiento", disc["source_status"])
            for r in (disc["higiene_dns"], disc["bevigil"], disc["netlas"], thr["darkweb"], thr["fingerprinting"],
                      thr["apis_de_reputacion"], thr["vigilancia"]):
                self.assertEqual(estado.leer(r)["estado"], estado.NO_COMPROBADO, r)
            self.assertEqual(estado.leer(thr["vulnerabilities"])["estado"], estado.PARCIAL)
            sin = {f["clave"] for f in thr["cobertura"] if f["estado"] == estado.NO_COMPROBADO}
            self.assertLessEqual({"darkweb", "fingerprinting", "apis_de_reputacion", "vigilancia:todas"}, sin)
        self.assertIn("CON FALLOS", self.salida)
        self.assertIn("copia de intel.db", self.salida.lower())
        # Un descubrimiento a medias no puede ser la referencia de la próxima pasada.
        self.assertEqual(self.sql("SELECT COUNT(*) FROM scan_runs") if self._hay_tabla() else [(0,)], [(0,)])

    def _hay_tabla(self):
        return os.path.isfile(os.path.join(self.out, "intel.db")) and bool(
            self.sql("SELECT 1 FROM sqlite_master WHERE name='scan_runs'"))

    def test_un_dominio_que_no_arranca_no_arrastra_al_otro(self):
        real = main._fase_descubrimiento
        with mock.patch.object(main, "_fase_descubrimiento", side_effect=lambda rec, *a: (
                real(rec, *a) if rec["domain"] == B else (_ for _ in ()).throw(ValueError("zona rota")))):
            self.assertEqual(self.correr("--no-darkweb"), 1)
        self.informe(B)
        self.assertFalse(glob.glob(os.path.join(self.out, "ejemplo_com_*", "*_activos_*.json")))

    def test_si_no_se_escribe_el_json_no_se_confirma_la_referencia(self):
        with mock.patch("scripts.modules.report.ReportGenerator.to_json", side_effect=OSError("disco lleno")):
            self.assertEqual(self.correr("--no-darkweb", dominios=(A,)), 1)
        self.assertFalse(self._hay_tabla() and self.sql("SELECT 1 FROM scan_runs"))
        self.assertTrue(glob.glob(os.path.join(self.out, "ejemplo_com_*", "*informe_*.html")))    # los demás sí
        self.assertTrue(glob.glob(os.path.join(self.out, "ejemplo_com_*", main.RECOGIDO)))

    def test_una_fase_que_se_cuelga_no_pierde_lo_hecho(self):
        """El fingerprinting termina y los CVE no: se conserva lo primero y se dice lo segundo."""
        Cves.puerta = threading.Event()
        self.addCleanup(Cves.puerta.set)
        with mock.patch.dict(main.LIMITES, {"PARALELO": 0.3}), \
                mock.patch.object(main, "_limite", lambda f: main.LIMITES[f]):
            self.assertEqual(self.correr("--no-darkweb", dominios=(A,)), 1)
        thr = self.informe(A)["threat_intel"]
        self.assertEqual(thr["fingerprinting"]["total_technologies"], 1)
        self.assertEqual(estado.leer(thr["vulnerabilities"])["estado"], estado.NO_COMPROBADO)
        self.assertIn("no terminó", thr["vulnerabilities"]["message"])


class TestVigilanciaSolapada(Ensayo):
    def test_no_termina_a_tiempo(self):
        self.lista()
        puerta = threading.Event()
        self.addCleanup(puerta.set)
        os.environ["VIGILANCIA_ESPERA_S"] = "0"
        with mock.patch.object(vigilancia, "ejecutar", side_effect=lambda *a, **k: puerta.wait(20)):
            self.assertEqual(self.correr(), 1)
        self.comprobar_ficheros()
        for d in (A, B):
            datos = self.informe(d)
            v = datos["threat_intel"]["vigilancia"]
            self.assertEqual(v["consulta"]["estado"], estado.NO_COMPROBADO)
            self.assertIn("no terminó", v["message"])
            self.assertEqual(datos["discovery"]["inventario"]["status"], "success")
        self.assertIn("--solo-vigilancia", self.salida)
        self.assertFalse(glob.glob(os.path.join(self.out, "vigilancia_*")))

    def test_si_acaba_despues_de_los_informes_entra_en_las_recomendaciones(self):
        self.lista()
        puerta = threading.Event()
        self.addCleanup(puerta.set)
        os.environ["VIGILANCIA_ESPERA_S"] = "0"
        real = main._cerrar_lote

        def _tarde(args, lote, regs):
            puerta.set()
            lote.vigilancia.esperar(20)
            return real(args, lote, regs)

        with mock.patch.object(vigilancia, "ejecutar", side_effect=lambda *a, **k: puerta.wait(20) and vigilancia_ok()), \
                mock.patch.object(main, "_cerrar_lote", _tarde):
            self.assertEqual(self.correr(dominios=(A,)), 0)
        self.assertEqual(self.informe(A)["threat_intel"]["vigilancia"]["status"], "error")
        self.assertTrue(glob.glob(os.path.join(self.out, "vigilancia_*", "*.json")))

    def test_los_informes_esperan_a_la_lista(self):
        """Mientras la lista busca se recogen los dos dominios; luego se informa de ambos."""
        self.lista()
        puerta, orden = threading.Event(), []
        self.addCleanup(puerta.set)
        rec, inf = main.recoger, main.informar

        def _recoger(r, *a):
            rec(r, *a)
            orden.append(("r", r["domain"]))
            if r["domain"] == B:
                puerta.set()

        with mock.patch.object(vigilancia, "ejecutar", side_effect=lambda *a, **k: puerta.wait(20) and vigilancia_ok()), \
                mock.patch.object(main, "recoger", _recoger), \
                mock.patch.object(main, "informar", side_effect=lambda r, *a: (orden.append(("i", r["domain"])), inf(r, *a))):
            self.assertEqual(self.correr(), 0, self.salida[-3000:] if hasattr(self, "salida") else "")
        self.assertEqual(orden, [("r", A), ("r", B), ("i", A), ("i", B)])
        self.assertEqual(self.informe(A)["threat_intel"]["vigilancia"]["status"], "ok")

    def test_el_hilo_ni_pinta_ni_escribe_en_la_base(self):
        self.lista()
        hilos = []
        real = vigilancia.registrar
        with mock.patch.object(vigilancia, "registrar", side_effect=lambda *a: (
                hilos.append(threading.current_thread()), real(*a))[1]):
            self.assertEqual(self.correr(dominios=(A,)), 0)
        self.assertEqual(hilos, [threading.main_thread()])

    def test_telegram_se_repite_si_perdio_el_turno(self):
        ocupada = estado.consulta(estado.PARCIAL, "la sesión de Telegram falló (la sesión la estaba usando otra búsqueda)")
        dw = {"status": "success", "dark_sources": capa_dark(ocupada), "pastes": capa(consultas={}),
              "summary": {"dark_sources_nivel": "LOW", "nivel_exposicion": "LOW"}}
        rec = {"domain": A, "threat_intel": {"darkweb": dw}}
        args = main.parse_args([A, "-o", self.out])
        nuevo = {"hits": [{"variante": A, "texto": "x"}], "channels_discovered": [], "mode": "mtproto", "consulta": OK}
        with mock.patch.object(darkweb_sources, "search_telegram", return_value=nuevo):
            main._completar_solapado(rec, args)
        ds = dw["dark_sources"]
        self.assertEqual((ds["telegram_mode"], len(ds["telegram_hits"]), ds["total_hits"]), ("mtproto", 1, 1))
        self.assertEqual((ds["cobertura"]["telegram"]["estado"], ds["consulta"]["estado"]), (estado.OK, estado.OK))
        self.assertEqual(dw["summary"]["nivel_exposicion"], "MEDIUM")


class TestGithub(Ensayo):
    """La búsqueda de la organización va en un hilo y no retiene el arranque."""

    def _falso(self, consulta=OK, hosts=None):
        gh = mock.Mock(enabled=True, org="acme", desde_cache=False)
        gh.resumen.return_value = {"nombres": 1, "ficheros": 1}
        return mock.Mock(gh=gh, aviso="", error="" if consulta is OK else consulta["motivo"], terminado=True,
                         resultado=mock.Mock(return_value=hosts or {}), consulta=mock.Mock(return_value=consulta))

    def test_sus_nombres_llegan_a_la_segunda_pasada(self):
        original = {A: {f"interno.{A}": ["repo:ruta"]}, B: {f"otro.{B}": ["repo:ruta2"]}}
        falso = self._falso(hosts=original)
        with mock.patch("scripts.modules.github_org.en_segundo_plano", return_value=falso), \
                mock.patch.object(dns_hygiene, "analizar", wraps=dns_hygiene.analizar) as hig:
            self.assertEqual(self.correr("--no-darkweb"), 0)
        disc = self.informe(A)["discovery"]
        self.assertIn(f"interno.{A}", disc["subdomains"])
        self.assertEqual(disc["github_org"]["origen"], {f"interno.{A}": ["repo:ruta"]})
        self.assertEqual(Descubrimiento.creados[0].vistos_hermanos, {B: [f"otro.{B}"]})
        self.assertEqual(hig.call_args_list[0].kwargs["declarados"], original[A])

    def test_si_falla_no_se_dice_que_no_este_en_el_codigo(self):
        falso = self._falso(estado.consulta(estado.NO_COMPROBADO, "HTTP 403"), {A: {}})
        with mock.patch("scripts.modules.github_org.en_segundo_plano", return_value=falso), \
                mock.patch.object(dns_hygiene, "analizar", wraps=dns_hygiene.analizar) as hig:
            self.assertEqual(self.correr("--no-darkweb", dominios=(A,)), 0)
        self.assertIsNone(hig.call_args.kwargs["declarados"])
        self.assertEqual(self.informe(A)["discovery"]["github_consulta"]["estado"], estado.NO_COMPROBADO)

    def test_dominios_sin_vigilar_se_proponen_y_no_se_escanean(self):
        fila = {"dominio": "acme-pagos.example", "confianza": "alta", "motivos": ["declarado"], "nombres": [], "donde": []}
        with mock.patch.object(codigo_org, "dominios_sin_vigilar", return_value=[fila]) as f:
            self.assertEqual(self.correr("--no-darkweb"), 0)
        self.assertEqual(f.call_args.args[1], [A, B])
        self.assertEqual(self.informe(A)["threat_intel"]["dominios_sin_vigilar"], [fila])
        self.assertEqual([d.domain for d in Descubrimiento.creados], [A, B])
        self.assertEqual(self.salida.count("no se vigilan"), 1)


class TestContrato(Ensayo):
    def test_dominios_sin_vigilar_vacio_no_es_sin_buscar(self):
        self.assertEqual(self.correr("--no-darkweb", dominios=(A,)), 0, self.salida[-3000:])
        self.assertEqual(self.informe(A)["threat_intel"]["dominios_sin_vigilar"], [])

    def test_sin_codigo_ni_inventario_no_se_ha_buscado(self):
        lote, rec = mock.Mock(codigo={}, vigilados=[A]), {"domain": A, "discovery": {}}
        main._dominios_sin_vigilar(rec, lote)
        self.assertNotIn("dominios_sin_vigilar", rec["discovery"])

    def test_recomendaciones_que_fallan_no_son_cero(self):
        lote = mock.Mock(codigo={})
        with mock.patch.object(main.ui, "warn"), \
                mock.patch("scripts.modules.recomendaciones.desde_informe", side_effect=RuntimeError("roto")):
            self.assertIsNone(main._recomendaciones_del_dominio({"dominio_analizado": A}, main.parse_args([A, "-o", self.out]), lote))

    def test_sin_informe_las_entidades_siguen_siendo_nuevas(self):
        with mock.patch("scripts.modules.report.ReportGenerator.to_json", side_effect=OSError("disco lleno")):
            self.assertEqual(self.correr("--no-darkweb", dominios=(A,)), 1)
        self.assertEqual(self.sql("SELECT COUNT(*) FROM entities"), [(0,)])
        self.assertEqual(self.correr("--no-darkweb", dominios=(A,)), 0)
        self.assertGreater(self.sql("SELECT COUNT(*) FROM entities")[0][0], 0)
        self.assertEqual(self.sql("SELECT MAX(runs) FROM entities"), [(1,)])

    def test_unificado_que_falla_cuenta_como_fallo(self):
        raiz = os.path.dirname(os.path.abspath(main.__file__))
        mal = mock.Mock(returncode=1, stderr="roto", stdout="")
        with mock.patch("subprocess.run", return_value=mal), mock.patch.object(main.ui, "warn"):
            self.assertEqual(len(main._regenerar_unificado(os.path.join(raiz, "outputs"), "01-01-2025")), 2)


class TestAvisosYParecidos(Ensayo):
    def test_una_sola_llamada_por_lote(self):
        with mock.patch.object(avisos, "notificar", return_value={"status": "apagado"}) as n:
            self.correr("--no-darkweb")
        n.assert_called_once()
        self.assertIn("shodan", n.call_args.args[2])

    def test_apagados_de_serie(self):
        self.correr("--no-darkweb", dominios=(A,))
        self.assertEqual(avisos.configuracion()["modo"], "apagado")
        self.assertFalse(dominios_parecidos.activado())
        self.assertNotIn("dominios_parecidos", self.informe(A)["threat_intel"])

    def test_dominio_parecido_nuevo_entra_en_los_cambios(self):
        self.correr("--no-darkweb", dominios=(A,))
        self.envejecer()
        cambio = {"severidad": "alta", "categoria": "Dominios parecidos", "titulo": "nuevo parecido", "detalle": "",
                  "evidencia": [], "clave": "dominio_parecido:ejempl0.com", "dominio": A}
        with mock.patch.object(dominios_parecidos, "activado", return_value=True), \
                mock.patch.object(dominios_parecidos, "ejecutar", return_value={
                    "status": "success", "consulta": OK, "registrados": [], "dominio": A}), \
                mock.patch.object(dominios_parecidos, "a_cambios", return_value=[cambio]):
            self.assertEqual(self.correr("--no-darkweb", dominios=(A,)), 0)
        cambios = self.de_hoy(A)["changes_since_last_scan"]
        self.assertTrue(cambios["hay_cambios"])
        self.assertIn(cambio["clave"], [c["clave"] for c in cambios["amenazas"]["cambios"]])


class TestReanudar(Ensayo):
    def _cortar(self, donde="_fase_threat"):
        with mock.patch.object(main, donde, side_effect=KeyboardInterrupt):
            self.assertEqual(self.correr(dominios=(A,)), 130)
        self.assertIn("--reanudar", self.salida)
        return glob.glob(os.path.join(self.out, "ejemplo_com_*"))[0]

    def test_se_informa_con_lo_que_habia(self):
        carpeta = self._cortar()
        self.assertFalse(glob.glob(os.path.join(carpeta, "ejemplo_com_activos_*.json")))
        self.assertEqual(self.correr("--reanudar", carpeta), 1)      # faltan fases: no es un escaneo entero
        self.comprobar_ficheros()
        datos = self.informe(A)
        self.assertEqual(datos["discovery"]["inventario"]["status"], "success")
        for clave in ("darkweb", "fingerprinting"):
            self.assertEqual(estado.leer(datos["threat_intel"][clave])["estado"], estado.NO_COMPROBADO)
        self.assertEqual(len(Descubrimiento.creados), 1)            # no se vuelve a buscar nada
        self.assertEqual(self.correr("--reanudar", carpeta), 2)      # ya está informado

    def test_no_se_reanuda_con_datos_viejos(self):
        carpeta = self._cortar()
        viejo = time.time() - 30 * 3600
        os.utime(os.path.join(carpeta, main.RECOGIDO), (viejo, viejo))
        self.assertEqual(self.correr("--reanudar", carpeta), 2)
        self.assertIn("repetir el escaneo", self.salida)


class TestArranque(Ensayo):
    def test_codigos_de_salida(self):
        self.assertEqual(self.correr(dominios=("no vale",)), 2)
        self.assertEqual(self.correr("--solo-vigilancia"), 2)
        with mock.patch("scripts.modules.salud.comprobar", return_value={
                "estado": "error", "bloquea": True,
                "filas": [{"que": "Disco", "estado": "error", "detalle": "lleno", "solucion": ""}]}):
            self.assertEqual(self.correr(dominios=(A,)), 3)
        self.assertEqual(Descubrimiento.creados, [])
        with main._turno(self.out) as libre:
            self.assertTrue(libre)
            for modo in ((), ("--diario",), ("--solo-vigilancia",)):
                self.assertEqual(self.correr(*modo, dominios=(A,)), 4)
        with main._turno(self.out) as libre:
            self.assertTrue(libre)

    def test_diario(self):
        self.lista()
        res = {"status": "ok", "vigilancia": {}, "cambios": [], "novedades": 0, "segundos": 1, "destino": "x",
               "codigo_salida": 20, "fallos": ["Telegram: sin sesión"], "por_dominio": {A: {"threat_intel": {}}}}
        with mock.patch("scripts.modules.diario.ejecutar", return_value=res):
            self.assertEqual(self.correr("--diario", dominios=(A,)), 20)
        self.assertIn("SIN COMPROBAR: Telegram", self.salida)
        self.assertTrue(os.path.isfile(os.path.join(self.out, "tiempos_diario.json")))
        self.assertFalse(os.path.isfile(os.path.join(self.out, "tiempos.json")))

    def test_correos_sin_concluir(self):
        with open("correos.txt", "w", encoding="utf-8") as fh:
            fh.write("ana@ejemplo.com\n")
        fila = {"correo": "ana@ejemplo.com", "comprometido": False, "sin_comprobar_en": ["Hudson Rock"], "tipo": "",
                "fuentes": []}
        with mock.patch("scripts.modules.comprobar_correos.comprobar", return_value={
                "filas": [fila], "comprometidos": 0, "total": 1, "antes_del_corte": 0, "sin_concluir": 1}), \
                mock.patch("scripts.modules.comprobar_correos.escribir"):
            self.assertEqual(self.correr("--emails-file", "correos.txt"), 0)
        self.assertIn("SIN CONCLUIR", self.salida)
        self.assertNotIn("sin hallazgos", self.salida)

    def test_solo_vigilancia_que_no_da_resultado(self):
        self.lista()
        with mock.patch.object(vigilancia, "ejecutar", return_value={"status": "sin_lista"}):
            self.assertEqual(self.correr("--solo-vigilancia"), 1)
        self.assertEqual(self.correr("--solo-vigilancia"), 0)
        for r in glob.glob(os.path.join(self.out, "vigilancia_*", "*")):
            self.assertEqual(stat.S_IMODE(os.stat(r).st_mode), 0o600)

    def test_la_clave_de_shodan_no_se_pasa_por_la_linea_de_ordenes(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main.parse_args(["--shodan-compare", "--shodan-new-key", "x"])

    def test_permisos_antiguos_solo_en_la_carpeta_del_proyecto(self):
        os.makedirs(self.out, mode=0o755)
        ruta = os.path.join(self.out, "viejo.json")
        with open(ruta, "w", encoding="utf-8") as fh:
            fh.write("{}")
        os.chmod(ruta, 0o664)
        main._cerrar_permisos(self.out)
        self.assertEqual(stat.S_IMODE(os.stat(ruta).st_mode), 0o664)
        os.rename(self.out, os.path.join(self.dir, "outputs"))
        with mock.patch.object(main, "__file__", os.path.join(self.dir, "main.py")), \
                contextlib.redirect_stdout(io.StringIO()):
            main._cerrar_permisos(os.path.join(self.dir, "outputs"))
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.dir, "outputs", "viejo.json")).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.dir, "outputs")).st_mode), 0o700)

    def test_los_avisos_del_unificado_llegan_a_la_consola(self):
        raiz = os.path.dirname(os.path.abspath(main.__file__))
        hecho = subprocess.CompletedProcess([], 0, "ok\n    [!] 203.0.113.10: InternetDB no contestó\n", "")
        texto = []
        with mock.patch("subprocess.run", return_value=hecho) as r, mock.patch.object(main.ui, "warn", texto.append), \
                mock.patch.object(main.ui, "info"):
            main._regenerar_unificado(os.path.join(raiz, "outputs"), "24-12-2025")
            main._regenerar_unificado(self.out, "24-12-2025")
        self.assertEqual(r.call_count, 2)
        self.assertIn("24-12-2025", r.call_args.args[0])
        self.assertEqual(texto, ["203.0.113.10: InternetDB no contestó"] * 2)


class TestPiezas(unittest.TestCase):
    def test_pertenencia_al_dominio(self):
        for n, si in ((A, True), ("www." + A, True), ("mi" + A, False), ("WWW.EJEMPLO.COM.", True), (None, False), ("", False)):
            self.assertIs(main._es_de(n, A), si, n)

    def test_limite_de_fase(self):
        puerta = threading.Event()
        self.addCleanup(puerta.set)
        with self.assertRaises(main.FaseAgotada):
            main._acotada(lambda: puerta.wait(20), 0.02)
        self.assertEqual(main._acotada(lambda: 5, 5), 5)
        with self.assertRaises(ValueError):
            main._acotada(lambda: int("x"), 5)
        with mock.patch.dict(os.environ, {"FASE_THREAT_MAX_S": "0", "FASE_HIGIENE_MAX_S": "mal"}):
            self.assertIsNone(main._limite("THREAT"))
            self.assertEqual(main._limite("HIGIENE"), main.LIMITES["HIGIENE"])

    def test_la_fase_agotada_consta_en_los_tiempos(self):
        puerta = threading.Event()
        self.addCleanup(puerta.set)
        tiempos.iniciar()
        with mock.patch.object(main, "_limite", return_value=0.02), self.assertRaises(main.FaseAgotada):
            main._medida("prueba", A, "THREAT", lambda: puerta.wait(20))
        fila = tiempos.resumen()["fases"][-1]
        self.assertTrue(fila["agotado"])

    def test_bajas_con_el_descubrimiento_a_medias(self):
        c = {"activos_desaparecidos": ["a." + A, "b." + A], "total_cambios": 3, "informativos": {"no_vistos": []}}
        main._quitar_bajas(c, {"activos": [{"host": "a." + A}]})
        self.assertEqual((c["activos_desaparecidos"], c["total_cambios"]), (["a." + A], 2))
        self.assertEqual(c["informativos"]["no_vistos"], ["b." + A])

    def test_texto_ajeno_en_la_consola(self):
        with mock.patch.dict(os.environ, {"X_API_KEY": CLAVE}), contextlib.redirect_stdout(io.StringIO()):
            t = main._limpio(f"error [/malo] {CLAVE}")
            self.assertNotIn(CLAVE, t)
            main.ui.info(t)                      # sin escapar, rich lanza MarkupError

    def test_utilidades(self):
        r = utils.run_named_parallel({"x": lambda: (_ for _ in ()).throw(RuntimeError("GET /?api_key=abc123&sig=zz9"))})
        self.assertNotIn("abc123", r["x"]["message"])
        self.assertNotIn("zz9", r["x"]["message"])
        with mock.patch.dict(os.environ, {"AVISOS_TEAMS_WEBHOOK": "https://ejemplo.com/flujo/9999"}):
            self.assertEqual(utils.ocultar_secretos("POST https://ejemplo.com/flujo/9999"), "POST ***")
        self.assertFalse(utils.make_session().get_adapter("https://x").max_retries.respect_retry_after_header)

    def test_hora_en_los_registros_que_no_van_a_una_terminal(self):
        self.addCleanup(logging.getLogger("osint").handlers.clear)
        for terminal, patron in ((False, r"^\d\d:\d\d:\d\d hola$"), (True, r"^hola$")):
            texto = io.StringIO()
            texto.isatty = lambda t=terminal: t
            with contextlib.redirect_stdout(texto):
                utils.setup_logging().info("hola")
            self.assertRegex(texto.getvalue().strip(), patron)


if __name__ == "__main__":
    unittest.main()
