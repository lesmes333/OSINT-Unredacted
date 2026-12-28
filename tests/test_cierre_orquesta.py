#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Orquestación: que nadie espere a quien no necesita, que lo hecho se guarde según termina,
que lo nuevo llegue a los avisos y a la pasada siguiente, y el modo ligero. Sin red.
"""

import glob
import json
import os
import signal
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_descubrimiento as td  # noqa: E402
import test_main as tm  # noqa: E402
import test_orquesta as to  # noqa: E402
from scripts.modules import (asset_inventory, avisos, cambios_amenazas, darkweb_sources, diagnostics, discovery, dns_hygiene,  # noqa: E402
                             estado, exposure, intel_store, mapa_dns, tiempos, vigilancia)

main, A, B, OK = tm.main, tm.A, tm.B, tm.OK
DOM, IP = td.DOM, td.IP


def github_lento(puerta, hosts=None):
    """Búsqueda en GitHub que no acaba hasta que se abre `puerta`."""
    gh = mock.Mock(enabled=True, org="acme", desde_cache=False)
    gh.resumen.return_value = {"nombres": 1, "ficheros": 1}
    f = mock.Mock(gh=gh, aviso="", error="", consulta=mock.Mock(return_value=OK))
    type(f).terminado = property(lambda s: puerta.is_set())
    f.resultado = mock.Mock(side_effect=lambda espera=None: (puerta.wait(min(espera or 0, 2)), dict(hosts or {}))[1])
    return f


# ============================================================
# Nadie espera a GitHub si no lo necesita
# ============================================================
class TestNadieEsperaAGithub(tm.Ensayo):
    def _vigilancia(self, github, ejecutar):
        with mock.patch.object(vigilancia, "ejecutar", ejecutar):
            v = main._VigilanciaEnMarcha(main.parse_args([A, "-o", self.out]), {"terminos": ["acme"]}, github)
            v.esperar(10)
        return v

    def test_la_vigilancia_arranca_y_recibe_la_busqueda_sin_terminar(self):
        puerta, visto = threading.Event(), {}
        self.addCleanup(puerta.set)
        falso = github_lento(puerta)

        def _ejecutar(lista, usar_tor=True, cache_dir=None, pivot=False, github=None):
            visto.update(github=github, terminado=github.terminado, esperado=github.resultado.call_count)
            return tm.vigilancia_ok()
        self._vigilancia(falso, _ejecutar)
        self.assertEqual(visto, {"github": falso, "terminado": False, "esperado": 0})

    def test_el_descubrimiento_empieza_con_github_a_medias(self):
        puerta, orden = threading.Event(), []
        self.addCleanup(puerta.set)
        falso = github_lento(puerta, {A: {f"interno.{A}": ["repo:ruta"]}})
        real = tm.Descubrimiento.run_all

        def _run(d, **k):
            orden.append(("empieza", falso.terminado, falso.resultado.call_count))
            puerta.set()
            return real(d, **k)
        with mock.patch("scripts.modules.github_org.en_segundo_plano", return_value=falso), \
                mock.patch.object(tm.Descubrimiento, "run_all", _run):
            self.assertEqual(self.correr("--no-darkweb", dominios=(A,)), 0, self.salida[-2000:] if hasattr(self, "salida") else "")
        self.assertEqual(orden, [("empieza", False, 0)])
        self.assertIn(f"interno.{A}", self.informe(A)["discovery"]["subdomains"])

    def test_si_acaba_mientras_se_juntan_los_nombres_no_se_queda_la_lista_a_medias(self):
        """La lista del lote solo se guarda si GitHub había acabado ANTES de pedírsela."""
        puerta, nombre = threading.Event(), f"interno.{A}"
        falso = github_lento(puerta)
        falso.resultado.side_effect = lambda espera=None: {A: {nombre: ["repo:ruta"]}} if puerta.is_set() else {}

        class Leido(dict):
            def items(self):
                puerta.set()            # GitHub contesta justo aquí
                return super().items()
        lote = main.Lote(main.parse_args([A, "-o", self.out]), [A])
        lote.github, lote._codigo = falso, {"hosts": Leido({f"www.{A}": ["repo:otra"]})}
        self.assertEqual(set(lote.nombres_del_codigo(espera=0)[A]), {f"www.{A}"})
        self.assertEqual(set(lote.nombres_del_codigo()[A]), {f"www.{A}", nombre})
        # Y ya completa no se vuelve a pedir.
        veces = falso.resultado.call_count
        lote.nombres_del_codigo()
        self.assertEqual(falso.resultado.call_count, veces)


class TestSegundaPasada(td.TestDescubrimientoCompleto):
    # Solo las de aquí: las heredadas ya corren en su fichero.
    def test_lo_que_no_necesita_github_va_antes(self):
        hecho, visto = [], []

        class Codigo:
            def __iter__(self):
                visto.append(list(hecho))
                return iter([f"billing-acme.{DOM}"])
        d = self.preparar(lambda x: [IP] if x in (f"billing-acme.{DOM}", f"devbilling.{DOM}") else "nx", codigo=Codigo())
        os.environ["DNS_PERMUTATIONS_MAX"] = "12000"
        for paso in ("query_historico", "query_dns_bruteforce", "query_permutations", "query_segundo_nivel"):
            real = getattr(d, paso)
            setattr(d, paso, lambda r=real, p=paso: (r(), hecho.append(p))[0])
        d.discover_subdomains()
        self.assertEqual(visto[0], ["query_historico", "query_dns_bruteforce", "query_permutations"])
        # Y adelantarlas no pierde las que salen de los nombres del código.
        self.assertEqual(d.sources.get(f"devbilling.{DOM}"), {"permutaciones"})
        self.assertEqual(hecho[-1], "query_segundo_nivel")
        repetidas = [n for n in set(d.falso.preguntas) if n.startswith("dev-app.") and d.falso.preguntas.count(n) > 1]
        self.assertEqual(repetidas, [])

    def test_la_segunda_tanda_no_tapa_lo_que_falto_en_la_primera(self):
        d = self.preparar()
        veces = []

        def _permuta():
            veces.append(1)
            if len(veces) == 1:
                d.source_status["permutaciones"] = "50 de 100 consultas DNS sin respuesta"
                d.consulta_pasos["permutaciones"] = estado.consulta(estado.PARCIAL, "50 de 100 consultas DNS sin respuesta", 50, 100)
                return 100, 3
            d.consulta_pasos["permutaciones"] = estado.consulta(estado.OK, "", 10, 10)
            return 10, 2
        d.query_permutations = _permuta
        d.discover_subdomains()
        c = d.consulta_pasos["permutaciones"]
        self.assertEqual((c["estado"], c["hechas"], c["previstas"]), (estado.PARCIAL, 60, 110))
        self.assertIn("50 de 100", d.source_status["permutaciones"])
        self.assertEqual(d.source_counts["permutaciones"], 5)

    def test_segundo_nivel_tiene_tope_y_dice_lo_que_queda(self):
        os.environ["DNS_SEGUNDO_NIVEL_MAX_S"] = "0.3"
        puerta = threading.Event()
        self.addCleanup(puerta.set)
        d = self.descubridor(lambda x: [IP] if x == f"api.bien.{DOM}" else "nx")
        for z in ("bien", "lenta"):
            d._add(f"x.{z}.{DOM}", "crt.sh")
        real = d._wildcard_de
        d._wildcard_de = lambda zona: puerta.wait(10) if zona.startswith("lenta") else real(zona)
        t0 = time.monotonic()
        _, nuevos = d.query_segundo_nivel()
        self.assertLess(time.monotonic() - t0, 5)
        self.assertEqual(nuevos, 1)
        self.assertEqual(d.consulta_pasos["segundo_nivel"]["estado"], estado.PARCIAL)
        self.assertIn(f"lenta.{DOM}", d.source_status["segundo_nivel"])
        self.assertIn("sin mirar", d.source_status["segundo_nivel"])

    def test_los_nombres_que_no_dio_tiempo_a_mirar_se_cuentan(self):
        d = self.descubridor(lambda x: "nx")
        d._resolve_labels([f"a{i}" for i in range(20)], "segundo_nivel", tope_s=-1)
        self.assertEqual(d.falso.preguntas, [])
        self.assertEqual(d.consulta_pasos["segundo_nivel"]["estado"], estado.NO_COMPROBADO)
        self.assertIn("20 de 20 nombres sin mirar", d.source_status["segundo_nivel"])


for _n in [n for n in dir(td.TestDescubrimientoCompleto) if n.startswith("test_") and n not in vars(TestSegundaPasada)]:
    setattr(TestSegundaPasada, _n, None)


# ============================================================
# Fase en paralelo
# ============================================================
class TestFaseEnParalelo(tm.Ensayo):
    def test_los_infostealers_van_a_la_vez_que_la_exposicion(self):
        """La exposición no acaba hasta que se han consultado los correos: en serie, no acabaría."""
        consultados, a_tiempo = threading.Event(), []
        real = exposure.ExposureMonitor.run_all
        previo = tm.personas.infostealer_por_correo.side_effect

        def _correos(*a, **k):
            consultados.set()
            return previo(*a, **k)

        def _espera(m):
            a_tiempo.append(consultados.wait(3))
            return real(m)
        with mock.patch.object(tm.personas, "infostealer_por_correo", side_effect=_correos), \
                mock.patch.object(exposure.ExposureMonitor, "run_all", _espera):
            self.assertEqual(self.correr("--no-fingerprint", dominios=(A,)), 0)
        self.assertEqual(a_tiempo, [True])

    def test_lo_terminado_se_guarda_aunque_se_corte(self):
        # Un proceso lanzado en segundo plano («&») hereda Ctrl-C ignorado y no habría corte.
        self.addCleanup(signal.signal, signal.SIGINT, signal.signal(signal.SIGINT, signal.default_int_handler))
        puerta = threading.Event()
        self.addCleanup(puerta.set)

        def _bloqueada(m):
            limite = time.monotonic() + 10
            while time.monotonic() < limite:          # corta cuando los CVE ya están en disco
                ruta = glob.glob(os.path.join(self.out, "ejemplo_com_*", main.RECOGIDO))
                with open(ruta[0], encoding="utf-8") as fh:
                    if "vulnerabilities" in json.load(fh)["threat_intel"]:
                        break
                time.sleep(0.02)
            os.kill(os.getpid(), signal.SIGINT)
            puerta.wait(10)
            return {}
        with mock.patch.object(exposure.ExposureMonitor, "run_all", _bloqueada):
            self.assertEqual(self.correr(dominios=(A,)), 130)
        ruta, = glob.glob(os.path.join(self.out, "ejemplo_com_*", main.RECOGIDO))
        with open(ruta, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["threat_intel"]["fingerprinting"]["total_technologies"], 1)
        self.assertEqual(self.correr("--reanudar", os.path.dirname(ruta)), 1)
        thr = self.informe(A)["threat_intel"]
        self.assertEqual(estado.leer(thr["fingerprinting"])["estado"], estado.OK)
        self.assertEqual(estado.leer(thr["darkweb"])["estado"], estado.NO_COMPROBADO)

    def test_un_hilo_abandonado_no_resucita_lo_recogido(self):
        """Los CVE acaban cuando el informe ya está escrito: no vuelve a aparecer un escaneo a medias."""
        tm.Cves.puerta = threading.Event()
        self.addCleanup(tm.Cves.puerta.set)
        with mock.patch.dict(main.LIMITES, {"PARALELO": 0.3}), mock.patch.object(main, "_limite", lambda f: main.LIMITES[f]):
            self.correr("--no-darkweb", dominios=(A,))
        antes = set(threading.enumerate())
        tm.Cves.puerta.set()
        for h in antes - {threading.current_thread()}:
            h.join(0.5)
        self.assertEqual(glob.glob(os.path.join(self.out, "ejemplo_com_*", main.RECOGIDO)), [])


# ============================================================
# Tiempos
# ============================================================
class TestTiempos(tm.Ensayo):
    def _fases(self):
        return {f["fase"]: f for f in self.informe(A)["threat_intel"]["tiempos"]["fases"]}

    def test_las_fases_con_tope_propio_dicen_que_se_agoto(self):
        motivo = "3 web(s) sin analizar: sin tiempo: se agotó el tope de la fase (600 s)"
        with mock.patch.object(tm.Navegador, "scan", lambda s, urls, **k: {
                "status": "error", "message": motivo, "consulta": estado.consulta(estado.NO_COMPROBADO, motivo),
                "results": [], "total_technologies": 0}), \
                mock.patch.object(exposure.ExposureMonitor, "layer_pastes", lambda s: {
                    "status": "timeout", "message": "excedió el presupuesto de 360.0s"}):
            self.correr(dominios=(A,))
        f = self._fases()
        self.assertTrue(f["fingerprint"].get("agotado"))
        self.assertIn("600 s", f["fingerprint"]["nota"])
        self.assertTrue(f["exposición"].get("agotado"))
        self.assertIn("pastes", f["exposición"]["nota"])
        self.assertIn("AGOTÓ SU TIEMPO", self.salida)

    def test_sin_agotar_nada_no_se_dice(self):
        self.lista()
        self.correr(dominios=(A,))
        self.assertNotIn("AGOTÓ SU TIEMPO", self.salida)

    def test_la_lista_de_vigilancia_tambien(self):
        self.lista()
        res = tm.vigilancia_ok()
        res["cobertura"].append({"clave": "pastes", "fuente": "Pastes", "estado": "parcial", "motivo": "se agotó el tiempo",
                                 "consulta": estado.consulta(estado.PARCIAL, "se agotó el tiempo"),
                                 "terminos_buscados": [], "terminos_pendientes": ["acme"]})
        with mock.patch.object(vigilancia, "ejecutar", side_effect=lambda *a, **k: res):
            self.correr(dominios=(A,))
        with open(os.path.join(self.out, "tiempos.json"), encoding="utf-8") as fh:
            f, = [f for f in json.load(fh)["fases"] if f["fase"] == "lista de vigilancia"]
        self.assertTrue(f.get("agotado"))
        self.assertIn("Pastes", f["nota"])

    def test_el_total_impreso_es_el_de_reloj(self):
        with mock.patch.object(tiempos, "total", return_value=3725.0):
            self.correr("--no-darkweb", dominios=(A,))
        self.assertIn(f"en {tiempos.duracion(3725)}", self.salida)
        self.assertIn(tiempos.duracion(3725), "1 h 02 min")
        reloj = [100.0]
        c = tiempos.Cronometro(reloj=lambda: reloj[0])
        reloj[0] = 190.0
        self.assertEqual((c.total(), c.resumen()["total_s"]), (90.0, 90.0))

    def test_fases_repetidas_se_comparan_sumadas(self):
        def dia(*segundos):
            return {"total_s": 100, "fases": [{"fase": "BeVigil y Netlas", "dominio": A, "segundos": s} for s in segundos]}
        self.assertNotIn("antes", tiempos.tabla(dia(5, 60), dia(5, 60)))
        t = tiempos.tabla(dia(5, 160), dia(5, 60))
        self.assertEqual(t.count("antes 1 min 05 s"), 1)
        self.assertIn("2 min 45 s", t)


class TestTelegramRepetido(tm.Ensayo):
    def test_tambien_si_se_quedo_sin_tiempo_esperando_el_turno(self):
        ocupada = estado.consulta(estado.NO_COMPROBADO, "excedió el presupuesto de 240.0s")
        for modo in ("mtproto", "web"):
            dw = {"status": "success", "dark_sources": tm.capa_dark(ocupada), "pastes": tm.capa(consultas={}),
                  "summary": {"dark_sources_nivel": "LOW", "nivel_exposicion": "LOW"}}
            nuevo = {"hits": [], "channels_discovered": [], "mode": modo, "consulta": OK}
            with mock.patch.object(darkweb_sources, "search_telegram", return_value=nuevo) as s:
                main._completar_solapado({"domain": A, "threat_intel": {"darkweb": dw}}, main.parse_args([A, "-o", self.out]))
            s.assert_called_once()
            self.assertEqual(dw["dark_sources"]["cobertura"]["telegram"]["estado"], estado.OK)

    def test_si_vuelve_a_fallar_sigue_sin_comprobar(self):
        ocupada = estado.consulta(estado.NO_COMPROBADO, "excedió el presupuesto de 240.0s")
        dw = {"status": "success", "dark_sources": tm.capa_dark(ocupada), "pastes": tm.capa(consultas={}),
              "summary": {"dark_sources_nivel": "LOW", "nivel_exposicion": "LOW"}}
        nuevo = {"hits": [], "mode": "web", "consulta": estado.consulta(estado.NO_COMPROBADO, "sin canales")}
        with mock.patch.object(darkweb_sources, "search_telegram", return_value=nuevo):
            main._completar_solapado({"domain": A, "threat_intel": {"darkweb": dw}}, main.parse_args([A, "-o", self.out]))
        self.assertEqual(dw["dark_sources"]["cobertura"]["telegram"], ocupada)


# ============================================================
# Referencia, nombres vistos y reaparecidos
# ============================================================
class TestComparacionFallida(tm.Ensayo):
    def test_no_queda_como_referencia(self):
        self.assertEqual(self.correr("--no-darkweb", dominios=(A,)), 0)
        self.envejecer()
        with mock.patch.object(intel_store.AssetStore, "calcular", side_effect=intel_store.sqlite3.OperationalError("database is locked")):
            self.assertEqual(self.correr("--no-darkweb", dominios=(A,)), 1)
        self.assertEqual(self.de_hoy(A)["discovery"]["inventario_cambios"]["status"], "error")
        self.assertEqual(self.sql("SELECT COUNT(*) FROM scan_runs"), [(1,)])
        self.assertIn("no sirve de referencia", self.salida)
        self.assertIn("comparación del inventario", self.salida)


class TestNombresVistos(to.ConCarpeta):
    def _inv(self, *hosts, **k):
        return {**to.inventario(*(to.activo(f"{h}.{A}") for h in hosts)), **k}

    def test_los_de_los_certificados_entran_en_la_pasada_siguiente(self):
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        inv = self._inv("www", nombres_en_certificados=[f"oculto.{A}", f"*.{A}", "otro.example", f"mi{A}"])
        self.assertTrue(intel_store.confirmar_activos(inv, self.d, ts, vistos=[f"www.{A}", f"shodan.{A}"]))
        self.assertEqual(intel_store.known_hosts(self.d, A, 120), [f"oculto.{A}", f"shodan.{A}", f"www.{A}"])
        self.assertEqual(intel_store.known_hosts(self.d, B, 120), [])
        # Al entrar en el inventario es un activo NUEVO, y deja de estar en la lista aparte.
        self.sql_escribe("UPDATE scan_runs SET run_ts='2025-01-01 00:00:00'")
        self.sql_escribe("UPDATE run_assets SET run_ts='2025-01-01 00:00:00'")
        self.sql_escribe("UPDATE assets SET first_seen='2025-01-01 00:00:00'")
        inv = self._inv("www", "oculto")
        c = intel_store.calcular_cambios_activos(inv, self.d, ts)
        self.assertEqual([x["host"] for x in c["activos_nuevos"]], [f"oculto.{A}"])
        self.assertTrue(intel_store.confirmar_activos(inv, self.d, ts[:10] + " 23:59:59"))
        self.assertEqual(self.sql("SELECT host FROM nombres_vistos"), [(f"shodan.{A}",)])

    def sql_escribe(self, orden):
        with to.contextlib.closing(to.sqlite3.connect(os.path.join(self.d, "intel.db"))) as c:
            c.execute(orden)
            c.commit()

    def test_una_base_anterior_se_sigue_leyendo(self):
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        intel_store.confirmar_activos(self._inv("www"), self.d, ts)
        self.sql_escribe("DROP TABLE nombres_vistos")
        self.assertEqual(intel_store.known_hosts(self.d, A, 120), [f"www.{A}"])
        self.assertTrue(intel_store.confirmar_activos(self._inv("www"), self.d, ts + "9", vistos=[f"vt.{A}"]))
        self.assertEqual(intel_store.known_hosts(self.d, A, 120), [f"vt.{A}", f"www.{A}"])

    def test_los_que_se_olvidan_caducan(self):
        intel_store.confirmar_activos(self._inv("www"), self.d, "2020-01-01 00:00:00", vistos=[f"viejo.{A}"])
        self.assertEqual(intel_store.known_hosts(self.d, A, 120), [])
        self.assertEqual(intel_store.known_hosts(self.d, A, 0), [f"viejo.{A}", f"www.{A}"])


class TestNombresVistosEnElEscaneo(tm.Ensayo):
    def test_los_que_llegan_despues_del_inventario_se_recuerdan(self):
        self.assertEqual(self.correr("--no-darkweb", dominios=(A,)), 0)
        self.assertLessEqual({f"app.{A}", f"vt.{A}"}, set(intel_store.known_hosts(self.out, A, 120)))


class TestReaparecidos(to.ConCarpeta):
    def _pasada(self, dia, *activos):
        ts = f"2025-12-{dia:02d} 09:00:00"
        inv = to.inventario(*activos)
        for a in inv["activos"]:
            a["resuelve"] = bool(a["ips"])
        cambios = intel_store.calcular_cambios_activos(inv, self.d, ts)
        intel_store.confirmar_activos(inv, self.d, ts)
        carpeta = os.path.join(self.d, f"ejemplo_com_{dia:02d}-12-2026_09h00")
        os.makedirs(carpeta)
        ruta = os.path.join(carpeta, f"ejemplo_com_inventario_activos_{dia:02d}-12-2026_09h00.json")
        with open(ruta, "w", encoding="utf-8") as fh:
            json.dump(inv, fh)
        os.utime(ruta, (dia * 86400,) * 2)              # el orden lo da la fecha del fichero
        return inv, cambios, dns_hygiene.comparar_con_anterior(
            inv["activos"], self.d, A, carpeta, verificar_en_vivo=False)

    def test_quien_nunca_existio_no_vuelve(self):
        fijo, viejo = to.activo(f"fijo.{A}"), f"viejo.{A}"
        for dia in (1, 2, 3, 4):
            self._pasada(dia, fijo, to.activo(viejo, "no resuelve", (), (), "nxdomain"))
        _, cambios, comp = self._pasada(5, fijo, to.activo(viejo))
        self.assertEqual([c["host"] for c in cambios["activos_nuevos"]], [viejo])
        self.assertEqual((comp["nuevos"], comp["reaparecidos"]), ([viejo], []))
        textos = json.dumps(mapa_dns.novedades({"comparativa": comp}, [], A), ensure_ascii=False)
        self.assertNotIn("Estaba borrado", textos)

    def test_el_que_si_existio_reaparece(self):
        fijo, viejo = to.activo(f"fijo.{A}"), f"viejo.{A}"
        self._pasada(1, fijo, to.activo(viejo))
        for dia in (2, 3, 4):
            self._pasada(dia, fijo, to.activo(viejo, "no resuelve", (), (), "nxdomain"))
        _, _, comp = self._pasada(5, fijo, to.activo(viejo))
        self.assertEqual((comp["nuevos"], [x["host"] for x in comp["reaparecidos"]]), ([], [viejo]))


# ============================================================
# Avisos de puertos
# ============================================================
class TestAvisosDePuertos(to.ConCarpeta):
    def _inv(self, puertos=(), host="a", riesgo="critico", **k):
        a = to.activo(f"{host}.{A}", puertos=())
        a["puertos_abiertos"] = [{"puerto": p, "servicio": "Streamlit", "riesgo_base": riesgo, "ip": "203.0.113.5"} for p in puertos]
        return {**to.inventario({**a, **k}), "puertos_lista": [443, 15020]}

    def _dia(self, dia, inv):
        with intel_store.AssetStore(self.d) as st:
            st.sync(inv, f"2025-12-{dia:02d} 09:00:00")
        return avisos.desde_cambios(cambios_amenazas.puertos_abiertos_nuevos(inv), A)

    def test_un_puerto_critico_recien_abierto_avisa(self):
        self.assertEqual(self._dia(1, self._inv()), [])
        aviso, = self._dia(8, self._inv([15020]))
        self.assertEqual((aviso["gravedad"], aviso["equipo"], aviso["plazo"]), ("critica", "Sistemas", "HOY"))
        self.assertIn("15020", aviso["titulo"])
        self.assertIn("203.0.113.5", aviso["titulo"])
        self.assertEqual(self._dia(15, self._inv([15020])), [])          # ya no es nuevo

    def test_si_se_cierra_y_se_vuelve_a_abrir_avisa_otra_vez(self):
        self._dia(1, self._inv())
        primero, = self._dia(8, self._inv([15020]))
        inv = self._inv([15020])                                         # otra vez el mismo día: el mismo aviso
        intel_store.calcular_cambios_activos(inv, self.d, "2025-12-08 18:00:00")
        repetido, = avisos.desde_cambios(cambios_amenazas.puertos_abiertos_nuevos(inv), A)
        self.assertEqual(repetido["huellas"], primero["huellas"])
        self.assertEqual(self._dia(15, self._inv()), [])
        otra, = self._dia(22, self._inv([15020]))
        self.assertFalse(set(otra["huellas"]) & set(primero["huellas"]))

    def test_unas_referencias_antiguas_no_se_anuncian_como_nuevas(self):
        a, = avisos.desde_cambios([{"severidad": "info", "clave": "vigilancia:203.0.113.7",
                                    "titulo": "«203.0.113.7»: 3 referencia(s) antiguas que no constaban"}])
        self.assertNotIn("nuevos", a["titulo"])
        self.assertNotIn("203.0.113.7", a["titulo"])

    def test_la_primera_pasada_no_avisa(self):
        self.assertEqual(self._dia(1, self._inv([15020])), [])

    def test_gravedad_segun_el_riesgo(self):
        self._dia(1, self._inv())
        for riesgo, espera in (("alto", ("alta", "ESTA SEMANA")), ("medio", ("media", "ESTE MES")), ("bajo", None)):
            inv = self._inv([15020], riesgo=riesgo)
            intel_store.calcular_cambios_activos(inv, self.d, "2025-12-08 09:00:00")
            r = avisos.desde_cambios(cambios_amenazas.puertos_abiertos_nuevos(inv), A)
            self.assertEqual([(x["gravedad"], x["plazo"]) for x in r], [espera] if espera else [], riesgo)
        inv = self._inv([15020], riesgo="alto", es_tercero=True)         # el 8443 de un SaaS es su servicio
        intel_store.calcular_cambios_activos(inv, self.d, "2025-12-08 09:00:00")
        self.assertEqual(cambios_amenazas.puertos_abiertos_nuevos(inv), [])

    def test_activo_nuevo_con_un_puerto_critico(self):
        self._dia(1, self._inv())
        inv = self._inv()
        inv["activos"] += self._inv([15020], host="nuevo")["activos"]
        self.assertEqual(len(self._dia(8, inv)), 1)
        # Otro nombre para una puerta que ya se conocía no es una exposición nueva.
        inv["activos"] += self._inv([15020], host="alias")["activos"]
        self.assertEqual(self._dia(15, inv), [])

    def test_equipo_y_plazo_de_todos_los_cambios(self):
        def uno(clave, **k):
            return avisos.desde_cambios([{"severidad": "alta", "clave": clave, "titulo": "t", "categoria": "x", **k}])[0]
        for clave in ("cert:*.ejemplo.com:2026-01-10", "correos_brecha", "menciones_dark", "vigilancia_ip:203.0.113.7",
                      "ip_atacante_reenvio:203.0.113.7", "puerto:203.0.113.7:22", "dominio_parecido:ejempl0.com",
                      "dominio_parecido_vuelve:ejempl0.com", "dominio_parecido_correo:ejempl0.com", "software:x",
                      "cert_caducado", "servicios_caidos", "leaksite:x", "incidente:1", "infostealer_urls", "vigilancia:x"):
            a = uno(clave)
            self.assertTrue(a["equipo"] and a["plazo"], clave)
        self.assertEqual(uno("cert:x:2026-01-10", plazo="HOY")["plazo"], "HOY")

    def test_el_plazo_del_certificado_es_el_de_su_tramo(self):
        foto = {"caidos": [], "caducados": {}, "tls_caducado": [], "tls_vigente": [], "no_resuelven": [], "web": {}, "por_caducar": {}}
        for dias, tramo, plazo in ((5, 7, "HOY"), (40, 45, "ESTE MES")):
            act = {**foto, "por_caducar": {"x:2026-01-10": {"tramo": tramo, "cn": "x", "dias": dias, "caduca_el": "2026-01-10",
                                                            "hosts": [], "ips": []}}}
            c, = cambios_amenazas._cmp_inventario(foto, act, [])
            self.assertEqual(avisos.desde_cambios([c])[0]["plazo"], plazo)


class TestAvisosDePuertosEnElEscaneo(tm.Ensayo):
    def test_llegan_a_notificar(self):
        self.assertEqual(self.correr("--no-darkweb", dominios=(A,)), 0)
        self.envejecer()
        abiertos = lambda ip, p, t: asset_inventory.describir_puerto(ip, p) if p in (443, 3389) else None  # noqa: E731
        with mock.patch.object(asset_inventory, "scan_port", side_effect=abiertos), \
                mock.patch.object(avisos, "notificar", return_value={"status": "apagado"}) as n:
            self.assertEqual(self.correr("--no-darkweb", dominios=(A,)), 0)
        self.assertTrue([x for x in n.call_args.args[0] if "3389" in x["titulo"] and x["gravedad"] == "critica"])


# ============================================================
# Modo ligero
# ============================================================
class TestModoLigero(tm.Ensayo):
    def setUp(self):
        super().setUp()
        self.ligeros = []

        def _run(d, motivo):
            self.ligeros.append(d.domain)
            d.add_subdomains_from_list([f"www.{d.domain}"], "historico")
            return {"consulta": estado.consulta(estado.PARCIAL, motivo), "domain": d.domain, "subdomains": sorted(d.subdomains),
                    "total_subdomains": 1, "subdomain_sources": {k: sorted(v) for k, v in d.sources.items()},
                    "source_status": {}, "source_counts": {"historico": 1, "github_org": 0}, "dns_records": {}, "activos": {}}
        p = mock.patch.object(tm.Descubrimiento, "run_ligero", _run, create=True)
        p.start()
        self.addCleanup(p.stop)

    def test_apagado_si_no_se_configura(self):
        self.assertEqual(self.correr(), 0)
        self.assertEqual(self.ligeros, [])
        self.assertNotIn("modo ligero", self.salida.lower())
        self.assertNotIn("modo_ligero", self.informe(A)["discovery"])

    def test_solo_lo_justo_y_se_dice(self):
        os.environ["DOMINIOS_LIGEROS"] = B
        with mock.patch.object(darkweb_sources, "check_hudson_rock", side_effect=lambda d: tm.capa(employees=0, users=5)), \
                mock.patch.object(tm.Reputacion, "run_all", autospec=True, side_effect=tm.Reputacion.run_all) as rep:
            self.assertEqual(self.correr(), 0, self.salida[-3000:] if hasattr(self, "salida") else "")
        self.assertEqual(self.ligeros, [B])
        self.assertEqual([c.args[0].domain for c in rep.call_args_list], [A])
        self.assertEqual(len(tm.Navegador.llamadas), 1)
        self.comprobar_ficheros()
        self.assertNotIn("modo_ligero", self.informe(A)["discovery"])
        datos = self.informe(B)
        thr, cob = datos["threat_intel"], {f["clave"]: f for f in datos["threat_intel"]["cobertura"]}
        self.assertEqual(datos["discovery"]["inventario"]["status"], "success")
        self.assertEqual(cob["puertos"]["estado"], estado.OK)
        self.assertEqual(thr["darkweb"]["dark_sources"]["infostealer"]["users"], 5)
        self.assertEqual(cob["hudson_rock"]["estado"], estado.OK)
        self.assertEqual(datos["discovery"]["consulta"]["estado"], estado.PARCIAL)
        # Lo que no se pide a propósito no es una avería que arreglar.
        averias = [r for r in thr["hallazgos"] if r["tipo"] == "claves_herramienta"]
        self.assertNotIn("ligero", json.dumps([r.get("fuentes_mal") for r in averias], ensure_ascii=False))
        for clave in ("fingerprinting", "vulnerabilities", "apis_de_reputacion", "leaksites", "telegram", "foros"):
            self.assertEqual(cob[clave]["estado"], estado.OMITIDO, clave)
        self.assertTrue(thr["darkweb"]["summary"]["nivel_incompleto"])
        for tipo in ("md", "html"):
            ruta, = glob.glob(os.path.join(self.out, "ejemplo_net_*", f"*informe_*.{tipo}"))
            with open(ruta, encoding="utf-8") as fh:
                t = fh.read()
            self.assertIn("modo ligero", t)
            self.assertIn("no significa que esté limpio", t)
            self.assertNotIn("Todo lo que estaba previsto se ha comprobado", t)

    def test_lo_que_el_modo_ligero_no_busco_no_es_nuevo(self):
        os.environ["DOMINIOS_LIGEROS"] = A
        self.assertEqual(self.correr("--no-darkweb", dominios=(A,)), 0)
        self.envejecer()
        del os.environ["DOMINIOS_LIGEROS"]
        abiertos = lambda ip, p, t: asset_inventory.describir_puerto(ip, p) if p in (443, 3389) and ip == "8.8.4.5" else None  # noqa: E731
        resuelve = lambda h: {**tm.resolucion(h), **({"ips": ["8.8.4.5"]} if h.startswith("api.") else {})}  # noqa: E731
        with mock.patch.object(asset_inventory, "resolve_host", side_effect=resuelve), \
                mock.patch.object(asset_inventory, "scan_port", side_effect=abiertos), \
                mock.patch.object(avisos, "notificar", return_value={"status": "apagado"}) as n:
            self.assertEqual(self.correr("--no-darkweb", dominios=(A,)), 0)
        datos = self.de_hoy(A)
        cambios = datos["discovery"]["inventario_cambios"]
        self.assertEqual(cambios["activos_nuevos"], [])
        self.assertIn(f"api.{A}", cambios["informativos"]["sin_buscar_antes"])
        self.assertNotIn("que antes no lo estaba", json.dumps(n.call_args.args[0], ensure_ascii=False))
        # El puerto no se calla: es una tarea, solo que no se dice que lo hayan abierto ahora.
        self.assertIn("puerto:8.8.4.5", [r["clave"] for r in datos["threat_intel"]["hallazgos"]])

    def test_tras_una_busqueda_completa_lo_nuevo_si_lo_es(self):
        def _pasada(dia, ligero, *hosts):
            inv = to.inventario(*(to.activo(f"{h}.{A}") for h in hosts))
            inv["ligero"] = ligero
            c = intel_store.calcular_cambios_activos(inv, self.out, f"2025-12-{dia:02d} 09:00:00")
            intel_store.confirmar_activos(inv, self.out, f"2025-12-{dia:02d} 09:00:00")
            return [x["host"] for x in c["activos_nuevos"]]
        os.makedirs(self.out)
        _pasada(1, False, "www")
        # Una base anterior no tiene la columna: sus pasadas cuentan como completas.
        with to.contextlib.closing(to.sqlite3.connect(os.path.join(self.out, "intel.db"))) as c:
            c.execute("ALTER TABLE scan_runs DROP COLUMN ligera")
            c.commit()
        self.assertEqual(_pasada(2, True, "www", "lista"), [f"lista.{A}"])
        self.assertEqual(_pasada(3, False, "www", "lista", "api"), [f"api.{A}"])

    def test_el_diagnostico_no_manda_revisar_claves_que_no_se_han_usado(self):
        os.environ["DOMINIOS_LIGEROS"] = B
        self.assertEqual(self.correr("--no-darkweb"), 0)
        diag = self.informe(B)["diagnostics"]
        self.assertEqual({a["status"] for a in diag["apis"]}, {"skipped"})
        self.assertNotIn("API_KEY", " ".join(a["action"] for a in diag["apis"]))
        self.assertEqual((diag["apis_ok"], diag["apis_total"], diag["keys_to_fix"]), (0, 0, []))
        for tipo in ("md", "html"):
            ruta, = glob.glob(os.path.join(self.out, "ejemplo_net_*", f"*informe_*.{tipo}"))
            with open(ruta, encoding="utf-8") as fh:
                self.assertNotIn("Si se repite, revisa VIRUSTOTAL_API_KEY", fh.read())

    def test_una_fuente_que_falta_en_un_escaneo_completo_sigue_siendo_un_error(self):
        for tr in ({}, {"apis_de_reputacion": {"status": "error", "consulta": estado.consulta(estado.NO_COMPROBADO, "x")}}):
            self.assertEqual({a["status"] for a in diagnostics.analyze_apis(tr)}, {"error"})

    def test_infostealers_sin_respuesta_no_son_cero(self):
        os.environ["DOMINIOS_LIGEROS"] = A
        caido = {"status": "error", "consulta": estado.consulta(estado.NO_COMPROBADO, "HTTP 500")}
        with mock.patch.object(darkweb_sources, "check_hudson_rock", side_effect=lambda d: dict(caido)), \
                mock.patch.object(main, "ESPERA_DOMINIOS_INICIO", 0), mock.patch.object(main, "ESPERA_DOMINIOS_FINAL", 0):
            self.correr(dominios=(A,))
        cob = {f["clave"]: f["estado"] for f in self.informe(A)["threat_intel"]["cobertura"]}
        self.assertEqual(cob["hudson_rock"], estado.NO_COMPROBADO)

    def test_pasar_de_completo_a_ligero_no_inventa_mejoras_ni_bajas(self):
        self.assertEqual(self.correr(dominios=(A,)), 0)
        self.envejecer()
        os.environ["DOMINIOS_LIGEROS"] = A
        with mock.patch.object(tm.Descubrimiento, "nombres", ("www",)):
            self.assertEqual(self.correr(dominios=(A,)), 0)
        datos = self.de_hoy(A)
        am = datos["changes_since_last_scan"]["amenazas"]
        self.assertEqual([c for c in am["cambios"] if c["severidad"] == "mejora"], [])
        self.assertLessEqual({"Leak sites", "Menciones dark web", "Software vulnerable"}, set(am["no_ejecutadas"]))

    def test_sin_dark_web_no_pregunta_por_infostealers(self):
        os.environ["DOMINIOS_LIGEROS"] = A
        self.assertEqual(self.correr("--no-darkweb", dominios=(A,)), 0)
        self.assertEqual(self.orden_hudson, [])
        self.assertEqual(self.informe(A)["threat_intel"]["darkweb"]["status"], "skipped")


class TestDescubrimientoLigero(td.BaseDescubrimiento):
    def test_solo_pregunta_por_lo_conocido(self):
        d = self.descubridor(lambda x: [IP] if x in (f"app.{DOM}", f"cod.{DOM}") else "mudo" if x == f"mudo.{DOM}" else "nx",
                             semillas={"zona_dns": [f"zona.{DOM}"]}, historico=[f"app.{DOM}", f"borrado.{DOM}", f"mudo.{DOM}"],
                             codigo=[f"cod.{DOM}"])
        d.query_dns_records = lambda: {}
        with mock.patch.object(d, "_load_wordlist", side_effect=AssertionError("sin diccionario")), \
                mock.patch.object(discovery, "run_named_parallel", side_effect=AssertionError("sin fuentes externas")):
            r = d.run_ligero("modo ligero: motivo")
        self.assertEqual(r["subdomains"], [f"app.{DOM}", f"cod.{DOM}", f"zona.{DOM}"])
        preguntados = {p for p in d.falso.preguntas if len(p.split(".")[0]) != 16}      # las de 16 letras miran el comodín
        self.assertLessEqual(preguntados, {f"{n}.{DOM}" for n in ("app", "borrado", "mudo", "cod")})
        self.assertEqual(r["historico_sin_comprobar"], [f"mudo.{DOM}"])                 # el borrado sí es una baja
        self.assertEqual(r["consulta"]["estado"], estado.PARCIAL)
        self.assertEqual(r["source_status"].keys(), {"historico"})                      # el que no contestó

    def test_bajo_un_comodin_no_se_da_por_borrado(self):
        d = self.descubridor(lambda x: [IP], historico=[f"app.{DOM}"])
        d.query_dns_records = lambda: {}
        self.assertEqual(d.run_ligero("m")["historico_sin_comprobar"], [f"app.{DOM}"])


if __name__ == "__main__":
    unittest.main()
