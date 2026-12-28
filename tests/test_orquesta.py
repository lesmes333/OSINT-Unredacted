#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Qué pasa cuando algo se corta o no contesta: la referencia de la pasada anterior, las
novedades, los avisos, la caché de la NVD e intel.db no se pueden perder. Sin red y sin
esperas: los relojes, las fuentes y los cortes se simulan.
"""

import contextlib
import glob
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_main as tm  # noqa: E402
import test_plataforma as tp  # noqa: E402
from scripts.modules import (asset_inventory, avisos, cve_exploit, darkweb_sources, diario, discovery,  # noqa: E402
                             estado, intel_store, salud, vigilancia)

main, A, B = tm.main, tm.A, tm.B
D10, D17, D24, D31 = (f"2025-12-{d} 09:00:00" for d in (10, 17, 24, 31))


class ConCarpeta(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = os.path.realpath(tmp.name)

    def sql(self, consulta):
        with contextlib.closing(sqlite3.connect(os.path.join(self.d, "intel.db"))) as c:
            return c.execute(consulta).fetchall()


# ============================================================
# Referencia del inventario
# ============================================================
def activo(host, proveedor="AWS", ips=("203.0.113.5",), puertos=(443,), dns="resuelve", fuentes=("crt.sh",)):
    return {"host": host, "ips": list(ips), "ipv6": [], "cnames": [], "proveedor": proveedor, "asn": "", "estado_dns": dns,
            "fuentes": list(fuentes), "puertos_abiertos": [{"puerto": p, "servicio": "x"} for p in puertos]}


def mudo(host):
    return activo(host, "no resuelve", (), (), "sin_respuesta")


def inventario(*activos):
    return {"dominio": A, "activos": list(activos), "puertos_lista": [443, 3389]}


class TestReferencia(ConCarpeta):
    APP, OTRO = f"app.{A}", activo(f"fijo.{A}", fuentes=("zona_dns",))

    def _sync(self, ts, *activos, **k):
        with intel_store.AssetStore(self.d) as st:
            return st.sync(inventario(self.OTRO, *activos), ts, **k)

    def _despues(self, ts, *activos):
        return intel_store.calcular_cambios_activos(inventario(self.OTRO, *activos), self.d, ts)

    def test_lo_que_no_se_pudo_comprobar_no_borra_la_referencia(self):
        casos = {"el DNS no contesta": ((mudo(self.APP),), {}, "dns_sin_respuesta"),
                 "no llega al inventario": ((), {"sin_respuesta": [self.APP]}, "dns_sin_respuesta"),
                 "su fuente está caída": ((), {"fuentes_caidas": ["crt.sh"]}, "no_vistos")}
        for nombre, (activos, extra, lista) in casos.items():
            with self.subTest(nombre), tempfile.TemporaryDirectory() as self.d:
                self._sync(D10, activo(self.APP))
                for ts in (D17, D24):                    # dos pasadas malas seguidas
                    c = self._sync(ts, *activos, **extra)
                    self.assertEqual((c["total_cambios"], c["informativos"][lista]), (0, [self.APP]))
                self.assertEqual(self._despues(D31)["activos_desaparecidos"], [self.APP])
                c = self._despues(D31, activo(self.APP, "Otro", ("198.51.100.7",), (443, 3389)))
                self.assertEqual([(x["antes"], x["ahora"]) for x in c["cambios_proveedor"]], [("AWS", "Otro")])
                self.assertEqual([p["puerto"] for p in c["puertos_nuevos"]], [3389])
                self.assertEqual(c["informativos"]["reaparecidos"], [])
                c = self._despues(D31, activo(self.APP, puertos=()))
                self.assertEqual([p["puerto"] for p in c["puertos_cerrados"]], [443])
                # Tampoco se vacía el acumulado, de donde salen «abierto desde» y los puertos conocidos.
                self.assertEqual(self.sql(f"SELECT ips, provider FROM assets WHERE host='{self.APP}'"), [("203.0.113.5", "AWS")])

    def test_una_baja_de_verdad_se_dice_una_sola_vez(self):
        self._sync(D10, activo(self.APP))
        self.assertEqual(self._sync(D17, activo(self.APP, "no resuelve", (), (), "nxdomain"))["activos_desaparecidos"], [self.APP])
        c = self._sync(D24, mudo(self.APP))
        self.assertEqual((c["activos_desaparecidos"], c["informativos"]["dns_sin_respuesta"]), ([], []))
        self.assertEqual(self._despues(D31)["activos_desaparecidos"], [])

    def test_el_descubrimiento_dice_que_nombres_conocidos_no_contestaron(self):
        d = discovery.PassiveDiscovery(A, historico=[f"a.{A}", f"b.{A}"])
        d.subdomains, d._sin_respuesta = {f"a.{A}"}, {f"a.{A}", f"b.{A}", f"inventado.{A}"}
        with mock.patch.object(discovery, "run_named_parallel", return_value={}):
            self.assertEqual(d.run_all(verificar_actividad=False)["historico_sin_comprobar"], [f"b.{A}"])


class TestEscaneoConElDnsCaido(tm.Ensayo):
    def test_ni_bajas_ni_referencia_vacia(self):
        self.assertEqual(self.correr("--no-darkweb", dominios=(A,)), 0)
        self.envejecer()
        antes = sorted(self.sql("SELECT host, ips, provider, resolves FROM run_assets"))
        real = tm.Descubrimiento.run_all

        def _sin_dns(d, **k):
            r = real(d, **k)
            return {**r, "subdomains": [], "source_status": {"historico": "3 de 3 consultas DNS sin respuesta"},
                    "historico_sin_comprobar": [f"{n}.{A}" for n in ("www", "api")]}

        callado = lambda h: {**tm.resolucion(h), "ips": [], "nxdomain": False, "estado_dns": "sin_respuesta"}  # noqa: E731
        with mock.patch.object(tm.Descubrimiento, "run_all", _sin_dns), \
                mock.patch.object(asset_inventory, "resolve_host", side_effect=callado):
            self.correr("--no-darkweb", dominios=(A,))
        cambios = self.de_hoy(A)["discovery"]["inventario_cambios"]
        self.assertEqual(cambios["activos_desaparecidos"], [])
        self.assertLessEqual({f"api.{A}", f"www.{A}"}, set(cambios["informativos"]["dns_sin_respuesta"]))
        hoy = self.sql("SELECT host, ips, provider, resolves FROM run_assets WHERE run_ts=(SELECT MAX(run_ts) FROM scan_runs)")
        self.assertLessEqual({f for f in antes if f[3]}, set(hoy))


# ============================================================
# Pasada diaria y lista de vigilancia
# ============================================================
def coincidencia(url):
    h = {"termino": "AcmeChecker", "tipo": "termino", "capa": "telegram", "fuente": "Telegram", "url": url, "titulo": "",
         "fecha": "", "extracto": "", "verificado": True, "grado": "C", "nota": "", "incluye_contrasena": False}
    return {**h, "id": vigilancia.huella(h)}


class TestDiarioCortado(ConCarpeta):
    VIEJA, NUEVA = coincidencia("https://t.me/canal_a/1"), coincidencia("https://t.me/canal_a/2")

    def _pasada(self, dia, *hits, cuentas=3, **parches):
        real = time.strftime
        fijas = {"%Y-%m-%d %H:%M:%S": f"2025-12-{dia} 07:30:00", "%d-%m-%Y": f"{dia}-12-2025", "%Hh%M": "07h30"}
        res = {"status": "ok", "coincidencias": [dict(h) for h in hits], "resumen": [], "elementos": [], "cobertura": []}
        hudson = {"status": "success", "employees": 0, "users": cuentas, "urls": [], "urls_todas": [], "por_acceso": []}
        with contextlib.ExitStack() as p:
            p.enter_context(mock.patch.object(vigilancia, "ejecutar", return_value=res))
            p.enter_context(mock.patch.object(diario, "reputacion", return_value={"status": "sin_ips"}))
            p.enter_context(mock.patch.object(darkweb_sources, "check_hudson_rock", side_effect=lambda dom: (
                parches["hudson"](dom) if "hudson" in parches else dict(hudson))))
            p.enter_context(mock.patch.object(darkweb_sources, "search_telegram", return_value={"hits": [], "mode": "mtproto"}))
            p.enter_context(mock.patch.object(diario.time, "strftime", side_effect=lambda f, *a: fijas.get(f) or real(f, *a)))
            for nombre in ("escribir_atomico", "a_markdown"):
                if nombre in parches:
                    p.enter_context(mock.patch.object(diario, nombre, side_effect=parches[nombre]))
            return diario.ejecutar([A, B], self.d, lista=vigilancia.normalizar({"terminos": ["AcmeChecker"]}), usar_tor=False)

    def _corte(self, *_a, **_k):
        raise KeyboardInterrupt

    def test_si_muere_a_mitad_la_novedad_sale_al_dia_siguiente(self):
        def _al_segundo(dominio):
            if dominio == B:
                raise KeyboardInterrupt
            return {"status": "success", "employees": 0, "users": 9, "urls": [], "urls_todas": [], "por_acceso": []}

        for nombre, corte in (("primer dominio", {"hudson": self._corte}), ("segundo dominio", {"hudson": _al_segundo}),
                              ("antes del resumen", {"a_markdown": self._corte})):
            with self.subTest(nombre), tempfile.TemporaryDirectory() as self.d:
                self.assertEqual(self._pasada(23, self.VIEJA)["codigo_salida"], 0)
                with self.assertRaises(KeyboardInterrupt):
                    self._pasada(24, self.VIEJA, self.NUEVA, cuentas=9, **corte)
                r = self._pasada(25, self.VIEJA, self.NUEVA, cuentas=9)
                self.assertEqual((r["codigo_salida"], r["vigilancia_nuevas"]), (diario.SALIDA_CON_NOVEDADES, 1))
                titulos = [(c["dominio"], c["titulo"]) for c in r["cambios"]]
                self.assertEqual(sum("AcmeChecker" in t for _, t in titulos), 1)
                self.assertEqual({d for d, t in titulos if "3 → 9" in t}, {A, B})
                self.assertEqual(self._pasada(26, self.VIEJA, self.NUEVA, cuentas=9)["codigo_salida"], 0)

    def test_las_novedades_constan_antes_que_la_referencia(self):
        self._pasada(23, self.VIEJA)
        real = diario.escribir_atomico

        def _corte_en_el_json(ruta, texto):
            if ruta.endswith(".json"):
                raise KeyboardInterrupt
            real(ruta, texto)

        env = {"AVISOS_MODO": "enviar", "AVISOS_TEAMS_WEBHOOK": tp.URL}
        with tp.entorno(**env), self.assertRaises(KeyboardInterrupt):
            self._pasada(24, self.VIEJA, self.NUEVA, escribir_atomico=_corte_en_el_json)
        self.assertTrue(os.path.isfile(os.path.join(self.d, "diario_24-12-2025", "NOVEDADES.txt")))
        with open(os.path.join(self.d, avisos.ESTADO), encoding="utf-8") as fh:
            self.assertEqual(len(json.load(fh)["pendientes"]["teams"]), 1)

    def test_si_no_se_puede_registrar_se_dice(self):
        def _solo_lectura(g, _dir, _ts, grabar=True):
            for e in g["entities"]:
                if not grabar:
                    e.update(is_new=True, first_seen="2025-12-23 07:30:00")
            return g

        with mock.patch.object(intel_store, "persist_and_enrich", side_effect=_solo_lectura), \
                mock.patch.object(vigilancia.time, "sleep"):
            r = self._pasada(23, self.VIEJA)
        self.assertEqual(r["codigo_salida"], diario.SALIDA_CON_FALLOS)
        self.assertIn("intel.db", " ".join(r["fallos"]))
        with open(os.path.join(self.d, "diario_23-12-2025", "diario_23-12-2025.md"), encoding="utf-8") as fh:
            self.assertIn("NO se ha podido mirar", fh.read())


class TestVigilanciaEnElEscaneo(tm.Ensayo):
    def _nuevas(self):
        return self.sql("SELECT COUNT(*) FROM entities WHERE type='coincidencia'")[0][0] if os.path.isfile(
            os.path.join(self.out, "intel.db")) else 0

    def test_se_registra_con_los_informes_escritos(self):
        self.lista()
        res = lambda *a, **k: tm.vigilancia_ok(coincidencias=[coincidencia("https://t.me/canal_a/1")])  # noqa: E731
        with mock.patch.object(vigilancia, "ejecutar", side_effect=res):
            with mock.patch.object(main, "_comparar", side_effect=KeyboardInterrupt):
                self.assertEqual(self.correr(dominios=(A,)), 130)
            self.assertEqual(self._nuevas(), 0)
            self.assertTrue(glob.glob(os.path.join(self.out, "vigilancia_*", "vigilancia_*.json")))
            self.assertEqual(self.correr(dominios=(A,)), 0, self.salida[-3000:])
            self.assertEqual(self._nuevas(), 1)
            os.unlink(os.path.join(self.out, "intel.db"))
            self.assertEqual(self.correr("--solo-vigilancia"), 0)
            self.assertEqual(self._nuevas(), 1)

    def test_no_poder_guardar_su_carpeta_es_un_fallo(self):
        self.lista()
        os.makedirs(self.out)
        with open(os.path.join(self.out, f"vigilancia_{time.strftime('%d-%m-%Y')}"), "w", encoding="utf-8"):
            pass                                     # hay un fichero donde iría la carpeta
        self.assertEqual(self.correr(dominios=(A,)), 1)
        self.assertIn("carpeta de la lista de vigilancia", self.salida)
        self.assertEqual(self.informe(A)["threat_intel"]["vigilancia"]["status"], "ok")


# ============================================================
# Avisos
# ============================================================
class TestAvisosCortados(tm.Ensayo):
    def _cortar(self, **env):
        """Ctrl+C mientras se recoge el segundo dominio, con el primero ya informado."""
        real, cambio = main.recoger, tp.cambio("Alarma nueva 77 (HIGH)", "incidente:77")
        with mock.patch.dict(os.environ, env), \
                mock.patch.object(main, "_comparar", return_value={"status": "ok", "amenazas": {"cambios": [cambio]}}), \
                mock.patch.object(main, "recoger", side_effect=lambda r, *a: (
                    real(r, *a) if r["domain"] == A else (_ for _ in ()).throw(KeyboardInterrupt))):
            self.assertEqual(self.correr("--no-darkweb"), 130)
        self.informe(A)

    def test_ctrl_c_avisa_de_lo_ya_informado(self):
        with mock.patch.object(avisos, "notificar", return_value={"status": "ok"}) as n:
            self._cortar()
        n.assert_called_once()
        self.assertEqual([(a["dominio"], a["titulo"]) for a in n.call_args.args[0]], [(A, "Alarma nueva 77 (HIGH)")])

    def test_un_corte_brusco_los_deja_pendientes(self):
        env = {"AVISOS_MODO": "enviar", "AVISOS_TEAMS_WEBHOOK": tp.URL, "AVISOS_LATIDO_DIAS": "0"}
        with mock.patch.object(main, "_notificar"):          # el proceso muere antes de enviar nada
            self._cortar(**env)
        with mock.patch.dict(os.environ, env), mock.patch.object(
                avisos.requests, "post", return_value=mock.Mock(status_code=202)) as post:
            self.assertEqual(avisos.notificar([], self.out)["status"], "ok")
            self.assertEqual(avisos.notificar([], self.out)["status"], "sin_novedades")
        post.assert_called_once()
        self.assertIn("Alarma nueva 77", post.call_args.kwargs["data"].decode())


class TestApuntar(ConCarpeta):
    def test_apuntar_y_notificar_no_repite_ni_apunta_lo_ya_avisado(self):
        lista = avisos.desde_cambios([tp.cambio(), tp.cambio("poca cosa", "x", "info")], A)
        with tp.entorno(AVISOS_MODO="enviar", AVISOS_TEAMS_WEBHOOK=tp.URL, AVISOS_LATIDO_DIAS="0"), \
                mock.patch.object(avisos.requests, "post", return_value=mock.Mock(status_code=202)) as post:
            avisos.apuntar(lista, self.d)
            avisos.apuntar(lista, self.d)
            r = avisos.notificar(lista, self.d)
            self.assertEqual((r["status"], r["nuevos"], post.call_count), ("ok", 1, 1))
            avisos.apuntar(lista, self.d)
            self.assertEqual(avisos.notificar([], self.d)["status"], "sin_novedades")

    def test_apagado_o_en_prueba_no_deja_nada(self):
        for modo in ("", "prueba"):
            with tp.entorno(AVISOS_MODO=modo, AVISOS_TEAMS_WEBHOOK=tp.URL):
                avisos.apuntar(avisos.desde_cambios([tp.cambio()], A), self.d)
        self.assertEqual(os.listdir(self.d), [])


# ============================================================
# NVD lenta
# ============================================================
class TestNvdLenta(ConCarpeta):
    TECS = [{"url": f"https://{A}", "technology": f"producto{i}", "version": f"1.2.{i}"} for i in range(8)]

    def _scan(self, coste, limite, corte=None):
        """Cada consulta «tarda» `coste` segundos de un reloj de mentira."""
        reloj, llamadas = [1000.0], []

        def _cve(**kw):
            llamadas.append(kw["cpeName"])
            if corte and len(llamadas) == corte:
                raise KeyboardInterrupt
            reloj[0] += coste
            m = types.SimpleNamespace(criteria=kw["cpeName"], vulnerable=True)
            return [types.SimpleNamespace(
                id=f"CVE-2025-000{kw['cpeName'].split(':')[4][-1]}", score=["V31", 7.5, ""], published="2025-01-01T00:00:00",
                descriptions=[types.SimpleNamespace(lang="en", value="x")],
                configurations=[types.SimpleNamespace(nodes=[types.SimpleNamespace(cpeMatch=[m])])])]

        falso = types.SimpleNamespace(searchCVE=_cve)
        with mock.patch.object(cve_exploit, "NVDLIB_AVAILABLE", True), \
                mock.patch.object(cve_exploit, "nvdlib", falso, create=True), \
                mock.patch.object(cve_exploit.CveExploitScanner, "_has_searchsploit", return_value=False), \
                mock.patch.object(cve_exploit.CveExploitScanner, "_fabricantes", return_value=["ejemplo"]), \
                mock.patch.object(cve_exploit.CveExploitScanner, "_kev", return_value=set()), \
                mock.patch.object(cve_exploit, "time", mock.Mock(wraps=time, monotonic=lambda: reloj[0], sleep=mock.Mock())):
            sc = cve_exploit.CveExploitScanner(use_incibe=False, cache_dir=self.d)
            return sc.scan({"results": self.TECS}, limite_nvd_s=limite)

    def _cache(self):
        with open(os.path.join(self.d, ".nvd_cve_cache_v3.json"), encoding="utf-8") as fh:
            return set(json.load(fh))

    def test_al_agotarse_el_tiempo_vale_lo_hallado(self):
        r = self._scan(75, 200)
        self.assertEqual((r["status"], r["consulta"]["estado"], r["total_cves"]), ("success", estado.PARCIAL, 3))
        self.assertEqual([f["tecnologia"] for f in r["tecnologias_sin_consultar"]], [f"producto{i} 1.2.{i}" for i in range(3, 8)])
        self.assertIn("se agotó el tiempo", r["consulta"]["motivo"])
        self.assertEqual(len(self._cache()), 3)
        r = self._scan(75, 400)                       # la siguiente sigue donde se quedó
        self.assertEqual((r["total_cves"], r["consulta"]["estado"]), (8, estado.OK))

    def test_la_cache_se_guarda_aunque_la_corten(self):
        with self.assertRaises(KeyboardInterrupt):
            self._scan(1, None, corte=3)
        self.assertEqual(self._cache(), {"producto0:1.2.0", "producto1:1.2.1"})


class TestTiempoParaLosCve(tm.Ensayo):
    def test_la_nvd_para_antes_que_la_fase(self):
        self.assertEqual(self.correr("--no-darkweb", dominios=(A,)), 0)
        limite, = tm.Cves.limites
        self.assertTrue(main.LIMITES["PARALELO"] / 2 < limite <= main.LIMITES["PARALELO"] - 300, limite)
        os.environ["FASE_PARALELO_MAX_S"] = "0"      # sin límite de fase tampoco lo hay para la NVD
        self.assertEqual(self.correr("--no-darkweb", dominios=(B,)), 0)
        self.assertIsNone(tm.Cves.limites[-1])


# ============================================================
# Hook del mensaje del commit
# ============================================================
@unittest.skipUnless(shutil.which("git"), "hace falta git")
class TestMensajeConAlmohadilla(tp.ConRepo):
    def test_una_linea_con_almohadilla_tambien_se_publica(self):
        self.instalar()
        self.assertEqual(self.confirma("a.py", "x = 1\n", "#12 arreglo").returncode, 0)
        r = self.confirma("b.py", "x = 1\n", "#12 arreglo para acme")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("mensaje del commit, línea 1: término privado", r.stderr)

    def test_el_push_tampoco_lo_deja_pasar(self):
        self._remoto()
        self.confirma("a.py", "x = 1\n", "#12 arreglo para acme")            # sin hooks: como un --no-verify
        self.confirma("b.py", "x\n", "cambio\n\n# ------------------------ >8 ------------------------\nacme")
        self.instalar()
        r = self.git("push", "origin", "main", bien=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stderr.count("mensaje, línea"), 2, r.stderr)

    def test_los_comentarios_del_editor_no_bloquean(self):
        self.instalar()
        self.git("checkout", "-qb", "arreglo-acme")                          # sale en la plantilla del editor
        editor = os.path.join(self.d, "editor.sh")
        with open(editor, "w", encoding="utf-8") as fh:
            fh.write('#!/bin/sh\ngrep -q acme "$1" || exit 1\n{ echo "$TITULO"; cat "$1"; } > "$1.n" && mv "$1.n" "$1"\n')
        os.chmod(editor, 0o755)
        for n, (titulo, extra, bien) in enumerate((("cambio", (), True), ("cambio", ("-v",), True), ("de acme", (), False))):
            self.escribe(f"f{n}.py", "x = 1\n")
            self.git("add", f"f{n}.py")
            with mock.patch.dict(os.environ, {"GIT_EDITOR": editor, "TITULO": titulo}):
                r = self.git("commit", "-q", *extra, bien=False)
            self.assertEqual(r.returncode == 0, bien, r.stderr)

    def test_si_git_conserva_las_almohadillas_se_miran(self):
        self.instalar()
        editor = os.path.join(self.d, "editor.sh")
        with open(editor, "w", encoding="utf-8") as fh:
            fh.write('#!/bin/sh\necho "cambio\n\n#12 acme" > "$1"\n')
        os.chmod(editor, 0o755)
        for clave, valor in (("commit.cleanup", "whitespace"), ("core.commentChar", ";")):
            self.git("config", clave, valor)
            self.escribe("a.py", "x = 1\n")
            self.git("add", "a.py")
            with mock.patch.dict(os.environ, {"GIT_EDITOR": editor}):
                self.assertNotEqual(self.git("commit", "-q", bien=False).returncode, 0, clave)
            self.git("config", "--unset", clave)


# ============================================================
# intel.db tras un corte y copias dañadas
# ============================================================
class TestBaseTrasUnCorte(tp.ConBase):
    def _corte(self, destino):
        """Deja en `destino` una base como la de un proceso muerto en plena escritura."""
        self._base(400)
        con = sqlite3.connect(os.path.join(self.d, "intel.db"))
        con.execute("PRAGMA cache_size=1")              # obliga a escribir en el fichero sin haber confirmado
        con.execute("UPDATE entities SET value=value||?", ("x" * 400,))
        os.makedirs(destino, exist_ok=True)
        for f in ("intel.db", "intel.db-journal"):
            shutil.copy(os.path.join(self.d, f), destino)
        con.rollback()
        con.close()

    def _filas(self, d):
        with contextlib.closing(sqlite3.connect(f"file:{d}/intel.db?mode=ro", uri=True)) as c:
            return c.execute("SELECT COUNT(*), MAX(LENGTH(value)) FROM entities").fetchone()

    def test_no_se_da_por_danada_y_se_recupera_sola(self):
        o = os.path.join(self.d, "o")
        self._corte(o)
        with self.assertRaises(sqlite3.OperationalError):
            self._filas(o)
        with tp.entorno():
            f = salud.base_historica(o)
            self.assertEqual(f["estado"], salud.AVISO)
            self.assertNotIn("Restaurar", f["solucion"])
            r = salud.copiar_intel(o)
        self.assertEqual((r["status"], r.get("entidades")), ("ok", 400), r)
        self.assertEqual(self._filas(o), (400, 3))

    def test_cualquier_pasada_la_recupera_antes_de_empezar(self):
        o = os.path.join(self.d, "o")
        self._corte(o)
        with mock.patch.object(main.ui, "error"):
            self.assertEqual(main._con_turno(types.SimpleNamespace(output_dir=o), lambda a: self._filas(o)), (400, 3))

    def test_sin_base_no_se_crea_nada(self):
        with open(os.path.join(self.d, "intel.db-journal"), "wb"):
            pass
        intel_store.recuperar(self.d)
        self.assertFalse(os.path.exists(os.path.join(self.d, "intel.db")))

    def test_una_copia_anterior_danada_no_impide_la_nueva(self):
        self._base(50)
        viejas = [self._copia_vieja(i) for i in range(1, 6)]
        with open(viejas[-1], "wb") as fh:
            fh.write(b"\x01" * 9000)
        with tp.entorno():
            r = salud.copiar_intel(self.d, conservar=2)
            self.assertEqual((r["status"], r["entidades"], r["borradas"]), ("ok", 50, 0), r)
            self.assertIn(viejas[-1], r["aviso"])
            self.assertTrue(all(os.path.exists(v) for v in viejas))
            with mock.patch.object(salud.time, "strftime", return_value="intel_20990101-000000.db"):
                r = salud.copiar_intel(self.d, conservar=2)     # la siguiente vuelve a la normalidad
        self.assertEqual((r["aviso"], r["borradas"]), ("", 5))


# ============================================================
# Códigos de salida
# ============================================================
class TestFicheroDeDominios(tm.Ensayo):
    def test_que_no_se_puede_leer_es_peticion_incorrecta(self):
        with open("targets.txt", "w", encoding="utf-8") as fh:
            fh.write(B)
        with open("raro.txt", "wb") as fh:
            fh.write(b"\xff\xfe\x00")
        with mock.patch.object(diario, "ejecutar") as pasada, mock.patch("scripts.modules.shodan_compare.run") as shodan:
            for extra in ((), ("-d", A), ("--diario",), ("--shodan-compare",)):
                for fichero in ("noexiste.txt", "raro.txt"):
                    self.assertEqual(self.correr("-f", fichero, *extra), 2, extra)
                    self.assertIn(fichero, self.salida)
        pasada.assert_not_called()                   # ni se cambian por los de targets.txt
        shodan.assert_not_called()
        self.assertEqual(tm.Descubrimiento.creados, [])


if __name__ == "__main__":
    unittest.main()
