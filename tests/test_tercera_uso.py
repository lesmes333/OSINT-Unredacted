"""Lo que pasa cuando alguien usa la herramienta de una forma razonable que no es la de siempre:
repite -d, se equivoca en una línea, guarda un fichero con otro editor o lanza un programa a mano. Sin red."""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)
sys.path.insert(0, os.path.join(RAIZ, "tests"))

import main  # noqa: E402
import test_codigo as tc  # noqa: E402
import test_main as tm  # noqa: E402
from scripts.hooks import comprobar  # noqa: E402
from scripts.modules import argumentos, arranque, diagnostics, diario  # noqa: E402

A, B = tm.A, tm.B
BOM = b"\xef\xbb\xbf"


def leer(*ruta):
    with open(os.path.join(RAIZ, *ruta), encoding="utf-8") as fh:
        return fh.read()


class ConProyecto(unittest.TestCase):
    """Una carpeta con el código y su propio .env, para lanzar los programas como desde la consola."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = os.path.realpath(tmp.name)
        os.symlink(os.path.join(RAIZ, "scripts"), os.path.join(self.dir, "scripts"))
        shutil.copy(os.path.join(RAIZ, "main.py"), self.dir)

    def escribir(self, nombre, datos):
        ruta = os.path.join(self.dir, nombre)
        os.makedirs(os.path.dirname(ruta), exist_ok=True)
        with open(ruta, "wb") as fh:
            fh.write(datos if isinstance(datos, bytes) else datos.encode())
        return ruta

    def lanzar(self, *orden, **entorno):
        limpio = {k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR", "SYSTEMROOT") if k in os.environ}
        r = subprocess.run([sys.executable, *orden], cwd=self.dir, capture_output=True, timeout=60, stdin=subprocess.DEVNULL,
                           env={**limpio, "COMPROBAR_RED": "0", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8", **entorno})
        codificacion = entorno.get("PYTHONIOENCODING", "utf-8")
        return r.returncode, (r.stdout + r.stderr).decode(codificacion, "replace")


class Consola(ConProyecto):
    def test_una_salida_que_no_admite_simbolos(self):
        for orden, codigo in ((("main.py", "-y"), 2), (("main.py", "-q", "-y"), 2), (("main.py", "-h"), 0),
                              (("-m", "scripts.modules.salud"), None)):
            with self.subTest(orden):
                r, salida = self.lanzar(*orden, PYTHONIOENCODING="cp1252")
                self.assertNotIn("Traceback", salida)
                self.assertIn(r, (0, 1) if codigo is None else (codigo,), salida)
                self.assertGreater(len(salida), 60)

    def test_env_que_no_es_utf8(self):
        self.escribir(".env", b"# clave de la compa\xf1\xeda\nSHODAN_API_KEY=\"\"\n")
        for orden in (("main.py", "-h"), ("-m", "scripts.modules.salud"), ("scripts/leer_codigo_org.py",), ("scripts/recomendaciones.py",),
                      ("scripts/resumen_dns.py",), ("scripts/informe_incidente.py",), ("-m", "scripts.modules.avisos"),
                      ("-m", "scripts.modules.hallazgos", "listar")):
            with self.subTest(orden):
                codigo, salida = self.lanzar(*orden)
                self.assertEqual(codigo, 2, salida)
                self.assertIn(".env no está guardado en UTF-8", salida)
                self.assertNotIn("Traceback", salida)

    def test_una_variable_vacia_del_env_es_como_no_ponerla(self):
        with mock.patch.dict(os.environ):
            os.environ.pop("PYTHON_DOTENV_DISABLED", None)
            arranque.cargar_env(self.escribir("otro.env", "OSINT_PRUEBA_VACIA=\nOSINT_PRUEBA=7\n"))
            self.assertEqual((os.environ.get("OSINT_PRUEBA_VACIA"), os.environ.get("OSINT_PRUEBA")), (None, "7"))

    def test_la_marca_del_env_sale_en_el_titulo(self):
        self.escribir(".env", BOM + "OSINT_MARCA=Taller de pruebas\n".encode())
        self.assertIn("Taller de pruebas", self.lanzar("main.py", "-y")[1])

    def test_leer_codigo_entiende_cualquier_env(self):
        for env in ('GITHUB_TOKEN = "t"\nGITHUB_ORG = "acme"\n', "export GITHUB_TOKEN='t'\nexport GITHUB_ORG='acme'\n"):
            with self.subTest(env):
                self.escribir(".env", env)
                codigo, salida = self.lanzar("scripts/leer_codigo_org.py")       # sin targets.txt no llega a preguntar a GitHub
                self.assertEqual(codigo, 1)
                self.assertNotIn("Faltan GITHUB_TOKEN", salida)
                self.assertIn("ningún dominio", salida)

    def test_el_inventario_a_mano_lee_el_env(self):
        conf = self.escribir("otra/conf.json", json.dumps([
            {"ip": "203.0.113.20", "proto": "tcp", "puerto": 16379, "servicio": "Redis", "evidencia": "visto a mano"}]))
        programa = ("import runpy, sys; sys.argv = ['x', '--fecha', '01-02-2026', '--sin-internetdb']\n"
                    "try: runpy.run_path('scripts/inventario_unificado.py', run_name='__main__')\n"
                    "except SystemExit: pass\n"
                    "from scripts.modules import nmap_import; print('confirmaciones', len(nmap_import.CONFIRMACIONES))")
        self.escribir(".env", f'CONFIRMACIONES_NMAP="{conf}"\n')
        self.assertIn("confirmaciones 1", self.lanzar("-c", programa)[1])

    def test_un_incidente_que_no_se_puede_leer_se_dice(self):
        bueno = leer("incidente.example.json").encode()
        for nombre, datos, avisa in (("bien", bueno, False), ("con BOM", BOM + bueno, False), ("roto", b"{", True), ("sin datos", b"{}", True)):
            with self.subTest(nombre):
                self.escribir("incidente.json", datos)
                self.assertIs("puertos del incidente" in self.lanzar("scripts/inventario_unificado.py")[1], avisa)
        os.remove(os.path.join(self.dir, "incidente.json"))
        self.assertNotIn("incidente", self.lanzar("scripts/inventario_unificado.py")[1])
        self.escribir(".env", "INCIDENTE_JSON=no_existe.json\n")
        self.assertIn("no_existe.json", self.lanzar("scripts/inventario_unificado.py")[1])

    def test_lista_privada_del_bloc_de_notas(self):
        for datos in (b"acmesa\r\n", BOM + b"acmesa\r\n"):
            lista = comprobar.cargar_lista(self.escribir(".privado.txt", datos))
            self.assertTrue(comprobar.revisar([], [comprobar.Linea("nota.txt:1", "servidor de acmesa")], lista), datos)
        self.assertEqual(comprobar.cargar_lista(self.escribir(".privado.txt", BOM + "# sin términos\n".encode())), [])


class CodigoPropio(tc.ConLector):
    REPOS = {"dos": {"push": "2026-01-01T00:00:00Z", "ficheros": {"a.yml": "host: api.ejemplo.com\ndb: db.ejemplo.com\n"}}}

    def leer(self, targets=None, *args, **entorno):
        raiz = tempfile.mkdtemp(dir=self.dir)
        if targets is not None:
            with open(os.path.join(raiz, "targets.txt"), "wb") as fh:
                fh.write(targets)
        self.entorno(GITHUB_TOKEN="t", GITHUB_ORG="acme", DNS_ZONE_DIR=raiz, **{"DOMINIOS_PROPIOS": "", **entorno})
        self.addCleanup(os.chdir, os.getcwd())
        salida = io.StringIO()
        with mock.patch.object(tc.co.requests, "Session", lambda: mock.Mock(headers={}, get=tc.ApiGithub(self.REPOS).get)), \
                mock.patch.object(tc.leer_codigo_org, "_cargar_env", lambda *a: None), mock.patch.object(tc.leer_codigo_org, "RAIZ", raiz), \
                mock.patch.object(sys, "argv", ["x", *args]), contextlib.redirect_stdout(salida):
            return tc.leer_codigo_org.main(), salida.getvalue()

    def test_targets_como_los_lee_el_escaneo(self):
        for t in (b"ejemplo.com\n", b"ejemplo.com  # tienda\n", BOM + b"ejemplo.com\n", b"https://ejemplo.com/\n", b"ejemplo.com\nejemplo,org\n"):
            with self.subTest(t):
                codigo, salida = self.leer(t)
                self.assertEqual(codigo, 0, salida)
                self.assertIn("nombres propios: 2", salida)
                self.assertIs("ejemplo,org" in salida, b"," in t)
        self.assertIn("nombres propios: 2", self.leer(None, "--dominios", "https://ejemplo.com")[1])
        self.assertIn("nombres propios: 2", self.leer(None, DOMINIOS_PROPIOS="https://ejemplo.com/")[1])

    def test_sin_ningun_dominio_valido_no_acaba_bien(self):
        for t, args, texto in (("# compañía\nejemplo.com\n".encode("latin-1"), (), "UTF-8"), (b"ejemplo com\n", (), "ejemplo com"),
                               (b"ejemplo.com\n", ("--dominios", "ejemplo_com"), "ejemplo_com")):       # y no se cambia por targets.txt
            with self.subTest(t):
                codigo, salida = self.leer(t, *args)
                self.assertEqual(codigo, 1, salida)
                self.assertIn(texto, salida)
                self.assertNotIn("nombres propios", salida)


class ConOrden(tm.Ensayo):
    def pedir(self, *orden):
        """main() tal cual, sin lo que añade correr(). Devuelve (código, salida)."""
        texto = io.StringIO()
        with contextlib.redirect_stdout(texto), contextlib.redirect_stderr(texto), contextlib.ExitStack() as p:
            if main.ui.enabled():
                from rich.console import Console
                p.enter_context(mock.patch.object(main.ui, "console", Console(file=texto, width=400)))
            try:
                codigo = main.main([*orden, "-o", self.out])
            except SystemExit as e:
                codigo = e.code
        return codigo, texto.getvalue()

    def escribir(self, nombre, datos):
        with open(nombre, "wb") as fh:
            fh.write(datos if isinstance(datos, bytes) else datos.encode())


class Dominios(ConOrden):
    def test_repetir_d_y_f_suma(self):
        self.escribir("uno.txt", A)
        self.escribir("dos.txt", B)
        for orden in (("-d", A, "-d", B), (A, "-d", B), ("-f", "uno.txt", "-f", "dos.txt"), ("-d", A, "-f", "dos.txt", "-d", A)):
            with self.subTest(orden):
                self.assertEqual(argumentos.collect_domains(argumentos.parse_args([*orden, "-y"])), [A, B])

    def test_con_www_se_analiza_el_dominio(self):
        for orden, dominios, avisos in ((("-d", f"www.{A}"), [A], ["Se analiza"]), (("-d", f"www.{A}", "-d", A), [A], ["Se analiza"]),
                                        (("-d", f"app.{A}"), [f"app.{A}"], [f"Si también administras {A}"]),
                                        (("-d", f"app.{A}", "-d", A), [f"app.{A}", A], [])):       # ya se pide el entero
            with self.subTest(orden), mock.patch.object(argumentos.ui, "warn") as warn:
                self.assertEqual(argumentos.collect_domains(argumentos.parse_args([*orden, "-y"])), dominios)
                self.assertEqual(warn.call_count, len(avisos))
                for a, c in zip(avisos, warn.call_args_list):
                    self.assertIn(a, c.args[0])

    def test_todo_lo_pedido_cuenta_como_propio(self):
        self.escribir("targets.txt", f"www.{A}\n")
        self.escribir("uno.txt", B)
        for orden in (("-d", B), ("-f", "uno.txt")):
            args = argumentos.parse_args(["--reanudar", ".", *orden])
            self.assertEqual(main.Lote(args, ["ejemplo.example"]).propios, sorted(["ejemplo.example", A, B]))

    def test_si_fallan_las_consultas_por_dominio_hay_informe(self):
        with mock.patch("scripts.modules.exposure.DominiosPrimero", side_effect=ValueError("roto")):
            self.correr("--darkweb", "--no-fingerprint", dominios=(A,))
        self.assertEqual(self.informe(A)["dominio_analizado"], A)
        self.assertIn("Consultas por dominio: ", self.salida)

    def test_una_errata_en_la_lista_es_un_fallo(self):
        self.assertEqual(self.correr("--no-darkweb", "--no-fingerprint", dominios=(A, "# nada", "", "ejemplo,org")), main.SALIDA_ERROR)
        self.assertIn("CON FALLOS", self.salida)
        self.assertIn("ejemplo,org: mal escrito", self.salida)
        self.assertEqual(self.correr("--no-darkweb", "--no-fingerprint", dominios=(A, "# nada", "")), 0, self.salida[-2000:])

    def test_diario_con_erratas(self):
        res = {"cambios": [], "novedades": 0, "segundos": 1, "destino": "x", "fallos": [], "por_dominio": {}}
        for targets, codigo_diario, esperado, texto in (
                (f"{B}\nejemplo,net\n", 0, 20, "SIN COMPROBAR: ejemplo,net"), (f"{B}\nejemplo,net\n", 10, 10, "SIN COMPROBAR: ejemplo,net"),
                (f"{B}  # nada\n", 0, 0, ""), (f"{B} # compañía\n".encode("latin-1"), 0, 2, "targets.txt no está guardado en UTF-8")):
            self.escribir("targets.txt", targets)
            with self.subTest(targets), mock.patch.object(diario, "ejecutar", return_value={**res, "codigo_salida": codigo_diario}) as ej:
                codigo, salida = self.pedir("-q", "--diario")
                self.assertEqual(codigo, esperado, salida)
                self.assertIn(texto, salida)
                self.assertEqual([c.args[0] for c in ej.call_args_list], [] if esperado == 2 else [[B]])
                self.assertIs("SIN COMPROBAR" in salida, "SIN" in texto)
                for c in ej.call_args_list:         # y consta en el informe que queda guardado
                    self.assertEqual(c.kwargs["mal_escritos"], ["ejemplo,net: mal escrito, no se ha mirado"] if texto else [])

    def test_targets_ilegible_se_dice_en_un_escaneo(self):
        self.escribir("targets.txt", f"{B} # compañía\n".encode("latin-1"))
        self.assertEqual(self.correr("--no-darkweb", "--no-fingerprint", dominios=(A,)), 0)
        self.assertIn("targets.txt no está guardado en UTF-8", self.salida)

    def test_comparar_shodan_solo_mira_lo_pedido(self):
        self.escribir("targets.txt", f"{B}\nejemplo,net\n")
        with mock.patch("scripts.modules.shodan_compare.run", return_value=0) as run, \
                mock.patch.object(sys, "stdin", mock.Mock(isatty=lambda: True)), mock.patch("builtins.input", side_effect=AssertionError):
            self.assertEqual(self.pedir("-q", "--shodan-compare", "-d", "ejemplo,com")[0], 2)
            run.assert_not_called()
            codigo, salida = self.pedir("-q", "--shodan-compare")
        self.assertEqual((codigo, run.call_args.args[0]), (1, [B]))
        self.assertIn("ejemplo,net", salida)

    def test_ctrl_d_no_es_un_error(self):
        with mock.patch.object(sys, "stdin", mock.Mock(isatty=lambda: True)), mock.patch("builtins.input", side_effect=EOFError):
            self.assertEqual(self.pedir("-q")[0], 2)
            for defecto in (True, False):
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertIs(argumentos.decide_phase(None, True, "? ", default=defecto), defecto)


class SinEfecto(ConOrden):
    def test_opciones_que_cuelgan_de_otra(self):
        self.escribir("v.json", "{}")
        for orden, texto in ((("--fuentes", "foros"), "--solo-vigilancia"), (("--reintentar",), "--solo-vigilancia"),
                             (("--fecha-corte", "15/01/2026"), "--emails-file"), (("--vigilancia", "noexiste.json"), "noexiste.json")):
            with self.subTest(orden):
                codigo, salida = self.pedir("-d", A, "-y", *orden)
                self.assertEqual(codigo, 2)
                self.assertIn(texto, salida)
        self.assertEqual(tm.Descubrimiento.creados, [])
        base = ("--no-darkweb", "--no-fingerprint")
        self.assertEqual(self.correr(*base, "--tor", "--pivot", "--vigilancia", "v.json", "--extra-ports", "7443", "--no-portscan",
                                     dominios=(A,)), 0, self.salida[-2000:])
        self.assertIn("Sin efecto: --tor, --pivot, --vigilancia.", self.salida)
        self.assertIn("Sin efecto: --extra-ports.", self.salida)
        self.assertNotIn("Tor: no responde", self.salida)        # no se iba a usar
        self.assertEqual(self.correr(*base, "--extra-ports", "7443", dominios=(A,)), 0)
        self.assertNotIn("Sin efecto", self.salida)

    def test_con_dark_web_no_se_avisa(self):
        for fases, avisos in (({"fp": 1, "dw": 1, "sr": 0}, 0), ({"fp": 1, "dw": 0, "sr": 0}, 1)):
            with mock.patch.object(main.ui, "warn") as warn:
                argumentos.avisar_sin_efecto(argumentos.parse_args(["-d", A, "--tor", "--pivot", "--browser", "--sin-cache"]), fases)
            self.assertEqual(warn.call_count, avisos, fases)

    def test_que_hacer_para_que_tenga_efecto(self):
        for orden, texto in (("--tor", "añade --darkweb"), ("--all --no-darkweb --tor", "quita --no-darkweb"), ("--socradar-credits", "falta también --socradar")):
            with self.subTest(orden), mock.patch.object(main.ui, "warn") as warn:
                argumentos.avisar_sin_efecto(argumentos.parse_args(["-d", A, *orden.split()]), {"fp": 1, "dw": 0, "sr": 0})
                self.assertIn(texto, warn.call_args.args[0])

    def test_los_modos_que_van_solos(self):
        for orden, texto in ((("--solo-vigilancia", "--tor", "--pivot", "--fuentes", "foros"), ""), (("--diario", "--tor", "-f", "x"), ""),
                             (("--emails-file", "c.csv", "--tor", "--fecha-corte", "15/01/2026"), ""), (("--reanudar", "x", "-f", "x"), ""),
                             (("-d", A, "--all", "--tor"), ""), (("--diario", "--all"), "--all"), (("--diario", "--pivot"), "--pivot"),
                             (("--solo-vigilancia", "-d", A), "-d/-f"), (("--emails-file", "c.csv", "--diario"), "lanzar: --diario")):
            with self.subTest(orden), mock.patch.object(main.ui, "warn") as warn:
                argumentos.avisar_sin_efecto(argumentos.parse_args(list(orden)))
                self.assertIn(texto, " ".join(c.args[0] for c in warn.call_args_list))
                self.assertEqual(warn.call_count, int(bool(texto)))


class Documentacion(unittest.TestCase):
    def test_los_consejos_de_instalacion_son_los_de_la_guia(self):
        consejos = " ".join(f["fix"] for f in diagnostics.analyze_tools()) + leer("install.sh")
        for paquete in ("subfinder", "exploitdb"):
            self.assertNotRegex(consejos, rf"apt install {paquete}")
            self.assertIn(f"brew install {paquete}", consejos)
        self.assertIn("### Herramientas externas", leer("docs", "GUIA.md"))

    def test_lo_que_dice_es_lo_que_pasa(self):
        versiones = re.findall(r'"(3\.\d+)"', re.search(r"python: \[.*\]", leer(".github", "workflows", "pruebas.yml")).group())
        for doc in ("GUIA.md", "OPERACION.md"):
            frase = re.search(r"en Python (3\.\d+(?:(?:, | y )3\.\d+)+)", leer("docs", doc)).group(1)
            self.assertEqual(re.findall(r"3\.\d+", frase), versiones, doc)
        self.assertNotIn("PARA_LA_IA.md`, que está al lado", leer("README.md"))
        self.assertIn('# PASTES_GIST="0"', leer(".env.example"))
        for cron in re.findall(r"^\d+ \d+ .*>> outputs/.*$", leer("docs", "GUIA.md"), re.M):
            self.assertIn("mkdir -p outputs", cron)

    def test_las_pruebas_no_dependen_del_env_de_cada_uno(self):
        r = subprocess.run([sys.executable, "-m", "unittest", "test_persona_nueva.RedSinMirar"], cwd=os.path.join(RAIZ, "tests"),
                           capture_output=True, text=True, timeout=60, env={**os.environ, "COMPROBAR_RED": "0"})
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
