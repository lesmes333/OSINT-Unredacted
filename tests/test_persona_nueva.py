"""Lo que se encuentra quien clona la herramienta y la usa por primera vez: instalar, contestar
a las preguntas, elegir carpeta y formatos. Sin red."""
import contextlib
import glob
import importlib.util
import io
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)
sys.path.insert(0, os.path.join(RAIZ, "tests"))

import main  # noqa: E402
import test_main as tm  # noqa: E402
from scripts.modules import argumentos, dns_hygiene, red, salud  # noqa: E402


class ConCarpeta(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = os.path.realpath(tmp.name)

    def escribir(self, ruta, texto, modo=0o644):
        ruta = os.path.join(self.dir, ruta)
        os.makedirs(os.path.dirname(ruta), exist_ok=True)
        with open(ruta, "w", encoding="utf-8") as fh:
            fh.write(texto)
        os.chmod(ruta, modo)
        return ruta


class Instalar(ConCarpeta):
    # python3 de pega: hasta que existe «arreglado», crea el entorno sin pip y falla, como en
    # Debian y Ubuntu sin python3-venv.
    PYTHON = """#!/bin/sh
[ "$1" = -m ] && [ "$2" = venv ] || exit 0
echo "$@" >> creados
for destino in "$@"; do :; done
case "$*" in *--clear*) rm -rf "$destino"/* ;; esac
mkdir -p "$destino/bin"
if [ -f arreglado ]; then sano=0; else sano=1; fi
[ -e "$destino/bin/python" ] || { printf '#!/bin/sh\\nexit %s\\n' $sano > "$destino/bin/python"; chmod +x "$destino/bin/python"; }
exit $sano
"""

    def instalar(self):
        r = subprocess.run(["/bin/bash", "install.sh", "--sin-hooks"], cwd=self.dir, capture_output=True, text=True, timeout=30,
                           env={**os.environ, "PATH": os.path.join(self.dir, "bin") + os.pathsep + os.environ["PATH"]})
        return r.returncode, r.stdout + r.stderr

    def setUp(self):
        super().setUp()
        shutil.copy(os.path.join(RAIZ, "install.sh"), self.dir)
        self.escribir(".env.example", "")
        self.escribir("bin/python3", self.PYTHON, 0o755)

    def veces(self):
        with open(os.path.join(self.dir, "creados"), encoding="utf-8") as fh:
            return len(fh.readlines())

    def test_se_recupera_de_un_entorno_a_medias(self):
        self.assertNotEqual(self.instalar()[0], 0)
        self.escribir("arreglado", "")
        codigo, salida = self.instalar()
        self.assertEqual(codigo, 0, salida)
        self.assertEqual(self.instalar()[0], 0)
        self.assertEqual(self.veces(), 2, "un entorno que funciona no se rehace")

    def test_no_vacia_la_carpeta_de_un_enlace(self):
        ajeno = self.escribir("otro/bin/python", "#!/bin/sh\nexit 1\n", 0o755)
        os.symlink("otro", os.path.join(self.dir, "venv"))
        self.escribir("arreglado", "")
        codigo, salida = self.instalar()
        self.assertEqual(codigo, 1)
        self.assertIn("enlace", salida)
        self.assertTrue(os.path.exists(ajeno))


@unittest.skipUnless(shutil.which("git"), "hace falta git")
class ListasPersonales(ConCarpeta):
    def test_git_no_ve_las_listas_que_propone_la_guia(self):
        shutil.copy(os.path.join(RAIZ, ".gitignore"), self.dir)
        entorno = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        subprocess.run(["git", "init", "-q"], cwd=self.dir, env=entorno, check=True)
        for nombre, ignorado in (("cuentas.csv", True), ("cuentas_enero.csv", True), ("datos/correos.txt", True), ("correos.xlsx", True),
                                 ("dominios.txt", True), ("targets.txt", True), ("tests/test_correos.py", False),
                                 ("scripts/modules/comprobar_correos.py", False), ("vigilancia.example.json", False)):
            r = subprocess.run(["git", "check-ignore", "-q", nombre], cwd=self.dir, env=entorno)
            self.assertEqual(r.returncode == 0, ignorado, nombre)


class Preguntas(unittest.TestCase):
    def test_respuestas(self):
        for respuestas, defecto, esperado in (
                (["sí"], False, True), (["SÍ"], False, True), (["si\u0301"], False, True), (["s"], False, True), (["Yes "], False, True),
                (["n"], True, False), (["No"], True, False), ([""], True, True), ([""], False, False),
                (["vale", "sí"], False, True), (["quizá", "no"], True, False), (["a", "b", "c"], False, False)):
            with mock.patch("builtins.input", side_effect=respuestas) as pregunta, contextlib.redirect_stdout(io.StringIO()):
                self.assertIs(argumentos.decide_phase(None, True, "? ", default=defecto), esperado, respuestas)
            self.assertEqual(pregunta.call_count, len(respuestas), respuestas)

    def test_la_ayuda_no_promete_de_mas(self):
        texto = io.StringIO()
        with contextlib.redirect_stdout(texto), self.assertRaises(SystemExit):
            main.parse_args(["-h"])
        ayuda = " ".join(texto.getvalue().split())
        self.assertNotIn("solo avisos/errores", ayuda)       # con -q siguen saliendo las tablas
        self.assertIn("El JSON se escribe siempre", ayuda)
        self.assertIn("sin permiso para escribir", ayuda)


class RedSinMirar(unittest.TestCase):
    def setUp(self):         # main carga el .env de quien pasa las pruebas, que puede tenerla a 0
        p = mock.patch.dict(os.environ, {"COMPROBAR_RED": "1"})
        p.start()
        self.addCleanup(p.stop)

    def test_no_se_da_por_buena(self):
        red._controles.cache_clear()
        self.addCleanup(red._controles.cache_clear)
        proxy = {"https": "http://proxy.example:3128"}
        for entorno, proxies in (({"COMPROBAR_RED": "0"}, {}), ({"COMPROBAR_RED": "1"}, proxy)):
            with mock.patch.dict(os.environ, entorno), mock.patch.object(red, "dns_fiable", return_value=""), \
                    mock.patch.object(red.socket, "create_connection", side_effect=socket.gaierror("no")), \
                    mock.patch.object(red.urllib.request, "getproxies", return_value=proxies):
                fila, = salud.red_y_dns()
            self.assertEqual(fila["estado"], salud.AVISO, entorno)
            self.assertIn("sin comprobar", fila["detalle"])
        # Con proxy y salida directa sí se ha mirado.
        with mock.patch.object(red, "_controles", return_value=(red.Visto(True),)), mock.patch.object(red, "dns_fiable", return_value=""), \
                mock.patch.object(red.urllib.request, "getproxies", return_value=proxy):
            self.assertEqual(salud.red_y_dns()[0]["estado"], salud.BIEN)


class Escaneo(tm.Ensayo):
    def test_carpeta_de_salida_que_no_vale(self):
        fichero = os.path.join(self.dir, "fichero")
        with open(fichero, "w", encoding="utf-8"):
            pass
        cerrada = os.path.join(self.dir, "cerrada")
        os.makedirs(cerrada, 0o555)
        casos = [fichero] + ([cerrada, os.path.join(cerrada, "sub")] if os.getuid() else [])      # a root no se le niega nada
        for self.out in casos:
            self.assertEqual(self.correr(dominios=(tm.A,)), main.SALIDA_PREVIA, self.out)
            self.assertIn("No se puede escribir en", self.salida)
        self.assertEqual(tm.Descubrimiento.creados, [])

    def test_sin_outputs_no_hay_aviso_de_permisos(self):
        with mock.patch.object(main, "__file__", os.path.join(self.dir, "main.py")), mock.patch.object(main.ui, "warn") as aviso:
            main._cerrar_permisos(os.path.join(self.dir, "outputs"))
        aviso.assert_not_called()

    def test_reanudar_respeta_el_cerrojo_de_su_carpeta(self):
        with mock.patch.object(main, "_fase_threat", side_effect=KeyboardInterrupt):
            self.assertEqual(self.correr(dominios=(tm.A,)), 130)
        carpeta, = glob.glob(os.path.join(self.out, "ejemplo_com_*"))
        otra = os.path.join(self.dir, "otra")
        # correr() pasa -o self.out; aquí se apunta a otra, como quien no lo escribe al reanudar.
        with main._turno(self.out), mock.patch.object(self, "out", otra):
            self.assertEqual(self.correr("--reanudar", carpeta + "/"), main.SALIDA_OCUPADO)
        self.assertFalse(glob.glob(os.path.join(carpeta, "*_informe_*")))
        mal = os.path.join(self.dir, "no", "existe")
        self.assertEqual(self.correr("--reanudar", mal), main.SALIDA_USO)
        self.assertFalse(os.path.exists(os.path.dirname(mal)))

    def test_formatos_sin_json(self):
        for vez in (1, 2):
            self.assertEqual(self.correr("--no-darkweb", "--formats", "html", dominios=(tm.A,)), 0, self.salida[-3000:])
            self.assertIn("Se escribe también el JSON", self.salida)
            self.assertTrue(os.path.isfile(os.path.join(self.out, "ULTIMO_INFORME.html")))
            if vez == 1:
                self.assertFalse(glob.glob(os.path.join(self.out, "ejemplo_com_*", "*_informe_*.md")))
                self.envejecer()
                tm.Descubrimiento.nombres = ("www", "api", "nuevo")
        self.assertEqual(self.de_hoy(tm.A)["changes_since_last_scan"]["subdominios_nuevos"], [f"nuevo.{tm.A}"])

    def _unificado(self, *extra):
        """Un escaneo sobre outputs/ del proyecto (de pega). Devuelve (código, guiones lanzados)."""
        self.out = os.path.join(self.dir, "outputs")
        hecho = subprocess.CompletedProcess([], 0, "", "")
        with mock.patch.object(main, "__file__", os.path.join(self.dir, "main.py")), \
                mock.patch("subprocess.run", return_value=hecho) as r:
            codigo = self.correr("--no-darkweb", *extra, dominios=(tm.A,))
        return codigo, [os.path.basename(c.args[0][1]) for c in r.call_args_list if "--fecha" in c.args[0]]

    def test_sin_higiene_no_se_pide_el_resumen_dns(self):
        self.assertEqual(self._unificado("--no-higiene"), (0, ["inventario_unificado.py"]))
        # Si otra pasada del día sí la hizo, el resumen se rehace.
        self.assertEqual(self._unificado(), (0, ["inventario_unificado.py", "resumen_dns.py"]))

    def test_una_higiene_que_falla_sigue_contando(self):
        with mock.patch.object(dns_hygiene, "analizar", side_effect=RuntimeError("roto")):
            self.assertEqual(self._unificado()[0], main.SALIDA_ERROR)
        self.assertIn("higiene DNS: roto", self.salida)

    def test_con_otra_carpeta_se_dice_que_no_hay_unificado(self):
        self.assertEqual(self.correr("--no-darkweb", dominios=(tm.A,)), 0)
        self.assertIn("El inventario unificado del día solo se hace en outputs/", self.salida)


class RutaConEspacios(ConCarpeta):
    def test_el_docker_de_pega_funciona(self):
        python = self.escribir("con espacio/python", f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', 0o755)
        spec = importlib.util.spec_from_file_location("fingerprint_con_espacios", os.path.join(RAIZ, "tests", "test_fingerprint.py"))
        modulo = importlib.util.module_from_spec(spec)
        with mock.patch.object(sys, "executable", python):
            spec.loader.exec_module(modulo)
            r = unittest.TestResult()
            modulo.TestLotes("test_agotar_el_tiempo_conserva_lo_hecho_y_no_es_exito").run(r)
        self.assertEqual((r.testsRun, r.failures, r.errors), (1, [], []))


if __name__ == "__main__":
    unittest.main()
