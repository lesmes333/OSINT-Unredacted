#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Pruebas de la plataforma: hooks de git, instalación, tiempos, salud y copias,
avisos, dominios parecidos, y dos módulos que no tenían ninguna (comparación con el
escaneo anterior e informe HTML). Sin red: DNS, Teams y SMTP se simulan.
"""

import datetime as dt
import json
import os
import re
import shutil
import smtplib
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)

import requests  # noqa: E402

from scripts.modules import avisos, diffing, dominios_parecidos as dp, estado, salud, tiempos  # noqa: E402
from scripts.modules.intel_store import IntelStore  # noqa: E402

# Partidos para que el propio repositorio no contenga nada con forma de secreto.
TOKEN = "ghp_" + "a1B2" * 10
CLAVE_AWS = "AKIA" + "ABCDEFGH12345678"


class ConCarpeta(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)


def entorno(**valores):
    """Entorno sin ninguna variable propia de la herramienta más las indicadas."""
    limpio = {k: v for k, v in os.environ.items()
              if not k.startswith(("AVISOS_", "DOMINIOS_", "INTEL_", "OSINT_", "GIT_", "DNS_"))}
    return mock.patch.dict(os.environ, {**limpio, **valores}, clear=True)


# ============================================================
# Hooks de git
# ============================================================
class ConRepo(ConCarpeta):
    """Un repositorio de prueba con los hooks a mano."""

    def setUp(self):
        super().setUp()
        p = entorno(HOME=self.d, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        p.start()
        self.addCleanup(p.stop)
        self.repo = os.path.join(self.d, "repo")
        self.git("init", "-q", "-b", "main", self.repo, cwd=self.d)
        self.git("config", "user.email", "prueba@ejemplo.com")
        self.git("config", "user.name", "Prueba")
        os.makedirs(os.path.join(self.repo, "scripts"))
        shutil.copytree(os.path.join(RAIZ, "scripts", "hooks"), os.path.join(self.repo, "scripts", "hooks"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copy(os.path.join(RAIZ, "install.sh"), self.repo)

    def git(self, *args, cwd=None, bien=True):
        r = subprocess.run(["git", *args], cwd=cwd or self.repo, capture_output=True, text=True)
        if bien:
            self.assertEqual(r.returncode, 0, r.stderr)
        return r

    def instalar(self, lista="# términos\nacme\n"):
        if lista is not None:
            self.escribe(".privado.txt", lista)
        return subprocess.run(["bash", "install.sh", "--solo-hooks"], cwd=self.repo, capture_output=True, text=True)

    def escribe(self, nombre, texto):
        ruta = os.path.join(self.repo, nombre)
        os.makedirs(os.path.dirname(ruta), exist_ok=True)
        with open(ruta, "w", encoding="utf-8") as fh:
            fh.write(texto)

    def confirma(self, nombre, texto, mensaje="cambio"):
        self.escribe(nombre, texto)
        self.git("add", "-f", "--", nombre)
        r = self.git("commit", "-qm", mensaje, bien=False)
        if r.returncode:
            self.git("reset", "-q", bien=False)
        return r

    def _remoto(self):
        self.git("init", "-q", "--bare", os.path.join(self.d, "remoto.git"), cwd=self.d)
        self.git("remote", "add", "origin", os.path.join(self.d, "remoto.git"))


@unittest.skipUnless(shutil.which("git"), "hace falta git")
class TestHooks(ConRepo):
    def test_un_commit_normal_pasa(self):
        self.assertEqual(self.instalar().returncode, 0)
        r = self.confirma("a.py", "x = 1\n")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_sin_lista_bloquea_y_aun_asi_mira_los_ficheros_prohibidos(self):
        # El hook anterior salía con 0 si faltaba la lista, antes de mirar nada.
        self.assertIn("Falta .privado.txt", self.instalar(lista=None).stdout)
        r = self.confirma(".env", "A=1\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(".env: fichero de datos internos", r.stderr)
        self.assertIn("falta .privado.txt", r.stderr)
        self.assertNotEqual(self.confirma("a.py", "x = 1\n").returncode, 0)

    def test_lista_declarada_vacia_deja_pasar(self):
        self.instalar(lista="# sin términos\n")
        r = self.confirma("a.py", "x = 1\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("no tiene ningún término", r.stderr)

    def test_termino_privado_en_codigo_nombre_y_mensaje(self):
        self.instalar()
        r = self.confirma("a.py", "x = 1\n# servidor de ACME\n")
        self.assertIn("a.py:2: término privado (línea 2", r.stderr)
        self.assertNotIn("acme", r.stderr.lower())              # no repite el término
        self.assertIn("nombre de fichero", self.confirma("Acme.md", "x\n").stderr)
        self.assertIn("mensaje del commit", self.confirma("b.py", "y\n", "arreglo para acme").stderr)

    def test_linea_que_empieza_por_mas(self):
        # «++acme» añadida sale como «+++acme»: el hook anterior la tomaba por cabecera.
        self.instalar()
        self.assertNotEqual(self.confirma("a.txt", "++acme\n").returncode, 0)

    def test_marca_de_excepcion_solo_en_su_linea(self):
        self.instalar()
        self.assertEqual(self.confirma("a.py", "r = 'acme'  # privado:permitir\n").returncode, 0)
        self.assertNotEqual(self.confirma("b.py", "r = 'acme'  # privado:permitir\ns = 'acme'\n").returncode, 0)

    def test_secretos_sin_imprimirlos(self):
        self.instalar()
        for secreto in (TOKEN, CLAVE_AWS, "-----BEGIN RSA " + "PRIVATE KEY-----"):
            r = self.confirma("c.py", f"k = '{secreto}'\n")
            self.assertNotEqual(r.returncode, 0)
            self.assertNotIn(secreto, r.stderr)

    def test_expresion_invalida_bloquea(self):
        self.instalar(lista="acme\n(sin cerrar\n")
        self.assertIn("la línea 2 de .privado.txt no es", self.confirma("a.py", "x\n").stderr)

    def test_nombres_con_tildes_y_espacios(self):
        self.instalar()
        self.assertNotEqual(self.confirma("outputs/año nuevo.txt", "x\n").returncode, 0)
        self.assertEqual(self.confirma("año nuevo.txt", "x\n").returncode, 0)

    def test_pre_push_ve_lo_borrado_despues(self):
        self._remoto()
        self.confirma("a.py", "x = 1\n")
        self.confirma("b.py", "# acme\n")                       # sin hooks: como un --no-verify
        self.confirma("b.py", "# nada\n")
        self.instalar()
        r = self.git("push", "origin", "main", bien=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertRegex(r.stderr, r"commit [0-9a-f]{10}, b\.py:1: término privado")
        self.assertEqual(self.git("ls-remote", "origin").stdout, "")

    def test_pre_push_no_repite_lo_ya_publicado(self):
        self._remoto()
        self.confirma("b.py", "# acme\n")
        self.git("push", "-q", "origin", "main")
        self.instalar()
        self.confirma("c.py", "x = 1\n")
        r = self.git("push", "origin", "main", bien=False)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_pre_push_ve_lo_colado_en_una_fusion(self):
        self._remoto()
        self.confirma("a.py", "x = 1\n")
        self.git("push", "-q", "origin", "main")
        self.git("checkout", "-qb", "otra")
        self.confirma("a.py", "x = 2\n")
        self.git("checkout", "-q", "main")
        self.confirma("a.py", "x = 3\n")
        self.git("merge", "-q", "otra", bien=False)             # conflicto en a.py
        self.escribe("a.py", "x = 4  # acme\n")
        self.git("commit", "-qam", "fusión")
        self.instalar()
        self.assertIn("a.py:1: término privado", self.git("push", "origin", "main", bien=False).stderr)

    def test_instalar_guarda_el_hook_que_hubiera(self):
        self.escribe(".git/hooks/pre-commit", "#!/bin/sh\nexit 0\n")
        self.instalar()
        self.instalar()                                         # repetir no crea más copias
        guardados = [f for f in os.listdir(os.path.join(self.repo, ".git", "hooks")) if ".anterior-" in f]
        self.assertEqual(len(guardados), 1)

    def test_no_instala_en_silencio_si_git_usa_otra_carpeta(self):
        self.git("config", "core.hooksPath", "/otra")
        r = self.instalar()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("NO se instalan", r.stderr)


class TestRepositorio(unittest.TestCase):
    def test_openpyxl_y_todo_lo_directo_esta_en_el_bloqueo(self):
        with open(os.path.join(RAIZ, "requirements.lock.txt"), encoding="utf-8") as fh:
            fijadas = {re.sub(r"[-_.]+", "-", m.group(1)).lower(): m.group(2)
                       for m in re.finditer(r"(?m)^([\w.-]+)==([\w.]+) \\$", fh.read())}
        pedidas = salud._requisitos(os.path.join(RAIZ, "requirements.txt"))
        self.assertIn("openpyxl", [p[0] for p in pedidas])
        for nombre, minimo, _ in pedidas:
            fija = fijadas.get(re.sub(r"[-_.]+", "-", nombre).lower())
            self.assertIsNotNone(fija, nombre)
            self.assertGreaterEqual(salud._version(fija), salud._version(minimo), nombre)

    def test_acciones_de_la_ci_fijadas_y_sin_permisos_de_escritura(self):
        carpeta = os.path.join(RAIZ, ".github", "workflows")
        for nombre in os.listdir(carpeta):
            with open(os.path.join(carpeta, nombre), encoding="utf-8") as fh:
                texto = fh.read()
            for uso in re.findall(r"uses:\s*(\S+)", texto):
                self.assertRegex(uso, r"@[0-9a-f]{40}$")
            self.assertRegex(texto, r"(?m)^permissions:\n  contents: read$")
            self.assertNotRegex(texto, r":\s*write\b|secrets\.|pull_request_target")


# ============================================================
# Tiempos
# ============================================================
class TestTiempos(ConCarpeta):
    def setUp(self):
        super().setUp()
        self.ahora = 100.0
        self.c = tiempos.Cronometro(reloj=lambda: self.ahora)

    def test_el_total_es_el_reloj_y_no_la_suma(self):
        with self.c.fase("fuera"):
            self.ahora += 10
            with self.c.fase("dentro", "ejemplo.com"):          # solapada: no cuenta dos veces
                self.ahora += 20
        self.ahora += 5
        r = self.c.resumen()
        self.assertEqual((r["total_s"], r["sin_medir_s"]), (35.0, 5.0))
        self.assertEqual([f["segundos"] for f in r["fases"]], [30.0, 20.0])

    def test_hilos_a_la_vez(self):
        c = tiempos.Cronometro()

        def _tarea(i):
            with c.fase(f"f{i}"):
                time.sleep(0.05)
        hilos = [threading.Thread(target=_tarea, args=(i,)) for i in range(20)]
        [h.start() for h in hilos]
        [h.join() for h in hilos]
        r = c.resumen()
        self.assertEqual(len(r["fases"]), 20)
        self.assertLess(r["total_s"], 0.9)                      # la suma sería 1 s

    def test_agotado_error_y_abandonada(self):
        with self.assertRaises(ValueError):
            with self.c.fase("rota"):
                raise ValueError("https://api.ejemplo.com/?key=secreta")
        with self.c.fase("lenta", presupuesto=5):
            self.ahora += 6
        abierta = self.c.fase("colgada")
        abierta.__enter__()
        r = self.c.resumen()
        por = {f["fase"]: f for f in r["fases"]}
        self.assertEqual(por["rota"]["error"], "ValueError")
        self.assertTrue(por["lenta"]["agotado"])
        self.assertTrue(por["colgada"]["sin_terminar"])
        self.assertNotIn("secreta", json.dumps(r))
        t = tiempos.tabla(r, maximo=1)                          # las problemáticas salen aunque sean cortas
        for esperado in ("AGOTÓ SU TIEMPO", "falló (ValueError)", "no había terminado"):
            self.assertIn(esperado, t)

    def test_guarda_y_compara_con_el_anterior(self):
        with mock.patch.object(tiempos, "resumen", return_value={
                "total_s": 60, "sin_medir_s": 0, "fases": [{"fase": "dns", "dominio": "", "segundos": 50.0}]}):
            tiempos.cerrar(self.d)
        with mock.patch.object(tiempos, "resumen", return_value={
                "total_s": 400, "sin_medir_s": 0, "fases": [{"fase": "dns", "dominio": "", "segundos": 390.0}]}):
            t = tiempos.cerrar(self.d)
        self.assertIn("antes 50,0 s", t)
        self.assertIn("6 min 40 s", t)
        self.assertEqual(tiempos.leer(os.path.join(self.d, "tiempos.json"))["total_s"], 400)
        self.assertEqual(tiempos.leer(os.path.join(self.d, "tiempos_anterior.json"))["total_s"], 60)


# ============================================================
# Salud y copia de intel.db
# ============================================================
class ConBase(ConCarpeta):
    def _base(self, n):
        ruta = os.path.join(self.d, "intel.db")
        if os.path.exists(ruta):
            os.unlink(ruta)
        with IntelStore(self.d) as st:
            st.conn.executemany("INSERT INTO entities(id,type,value,first_seen,last_seen) VALUES(?,?,?,'a','a')",
                                [(str(i), "ip", str(i)) for i in range(n)])
            st.conn.commit()

    def _copia_vieja(self, i):
        c = os.path.join(self.d, salud.CARPETA_COPIAS)
        os.makedirs(c, exist_ok=True)
        ruta = os.path.join(c, f"intel_2026010{i}-000000.db")
        shutil.copy(os.path.join(self.d, "intel.db"), ruta)
        return ruta


class TestSalud(ConBase):
    def test_disco(self):
        for libre, esperado in ((100, salud.BIEN), (2.4, salud.AVISO), (0.1, salud.ERROR)):
            uso = mock.Mock(total=24 * salud.GB, used=int((24 - libre) * salud.GB), free=int(libre * salud.GB))
            with entorno(), mock.patch.object(salud.shutil, "disk_usage", return_value=uso):
                self.assertEqual(salud.disco(os.path.join(self.d, "aun", "no", "existe"))["estado"], esperado)

    def test_claves_sin_valores(self):
        with entorno(SHODAN_API_KEY="valor-secreto-1"):
            res = {"filas": salud.claves()}
            t = salud.texto(res)
        self.assertNotIn("valor-secreto-1", t)
        self.assertNotIn("valor-secreto-1", json.dumps(res))
        self.assertIn("Sin clave:", t)

    def test_versiones_antiguas_y_ausentes(self):
        ruta = os.path.join(self.d, "r.txt")
        with open(ruta, "w", encoding="utf-8") as fh:
            fh.write("uno>=2.9.2\ndos>=1.0\n#  OPCIONALES\ntres==0.1.0\ncuatro>=2.10\n")
        instaladas = {"uno": "2.8.0", "cuatro": "2.10.0"}

        def _v(n):
            if n not in instaladas:
                raise salud.metadata.PackageNotFoundError(n)
            return instaladas[n]
        with mock.patch.object(salud.metadata, "version", _v):
            filas = salud.dependencias(ruta)
        self.assertEqual([(f["estado"], f["detalle"].split(": ")[1]) for f in filas],
                         [("error", "dos"), ("aviso", "uno 2.8.0 (mínimo 2.9.2)"), ("aviso", "tres")])

    def test_un_puerto_que_no_es_tor_no_vale(self):
        for respuesta, esperado in ((b"\x05\x00", salud.BIEN), (b"HT", salud.AVISO)):
            s = mock.MagicMock()
            s.__enter__.return_value.recv.return_value = respuesta
            with mock.patch.object(salud.socket, "create_connection", return_value=s):
                self.assertEqual(salud.tor()["estado"], esperado)

    def test_copia_con_escritura_a_medias_y_retencion(self):
        self._base(50)
        viejas = [self._copia_vieja(i) for i in range(1, 6)]
        ajeno = os.path.join(self.d, salud.CARPETA_COPIAS, "intel_importante.db")
        shutil.copy(viejas[0], ajeno)
        otra = sqlite3.connect(os.path.join(self.d, "intel.db"))    # transacción abierta en otro proceso
        otra.execute("INSERT INTO entities(id,type,value,first_seen,last_seen) VALUES('z','ip','z','a','a')")
        with entorno():
            r = salud.copiar_intel(self.d, conservar=3)
        otra.rollback()
        otra.close()
        self.assertEqual((r["status"], r["entidades"], r["borradas"]), ("ok", 50, 3), r)
        self.assertEqual(stat.S_IMODE(os.stat(r["ruta"]).st_mode), 0o600)
        self.assertTrue(r["mismo_disco"])
        self.assertTrue(os.path.exists(ajeno))                      # solo borra lo suyo
        self.assertEqual([f for f in os.listdir(os.path.dirname(ajeno)) if "tmp" in f], [])

    def test_si_la_base_se_vacia_no_se_borran_las_copias_buenas(self):
        self._base(50)
        viejas = [self._copia_vieja(i) for i in range(1, 6)]
        self._base(2)
        with entorno():
            r = salud.copiar_intel(self.d, conservar=1)
        self.assertIn("puede haberse perdido", r["aviso"])
        self.assertTrue(all(os.path.exists(v) for v in viejas))

    def test_base_danada(self):
        self._base(500)
        with open(os.path.join(self.d, "intel.db"), "r+b") as fh:
            fh.seek(4096)
            fh.write(b"\xff" * 8192)
        with entorno():
            self.assertEqual(salud.base_historica(self.d)["estado"], salud.ERROR)
            r = salud.copiar_intel(self.d)
        self.assertEqual(r["status"], "error")
        self.assertEqual(os.listdir(os.path.join(self.d, salud.CARPETA_COPIAS)), [])


# ============================================================
# Avisos
# ============================================================
URL = "https://prod-1.westeurope.logic.azure.com/workflows/x/triggers/manual/paths/invoke?sig=" + "Zz9" * 8


def cambio(titulo="Usuarios con credenciales robadas: 300 → 110", clave="infostealer_usuarios", sev="alta", **k):
    return {"severidad": sev, "categoria": "c", "titulo": titulo, "detalle": "detalle interno", "clave": clave,
            "evidencia": [], **k}


class TestAvisos(ConCarpeta):
    def _env(self, **k):
        return entorno(**{"AVISOS_MODO": "enviar", "AVISOS_TEAMS_WEBHOOK": URL, "AVISOS_LATIDO_DIAS": "0", **k})

    def _manda(self, cambios, codigo=202, **env):
        """Devuelve (resultado, textos de las tarjetas enviadas)."""
        with self._env(**env), mock.patch.object(avisos.requests, "post") as post:
            if isinstance(codigo, Exception):
                post.side_effect = codigo
            else:
                post.return_value = mock.Mock(status_code=codigo)
            r = avisos.notificar(avisos.desde_cambios(cambios, "ejemplo.com", "outputs/x.html"), self.d)
        return r, [c.kwargs["data"].decode() for c in post.call_args_list]

    def test_apagado_por_defecto(self):
        with entorno(AVISOS_TEAMS_WEBHOOK=URL), mock.patch.object(avisos.requests, "post") as post:
            r = avisos.notificar(avisos.desde_cambios([cambio()]), self.d)
        self.assertEqual(r["status"], "apagado")
        post.assert_not_called()
        self.assertEqual(os.listdir(self.d), [])

    def test_prueba_imprime_y_no_marca_nada(self):
        salida = []
        with self._env(AVISOS_MODO="prueba"), mock.patch.object(avisos.requests, "post") as post:
            avisos.notificar(avisos.desde_cambios([cambio()]), self.d, imprimir=salida.append)
        post.assert_not_called()
        self.assertIn("110", salida[0])
        self.assertEqual(len(self._manda([cambio()])[1]), 1)        # sigue pendiente de avisar

    def test_agrupa_y_no_repite(self):
        dos = [cambio(), cambio("Alarma nueva 77 (HIGH)", "incidente:77")]
        r, enviados = self._manda(dos)
        self.assertEqual((r["status"], r["nuevos"], len(enviados)), ("ok", 2, 1))
        # La pasada diaria lo compara con otra base: 100 → 110 es el mismo hecho.
        r, enviados = self._manda([cambio("Usuarios con credenciales robadas: 100 → 110"), dos[1]])
        self.assertEqual((r["status"], enviados), ("sin_novedades", []))

    def test_misma_clave_con_otro_contenido_si_se_avisa(self):
        m = "2 mención(es) nueva(s)"
        self._manda([cambio(m, "menciones", evidencia=["foro: a"])])
        self.assertEqual(len(self._manda([cambio(m, "menciones", evidencia=["foro: b"])])[1]), 1)
        self.assertEqual(len(self._manda([cambio("Usuarios con credenciales robadas: 110 → 311")])[1]), 1)

    def test_lo_no_entregado_se_reintenta_otro_dia(self):
        # Al día siguiente la comparación ya no trae ese cambio: si no se guardara, se perdería.
        for fallo in (500, requests.ConnectionError("fallo en " + URL)):
            r, _ = self._manda([cambio()], codigo=fallo)
            self.assertEqual(r["status"], "error")
            self.assertNotIn("sig=", json.dumps(r))
        r, enviados = self._manda([])
        self.assertEqual((r["status"], len(enviados)), ("ok", 1))
        self.assertIn("110", enviados[0])
        self.assertEqual(self._manda([])[1], [])

    def test_sin_datos_personales_ni_claves(self):
        c = cambio("Alarma: ana.perez@ejemplo.com:Verano2024 llamó al +34 600 111 222, password=Hola123", "incidente:1",
                   evidencia=["ana.perez@ejemplo.com:Verano2024"])
        v = cambio("«Ana Pérez» aparece en 3 sitio(s) nuevos", "vigilancia:ana pérez", "critica",
                   evidencia=["foro · 01/01/2026"])
        _, (t,) = self._manda([c, v])
        with open(os.path.join(self.d, avisos.ESTADO), encoding="utf-8") as fh:
            guardado = fh.read()
        for texto in (t, guardado):
            for dato in ("ana.perez", "Pérez", "Verano2024", "600 111", "Hola123", "detalle interno"):
                self.assertNotIn(dato.lower(), texto.lower())
        self.assertIn("lista de vigilancia aparece en 3 sitio(s)", t)

    def test_limpiar_no_estropea_texto_normal(self):
        for t in ("formato at ejemplo.com", "nginx 1.18.0: 5 CVE(s) no vistos antes", "La IP propia 203.0.113.7 denunciada",
                  "Equipos infectados: 2 → 3"):
            self.assertEqual(avisos.limpiar(t), t)

    def test_un_titulo_ajeno_no_cuela_un_enlace(self):
        _, (t,) = self._manda([cambio("[pulsa aquí](https://malo.ejemplo) ya", "software:x")])
        cuerpo = json.loads(t)["attachments"][0]["content"]["body"]
        self.assertTrue(all(b["type"] == "RichTextBlock" for b in cuerpo))

    def test_misma_ip_en_dos_dominios_una_linea(self):
        a = avisos._agrupar(avisos.desde_cambios([cambio("La IP propia 203.0.113.7 denunciada", "ip_atacante:203.0.113.7",
                                                         "critica", dominio=d) for d in ("uno.com", "dos.com")]))
        self.assertEqual([x["dominio"] for x in a], ["uno.com, dos.com"])
        self.assertEqual((a[0]["equipo"], a[0]["plazo"]), ("Sistemas", "HOY"))

    def test_url_ajena_no_recibe_nada(self):
        for mala in ("http://prod.logic.azure.com/x", "https://malo.ejemplo/x", "https://logic.azure.com.malo.ejemplo/x"):
            r, enviados = self._manda([cambio()], AVISOS_TEAMS_WEBHOOK=mala)
            self.assertEqual((r["status"], enviados), ("error", []))

    def test_tarjeta_dentro_del_limite_de_teams(self):
        muchos = [cambio("ñ" * 210 + str(i), f"software:{i}") for i in range(60)]
        with mock.patch.object(avisos, "MAX_LINEAS", 60):
            _, (t,) = self._manda(muchos)
        self.assertLessEqual(len(t.encode()), avisos.MAX_BYTES_TEAMS + 500)
        self.assertIn("no cabía entero", t)

    def test_latido_dice_lo_que_no_se_comprobo(self):
        threat = {"shodan": {"status": "error", "consulta": estado.consulta(estado.NO_COMPROBADO, "HTTP 429")},
                  "ipinfo": {"consulta": estado.consulta(estado.OK)},
                  "darkweb": {"dark_sources": {"foros": {"consulta": estado.consulta(estado.PARCIAL)}}}}
        with self._env(AVISOS_LATIDO_DIAS="7"), mock.patch.object(avisos.requests, "post",
                                                                  return_value=mock.Mock(status_code=202)) as post:
            for _ in range(2):
                avisos.notificar([], self.d, avisos.sin_comprobar(threat))
        self.assertEqual(post.call_count, 1)
        t = post.call_args.kwargs["data"].decode()
        self.assertIn("sin novedades", t)
        self.assertIn("foros, shodan", t)

    def test_estado_danado_no_calla(self):
        with open(os.path.join(self.d, avisos.ESTADO), "w", encoding="utf-8") as fh:
            fh.write('{"avisado": ')
        self.assertEqual(len(self._manda([cambio()])[1]), 1)

    def _correo(self, smtp, **env):
        with entorno(AVISOS_MODO="enviar", AVISOS_SMTP_HOST="smtp.ejemplo.com", AVISOS_CORREO_DE="osint@ejemplo.com",
                     AVISOS_CORREO_PARA="seguridad@ejemplo.com", AVISOS_LATIDO_DIAS="0", **env), \
                mock.patch.object(avisos.smtplib, "SMTP", return_value=smtp):
            return avisos.notificar(avisos.desde_cambios([cambio()]), self.d)

    def test_correo_nunca_sin_cifrar(self):
        smtp = mock.MagicMock()
        smtp.__enter__.return_value = smtp
        smtp.starttls.side_effect = smtplib.SMTPNotSupportedError("sin STARTTLS")
        r = self._correo(smtp, AVISOS_SMTP_USER="u", AVISOS_SMTP_PASSWORD="p")
        self.assertEqual(r["canales"], {"correo": "SMTPNotSupportedError"})
        smtp.login.assert_not_called()
        smtp.send_message.assert_not_called()

    def test_correo_enviado(self):
        smtp = mock.MagicMock()
        smtp.__enter__.return_value = smtp
        smtp.send_message.return_value = {}
        self.assertEqual(self._correo(smtp)["status"], "ok")
        self.assertIn("110", smtp.send_message.call_args.args[0].get_content())


# ============================================================
# Dominios parecidos
# ============================================================
class _DnsFalso:
    """Registros por nombre; lo que no está no existe. `mudos` no contestan."""

    def __init__(self, registros, mudos=(), rotos=()):
        self.registros, self.mudos, self.rotos = registros, set(mudos), set(rotos)

    def __call__(self, _limite):
        return self

    def preguntar(self, nombre, tipo):
        if nombre in self.mudos:
            return dp.SIN_RESPUESTA, []
        if nombre in self.rotos:
            return dp.ROTO, []
        if nombre in self.registros:
            return dp.REGISTRADO, self.registros[nombre].get(tipo, [])
        return dp.LIBRE, []


class TestVariantes(unittest.TestCase):
    def test_tipos_pedidos(self):
        por = {v["dominio"]: v["tipo"] for v in dp.variantes("acme.com")}
        for d, t in {"ame.com": "letra omitida", "accme.com": "letra repetida", "amce.com": "letras cambiadas de sitio",
                     "acrne.com": "caracteres parecidos", "acnme.com": None, "acne.com": None, "acme.es": "otra terminación",
                     "acme-login.com": "palabra añadida", "pagoacme.com": "palabra añadida", "ac-me.com": "guion",
                     "axme.com": "tecla vecina"}.items():
            if t:
                self.assertEqual(por.get(d), t, d)
        self.assertIn("аcme.com".encode("idna").decode(), por)      # la «а» es cirílica

    def test_excluye_los_propios_y_todas_son_validas(self):
        v = [x["dominio"] for x in dp.variantes("acme.com", propios=["acme.es", "app.acme-app.com"])]
        self.assertFalse({"acme.com", "acme.es", "acme-app.com"} & set(v))
        self.assertEqual(len(v), len(set(v)))
        self.assertFalse([d for d in v if re.search(r"(^|\.)-|-\.|\.\.", d)])

    def test_terminacion_compuesta(self):
        self.assertEqual(dp.separar("app.acme.com.es"), ("acme", "com.es"))
        self.assertIn("acme-pago.com.es", [x["dominio"] for x in dp.variantes("acme.com.es")])


class TestDominiosParecidos(ConCarpeta):
    LOGIN = {"NS": ["ns1.dns.ejemplo."], "MX": ["10 mx.ejemplo."], "A": ["198.51.100.7"]}

    def _pasa(self, registros, mudos=(), rotos=(), revisados=None, **env):
        with entorno(**env), mock.patch.object(dp, "_Dns", _DnsFalso(registros, mudos, rotos)), \
                mock.patch.object(dp.requests, "get", side_effect=AssertionError("no debe salir a Internet")):
            return dp.ejecutar("acme.com", self.d, ips_propias=["203.0.113.7"],
                               revisados=revisados or os.path.join(self.d, "no.txt"))

    def test_primera_pasada_no_avisa_y_la_segunda_solo_de_lo_nuevo(self):
        viejo = {"acme.es": {"NS": ["ns1.ejemplo."]}}
        r = self._pasa(viejo)
        self.assertTrue(r["primera_pasada"])
        self.assertEqual((r["status"], dp.a_cambios(r), len(r["registrados"])), ("success", [], 1))
        r = self._pasa({**viejo, "acme-login.com": self.LOGIN})
        self.assertEqual(r["nuevos"], ["acme-login.com"])
        (c,) = dp.a_cambios(r)
        self.assertEqual((c["severidad"], c["clave"]), ("alta", "dominio_parecido:acme-login.com"))
        self.assertEqual(self._pasa({**viejo, "acme-login.com": self.LOGIN})["nuevos"], ["acme-login.com"])  # una semana

    def test_lo_que_no_contesto_antes_no_es_nuevo(self):
        r = self._pasa({}, mudos=["acme-login.com"])
        self.assertEqual((r["status"], r["sin_comprobar"], r["consulta"]["estado"]), ("partial", 1, estado.PARCIAL))
        r = self._pasa({"acme-login.com": self.LOGIN})
        self.assertEqual((r["nuevos"], len(r["registrados"])), ([], 1))

    def test_un_corte_de_dns_no_es_cero(self):
        azar = mock.patch.object(dp.random, "choices", return_value=["x"])
        todos = [f"qx.{t}" for t in dp.TERMINACIONES]
        with azar:
            r = self._pasa({}, mudos=todos)
        self.assertEqual((r["status"], estado.comprobado(r)), ("error", False))
        self.assertFalse(os.path.exists(os.path.join(self.d, dp.FICHERO)))     # no fija una referencia falsa
        self.assertIn("Sin comprobar", dp.a_markdown(r))

    def test_terminacion_que_contesta_a_todo(self):
        with mock.patch.object(dp.random, "choices", return_value=["x"]):
            r = self._pasa({"qx.live": {}, "acme.live": self.LOGIN})
        self.assertEqual(r["registrados"], [])
        self.assertIn("live", r["consulta"]["motivo"])

    def test_empieza_a_tener_correo(self):
        sin = {"acme-login.com": {"NS": ["ns1.ejemplo."], "MX": ["0 ."]}}      # MX nulo: no admite correo
        self.assertEqual(self._pasa(sin)["registrados"][0]["mx"], [])
        self.assertEqual(self._pasa({"acme-login.com": self.LOGIN})["con_correo_nuevo"], ["acme-login.com"])

    def test_revisados_y_propios(self):
        self._pasa({})
        ruta = os.path.join(self.d, "rev.txt")
        with open(ruta, "w", encoding="utf-8") as fh:
            fh.write("acme-login.com  # empresa de otro sector\n")
        r = self._pasa({"acme-login.com": self.LOGIN, "acme.es": {"A": ["203.0.113.7"]}}, revisados=ruta)
        self.assertEqual(r["nuevos"], ["acme.es"])
        self.assertIn("probablemente es nuestro", " ".join(r["registrados"][-1]["motivos"]))

    def test_muchos_servfail_no_cuentan_como_comprobados(self):
        rotos = [v["dominio"] for v in dp.variantes("acme.com")][:100]
        self.assertEqual(self._pasa({}, rotos=rotos)["sin_comprobar"], 100)
        self.assertEqual(self._pasa({}, rotos=rotos[:3])["sin_comprobar"], 0)

    def test_tope_visible(self):
        r = self._pasa({}, DOMINIOS_PARECIDOS_MAX="50")
        self.assertEqual((r["comprobadas"], r["status"]), (50, "partial"))
        self.assertIn("fuera del tope", r["consulta"]["motivo"])

    def test_no_usa_resolutores_que_ocultan_lo_malicioso(self):
        with entorno(DNS_SERVERS="9.9.9.9,1.1.1.1"):
            self.assertEqual(dp._Dns(0).servidores, ["9.9.9.10", "1.1.1.1"])

    def test_estados_del_dns(self):
        import dns.exception
        import dns.resolver
        cliente = dp._Dns(time.monotonic() + 60)
        for error, esperado in ((dns.resolver.NXDOMAIN(), dp.LIBRE), (dns.resolver.NoAnswer(), dp.REGISTRADO),
                                (dns.resolver.NoNameservers(), dp.ROTO), (dns.exception.Timeout(), dp.SIN_RESPUESTA)):
            with mock.patch.object(dp._Dns, "_resolver") as r:
                r.return_value.resolve.side_effect = error
                self.assertEqual(cliente.preguntar("x.ejemplo", "NS")[0], esperado)
        with mock.patch.object(dp._Dns, "_resolver") as r:
            self.assertEqual(dp._Dns(time.monotonic() - 1).preguntar("x.ejemplo", "NS")[0], dp.SIN_RESPUESTA)
            r.assert_not_called()

    def test_la_portada_no_visita_direcciones_internas(self):
        with mock.patch("urllib3.HTTPSConnectionPool") as a, mock.patch("urllib3.HTTPConnectionPool") as b:
            self.assertEqual(dp._portada("acme-login.com", ["10.0.0.5", "127.0.0.1", "169.254.169.254"], "acme"), {})
        a.assert_not_called()
        b.assert_not_called()

    def test_puntuacion(self):
        f = {"tipo": "palabra añadida", "mx": ["mx"], "ips": ["198.51.100.7"]}
        hoy = dt.date(2026, 12, 24)
        reciente = dp.puntuar({**f, "creado": "2026-12-20"}, "acme", hoy)[0]
        antiguo = dp.puntuar({**f, "creado": "2010-01-01"}, "acme", hoy)[0]
        self.assertGreater(reciente, dp.puntuar(f, "acme", hoy)[0])
        self.assertLess(antiguo, dp.puntuar(f, "acme", hoy)[0])


# ============================================================
# Módulos que no tenían pruebas (ROB-9)
# ============================================================
class TestDiffing(ConCarpeta):
    def _informe(self, nombre, dias, **datos):
        carpeta = os.path.join(self.d, f"ejemplo_com_{nombre}")
        os.makedirs(carpeta)
        ruta = os.path.join(carpeta, f"ejemplo_com_activos_{nombre}.json")
        cuando = time.time() - dias * 86400
        if "crudo" not in datos:
            datos["timestamp"] = self._ts(cuando)
        with open(ruta, "w", encoding="utf-8") as fh:
            fh.write(datos["crudo"] if "crudo" in datos else json.dumps(datos))
        os.utime(ruta, (cuando, cuando))

    @staticmethod
    def _ts(cuando=None):
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(cuando))

    # Con la forma de un informe real: la fecha es la del escaneo (con una fija, los
    # informes «anteriores» quedaban en el futuro) y cada bloque lleva su `status`
    # (sin él se entiende que esa parte no se ejecutó, y no se compara).
    @classmethod
    def _datos(cls, subs, cves=(), puertos=(), **disc):
        return {"timestamp": cls._ts(), "discovery": {"subdomains": list(subs), **disc},
                "threat_intel": {"vulnerabilities": {"status": "success", "results": [
                                     {"technology": "servidor", "cves": [{"id": c} for c in cves]}]},
                                 "shodan": {"status": "ok", "ip": "203.0.113.7", "ports": list(puertos)}}}

    def test_sin_referencia(self):
        self.assertEqual(diffing.compute(self._datos(["a"]), self.d, "ejemplo_com")["status"], "sin_referencia")

    def test_altas_y_bajas_contra_el_ultimo_de_otro_dia(self):
        self._informe("viejo", 9, **self._datos(["x.ejemplo.com"]))
        self._informe("bueno", 3, **self._datos(["a.ejemplo.com", "b.ejemplo.com"], ["CVE-2024-0001"], [443]))
        self._informe("hoy", 0, **self._datos(["a.ejemplo.com", "c.ejemplo.com"]))      # repetir no borra los cambios
        r = diffing.compute(self._datos(["a.ejemplo.com", "c.ejemplo.com"], ["CVE-2024-0001", "cve-2024-0002"], [443, 22]),
                            self.d, "ejemplo_com")
        self.assertEqual(r["subdominios_nuevos"], ["c.ejemplo.com"])
        self.assertEqual(r["subdominios_eliminados"], ["b.ejemplo.com"])
        self.assertEqual(r["cves_nuevos"], ["CVE-2024-0002"])
        self.assertEqual(r["puertos_nuevos"], ["203.0.113.7:22"])

    def test_un_json_truncado_no_deja_sin_comparacion(self):
        self._informe("bueno", 3, **self._datos(["a.ejemplo.com"]))
        self._informe("roto", 1, crudo='{"discovery": ')
        r = diffing.compute(self._datos(["a.ejemplo.com", "b.ejemplo.com"]), self.d, "ejemplo_com")
        self.assertEqual((r["status"], r["subdominios_nuevos"]), ("ok", ["b.ejemplo.com"]))

    def test_solo_los_cve_confirmados(self):
        self._informe("bueno", 3, **self._datos(["a.ejemplo.com"], ["CVE-2024-0001"]))
        hoy = self._datos(["a.ejemplo.com"], ["CVE-2024-0001"])
        v = hoy["threat_intel"]["vulnerabilities"]
        v["incibe_early_warning"] = [{"id": "CVE-2026-1111"}]
        v["results"][0]["cves_posibles"] = [{"id": "CVE-2026-2222"}]
        v["results"][0]["cves"][0]["description"] = "similar a CVE-2026-3333"
        r = diffing.compute(hoy, self.d, "ejemplo_com")
        self.assertEqual((r["cves_nuevos"], r["hay_cambios"]), ([], False))

    def test_ni_nuevo_lo_que_no_existe_ni_baja_lo_que_no_se_pudo_mirar(self):
        self._informe("bueno", 3, **self._datos(["a.ejemplo.com", "b.ejemplo.com", "c.ejemplo.com"], subdomain_sources={
            "b.ejemplo.com": ["crt.sh"], "c.ejemplo.com": ["crt.sh", "urlscan"]}))
        hoy = self._datos(["a.ejemplo.com", "z.ejemplo.com"], source_status={"crt.sh": "HTTP 502"},
                          inventario={"activos": [{"host": "z.ejemplo.com", "estado_dns": "nxdomain"}]})
        r = diffing.compute(hoy, self.d, "ejemplo_com")
        self.assertEqual((r["subdominios_nuevos"], r["subdominios_nuevos_sin_resolver"]), ([], ["z.ejemplo.com"]))
        self.assertEqual(r["subdominios_eliminados"], ["c.ejemplo.com"])


class TestInformeHtml(ConCarpeta):
    def test_contenido_hostil_no_se_ejecuta(self):
        from scripts.modules.report import ReportGenerator
        malo = "<script>alert(1)</script>"
        cambios = {"status": "ok", "hay_cambios": True, "subdominios_nuevos": [malo], "subdominios_eliminados": [],
                   "cves_nuevos": [], "puertos_nuevos": [], "previo_timestamp": malo,
                   "amenazas": {"cambios": [{**cambio(malo), "base": malo, "evidencia": [malo], "detalle": malo}],
                                "bases": {}, "sin_referencia": [], "no_ejecutadas": []}}
        with mock.patch("builtins.print"):
            rep = ReportGenerator(self.d, "ejemplo.com", timestamp="01-01-2026_10h00")
            ruta = rep.to_html({"subdomains": [malo], "total_subdomains": 1, "subdomain_sources": {malo: [malo]},
                                "dns_records": {"TXT": [malo]}}, {}, changes=cambios)
        ruta = ruta or [os.path.join(self.d, f) for f in os.listdir(self.d) if f.endswith(".html")][0]
        with open(ruta, encoding="utf-8") as fh:
            html = fh.read()
        self.assertIn("&lt;script&gt;alert(1)", html)
        self.assertNotIn(malo, html)


if __name__ == "__main__":
    unittest.main()
