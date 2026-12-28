#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Pruebas finas de la vigilancia: lo que se perdía sin decirlo y lo que se afirmaba sin
saberlo en foros, sitios de ransomware, IntelX, comprobación de correos y lectura del
código. Sin red: todo es simulado y los nombres, inventados.

    python -m unittest tests.test_vigilancia_fina
"""

import hashlib
import json
import os
import sys
import tempfile
import time
import unittest
from datetime import date
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.modules import codigo_org, intel_store, menciones, personas, telegram_web  # noqa: E402
from scripts.modules import comprobar_correos as cc  # noqa: E402
from scripts.modules import darkweb_forums as df  # noqa: E402
from scripts.modules import darkweb_sources as ds  # noqa: E402
from scripts.modules import vigilancia as vig  # noqa: E402
from scripts.modules.ioc_extractor import ocultar_credenciales  # noqa: E402

D = "ejemplo.com"
DOMINIO = {"valor": D, "tipo": "dominio"}
CLAVE = "Verano2026"


def hit(texto, capa="telegram", termino=D, tipo="dominio", **kw):
    return vig._hit({"valor": termino, "tipo": tipo}, capa, kw.pop("fuente", capa), texto, [D], **kw)


class TestResalte(unittest.TestCase):
    """El sitio resalta lo buscado y parte «ana@ejemplo.com:clave» en etiquetas."""

    CASOS = (f"ana@<mark>{D}</mark>:{CLAVE}", f"ana<em>@{D}</em>:{CLAVE}", f"ana@<b>ejemplo</b>.<b>com</b>:{CLAVE}",
             f"https://panel.<mark>{D}</mark>/login:ana@<mark>{D}</mark>:{CLAVE}")

    def test_la_contrasena_se_tapa_y_se_cuenta_en_todas_las_fuentes(self):
        onion = "a" * 56 + ".onion"
        for caso in self.CASOS:
            p = f"<div><p>Lista de cuentas publicada hoy para todos los miembros {caso} y luego más texto</p></div>"
            foro = df._extract_forum_hits(p, [D], {"name": "F"}, "http://f.example/", False, D)
            paste = menciones._extract_hits(p, [D], "P", "http://p.example/")
            motor = ds._resultados_de_motor(f'<li><a href="http://{onion}/">Lista de hoy</a> {p}</li>', "M", "http://m.example/?q={q}", [D], D)
            tg = telegram_web._parse_telegram_messages(
                f'<div class="tgme_widget_message"><div class="tgme_widget_message_text">Lista {caso} fin</div></div>', "c")
            h = hit(tg[0]["text"])
            for fuente, hits, campo in (("foro", foro, "extracto"), ("paste", paste, "extracto"), ("motor", motor, "texto"), ("tg", [h], "extracto")):
                with self.subTest(fuente=fuente, caso=caso):
                    self.assertEqual([x["incluye_contrasena"] for x in hits], [True])
                    self.assertNotIn(CLAVE, hits[0][campo])

    def test_paginas_viejas_y_hostiles(self):
        frase = f"Vendo base de datos de {D} con todos los correos de sus clientes"
        for html in ("<p>" + frase + "</p>" + "<li>linea " * 6000, "<div>" + "<b>" * 4000 + frase, f"<div><p>Nueva víctima<b>{D}</b> publicada hoy por el grupo</p></div>",
                     f"<div><p>Dominio<span>{D}</span>Fecha 2026-12-01 filtrado hoy mismo</p></div>"):
            t = time.process_time()         # trabajo hecho, no reloj: la máquina puede estar ocupada
            self.assertEqual(len(menciones._extract_hits(html, [D], "P", "http://p.example/")), 1, html[:60])
            self.assertEqual(len(df._extract_forum_hits(html, [D], {"name": "F"}, "http://f.example/", False, D)), 1, html[:60])
            self.assertLess(time.process_time() - t, 10)

    def test_una_lista_sin_cerrar_no_esconde_la_contrasena(self):
        for t in ("li", "p", "dd", "td"):
            for cierre in ("", f"</{t}>"):
                h = (f"<div><{t}>Lista nueva ana@{D}:{CLAVE} publicada hoy en el foro para todos los miembros{cierre}"
                     f"<{t}>Hablando de {D} otra vez, qué web tan lenta tienen estos señores hoy{cierre}</div>")
                foro = df._extract_forum_hits(h, [D], {"name": "F"}, "http://f.example/", False, D)
                self.assertEqual([x["incluye_contrasena"] for x in foro], [True, False], (t, cierre))
                if t in ("li", "p"):
                    self.assertEqual([x["incluye_contrasena"] for x in menciones._extract_hits(h, [D], "P", "u")], [True, False], (t, cierre))

    def test_un_buscador_con_la_lista_sin_cerrar_da_cada_resultado_por_separado(self):
        uno, dos = "a" * 56 + ".onion", "b" * 56 + ".onion"
        h = f'<ul><li><a href="http://{uno}/">Lista de hoy</a> ana@{D}:{CLAVE}<li><a href="http://{dos}/">Otra web</a> Hablando de {D} con calma</ul>'
        r = ds._resultados_de_motor(h, "M", "http://m.example/?q={q}", [D], D)
        self.assertEqual([x["incluye_contrasena"] for x in r], [True, False])

    def test_se_cierra_como_un_navegador(self):
        for html, sale in (
                ("<ul><li>a<ul><li>b<li>c</ul><li>d</ul>", "<ul><li>a<ul><li>b</li><li>c</li></ul></li><li>d</li></ul>"),
                ("<p>a<div>b</div><p>c", "<p>a</p><div>b</div><p>c</p>"),
                ("<table><tr><td>a<td>b<tr><td><table><tr><td>c</table>d<td>e</table>",
                 "<table><tr><td>a</td><td>b</td></tr><tr><td><table><tr><td>c</td></tr></table>d</td><td>e</td></tr></table>"),
                ("<dl><dt>a<dd>b<dt>c</dl>", "<dl><dt>a</dt><dd>b</dd><dt>c</dt></dl>"),
                ("<ul><li><p>a</p></li><li>b</li></ul>", "<ul><li><p>a</p></li><li>b</li></ul>"),
                ("<LI class='x'>a<li>b <3 c<picture>d</picture>", '<li class="x">a</li><li>b &lt;3 c<picture>d</picture></li>')):
            self.assertEqual(str(menciones.abrir_pagina(html)), sale)

    def test_dos_campos_seguidos_no_se_pegan(self):
        p = f"<div><p>Cuentas nuevas de hoy: <span>{D}</span><span>Madrid</span> y otras muchas más</p></div>"
        self.assertEqual(len(menciones._extract_hits(p, [D], "P", "http://p.example/")), 1)


class TestNombres(unittest.TestCase):
    def test_victima_con_tildes_y_palabras_separadas(self):
        for dominio, titulo, descripcion, esperado in (
                ("ceramicas-perez.com", "Cerámicas Pérez S.L.", "", "marca"), ("ceramicasperez.com", "Cerámicas Pérez", "", "marca"),
                ("acme-corp.com", "Acme Corp", "", "marca"), ("optica.es", "Óptica", "", "marca"), ("xn--caa-8ma.es", "Cana", "", "marca"),
                ("acme-corp.com", "Acme Corp", "Web: acme-corp.com", "dominio"),
                ("acme-corp.com", "Acme Foods", "", ""), ("mart.es", "La mar te espera", "", ""), ("inform.es", "Informática Pérez", "", "")):
            with self.subTest(dominio=dominio, titulo=titulo):
                self.assertEqual(menciones.casar_victima("", titulo, descripcion, dominio), esperado)

    def test_una_letra_con_tilde_es_una_letra(self):
        for termino, texto, esperado in (
                ("mart", "Talleres Martínez S.L.", False), ("luc", "Lucía", False), ("acme", "acmeñ", False), ("ana", "Españana", False),
                (D, f"volcado {D}_dump", True), ("Muñoz", "Talleres Muñoz, S.L.", True),
                (D, f"数据库{D}泄露", True), (D, f"база{D} слив", True), ("мир", "Владимир", False)):
            with self.subTest(termino=termino, texto=texto):
                self.assertEqual(vig.aparece(texto, termino), esperado)

    def test_leaksites_con_entidades_html(self):
        pagina = {"estado": "leida", "sitio": {"group": "g", "url": "http://g.example"},
                  "html": "<li>Talleres Mu&ntilde;oz&nbsp;S.L.</li><li>T&amp;M Repuestos</li>"}
        rec = {"paginas": [pagina], "leidas": 1, "intentados": 1, "total": 1, "bloqueadas": 0}
        items = [{"valor": v, "tipo": "termino"} for v in ("Talleres Muñoz", "T&M Repuestos", "Otra Cosa")]
        with mock.patch.object(ds, "paginas_leaksites", lambda *a, **k: rec), mock.patch.object(ds, "texto_cobertura_leaksites", lambda r: ""):
            hits, _ = vig.fuente_leaksites(items, [], {"tor": True, "cache": vig.Cache(), "presupuestos": {"leaksites": 1}})
        self.assertEqual([h["termino"] for h in hits], ["Talleres Muñoz", "T&M Repuestos"])

    def test_dominio_con_enie_se_busca_tambien_como_se_escribe(self):
        lista = vig.normalizar({"dominios": ["españa-gas.es", D]})
        self.assertEqual((lista["dominios"], lista["terminos"]), (["xn--espaa-gas-o6a.es", D], ["españa-gas.es"]))
        # Y su mención a secas vale lo mismo que la del dominio: no es un hallazgo por sí sola.
        h = hit("volcado de fotos de españa-gas.es", termino="españa-gas.es", tipo="termino")
        vig.exigir_contexto([h], vig.elementos(lista), lista["dominios"])
        self.assertFalse(h["verificado"])


class TestEco(unittest.TestCase):
    def test_eco_o_mencion(self):
        for texto, eco in (
                (f"Stealer logs {D}, 250 results, price 30$ escrow accepted", False),
                (f"Cuentas {D} 5400 lineas, 2FA not found en la mitad, precio 30$", False),
                (f"Results for ana@{D}:{CLAVE}", False), (f"Resultados para {D}:{CLAVE}", False), (f"{D}:sirenita", False),
                (f"No results for {D};lang=es", True), (f"Resultados para {D}|Buscador", True),
                (f"{D} - 0 results en todo el sitio de búsqueda", True),
                (f'No results were found for your query "{D}"', True), (f"{D}: your search did not match any documents", True),
                (f"No se encontraron resultados para la búsqueda {D}", True), (f"No results for {D};lang=es2024", True),
                (f"Search query: {D}. Unfortunately, nothing found", True), (f"0 results in all forums for keywords: {D}", True), (f"Pruebe otra vez: {D} not found", True)):
            with self.subTest(texto=texto):
                self.assertEqual(vig.es_eco(texto, D), eco)

    def test_250_resultados_sin_ensenarlos_no_es_un_cero(self):
        html = "<html><body>" + "Foro de prueba con sus menús. " * 5 + "250 results</body></html>"
        self.assertTrue(df._que_impide_buscar(html, "http://f.example/search", D))


class TestIdentidadDeCoincidencias(unittest.TestCase):
    """Qué es la misma coincidencia y cuál es nueva."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = t.name

    def _registrar(self, hits, ts):
        r = {"status": "ok", "nombre": "x", "coincidencias": vig._dedup(hits)}
        return vig.registrar(r, self.dir, ts)["coincidencias"]

    def _guardada_antes(self, valor, ts):
        """Lo que dejaba en intel.db una versión anterior."""
        g = {"entities": [{"type": "coincidencia", "value": valor, "grade": "D", "sources": ["x"]}], "relations": []}
        intel_store.persist_and_enrich(g, self.dir, ts)

    def test_la_credencial_del_foro_no_se_pierde_bajo_otra_mencion(self):
        url = "http://f.example/search?q=" + D
        inocente = hit(f"¿La web {D} tiene programa de afiliados?", "foros", url=url)
        fuga = hit(f"hace 2 días · muestra: ana@{D}:{CLAVE}", "foros", url=url)
        self.assertEqual(fuga["id"], hit(f"hace 3 días · muestra: ana@{D}:{CLAVE}", "foros", url=url)["id"])
        for uno, otro in (("Vistas: 1532 · hace 23 horas", "Vistas: 1547 · hace 2 días"), ("(12 respuestas)", "(13 respuestas)"), ("Hoy, 14:32", "Ayer, 14:32")):
            self.assertEqual(*(hit(f"ana@{D}:{CLAVE} · {x}", "foros", url=url)["id"] for x in (uno, otro)))
        self._registrar([inocente], "2026-12-01 08:00:00")
        r = self._registrar([inocente, fuga], "2026-12-02 08:00:00")
        self.assertEqual([(h["incluye_contrasena"], h["nueva"]) for h in r], [(False, False), (True, True)])
        # Si aun así dos comparten identificador, manda la que lleva contraseña.
        self.assertTrue(vig._dedup([{**inocente, "id": "1"}, {**fuga, "id": "1"}])[0]["incluye_contrasena"])

    def test_registros_de_intelx_iguales_de_distinto_dia(self):
        def registros(*fechas):
            return [hit(f"volcado: Passwords.txt (leaks.logs) {D}", "intelx", fecha=f) for f in fechas]
        extracto = registros("")[0]["extracto"]
        antigua = hashlib.sha1(f"{D}|intelx|{extracto[:120]}".encode()).hexdigest()[:16]
        self._guardada_antes(f"{D} @ intelx #{antigua}", "2026-12-01 08:00:00")
        for ts in ("2026-12-28 08:00:00", "2026-12-28 09:00:00"):
            r = self._registrar(registros("2026-12-27", "2026-12-20", "2026-10-01"), ts)
            self.assertEqual([h["nueva"] for h in r], [True, True, False])           # lo de octubre ya se conocía
            self.assertEqual(r[2]["primera_vez"][:10], "2026-12-01")
        self.assertEqual([h["nueva"] for h in self._registrar(registros("2026-12-27"), "2026-12-29 08:00:00")], [False])
        # Una regla «descartar» escrita con el identificador antiguo sigue callando lo de entonces.
        for fecha, quedan in (("2026-12-01", ["2026-12-27"]), ("", [])):
            reglas = vig.normalizar({"descartar": [{"id": antigua, "fecha": fecha}]})["descartar"]
            r, _ = vig.separar_revisadas(registros("2026-12-27", "2026-10-01"), reglas)
            self.assertEqual([h["fecha"] for h in r], quedan)

    def test_cambiar_las_mayusculas_no_la_hace_nueva(self):
        def h(termino):
            return hit("vendo base de Acme Corp barata", termino=termino, tipo="termino", url="https://t.me/c/1")
        self._guardada_antes(f"Acme Corp @ telegram #{h('Acme Corp')['id']}", "2026-12-01 08:00:00")
        for termino in ("Acme Corp", "ACME Corp"):
            r = self._registrar([h(termino)], "2026-12-28 08:00:00")
            self.assertEqual((r[0]["nueva"], r[0]["primera_vez"][:10]), (False, "2026-12-01"))

    def test_pasada_parcial_aplica_las_reglas_de_hoy(self):
        vieja = hit("cuentas acme baratas", termino="acme", tipo="termino", fuente="telegram/cocina", url="https://t.me/cocina/1")
        previo = {"status": "ok", "coincidencias": [vieja], "cobertura": [], "pivot": {"semillas": ["x"], "coincidencias": [vieja]}}
        parcial = {"status": "ok", "coincidencias": [], "cobertura": [vig._estado("Foros", ["acme"])]}
        for lista, quedan, revisadas in (({}, 1, 0), ({"descartar": [{"canal": "cocina"}]}, 0, 1), ({"contexto_obligatorio": {"acme": ["acme.com"]}}, 0, 0)):
            with self.subTest(lista=lista):
                with mock.patch.object(vig, "buscar", return_value=dict(parcial)):
                    r = vig.ejecutar(vig.normalizar({"terminos": ["acme"], **lista}), False, fuentes=["foros"], previo=previo)
                for hits in (r["coincidencias"], r["pivot"]["coincidencias"]):
                    self.assertEqual(sum(1 for h in hits if h["verificado"]), quedan)
                self.assertEqual(len(r["revisadas"]), revisadas)


class TestCorreos(unittest.TestCase):
    def _leer(self, texto, avisos=0):
        with tempfile.TemporaryDirectory() as d:
            ruta = os.path.join(d, "lista.csv")
            with open(ruta, "w", encoding="utf-8") as fh:
                fh.write(texto)
            with mock.patch.object(cc.log, "warning") as aviso:
                filas = cc.leer_fichero(ruta)
        self.assertEqual(aviso.call_count, avisos, texto)
        return [(f["correo"].split("@")[0], f.get("nombre", "")) for f in filas]

    def test_se_comprueba_a_quien_dice_la_lista(self):
        g = "luis@ejemplo.com"
        for texto, esperado, avisos in (
                (f"gestor;correo;nombre\n{g};ana@example.org;Ana\n{g};eva@example.org;Eva\n", [("ana", "Ana"), ("eva", "Eva")], 0),
                (f"gestor;E-mail;nombre\n{g};;Ana\n{g};eva@example.org;Eva\n", [("eva", "Eva")], 1),       # vacío: ni el del gestor
                ("ana@example.org, eva@example.org, leo@example.org\n", [("ana", ""), ("eva", ""), ("leo", "")], 0),
                ("ana@example.org\neva@example.org, leo@example.org\n", [("ana", ""), ("eva", ""), ("leo", "")], 0),
                (f"ana@example.org;Ana;{g}\n", [("ana", "")], 1),
                ("correo\nana@example.org\nANA@example.org\n", [("ana", "")], 1)):
            with self.subTest(texto=texto):
                self.assertEqual(self._leer(texto, avisos), esperado)

    def _comprobar(self, hits, **kw):
        fuentes = {f: mock.DEFAULT for f in ("fuente_infostealer", "fuente_xon", "fuente_leakcheck", "fuente_comb")}
        with mock.patch.multiple(cc, **fuentes) as m, mock.patch.dict(os.environ, {"HIBP_API_KEY": ""}), \
                mock.patch.object(vig, "buscar", lambda *a, **k: {"coincidencias": hits, "cobertura": []}):
            for f in m.values():
                f.return_value = ({}, kw.get("sin", []))
            return cc.comprobar([{"correo": "info@ejemplo.com"}], kw.get("corte"))

    def test_una_mencion_sin_contrasena_no_es_una_brecha(self):
        for capa, fuente, comprometido in (("telegram", "telegram/empleo", False), ("foros", "foro:F", False), ("pastes", "paste:P", False),
                                           ("buscadores_onion", "tor_search:M", False), ("intelx", "intelx:web", False),
                                           ("intelx", "intelx:volcado", True)):
            with self.subTest(fuente=fuente):
                h = hit("envía tu CV a info@ejemplo.com", capa, "info@ejemplo.com", "correo", fuente=fuente)
                r = self._comprobar([h])
                f = r["filas"][0]
                self.assertEqual((f["comprometido"], len(f["pistas"]), len(cc.personas_de_lista(r))), (comprometido, int(not comprometido), int(comprometido)))
        con_clave = hit(f"info@ejemplo.com:{CLAVE}", "foros", "info@ejemplo.com", "correo")
        self.assertTrue(self._comprobar([con_clave])["filas"][0]["comprometido"])

    def test_una_posible_contrasena_no_es_una_cuenta_limpia(self):
        r = self._comprobar([hit("info@ejemplo.com verano2024", "foros", "info@ejemplo.com", "correo")])
        self.assertEqual((cc._veredicto(r["filas"][0]), r["limpios"], r["sin_concluir"]), ("sin concluir", 0, 1))

    def test_no_se_afirma_nada_sobre_el_corte_sin_saberlo(self):
        corte = date(2026, 12, 7)
        for fecha, esperado in (("2026-12-07", "mismo periodo (sin precisar)"), ("2026-12-06", "anterior"), ("2026-12-08", "posterior")):
            self.assertEqual(cc.relacion_con_corte(fecha, corte), esperado)
        for hallazgos, sin, esperado in (([], ["x"], "sin concluir"), ([], [], "no"), (["2026-12-07"], [], "no se puede precisar"),
                                         (["2026-12-08"], [], "no"), (["2026-12-01"], [], "sí")):
            with self.subTest(hallazgos=hallazgos, sin=sin):
                hs = [cc._hallazgo("infostealer", "F", x, clave=True) for x in hallazgos]
                f = {"hallazgos": hs, "sin_comprobar_en": sin, **cc.clasificar(hs, corte)}
                self.assertEqual(cc.clave_antes_del_corte(f, "2026-12-07"), esperado)
                self.assertEqual(cc.clave_antes_del_corte(f, ""), "")

    def test_el_fichero_dice_sin_concluir(self):
        r = self._comprobar([], corte=date(2026, 1, 15), sin=["info@ejemplo.com"])
        with tempfile.TemporaryDirectory() as d:
            cc.escribir(r, d)
            with open(os.path.join(d, "comprobacion_correos.csv"), encoding="utf-8") as fh:
                fila = fh.read().splitlines()[1].split(";")
        self.assertEqual(fila[1:5], ["sin concluir", "", "", "sin concluir"])
        self.assertIn("| sin concluir | — | — | sin concluir |", cc.a_markdown(r))

    def test_una_alarma_cerrada_no_avisa_a_nadie(self):
        for estado_, n in (("OPEN", 1), ("", 1), ("FALSE_POSITIVE", 0), ("Resolved", 0)):
            alarma = {"alarm_id": 1, "status": estado_, "alarm_text": "Credential exposure", "alarm_related_assets": [{"value": "ana@ejemplo.com"}]}
            self.assertEqual(len(personas.personas_a_avisar({"socradar": {"incidents": {"incidents": [alarma]}}})), n, estado_)


class TestRegistrosSeparadosPorEspacios(unittest.TestCase):
    def test_se_tapa_sin_afirmarlo(self):
        for texto in ("https://panel.ejemplo.com/login ana.perez {}", "panel.ejemplo.com/login\t612345678\t{}",
                      "https://panel.ejemplo.com/login | ana.perez | {}", "http://203.0.113.5:8080/admin admin {}"):
            with self.subTest(texto=texto):
                self.assertEqual(ocultar_credenciales(texto.format(CLAVE + "!")), (texto.format("<texto oculto>"), False))

    def test_una_frase_normal_se_queda_como_esta(self):
        for texto in ("https://panel.ejemplo.com/login version Chrome2026", "Mira https://ejemplo.com/blog publicado ayer mismo",
                      "https://ejemplo.com/a corrige CVE-2026-1234", "https://malo.example/x.exe muestra 44d88612fea8a8f36de82e1278abb02f",
                      "https://ejemplo.com/ofertas hasta 31/12/2026"):
            self.assertEqual(ocultar_credenciales(texto), (texto, False))


class TestSecretosEnCodigo(unittest.TestCase):
    AWS = "wJalrXUtnFEMI/K7MDENG" + "/bPxRfiCYzz12345678"
    AKIA = "AKIA" + "IOSFODNN7QWERTYU"
    CABECERA = "-----BEGIN RSA " + "PRIVATE KEY-----"
    CUERPO = "MIIEpAIBAAKCAQEAx7Vq0Zk9Yw3Tn5Rb8Lc2Df6Gh1Jk4Mp7Qs0Uv3Xy6Za9Bc2D"

    def _ver(self, casos, esperado):
        for ruta, texto in casos:
            with self.subTest(ruta=ruta, texto=texto):
                gravedades = [s["gravedad"] for s in codigo_org.analizar_fichero("o/r", ruta, texto, [])["secretos"] if s["linea"]]
                self.assertEqual(gravedades, esperado)

    def test_se_ven(self):
        v = CLAVE + "!x"
        self._ver((("app/prod.env", f"AWS_SECRET_ACCESS_KEY={self.AWS}\n"), ("m.tf", f'aws_secret_access_key = "{self.AWS}"'),
                   ("a.json", '{"clientSecret": "Xk29sPq81LmZ77"}'), ("c.js", f'dbPassword: "{v}"'), ("c.js", f'DBPassword: "{v}"'),
                   ("c.py", f"DB_PASS = '{v}'"), ("a.properties", f"DB_PASS={v}"), ("wp-config.php", f"define('DB_PASSWORD', '{v}');"),
                   ("a.yml", f"password: {v}\r\nx: 1\r\n"), ("a.ini", f"db_password={v}  # nota\r\n"),        # Windows
                   *(("a.properties", f"DB_PASSWORD={x}\n") for x in ("Ver#ano2024x", "Ver,ano2024x", "Ver;ano2024x", "@Verano2024",
                                                                     "*Verano2024", "%Verano2024", "VERANO_2026")),
                   ("a.yml", "secret: dbSecret1")), ["media"])

    def test_no_son_secretos(self):
        self._ver((("a.yml", "password: *db_password_1"), ("a.properties", "db.password=@db.password1@"), ("a.sh", "PASSWORD=%DB_PASS1%"),
                   ("a.yml", "password: DB_PASSWORD_1"), ("a.yml", "password: vault:kv2.db1"), ("a.yml", "access_token: 2024-01-01T00:00:00Z"),
                   ("a.js", "f(password, 'usuario12345')"), ("a.js", "bypass: 'usuario12345'"), ("a.js", "compass = 'usuario12345'"),
                   ("values.yaml", 'existingSecret: "redis-secret1"'), ("values.yaml", "imagePullSecret: regcred12"),
                   ("a.js", "forgotPassword: '/api/v1/forgot'"), ("a.js", "resetPassword: 'https://ejemplo.com/v1/reset'"),
                   ("a.py", "AKIA" + "IOSFODNN7EXAMPLE"), ("a.properties", "DB_PASSWORD_FILE=/run/secrets/db1"),
                   ("a.py", "password = 'arn:aws:x1'"), ("a.js", 'passwordSecret: "db-credentials-1"'), ("a.js", "tokenSecret: 'DB_PASSWORD_1'"),
                   ("a.js", "labelPassword: 'form.password.label2'")), [])

    def test_en_documentacion_solo_formatos_inequivocos(self):
        self._ver((("README.md", f"{self.CABECERA}\n{self.CUERPO}\n"), ("notas.txt", self.AKIA), ("docs/x.py", self.AKIA)), ["media"])
        self._ver((("README.md", f"{self.CABECERA}\n...\n"), ("README.md", f"{self.CABECERA}\nMIIEpAIBAAKCAQEA...\n"),
                   ("README.md", "ghp_" + "x" * 36), ("README.md", "AIza" + "Sy" + "X" * 33), ("README.md", "xoxb-" + "your-token-here"),
                   ("README.md", f"password: '{CLAVE}'"), ("README.md", "https://user:clave1234@ejemplo.com/"),
                   ("README.md", "AKIA" + "IOSFODNN7EXAMPLE"), ("yarn.lock", self.AKIA)), [])
        self._ver((("a.py", self.AKIA),), ["alta"])

    def test_el_historial_se_relee_si_cambia_lo_que_se_busca(self):
        lector = codigo_org.CodigoOrg.__new__(codigo_org.CodigoOrg)
        lector.org = "o"
        for version, commits in ((codigo_org.VERSION_ANALISIS, 0), (codigo_org.VERSION_ANALISIS - 1, 1)):
            previo = {"modo": "api", "completo": True, "ultimo": "a1", "version": version}
            resp = mock.Mock(json=lambda: [{"sha": "a1"}])
            with mock.patch.object(lector, "_pedir_historial", return_value=resp), mock.patch.object(lector, "_ficheros_commit", return_value=[]):
                self.assertEqual(lector._historial_api({"name": "r"}, previo, 10, 0)["commits"], commits)


    def test_un_repositorio_sin_cambios_se_relee_si_cambia_lo_que_se_busca(self):
        for version, lecturas in ((codigo_org.VERSION_ANALISIS, 0), (codigo_org.VERSION_ANALISIS - 1, 1)):
            with tempfile.TemporaryDirectory() as d:
                lector = codigo_org.CodigoOrg.__new__(codigo_org.CodigoOrg)
                lector.org, lector.cache_dir = "o", d
                with open(lector.ruta_historial, "w", encoding="utf-8") as fh:
                    json.dump({"org": "o", "repos": {"r": {"completo": True, "modo": "api", "pushed_at": "X", "version": version}}}, fh)
                nuevo = {"hallazgos": [], "commits": 0, "completo": True, "ultimo": "a1"}
                with mock.patch.object(lector, "repos", return_value=[{"name": "r", "size": 1, "pushed_at": "X"}]), \
                        mock.patch.object(lector, "_historial_api", return_value=nuevo) as leer:
                    lector.leer_historial(modo="api")
                self.assertEqual(leer.call_count, lecturas)


class TestEjemploDeForos(unittest.TestCase):
    def test_el_ejemplo_no_trae_foros_incautados(self):
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "darkweb_onions.example.json"), encoding="utf-8") as fh:
            ejemplo = json.load(fh)
        self.assertEqual([k for k, v in ejemplo.items() if isinstance(v, dict) and df._incautado(v.get("clearnet") or "")], [])


if __name__ == "__main__":
    unittest.main()
