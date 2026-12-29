#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tercera revisión: contraseñas a la vista en volcados con otros formatos, páginas de «sin resultados»
tomadas por menciones, fuentes a medias que se daban por buenas y claves de la lista que se ignoraban.

    python -m unittest tests.test_tercera_credenciales
"""
import argparse
import csv
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace as N
from unittest import mock

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)

from scripts.modules import cobertura_fuentes, codigo_org, comprobar_correos, darkweb_forums, darkweb_sources  # noqa: E402
from scripts.modules import diario, entities, estado, fase_vigilancia, ioc_extractor, menciones, pastes, telegram_web, tor_utils  # noqa: E402
from scripts.modules import vigilancia as v, vigilancia_ip, vigilancia_texto  # noqa: E402

D, C, K = "ejemplo.com", "ana@ejemplo.com", "Verano2026!"
CLAVE, TEXTO = ioc_extractor.CLAVE_OCULTA, ioc_extractor.TEXTO_OCULTO
tapar = ioc_extractor.ocultar_credenciales

# Se tapan y se afirma que son la contraseña de Ana.
SEGURAS = [
    f"Email: {C} | Password: {K}", f"{C} | Contraseña: {K}", f"{C} ; Password : {K}", f"{C} | Pwd = {K}", f"{C} | Password {K}",
    f"{C} Password1: {K}", f"{C}|Password:{K}", f'{C}|Password:"{K}"', f"{C} | user_password: {K}", f"login --user {C} --password={K}",
    f"{C}----{K}", f"{C}----{K}----https://ejemplo.com/login", f"{C} -- {K}", f"{C}--{K}", f"{C}~{K}", f"{C}#{K}", f"{C}\\{K}", f"{C}\\t{K}",
    f"{C}：{K}", f"{C}%3A{K}", f"**{C}**:{K}", f"`{C}`:`{K}`", f"<{C}>:{K}", f"[{C}]:[{K}]", f"<{C}>; {K}",
    f"ana[at]ejemplo.com:{K}", f"ana(at)ejemplo[.]com:{K}", f"b'{C}:{K}'", f"'{C}':'{K}'",
]
# Se tapan sin afirmar nada: no se sabe qué columna es, o puede ser una palabra.
DUDOSAS = [
    f"1,{C},Ana,{K}", f"1\t{C}\tAna\t{K}", f"INSERT INTO users VALUES (1,'{C}','Ana','{K}')",
    f"INSERT INTO users VALUES (1, N'{C}', N'Ana', N'{K}');", f"VALUES (1,'{K}','{C}')", f"{C} | Token: {K}", f"[{C}] {K}",
]
INOCENTES = [
    f"Escribe a {C} -- 2026-12-01", f"Contacta con {C}--gracias", f"{C} ~ 2026", f"{C}#seccion", f"{C}, Calle Mayor 12, 28001 Madrid",
    f"{C}, Ana, Modelo15, Madrid", f'{{"email":"{C}\\nTelefono2 de contacto"}}', f'{{"email":"{C}","sku":"Modelo15","fecha":"2026-12-01"}}',
    f"Author: Ana <{C}> commit 9f8e7d6c5b4a39281706f5e4d3c2b1a098765432", f"Co-authored-by: Ana <{C}> (#1234)", f"<sip:{C}>;tag=a6c85cf8",
    "git@github.com:grupo2/Repo3.git", "usuario@servidor.ejemplo.com:/home/usuario/fichero2", f"C:\\Users\\{C}\\Documentos2",
    f"/home/{C}/Informe2026.pdf", f"https://ejemplo.com/baja?email={C}&lang=es", f"[{C}](mailto:{C}) soporte", f"**{C}** es el correo de soporte",
    f"({C}) el 2026-12-01 a las 10:30", f"{C},2026-12-01,10:30,v1.2.3,192.0.2.10", f"Teléfono 600000000, correo {C}, web https://ejemplo.com/es",
    f"El proyecto usa Ed25519,SHA256withRSA y otros. Contacto: {C}.", "El plazo -- 30 días -- acaba el 2026-12-01", "rama fix--login2 en ejemplo.com",
    "La clave del éxito es la constancia", f"Política de contraseñas: mínimo 12 caracteres. {C}", "Nos vemos (at) casa y luego [dot] com",
    "malo[.]example resuelve a 192.0.2.10", "CVE-2026-0001 afecta a ejemplo.com, versión 2.4.1", "Rock'n'roll en l'ejemplo.com",
]


def _ctx(**mas):
    return {"tor": True, "presupuestos": {"onion": 20, "telegram": 20, "pastes": 20, "foros": 20, "leaksites": 20},
            "cache": v.Cache(None), "topes": {}, **mas}


class Volcados(unittest.TestCase):
    def test_se_tapa_la_clave_y_se_sabe_de_quien_es(self):
        for t in SEGURAS:
            with self.subTest(t):
                tapado, clave = tapar(t)
                self.assertNotIn("erano", tapado)
                self.assertTrue(clave)
                self.assertEqual(ioc_extractor.extract_iocs(t, D)["credenciales"], {f"{C} (contraseña oculta)"})
                self.assertEqual(tapar(tapado), (tapado, True))
        for t in DUDOSAS:
            with self.subTest(t):
                tapado, clave = tapar(t)
                self.assertNotIn("erano", tapado)
                self.assertFalse(clave)
                self.assertEqual(tapar(tapado)[0], tapado)

    def test_varias_en_una_linea_y_claves_que_son_palabras(self):
        t = f"{C}----{K}----luis@ejemplo.com----Otono2026!"
        self.assertEqual(ioc_extractor.extract_iocs(t, D)["credenciales"], {f"{c} (contraseña oculta)" for c in (C, "luis@ejemplo.com")})
        for t in (f"{C}----sirenita", f"{C}----sirenita.madrid"):
            self.assertEqual(tapar(t)[0], f"{C}----{TEXTO}")
        for sep, clave in (("----", "Verano2026"), ("----", "sirenita"), ("---", "Verano2026"), ("--", "Verano2026"), (":", "Verano2026")):
            t = f"{C}{sep}{clave}{'----' if sep == ':' else sep}otra@ejemplo.net"
            with self.subTest(t):
                self.assertNotRegex(tapar(t)[0], "erano|sirenita")
                self.assertNotRegex(str(ioc_extractor.extract_iocs(t, D)), "erano|sirenita")
        self.assertNotIn("erano", tapar(f"1;{C};Ana Pérez;{K}")[0])
        self.assertNotIn("password", tapar(f"{C}:password:https://ejemplo.com")[0])      # aquí la clave es «password»

    def test_la_almohadilla_de_una_direccion_o_una_etiqueta_no_se_afirma(self):
        for t in (f"https://ejemplo.com/#/user/{C}#Seccion2", f"{C}#BlackFriday2026", f"Síguenos @{D} #BlackFriday2026", f"{C} #Oferta2026!"):
            with self.subTest(t):
                self.assertFalse(tapar(t)[1])
                self.assertFalse(ioc_extractor.extract_iocs(t, D)["credenciales"])
        for t in (f"1,{C},Ana,#Verano2026", "ana:#Verano2026@db.ejemplo.com", "password #Verano2026"):
            self.assertNotIn("erano", tapar(t)[0])

    def test_dominios_con_letras_y_nombres_con_apostrofo(self):
        for correo in ("ana@españa.es", "ana@пример.рф", "ana@xn--espaa-rta.es", "o'brien@ejemplo.com"):
            with self.subTest(correo):
                iocs = ioc_extractor.extract_iocs(f"{correo}:{K}")
                self.assertEqual((iocs["emails"], iocs["credenciales"]), ({correo}, {f"{correo} (contraseña oculta)"}))
        for correo in ("josé@ejemplo.com", "ana.muñoz@ejemplo.com", "o'brien@ejemplo.com"):
            for sep in (":", "----"):
                self.assertEqual(ioc_extractor.extract_iocs(f"{correo}{sep}{K}")["credenciales"], {f"{correo} (contraseña oculta)"})
        self.assertEqual(ioc_extractor.extract_iocs(f"INSERT (N'{C}')")["emails"], {C})

    def test_el_texto_normal_se_queda_como_estaba(self):
        for t in INOCENTES:
            with self.subTest(t):
                self.assertEqual(tapar(t), (t, False))
                self.assertFalse(ioc_extractor.extract_iocs(t, D)["credenciales"])
        for t in (f"curl --email {C} --port=8080", f"git commit --author={C} --date=2026-12-01"):
            self.assertFalse(tapar(t)[1], t)

    def test_el_extracto_conserva_las_columnas(self):
        for t in (f"volcado\n1\t{C}\tAna\t{K}\n", f"volcado {C}\n{K}"):
            self.assertNotIn("erano", menciones.extracto_seguro(t, D)[0])
        charla = f"base de {D} a la venta. " + "bla " * 120 + f"muestra {C}:{K}"
        self.assertTrue(menciones.extracto_seguro(charla, D)[1])
        lejos = f"{D} " + "bla " * 40 + f"{D} " + "bla " * 11 + f"{C}:{K}"      # la segunda mención tampoco alcanza la clave
        self.assertTrue(menciones.extracto_seguro(lejos, D)[1])

    def test_una_lista_larga_no_tarda_minutos(self):
        t = " ".join(f"host{i}.{D}" for i in range(20000)) + f" {C}:{K}"
        ini = time.perf_counter()
        self.assertTrue(menciones.extracto_seguro(t, D)[1])
        self.assertLess(time.perf_counter() - ini, 8)       # tarda 2 s; recorriendo una a una las menciones, 10

    def test_el_csv_no_lleva_formulas(self):
        with tempfile.TemporaryDirectory() as d:
            ioc_extractor.export_iocs({"total": 2, "counts": {}, "iocs": {"emails": ["=cmd@ejemplo.com", "+ana@ejemplo.com"]}}, d, D)
            ruta = next(os.path.join(a, f) for a, _, fs in os.walk(d) for f in fs if f.endswith(".csv"))
            with open(ruta, encoding="utf-8-sig", newline="") as fh:
                valores = [f[1] for f in csv.reader(fh)][1:]
        self.assertEqual(sorted(valores), ["'+ana@ejemplo.com", "'=cmd@ejemplo.com"])


class Eco(unittest.TestCase):
    def test_paginas_sin_resultados(self):
        for t in (f"Search: {D} (took 0.02 seconds) - No results found. Try different keywords.", f"No results found in 2,345,678 posts for {D}",
                  f"Sin resultados. 0 temas en 14 foros para {D}", f"Page not found 404 {D}", f"{D}: 0 resultados", f"Keine Ergebnisse für {D}",
                  f"No se ha encontrado {D} en 12 páginas", f"0 results for {D}", f"Foro|{D}|Buscar", f"{D};lang=es", f"{D} not found in 25 forums"):
            with self.subTest(t):
                self.assertTrue(v.es_eco(t, D))

    def test_menciones_de_verdad(self):
        for t in (f"cuentas de {D}, 5400 líneas, 2FA not found en la mitad", f"{D}:sirenita", f"{C}|sirenita", f"{C}----sirenita", f"{D}#{K}",
                  f"not found in haveibeenpwned, {C} | {K}", f"{D} combo 5400 hits, not found anywhere else", f"{D} 300 cuentas, $20, not found",
                  f"{D} VPN access, 25 days old, not found on other forums, price: 500$", f"{D} RDP, 1200 pages of documents, not found elsewhere",
                  f"{D} full dump 404 posts not found elsewhere"):
            with self.subTest(t):
                self.assertFalse(v.es_eco(t, D))


class Topes(unittest.TestCase):
    HILOS = [f"nota número {i}: alguien habla de {D} y de su nueva sede en la ciudad" for i in range(40)] + [f"volcado con {C}:{K} dentro"]

    def _foro(self, textos):
        html = "<html><body><ul>" + "".join(f"<li><a href='/t/{i}'>Hilo {i}</a> <p>{x}</p></li>" for i, x in enumerate(textos)) + "</ul></body></html>"
        foro = {"name": "Foro", "clearnet": "https://foro.example", "onion": "", "method": "search", "search_path": "/s?q={q}"}
        with mock.patch.object(darkweb_forums, "request_with_retry", lambda s, u, **k: N(text=html, url=u, status_code=200, headers={})):
            return html, darkweb_forums.consultar_foro(foro, D, [D])

    def test_la_credencial_del_final_no_se_pierde(self):
        html, r = self._foro(self.HILOS)
        self.assertEqual((len(r["hits"]), r["hits"][0]["incluye_contrasena"], r["sin_listar"], r["consulta"]["estado"]), (25, True, 16, "ok"))
        hits = menciones._extract_hits(html, [D], "P", "u")
        self.assertEqual((len(hits), hits[0]["incluye_contrasena"]), (25, True))
        self.assertEqual(self._foro([f"{t} ({i})" for i, t in enumerate(self.HILOS * 6)])[1]["consulta"]["estado"], "parcial")
        onions = [f"<li><a href='http://{chr(97 + i) * 56}.onion/'>x</a> {t}</li>" for i, t in enumerate(self.HILOS[-8:])]
        hits = darkweb_sources._resultados_de_motor("<ul>" + "".join(onions) + "</ul>", "M", "http://m.example/?q={q}", [D], D)
        self.assertEqual((len(hits), hits[0]["incluye_contrasena"]), (8, True))

    def test_telegram_web_ensena_la_mencion_propia(self):
        otros = "<br>".join(f"persona{i}@otra{i}.example:Clave{i}xyz" for i in range(20))
        msg = ("<div class='tgme_widget_message'><div class='tgme_widget_message_text'>{}</div>"
               "<a class='tgme_widget_message_date' href='https://t.me/c/{}'></a></div>")
        html = "<div class='tgme_channel_history'>" + "".join(msg.format(f"hablan de {D}", i) for i in range(8)) \
            + msg.format(f"COMBO<br>{otros}<br>{C}:{K}", 99) + "</div>"
        with mock.patch.object(telegram_web, "request_with_retry", lambda *a, **k: N(text=html, url="https://t.me/s/c")), \
                mock.patch.object(telegram_web, "_telegram_channels", lambda: ["c"]):
            hits = telegram_web.search_telegram_leak_channels(D)
        self.assertEqual(len(hits), 9)
        self.assertTrue(hits[0]["incluye_contrasena"])
        self.assertIn(C, hits[0]["extracto"])
        self.assertNotRegex(hits[0]["extracto"], r"persona\d|xyz|erano")


class FuentesAMedias(unittest.TestCase):
    ITEMS = [{"tipo": "dominio", "valor": D}, {"tipo": "termino", "valor": "AcmeApp"}]

    def _buscar(self, fuente, contesta, **ctx):
        def _pedir(s, url, **k):
            r = contesta(url)
            return N(text="<html><body>No results found</body></html>", url=r) if r else None
        with mock.patch.object(darkweb_sources, "motor_comprobado", lambda *m: ("ok", "")), \
                mock.patch.object(darkweb_sources, "_token_formulario", lambda *a: ""), \
                mock.patch.object(darkweb_sources, "_telegram_channels", lambda: ["uno", "dos", "tres"]), \
                mock.patch.object(tor_utils, "request_with_retry", _pedir), \
                mock.patch.dict(os.environ, {"TELEGRAM_API_ID": "", "TELEGRAM_API_HASH": ""}):
            return fuente(self.ITEMS, [D], _ctx(**ctx))[1]

    def test_una_respuesta_de_muchas_no_es_haber_buscado(self):
        motor = darkweb_sources.TOR_SEARCH_ENGINES[0][1].split("{q}")[0]
        for fuente, contesta in ((v.fuente_buscadores_onion, lambda u: u if u.startswith(motor) else None),
                                 (v.fuente_telegram, lambda u: u if "/s/uno?" in u else None)):
            with self.subTest(fuente.__name__):
                est = self._buscar(fuente, contesta)
                self.assertEqual((est["estado"], est["terminos_pendientes"]), ("parcial", []))
                self.assertIn("contestaron 2 de ", est["motivo"])
                self.assertNotIn("✅", vigilancia_texto.frase_sin_coincidencias({"cobertura": [est]}))
        with mock.patch.object(pastes, "sitios", lambda tor: [("A", "a{q}"), ("B", "b{q}")]), \
                mock.patch.object(pastes, "con_buscador", lambda *a: True), \
                mock.patch.object(pastes, "buscar", lambda n, *a: pastes.Resultado([], 0, 0) if n == "A" else None):
            est = v.fuente_pastes(self.ITEMS, [D], _ctx())[1]
        self.assertEqual((est["estado"], est["motivo"]), ("parcial", "contestaron 2 de 4 búsquedas; el resto, sin respuesta o sin tiempo"))

    def test_un_canal_sin_vista_publica_se_dice_pero_no_es_un_fallo(self):
        est = self._buscar(v.fuente_telegram, lambda u: "https://t.me/tres" if "/tres?" in u else u)
        self.assertEqual((est["estado"], est["motivo"]), ("ok", ""))
        self.assertIn("1 canal(es) sin vista pública: tres", est["detalle"])
        self.assertEqual((est["consulta"]["estado"], est["consulta"]["motivo"]), ("parcial", "1 canal(es) sin vista pública"))

    def test_leak_sites_que_no_contestan(self):
        rec = {"total": 9, "intentados": 9, "leidas": 1, "paginas": [{"estado": "ok", "sitio": {"group": "g", "url": "u"}, "html": "nada"}]}
        with mock.patch.object(darkweb_sources, "paginas_leaksites", lambda *a: rec), \
                mock.patch.object(darkweb_sources, "texto_cobertura_leaksites", lambda r: "1 de 9"):
            self.assertEqual(v.fuente_leaksites(self.ITEMS, [D], _ctx())[1]["estado"], "parcial")

    def test_secciones_de_socradar_que_fallan(self):
        def _de(st, msg="", est=estado.NO_COMPROBADO):
            return {"status": st, "message": msg, "consulta": estado.consulta(estado.OK if st == "ok" else est, msg)}
        bien, mal, fuera = _de("ok"), _de("error", "HTTP 500"), _de("invalid_key", "HTTP 403")
        base = {"status": "success", "incidents": {**bien, "total": 0, "incidents": []}, "vip_protection": bien, "vulnerabilities": bien}
        for extra, esperado, texto in (({"asm": mal, "dark_web": mal, "surface_web": fuera}, "parcial", "dark web: HTTP 500; activos: HTTP 500"),
                                       ({"dark_web": fuera}, "no_configurado", "sin permiso: dark web"), ({"dark_web": bien}, None, "")):
            with self.subTest(extra=list(extra)):
                filas = {f["clave"]: f for f in cobertura_fuentes.cobertura({"threat_intel": {"socradar": {**base, **extra}}})}
                self.assertEqual(filas["incidentes"]["estado"], "ok")
                self.assertEqual((filas.get("socradar") or {}).get("estado"), esperado)
                self.assertIn(texto, (filas.get("socradar") or {}).get("motivo", ""))


class ListaDeVigilancia(unittest.TestCase):
    def test_una_clave_mal_escrita_se_dice(self):
        lista = v.normalizar({"_nota": "x", "terminos": ["acmechecker"], "correo": [C], "términos": ["otra"], "Dominio": ["ejemplo.org"], "zzz": 1})
        self.assertEqual([len(lista[t]) for t in v.TIPOS], [1, 0, 0, 0, 0, 0])
        for escrita, buena in (("correo", "correos"), ("términos", "terminos"), ("Dominio", "dominios")):
            self.assertTrue(any(f"«{escrita}»" in d and f"¿es «{buena}»?" in d for d in lista["descartados"]), escrita)
        self.assertEqual(len(lista["descartados"]), 4)
        self.assertNotIn("erano", str(v.normalizar({f"{C}:{K}": []})["descartados"]))

    def test_formas_que_no_son_una_lista(self):
        lista = v.normalizar({"terminos": "acmechecker", "correos": {"a": C}, "ips": ["192.0.2.1", {"ip": 1}], "contexto_obligatorio": ["x"],
                              "descartar": {"canal": "acme_cocinas"}, "usuarios": 5})
        self.assertEqual((lista["terminos"], lista["ips"], len(lista["descartar"])), (["acmechecker"], ["192.0.2.1"], 1))
        self.assertEqual({d.split(":")[0] for d in lista["descartados"]}, {"correos", "ips", "contexto_obligatorio", "usuarios"})
        self.assertEqual(v.normalizar({"contexto_obligatorio": {"acme": 5}})["contexto_obligatorio"], {"acme": ["5"]})

    def test_una_lista_sin_nada_que_buscar_dice_por_que(self):
        with tempfile.TemporaryDirectory() as d:
            ruta = os.path.join(d, "lista.json")
            with open(ruta, "w", encoding="utf-8") as fh:
                json.dump({"correo": [C]}, fh)
            for pedida, dice in ((ruta, "no tiene ningún elemento que se pueda buscar; la clave «correo» no existe"), (ruta + "x", "lista.jsonx no existe")):
                with self.assertRaises(fase_vigilancia.PeticionIncorrecta) as e:
                    fase_vigilancia._lista_vigilancia(argparse.Namespace(vigilancia=pedida))
                self.assertIn(dice, str(e.exception))
            for hay, dice in ((ruta, "no tiene ningún elemento"), (ruta + "x", "No hay lista de vigilancia")):
                with mock.patch.object(v, "ruta_lista", lambda r=None, hay=hay: hay), mock.patch.object(fase_vigilancia.ui, "warn") as warn:
                    self.assertEqual(fase_vigilancia.run_solo_vigilancia(argparse.Namespace(vigilancia=None)), 2)
                self.assertIn(dice, warn.call_args.args[0])

    def test_correos_con_apostrofo_o_disfrazados(self):
        lista = v.normalizar({"correos": ["o'brien@ejemplo.com", "ana[at]ejemplo[.]com", f"{C}:{K}"]})
        self.assertEqual(lista["correos"], ["o'brien@ejemplo.com", C])
        self.assertEqual(lista["descartados"], [f"correos: {C}:{CLAVE} (parece llevar una contraseña)"])


class Avisos(unittest.TestCase):
    def test_el_mismo_foro_en_el_pivot_no_es_otra_fuente(self):
        foro = {"foro": "Breach", "extracto": "x", "url": "u", "iocs": {"emails_dominio": [C]}}
        motor = {"fuente": "tor_search:Torch", "extracto": "x", "url": "u", "iocs": {"emails_dominio": ["luis@ejemplo.com"]}}
        dw = {"dark_sources": {"forum_hits": [foro], "tor_search_hits": [motor]},
              "pivoting": {"hits": [{**foro, "pivot": True}, {**motor, "fuente": "pivot_tor:Torch", "pivot": True}]}}
        ents = entities.build_entity_graph(D, {}, {"darkweb": dw})["entities"]
        self.assertEqual({(e["value"], e["grade"], tuple(e["sources"])) for e in ents if e["type"] == "email"},
                         {(C, "C", ("foro:Breach",)), ("luis@ejemplo.com", "D", ("tor_search:Torch",))})
        g = entities.EntityGraph()
        h = {"termino": C, "tipo": "correo", "fuente": "foro:Breach", "verificado": True, "id": "1"}
        v.volcar_en_grafo(g, {"status": "ok", "coincidencias": [h], "pivot": {"coincidencias": [{**h, "pivot": True}]}})
        self.assertEqual([e["sources"] for e in g.export()["entities"] if e["type"] == "email"], [["foro:Breach"]])

    def test_hibp_de_infostealers_pide_revisar_el_equipo(self):
        ficha = {"n": "Stealer Logs, Jan 2025", "f": "2025-01-13", "k": True, "stealer": True, "verificada": True}
        with mock.patch.dict(os.environ, {"HIBP_API_KEY": "x"}), \
                mock.patch.object(comprobar_correos, "_recorrer", lambda *a, **k: ({C: [ficha]}, [])):
            hs = comprobar_correos.fuente_hibp([C], None, 5)[0][C]
        fila = {"correo": C, "comprometido": True, "tipo": hs[0]["tipo"], "hallazgos": hs, "alta": "2024-01-01"}
        self.assertIn("revise su equipo", comprobar_correos.personas_de_lista({"filas": [fila]})[0]["motivos"][0]["que_hacer"])
        self.assertEqual(comprobar_correos.lectura_del_alta(fila), "")      # la fecha es la de la carga, no la de la infección

    def test_ipv6_en_otx(self):
        urls = []
        with mock.patch.object(vigilancia_ip, "requests", N(get=lambda u, **k: urls.append(u) or N(status_code=404, json=dict, text=""))), \
                mock.patch.object(vigilancia_ip, "_hudson", lambda *a: []), mock.patch.dict(os.environ, {"ALIENVAULT_API_KEY": "x"}):
            for ip in ("2001:db8::1", "192.0.2.1"):
                vigilancia_ip.enriquecer_ip(ip)
        self.assertEqual([u.split("/")[-3] for u in urls if "otx" in u], ["IPv6", "IPv4"])

    def test_las_direcciones_robadas_no_llevan_secretos(self):
        casos = {
            f"https://ana:{K}@app.ejemplo.com/login": "https://app.ejemplo.com/login",
            "https://ana:Se/cre#ta9@app.ejemplo.com/login": "https://app.ejemplo.com/login",
            f"https://app.ejemplo.com/r?token=abc&password={K}": "https://app.ejemplo.com/r?token=***&password=***",
            "https://app.ejemplo.com/#/login?token=abc": "https://app.ejemplo.com/#/login?token=***",
            "https://app.ejemplo.com/cb#access_token=abc": "https://app.ejemplo.com/cb#access_token=***",
            "https://app.ejemplo.com:8443/@ana/x": "https://app.ejemplo.com:8443/@ana/x",
            "https://[2001:db8::1]:8443/login": "https://[2001:db8::1]:8443/login", "http://[::1": "http://[::1",
            "android://AbC/dEf==@com.ejemplo.app/": "android://com.ejemplo.app/",
        }
        datos = {"employees": 1, "users": 2, "total": 3, "data": {"all_urls": [{"url": u, "type": "User", "occurrence": 2} for u in casos]}}
        with mock.patch.object(darkweb_sources.requests, "get", return_value=mock.Mock(status_code=200, headers={}, json=lambda: datos)):
            r = darkweb_sources.check_hudson_rock(D)
        self.assertEqual(r["status"], "success")
        urls = {u["url"]: u["ocurrencias"] for u in r["urls_todas"]}
        self.assertEqual(set(urls), set(casos.values()))
        self.assertEqual(urls["https://app.ejemplo.com/login"], 4)      # dos que ahora son la misma
        self.assertIn("app Android: com.ejemplo.app", [a["acceso"] for a in r["por_acceso"]])

    def test_el_diario_escapa_lo_que_escriben_otros(self):
        cambio = {"severidad": "media", "categoria": "Dark web y Telegram", "titulo": "1 mención(es) <b>nueva</b>",
                  "detalle": "en <i>un canal</i>", "evidencia": [f"telegram_hits: {D} ![x](http://malo.example/p.png) <img src=x>"]}
        md = diario.a_markdown({"fecha": "", "dominios": [D], "segundos": 1, "novedades": 1, "cambios": [cambio], "por_dominio": {}})
        self.assertIn(f"  - Telegram: {D} !\\[x](http://malo.example/p.png) &lt;img src=x>", md)
        self.assertNotRegex(md, "<[bi]>")

    def test_el_informe_del_diario_dice_lo_mal_escrito(self):
        res = {"fecha": "", "dominios": [D], "segundos": 1, "novedades": 0, "cambios": [], "por_dominio": {}}
        self.assertIn("Sin cambios en lo que mira esta pasada.", diario.a_markdown(res))
        md = diario.a_markdown({**res, "mal_escritos": ["ejemplo,org: mal escrito, no se ha mirado"]})
        self.assertIn("NO se ha podido mirar\n\n- ejemplo,org: mal escrito", md)
        self.assertNotIn("Sin cambios en lo que mira esta pasada.", md)

    def test_un_numero_mal_escrito_avisa_y_no_tumba_nada(self):
        nombres = ("EXPOSURE_BUDGET_S", "DARKWEB_BUDGET_S", "TOR_ENGINES_BUDGET_S", "LEAKSITES_BUDGET_S", "RANSOMLOOK_DIAS", "PIVOT_BUDGET_S",
                   "BROWSER_MIN_RAM_MB", "BROWSER_PAGE_TIMEOUT")
        r = subprocess.run([sys.executable, "-B", "-c", "from scripts.modules import browser_fetch as b, exposure as e, pivot, darkweb_sources as d; "
                            "print(e.EXPOSURE_BUDGET_S, d.DARKWEB_BUDGET_S, d.RANSOMLOOK_DIAS, pivot.PIVOT_BUDGET_S, b.MIN_RAM_MB, b.DEFAULT_PAGE_TIMEOUT)"],
                           cwd=RAIZ, env={**os.environ, **dict.fromkeys(nombres, "10 min")}, capture_output=True, text=True, timeout=60)
        self.assertIn("360.0 240.0 365 300 700 30.0", r.stdout, r.stderr[-300:])
        for n in nombres:
            self.assertIn(f"{n} no es un número", r.stdout + r.stderr)
        with mock.patch.dict(os.environ, {"CORREOS_MAX": "muchos"}):
            comprobar_correos.comprobar([], usar_tor=False, dark_web=False)


class LoQueNadieComprobaba(unittest.TestCase):
    def test_una_clave_con_arroba_y_barra_no_se_toma_por_el_servidor(self):
        for url, espera in (("https://ana:Cl@ve/1#x@app.ejemplo.com/login?user=ana&p=1", "https://app.ejemplo.com/login?user=***&p=***"),
                            ("https://ana:p@ss?x@app.ejemplo.com/", "https://app.ejemplo.com/"),
                            ("https://ana:c1@intranet/x", "https://intranet/x"), ("https://app.ejemplo.com:8443/a", "https://app.ejemplo.com:8443/a")):
            self.assertEqual(darkweb_sources.url_sin_secretos(url), espera)

    def test_un_sitio_de_pastes_no_pierde_la_credencial_del_final(self):
        hits = [{"extracto": str(i), "incluye_contrasena": i == 9} for i in range(10)]
        with mock.patch.object(pastes, "sitios", lambda tor: [("P", "https://p.example/?q={q}")]), \
                mock.patch.object(pastes, "con_buscador", lambda *a: True), \
                mock.patch.object(pastes, "buscar", lambda *a, **k: pastes.Resultado(hits, 10, 10)):
            r = pastes.buscar_dominio(D)
        self.assertEqual((len(r), r[0]["incluye_contrasena"]), (10, True))

    def test_la_fecha_de_leakcheck_es_la_de_la_carga(self):
        datos = {C: {"found": 1, "fields": ["password"], "sources": [{"name": "Stealer Logs", "date": "2026-01-01"}]}}
        with mock.patch.object(comprobar_correos, "_recorrer", lambda *a, **k: (datos, [])):
            h = comprobar_correos.fuente_leakcheck(list(datos), None, 1)[0][C][0]
        self.assertEqual((h["tipo"], h.get("fecha_de_carga")), ("infostealer", True))

    def test_la_clave_con_contrasena_sale_junto_a_su_certificado(self):
        resumen = {"certificados": [{"cn": D, "caduca_el": "2099-01-01", "huella": "a", "con_clave": True, "donde": "r:c/web.pem"}],
                   "secretos": [{"tipo": "clave privada con contraseña", "donde": "r:c/web.key"}]}
        self.assertEqual([f["claves"] for f in codigo_org.certificados_en_uso(resumen, [], "2026-12-28")], [["r:c/web.key"]])


if __name__ == "__main__":
    unittest.main()
