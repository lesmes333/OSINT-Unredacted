# -*- coding: utf-8 -*-
"""La pista de una contraseña filtrada («Ve••••••6 (9 caracteres)»): solo si se enciende, solo de
cuentas propias, nunca de más, y solo en lo que lee Seguridad. Sin red y con datos inventados."""

import copy
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

import openpyxl

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import main                                                                                       # noqa: E402
from scripts import informe_incidente, recomendaciones as cli                                     # noqa: E402
from scripts.modules import ajustes_locales, comprobar_correos as cc, darkweb_forums, darkweb_sources, estado       # noqa: E402
from scripts.modules import informe_unico, menciones, pastes, pista_contrasena as pc, pivot, socradar               # noqa: E402
from scripts.modules import telegram_web, vigilancia as vig                                       # noqa: E402
from tests import test_correos as tc, test_informes as ti, test_pastes as tp, test_recomendaciones as tr, test_vigilancia as tv    # noqa: E402

D, ANA, LUIS, AJENO = "ejemplo.com", "ana@ejemplo.com", "luis@ejemplo.com", "pepe@malo.example"
K, PISTA = "Verano206", "Ve••••••6 (9 caracteres)"
K2, PISTA2 = "Invierno-31x", "In•••••••••x (12 caracteres)"
LOGIN = "https://panel.ejemplo.com/login"


class Base(unittest.TestCase):
    encendida = True

    def setUp(self):
        super().setUp()
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.ruta_ajustes = os.path.join(d.name, "ajustes.json")
        p = mock.patch.dict(os.environ, {"AJUSTES_LOCALES": self.ruta_ajustes})
        p.start()
        self.addCleanup(self._limpiar)
        self.addCleanup(p.stop)
        self.poner(self.encendida)
        pc._propios = frozenset()
        pc.registrar([D])

    def _limpiar(self):
        pc._propios = frozenset()
        pc._registros.cache_clear()
        ajustes_locales._leer.cache_clear()
        ajustes_locales.interruptor.cache_clear()

    def poner(self, valor):
        with open(self.ruta_ajustes, "w", encoding="utf-8") as fh:
            json.dump({pc.CAMPO: valor}, fh)
        ajustes_locales._leer.cache_clear()
        ajustes_locales.interruptor.cache_clear()

    def sacar(self, texto, centro=D):
        """Lo mismo por los dos caminos que hacen extractos."""
        uno = pc.sacar(texto, menciones.extracto_seguro(texto, centro)[0])
        self.assertEqual(uno, pc.sacar(texto, vig.sanear(texto, [D], centro=centro)[0]), texto)
        return [(p["cuenta"], p["pagina"], p["pista"]) for p in uno]


# ============================================================
# Cuánto enseña
# ============================================================
class Mascara(unittest.TestCase):
    def test_cuanto_se_ve(self):
        for clave, sale in ((K, PISTA), ("Verano20", "Ve•••••• (8 caracteres)"), ("Verano2", "V•••••• (7 caracteres)"), ("abc", "a•• (3 caracteres)"),
                            ("ab", "•• (2 caracteres)"), ("a", "• (1 carácter)"), ("", ""), ("«ñandú»-1!", "«ñ•••••••! (10 caracteres)"), (f'"{K}"', PISTA), (f"{K}\u200b", PISTA), ("Pa$sw$rd", "Pa•••••• (8 caracteres)")):
            self.assertEqual(pc.mascara(clave), sale)

    def test_nunca_mas_de_un_tercio(self):
        for n in range(1, 129):
            m = pc.mascara("x" * n)
            self.assertLessEqual(m.split(" ")[0].count("x") * 3, n)
            self.assertEqual(len(m.split(" ")[0]), n)

    def test_la_que_ya_viene_a_medias(self):
        # Solo si la fuente es de las que tapan, y tampoco más de un tercio. En un volcado, los asteriscos pueden ser la contraseña.
        muestras = ("a****z", "ab**", "Luna****", "****", "P*ssword1")
        self.assertEqual([pc.mascara(x, a_medias=True) for x in muestras], ["a****z", "a***", "Lu******", "", "P*••••••1 (9 caracteres)"])
        self.assertEqual([pc.mascara(x) for x in muestras], ["", "", "", "", "P*••••••1 (9 caracteres)"])

    def test_lo_que_no_es_seguro_no_da_pista(self):
        for x in ("a:b2345678", "uno,dos34", AJENO, "d" * 32, "$2y$10$abcdefghijk", "x" * 129, "(Verano206", "Verano206.", "Verano206…", "…rano206", "<contraseña oculta>",
                  "pbkdf2_sha256$600000$abcDEFghi$k3jh4k3j4hk3j4hAA=", "sha1$ab12$" + "0a" * 20, "565491d704013245", "0x" + "5F" * 16, "sirenita----ES----612345678", "sirenita~ES", "sirenita=>ES", "sirenita\tES"):
            self.assertEqual(pc.mascara(x), "", x)


# ============================================================
# De quién es
# ============================================================
class DeQuien(Base):
    def test_cuentas_propias(self):
        en_panel = (ANA, "panel.ejemplo.com/login", PISTA)
        for texto, sale in (
                (f"{ANA}:{K}", (ANA, "", PISTA)), (f"{ANA} | {K}", (ANA, "", PISTA)), (f"{ANA};{K2}", (ANA, "", PISTA2)), (f"  {ANA}:{K}\r\n", (ANA, "", PISTA)),
                (f"{ANA}:{K}:{LOGIN}", en_panel), (f"{LOGIN}:{ANA}:{K}", en_panel), (f"{LOGIN} | {ANA} | {K}", en_panel), (f"{LOGIN}?x=secreto:{ANA}:{K}", en_panel),
                (f"https://panel.ejemplo.com:8443/a:{ANA}:{K}", (ANA, "panel.ejemplo.com:8443/a", PISTA)), (f"https://tienda.example/x:{ANA}:sirenita", (ANA, "tienda.example/x", "si•••••• (8 caracteres)")),
                (f"URL: {LOGIN}\nUsername: ana.perez\nPassword: {K}\nApplication: Chrome\n", ("ana.perez", "panel.ejemplo.com/login", PISTA)),
                (f"Host = {LOGIN}\nLogin = {ANA}\nPassword = {K}\n=====\nHost = https://malo.example\n", en_panel), (f"Email: {ANA}\nPassword: Dragon azul 47\n", (ANA, "", "Dr•••••••••••7 (14 caracteres)")),
                (f"https://ana:{K}@panel.ejemplo.com/x", ("ana", "panel.ejemplo.com/x", PISTA)), (f"{LOGIN}:{AJENO}:{K}", ("un correo de otro dominio", "panel.ejemplo.com/login", PISTA)),
                (f'{{"url": "{LOGIN}", "email": "{ANA}", "password": "{K}"}}', en_panel),
                # En un objeto JSON el orden de los campos da igual.
                (f'{{"password": "{K}", "email": "{ANA}"}}, {{"password": "{K2}", "email": "{AJENO}"}}', (ANA, "", PISTA))):
            with self.subTest(texto):
                self.assertEqual(self.sacar(texto), [sale])

    def test_cuentas_ajenas_nunca(self):
        for texto in (f"{AJENO}:{K}\n{D}", f"https://malo.example/x:{AJENO}:{K}\n{D}", f"https://ejemplo.com@malo.example/x:{AJENO}:{K}",
                      f"ana@noejemplo.com:{K}\n{D}", f"ana@ejemplo.com.malo.example:{K}\n{D}", f"https://malo.example/?u=ejemplo.com:{AJENO}:{K}", f"https://ana:{K}@malo.example/x\n{D}",
                      f"Email: {AJENO}\nPassword: {K}\n\n{D}"):
            with self.subTest(texto):
                self.assertEqual(self.sacar(texto), [])
        volcado = f"{AJENO}:{K2}\n{ANA}:{K}\nmaria@malo.example:Otono-2077\n"
        self.assertEqual(self.sacar(volcado), [(ANA, "", PISTA)])

    def test_un_correo_vigilado_no_hace_propio_su_dominio(self):
        pc.registrar([AJENO, "sinpunto", None])
        self.assertEqual(self.sacar(f"{AJENO}:{K} {D}"), [])

    def test_en_un_texto_cualquiera_no_se_adivina(self):
        for texto in (f"filtrado {ANA}:{K} en el foro", f"{ANA} {K}", f"{ANA},{K}", f"{ANA}\t{K}", f"1;{ANA};{K}", f"ana[at]ejemplo[.]com:{K}", f"m[.]{ANA}:{K}", f"luis&{ANA}:{K}", f"…{ANA}:{K}",
                      f"{ANA}:{K}…", f"Otono-2077 {ANA} {K2} {LUIS}", f"{AJENO}:{ANA}:{K}", f"{ANA}:{K},otro", f"{ANA}:Ver:ano{K}", f"{ANA}:{K}:{AJENO}", f"{ANA}:{K};{LOGIN}", f"{LOGIN}:{ANA}:{K}:{LOGIN}",
                      f"Password: Otono-2077 Email: {ANA} Password: {K} Email: {LUIS}", f"Email: {ANA} Password: {K} Email: {LUIS} Password: {K2}", f"contacto {ANA}\n\nPassword: {K} para abrir el fichero",
                      f"user={ANA}&pass=luna&submit=Entrar", f"email={ANA}&password={K}&token=abc123", f"email={ANA}&password=&submit=Entrar", f"{ANA}:Verano2061%0D%0A",
                      f"{ANA}:Dragon azul 47", f"{LOGIN}:{ANA}:Dragon47 azul", f"('{ANA}','{K}'),('{LUIS}','{K2}')"):
            with self.subTest(texto):
                self.assertEqual(self.sacar(texto), [])

    def test_la_contrasena_del_registro_de_al_lado(self):
        otra = "Otono-2077"
        pepe = f"Nombre: Pepe Rey\nCorreo: {AJENO}\n"
        for texto in (
                # La contraseña va antes que la cuenta: la de debajo es de otra persona.
                f"Contraseña: {otra}\nCorreo electrónico: {ANA}\n\nContraseña: {K}\nCorreo electrónico: {AJENO}\n", f"Password: {otra}\nLogin: {ANA}\nPassword: {K}\nLogin: pepe77\n",
                f"Password: {otra}\n\nUsername: {ANA}\nPassword: {K}\n\nUsername: pepe\n", f"\ufeffPassword: {otra}\n\nUsername: {ANA}\nPassword: {K}\n\nUsername: pepe\n",
                f"User: {AJENO}\n\nPassword: {otra}\nUser: {ANA}\n\nPassword: {K}\n", f"User: {AJENO}\n\nPassword: {otra}\n\nUser: {ANA}\nPassword: {K}\n",
                f"…word: {otra}\n\nUsername: {ANA}\nPassword: {K}\n\nUser…", f"URL: {LOGIN}\n\nEmail: {ANA}\nPassword: {K}\n\nEmail: pepe\n", f"{otra} - {ANA}\n{K} - {AJENO}\n", f"{otra}:{ANA}\n{K}:{AJENO}\n", f'[["{otra}","{ANA}"],["{K}","{AJENO}"]]',
                f"Web: {LOGIN}\nClave: sirenita\nNombre: Ana Gil\nCorreo: {ANA}\nClave: {K}\n{pepe}", f"{ANA}\nPassword: {K}\n{pepe}", f"Email: {ANA}\nPassword: {K}\n{AJENO}\n",
                f"users:\n  - password: sirenita\n    name: Ana Gil\n    email: {ANA}\n  - password: {K}\n    name: Pepe Rey\n    email: {AJENO}\n",
                f"accounts = [\n  ['password' => 'sirenita', 'name' => 'Ana Gil', 'email' => '{ANA}'],\n  ['password' => '{K}', 'name' => 'Pepe', 'email' => '{AJENO}'],\n]",
                f'{{"email": "{AJENO}", "password": "{K}", "email": "{ANA}"}}', f'{{"password": "{K}", "mail": "{AJENO}", "user": "{ANA}"}}', f"User: {ANA}\n____\nPassword: {K}\n",
                f'{{"email": "{ANA}", "username": "{AJENO}", "password": "{K}"}}', f'{{"email": "{ANA}", "password": "{K}", "clave": "{otra}"}}',
                f"Email: {ANA}\nUsuario de la base: root\nPassword: {K}\n", f"Email: {ANA}\nPassword: {K}\nContraseña antigua: {otra}\n", "x\n" * 2000 + f"{ANA}:{K}",
                f"Password: {otra}\nURL: {LOGIN}\nUser: ana.perez\nPassword: {K}\nURL: https://tienda.example/x\nUser: pepe77\n"):
            for t in (texto, " ".join(texto.split())):          # en una página, los saltos ya son espacios
                with self.subTest(t):
                    self.assertEqual(self.sacar(t), [])

    def test_fichas_seguidas(self):
        dos = [(ANA, "", PISTA), (LUIS, "", PISTA2)]
        for texto in (f"URL: https://malo.example\nUsername:\nPassword: x\n\nUsername: {ANA}\nPassword: {K}\n\nUsername: {LUIS}\nPassword: {K2}\n",
                      f'{{"email":"{ANA}","password":"{K}"}},{{"email":"{LUIS}","password":"{K2}"}}', f"Email: {ANA}\r\nPassword: {K}\r\n\r\nEmail: {LUIS}\r\nPassword: {K2}\r\n",
                      f"{ANA} | {K}\n{LUIS} | {K2}\n", f"{ANA}:{K}\n{LUIS}:{K2}\n"):
            with self.subTest(texto):
                self.assertEqual(self.sacar(texto), dos)
        self.assertEqual(self.sacar(f"{ANA}:{K}\n{LUIS}:{K2}\n{ANA}:Otono-2077"), [dos[0], dos[1], (ANA, "", "Ot•••••••7 (10 caracteres)")])
        # Cada dirección va con su ficha, aunque la de encima acabe por ella.
        self.assertEqual(self.sacar(f"Username: juan99\nPassword: {K2}\nURL: {LOGIN}\n\nUsername: {ANA}\nPassword: {K}\nURL: https://tienda.example/x\n"),
                         [("juan99", "panel.ejemplo.com/login", PISTA2), (ANA, "tienda.example/x", PISTA)])

    def test_una_ficha_sin_contrasena(self):
        for valor in ("", "UNKNOWN", "N/A", "<vacío>", "none", "not found", "sirenita Source: x", "Verano%0D%0A", "10.2.3.4", "enviada por SMS", f"{K} - Premium"):
            for sep in (": ", " : ", " = "):
                t = f"Usuario{sep}{ANA}\nClave{sep}{valor}\nHost{sep}panel.ejemplo.com\n"
                with self.subTest(t):
                    self.assertEqual(pc.sacar(t, f"{ANA} <contraseña oculta>"), [])

    def test_la_cuenta_no_puede_ser_la_contrasena(self):
        # Sin etiquetas y con un usuario que no es un correo, «dirección:usuario:contraseña» y al revés se leen igual.
        for texto in (f"{LOGIN}:sirenita:Ana1981", f"{LOGIN};gato61050;JPerez77", f"{LOGIN}|verano_2061|Ana_Gil7", f"{LOGIN}:ana.perez:{K}", f"sirenita:Ana1981:{LOGIN}",
                      f"{LOGIN}:Verano@2061:ana.perez", f"{LOGIN}|S@ntiago|ana.perez", "Gato azul 94:https://panel.ejemplo.com:luis@ejemplo.com",
                      # La misma en los dos sitios.
                      f"URL: {LOGIN}\nUsername: {K}\nPassword: {K}\n", "anagil77@ejemplo.com:Anagil77", f"URL: https://panel.ejemplo.com/reset/{K}\nUsername: ana\nPassword: {K}\n",
                      f"{LOGIN}:Otono-2077:ana.perez", "http://correo.ejemplo.com:50412325:ivan77", f"{LOGIN}:solsolsolsol:ana.perez", f"{LOGIN}:otono2077:ivan77"):
            with self.subTest(texto):
                self.assertEqual(self.sacar(texto), [])

    def test_la_pagina_no_lleva_otro_campo(self):
        for sep in ("----", ",", "~", "=>"):
            for otro in ("Otono-2077", f"{AJENO}{sep}Otono-2077"):
                for t in (f"{ANA}----{K}----{LOGIN}{sep}{otro}", f"{ANA}:{K}:{LOGIN}{sep}{otro}", f"{ANA}:{K}:https://panel.ejemplo.com{sep}{otro}", f"{LOGIN}{sep}{otro}:{ANA}:{K}"):
                    for extracto in (menciones.extracto_seguro(t, D)[0], vig.sanear(t, [D], centro=D)[0], f"{ANA} <contraseña oculta>"):
                        with self.subTest(t):
                            self.assertLessEqual({p["pagina"] for p in pc.sacar(t, extracto)}, {"panel.ejemplo.com", ""})
        self.assertEqual([pc._pagina(x) for x in ("android://x--y==@com.ejemplo.app/", "android://x@com.ejemplo.app/----Otono-2077", "https://panel.ejemplo.com:20611",
                                                  "https://panel.ejemplo.com:8443/a-b/", "https://ana@ejemplo.com/x")],
                         ["app com.ejemplo.app", "", "panel.ejemplo.com", "panel.ejemplo.com:8443/a-b", ""])

    def test_con_otro_campo_al_lado_no_se_sabe(self):
        for texto in (f"sirenita.azul:{ANA}:{K}", f"Madrid.Verano/2077:{ANA}:{K}", f"ana.gil:{ANA}:{K}", f"sirenita:{ANA}:612345678", f"sirenita;{ANA};10.2.3.4", f"sirenita:{ANA}:ana77",
                      f"pepe38@{D} | pepe38 | Zapato25890", f'"{ANA}","ana77x","Zapato25890"', f"{ANA}\tana77x\tZapato25890", f"sirenita | {ANA} | Zapato25890",
                      f'"Madrid-87"|"{LOGIN}"|"{ANA}"|"182.106.98.183"', f"Gato azul 5:{ANA}:11652", f"{ANA}:612345678", f"{ANA}:+34612345678", f"{ANA}:10.2.3.4", f"{ANA}:2026-01-02", f"{ANA}:12/Jan/2026", f"{ANA} | panel2.ejemplo.com", f"https://localhost:pepe91@{D}", f"{ANA}:Anabel",
                      f"{ANA}----sirenita----ES----612345678", f"{ANA}~sirenita~ES~612345678", f"{ANA}#sirenita#ES2", f"{ANA}:Ana Gil:Madrid15257", f"{ANA}:Ana Gil", f"Otono-2077:{ANA}:Anabel"):
            with self.subTest(texto):
                self.assertEqual(self.sacar(texto), [])

    def test_registros_seguidos_en_una_pagina(self):
        """Los <br> llegan como espacios: «clave, correo» de dos personas queda en una línea."""
        for fila in ('"{}","{}"', "{}\t{}", "{} {}", "{}, {}", '"{}";"Ana Gil";"{}"', "{}:{}", "{} | {}"):
            for otro in ("pepe91@malo.example", "pepe"):
                html = f"<p>{fila.format('sirenita', ANA)}<br>{fila.format('Otono-2077', otro)}</p>"
                with self.subTest(html):
                    self.assertEqual([h for h in menciones._extract_hits(html, [D], "P", "u") if pc.CAMPO in h], [])
        # Una palabra partida por el formato no es media contraseña.
        self.assertEqual([h for h in menciones._extract_hits(f"<p>{ANA}:Verano20<b>61</b></p>", [D], "P", "u") if pc.CAMPO in h], [])

    def test_solo_las_cuentas_que_ensena_el_extracto(self):
        t = f"{ANA}:{K}\n{LUIS}:{K2}\nmariana@ejemplo.com:Otono-2077\n"
        self.assertEqual([p["cuenta"] for p in pc.sacar(t, f"mariana@ejemplo.com:<contraseña oculta> {LUIS}")], [LUIS, "mariana@ejemplo.com"])
        self.assertEqual(pc.sacar(t, f"{ANA} sin nada tapado"), [])

    def test_la_pagina_sale_entera_o_no_sale(self):
        for n in range(320):
            relleno = f"Volcado de {D}, " + "x" * (n % 40) + " y" * (n // 2)
            t = f"{relleno}\n{ANA}:{K}:https://intranet.ejemplo.com/recursos-humanos/login\n"
            ajenas = [f"{relleno}\n{AJENO}:{K}:https://ejemplo.com.malo.example/login\n", f"{relleno}\nhttps://root:{K}@ejemplo.com.malo.example/login\n"]
            for hacer in (lambda x: menciones.extracto_seguro(x, D)[0], lambda x: vig.sanear(x, [D], centro=D)[0]):
                self.assertLessEqual({p["pagina"] for p in pc.sacar(t, hacer(t))}, {"intranet.ejemplo.com/recursos-humanos/login"}, n)
                self.assertEqual([pc.sacar(x, hacer(x)) for x in ajenas], [[], []], n)

    def test_un_texto_ya_tapado_no_da_nada(self):
        tapado = f"{ANA}:<contraseña oculta>"
        self.assertEqual(pc.sacar(tapado, tapado), [])

    def test_coste_proporcional(self):
        fila = f"\n{ANA}:{K}\n"
        for texto in (fila * 8000, f"{AJENO}:{K}:{LOGIN}\n" * 3500 + fila, "a@" * 100000 + fila, "a:" * 100000 + fila, "a." * 900 + fila, "https://a:" * 20000 + fila, "\n".join(["a.b-" * 450] * 100) + fila,
                      fila + "\n" * 200000, "{}" * 100000 + fila, "{" * 200000 + fila, "{" + '"a":' * 40000 + fila, f"Email: {ANA}\nPassword: {K}\n\n" * 5000, "Email : " + " " * 200000 + fila,
                      "\n".join(f"u{i}@ejemplo.com:Verano{i}x" for i in range(6500)) + fila):
            extracto = f"{ANA}:<contraseña oculta>"
            pc._registros.cache_clear()
            t0 = time.perf_counter()
            self.assertTrue(pc.sacar(texto, extracto))
            self.assertLess(time.perf_counter() - t0, 5, texto[:40])        # en un portátil, menos de medio segundo
        nuestras, clientes = ("\n".join(f"{x}{i}{y}:Verano{i}x" for i in range(9000)) for x, y in (("u", "@ejemplo.com"), (f"{LOGIN}:u", "@malo.example")))
        for texto in (nuestras, clientes):
            t0 = time.perf_counter()
            pc.sacar(texto, menciones.ocultar_credenciales(texto)[0])
            self.assertLess(time.perf_counter() - t0, 8)


# ============================================================
# La opción
# ============================================================
class Opcion(Base):
    def test_solo_true_la_enciende(self):
        for valor, vale in ((True, True), (False, False), ("true", False), (1, False), (None, False)):
            self.poner(valor)
            self.assertIs(pc.activada(), vale, valor)

    def test_el_ejemplo_la_trae_apagada(self):
        with open(os.path.join(os.path.dirname(__file__), "..", "ajustes_locales.example.json"), encoding="utf-8") as fh:
            self.assertIs(json.load(fh)[pc.CAMPO], False)

    def test_apagada_no_cambia_nada(self):
        hits = Fuentes.todos(self)
        self.assertTrue(all(pc.CAMPO in h for h in hits.values()), {k: pc.CAMPO in h for k, h in hits.items()})
        self.poner(False)
        apagada = Fuentes.todos(self)
        for nombre, h in hits.items():
            self.assertEqual({k: v for k, v in h.items() if k != pc.CAMPO}, apagada[nombre], nombre)
        # Lo que quedó guardado con ella encendida no se enseña ni se arrastra.
        self.assertEqual((pc.en_texto(hits["menciones"]), pc.recoger(list(hits.values()))), ("", []))
        self.assertNotIn(pc.CAMPO, pc.quitar_si_apagada([dict(hits["menciones"])])[0])


# ============================================================
# Dónde se calcula
# ============================================================
def _github(texto):
    return tv.R(200, {"total_count": 1, "items": [{"path": "x", "html_url": "https://github.com/x/y", "repository": {"full_name": "x/y"},
                                                   "text_matches": [{"fragment": texto}]}]})


class Fuentes(Base):
    TEXTO = f"{ANA}:{K}:{LOGIN}"
    FICHA = [{"cuenta": ANA, "pagina": "panel.ejemplo.com/login", "pista": PISTA}]

    def todos(self):
        """{fuente: un hallazgo de Ana}, por cada sitio que tapa contraseñas."""
        t = Fuentes.TEXTO
        mensaje = (f"<div class='tgme_channel_history'><div class='tgme_widget_message'><div class='tgme_widget_message_text'>{t}</div>"
                   "<a class='tgme_widget_message_date' href='https://t.me/c/1'></a></div></div>")
        foro = {"name": "Foro", "clearnet": "https://foro.example", "method": "search"}
        with mock.patch.object(telegram_web, "request_with_retry", lambda *a, **k: mock.Mock(text=mensaje)), \
                mock.patch.object(telegram_web, "_telegram_channels", lambda: ["c"]):
            telegram = telegram_web.search_telegram_leak_channels(D)
        with mock.patch.object(vig.requests, "get", return_value=_github(f"\n{t}\n")), mock.patch.dict(os.environ, {"GITHUB_TOKEN": "x"}):
            github = vig.fuente_github([tv.item(ANA, "correo")], [D], tv.ctx())[0]
        return {"menciones": menciones._extract_hits(f"<p>{t}</p>", [D], "P", "u")[0], "gist": pastes.leer_gist(tp.pagina(tp.bloque(t)), D).hits[0],
                "foro": darkweb_forums._extract_forum_hits(f"<body><p>{t}</p></body>", [D], foro, "u", False, D)[0],
                "leaksite": darkweb_sources._mencion_en_leaksite({"group": "g", "onion": "o"}, f"\n{t}\n", D), "telegram web": telegram[0],
                "vigilancia": vig._hit(tv.item(D, "dominio"), "leaksites", "x", t, [D]), "github": github[0]}

    def test_todas_dan_la_pista_y_siguen_tapando(self):
        for nombre, h in self.todos().items():
            with self.subTest(nombre):
                self.assertEqual(h[pc.CAMPO], self.FICHA)
                self.assertNotIn(K, json.dumps(h, ensure_ascii=False))
                self.assertIn("<contraseña oculta>", h.get("extracto") or h.get("texto") or h.get("contexto"))

    def test_sobrevive_a_las_copias(self):
        h = self.todos()
        limpio = pivot._limpiar({**h["foro"]}, [D])
        self.assertEqual(limpio[pc.CAMPO], self.FICHA)
        heredado = vig._hit(tv.item(ANA, "correo"), "foros", "x", h["foro"]["extracto"], [D], de=h["foro"])
        self.assertEqual(heredado[pc.CAMPO], self.FICHA)

    def test_no_pasa_al_hallazgo_de_otra_cuenta(self):
        viejo = {"extracto": "x", pc.CAMPO: self.FICHA}
        self.assertNotIn(pc.CAMPO, pc.heredar({"extracto": f"{LUIS}:<contraseña oculta>"}, viejo))
        self.assertNotIn(pc.CAMPO, pc.heredar({"extracto": ""}, viejo, LUIS))
        self.assertIn(pc.CAMPO, pc.heredar({"extracto": ""}, viejo, ANA))
        mariana = "mariana@ejemplo.com"
        self.assertNotIn(pc.CAMPO, pc.heredar({"extracto": f"{mariana}:<contraseña oculta>"}, viejo))
        t = f"{mariana}:{K2}\n" + "y " * 150 + f"\n{ANA}:{K}"
        dos = {"extracto": menciones.ocultar_credenciales(t)[0], pc.CAMPO: self.FICHA + [{"cuenta": mariana, "pagina": "", "pista": PISTA2}]}
        self.assertEqual([p["cuenta"] for p in vig._hit(tv.item(mariana, "correo"), "foros", "x", dos["extracto"], [D], de=dos)[pc.CAMPO]], [mariana])
        # La de un correo ajeno se reconoce por la página: solo si es la misma y no hay varias que confundir.
        ajena = {"cuenta": pc.CORREO_AJENO, "pagina": "ejemplo.com/login", "pista": PISTA}
        una, dos = {pc.CAMPO: [ajena]}, {pc.CAMPO: [ajena, {**ajena, "pista": PISTA2}]}
        self.assertNotIn(pc.CAMPO, pc.heredar({"extracto": f"{LUIS}:<contraseña oculta>"}, una))
        nuevo = {"extracto": "https://ejemplo.com/login:<otro correo>:<contraseña oculta>"}
        self.assertIn(pc.CAMPO, pc.heredar(dict(nuevo), una))
        self.assertNotIn(pc.CAMPO, pc.heredar(dict(nuevo), dos))

    def test_el_resumen_de_un_buscador_no_da_pista(self):
        for t in (Fuentes.TEXTO, f"{ANA}:Verano20"):        # puede cortar una palabra sin decirlo
            html = f"<ul><li><a href='http://{'a' * 56}.onion/'>x</a><p>\n{t}\n</p></li></ul>"
            h = darkweb_sources._resultados_de_motor(html, "M", "http://m.example/?q={q}", [D], D)[0]
            self.assertIn("<contraseña oculta>", h["texto"])
            self.assertNotIn(pc.CAMPO, h)

    def test_un_texto_cortado_no_da_la_pista_de_media_contrasena(self):
        sitio = {"group": "g", "onion": "o"}
        for n in range(520, 575):
            html = f"<p>empresa {D}</p><i class='" + "x" * n + f"'></i>\n{ANA}:Verano2026Madrid\n<p>fin</p>"
            self.assertLessEqual({p["pista"] for p in pc.de(darkweb_sources._mencion_en_leaksite(sitio, html, D))}, {"Ve•••••••••••••d (16 caracteres)"}, n)
        for corte, pistas in ((12, []), (400, ["Ve•••••••••••••d (16 caracteres)"])):
            t = "y" * (1500 - corte - len(ANA) - 2) + f"\n{ANA}:Verano2026Madrid\n" + "z" * 600
            with mock.patch.object(vig.requests, "get", return_value=_github(t)), mock.patch.dict(os.environ, {"GITHUB_TOKEN": "x"}):
                h = vig.fuente_github([tv.item(ANA, "correo")], [D], tv.ctx())[0][0]
            self.assertEqual([p["pista"] for p in pc.de(h)], pistas)

    def test_un_fragmento_de_github_puede_venir_cortado(self):
        def _pistas(*trozos):
            r = _github("")
            r._c["items"][0]["text_matches"] = [{"fragment": t} for t in trozos]
            with mock.patch.object(vig.requests, "get", return_value=r), mock.patch.dict(os.environ, {"GITHUB_TOKEN": "x"}):
                return [(p["cuenta"], p["pista"]) for h in vig.fuente_github([tv.item(D, "dominio")], [D], tv.ctx())[0] for p in pc.de(h)]
        for trozos in ((f"contacto\n{ANA}:Verano20",), (f"na@ejemplo.com:{K}\nx",), (f"\n{ANA}:Verano20", f"na@ejemplo.com:{K}\n")):
            self.assertEqual(_pistas(*trozos), [], trozos)
        # Dos trozos del mismo fichero no son un registro, ni uno cortado por las dos puntas está entero.
        for trozos in ((f'\n  {{\n    "email": "{ANA}",\n    "nombre": "Ana ', f'Pepe Rey",\n    "password": "{K}"\n  }},\n'), (f"\nUsername: {ANA}\n", f"pe Rey\nPassword: {K}\n"),
                       (f"\nUsername: {ANA}\n", f"\nPassword: {K}\n"), (f"06\nUsername: {ANA}\nPassword: {K}\nUsern",)):
            self.assertEqual(_pistas(*trozos), [], trozos)
        self.assertEqual(_pistas(f"x\n{ANA}:{K}\nx", f"\n{LUIS}:{K2}\n"), [(ANA, PISTA), (LUIS, PISTA2)])

    def test_de_un_sitio_de_ransomware_se_dice_el_grupo(self):
        self.assertEqual(pc.recoger([self.todos()["leaksite"]])[0]["fuentes"], ["g"])

    def test_al_unir_repetidos_se_queda_la_que_tiene_pista(self):
        con = {"id": "1", "incluye_contrasena": True, pc.CAMPO: self.FICHA}
        sin = {"id": "1", "incluye_contrasena": True}
        for par in ([con, sin], [sin, con]):
            self.assertEqual(vig._dedup(par), [con])


class Cache(Base):
    def test_foros_desde_la_cache(self):
        foro = {"name": "ForoA", "clearnet": "https://foro.example", "method": "search"}
        hits = darkweb_forums._extract_forum_hits(f"<body><p>{Fuentes.TEXTO}</p></body>", [D], foro, "u", False, "")
        ctx = {"tor": False, "cache": vig.Cache(), "presupuestos": {"foros": 20}, "control": False}
        with mock.patch.object(darkweb_forums, "load_forum_targets", return_value=[foro]), \
                mock.patch.object(darkweb_forums, "consultar_foro", return_value={"hits": hits, "pendientes": {}}) as consulta:
            dos = [vig.fuente_foros([tv.item(D, "dominio")], [D], ctx)[0][0] for _ in range(2)]
        self.assertEqual(consulta.call_count, 1)
        self.assertEqual([h[pc.CAMPO] for h in dos], [Fuentes.FICHA] * 2)
        self.assertNotIn(K, json.dumps(ctx["cache"].datos))

    def test_github_desde_la_cache(self):
        c = vig.Cache()
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "x"}), mock.patch.object(vig.requests, "get", return_value=_github(f"\n{ANA}:{K}\n")) as get:
            dos = [vig.fuente_github([tv.item(ANA, "correo")], [D], tv.ctx(c))[0][0] for _ in range(2)]
        self.assertEqual(get.call_count, 1)
        self.assertEqual([pc.en_texto(h) for h in dos], [f"Pista de la contraseña: {ANA}, {PISTA}"] * 2)
        self.assertNotIn(K, json.dumps(c.datos))

    def test_recopilacion_de_2021(self):
        c, lineas = vig.Cache(), {"lines": [f"{ANA}:{K}", f"{ANA}:{K}", f"analia@ejemplo.com:{K2}", f"{AJENO}:{K2}"]}
        with mock.patch.object(cc.requests, "get", return_value=tv.R(200, lineas)) as get:
            dos = [cc.fuente_comb([ANA], c, 10)[0][ANA][0] for _ in range(2)]
        self.assertEqual(get.call_count, 1)
        for h in dos:
            self.assertEqual(h[pc.CAMPO], [{"cuenta": ANA, "pagina": "", "pista": PISTA}])
            self.assertTrue(h["detalle"].startswith("2 par"))
        self.poner(False)
        with mock.patch.object(cc.requests, "get", return_value=tv.R(200, lineas)):
            nueva = vig.Cache()
            self.assertNotIn(pc.CAMPO, cc.fuente_comb([ANA], nueva, 10)[0][ANA][0])
        self.assertEqual(nueva.leer("comb", ANA), 2)
        self.assertNotIn(pc.CAMPO, cc.fuente_comb([ANA], c, 10)[0][ANA][0])


    def test_lo_guardado_encendida_no_vuelve_apagada(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        sr = socradar.SocRadar(D, company_id="1", api_key="k", cache_dir=os.path.join(d.name, "sr"))
        cuerpo = {"status": "ok", "json": {"data": {"result": [{"username": ANA, "password": K, "log_date": "2026-01-02"}]}}}
        escaneo, vigilado = os.path.join(d.name, "x"), os.path.join(d.name, "vigilancia_17-12-2025")
        for carpeta, nombre, datos in ((escaneo, main.RECOGIDO, {"domain": D, "slug": "ejemplo_com", "discovery": {"x": 1}, "threat_intel": {"a": [{"b": Fuentes.todos(self)}]}}),
                                       (vigilado, "vigilancia_x.json", _vigilancia())):
            os.makedirs(carpeta)
            with open(os.path.join(carpeta, nombre), "w", encoding="utf-8") as fh:
                json.dump(datos, fh)
        with mock.patch.object(sr, "_pedir_con_credito", return_value=cuerpo) as pedir:
            for encendida in (True, True, False):           # la primera vez pregunta; las otras dos lee la caché
                self.poner(encendida)
                for datos in (sr.query_identity_intelligence(D), main._cargar_recogido(escaneo), vig.ultimo_resultado(d.name, "17-12-2025")):
                    self.assertIs(pc.CAMPO in json.dumps(datos), encendida)
        self.assertEqual(pedir.call_count, 1)


class TelegramCliente(Base):
    def test_mensaje_leido_con_la_api(self):
        caso = tc.Telegram("_pasada")
        caso.setUp()
        try:
            caso.canales["fugas"] = [tc.Msg(1, f"{AJENO}:{K2}\n{LOGIN}:{ANA}:{K}\n")]
            for terms in ((ANA,), ()):
                hits = caso._pasada(terms)["hits"]
                self.assertEqual([h[pc.CAMPO] for h in hits], [Fuentes.FICHA], terms)
                self.assertNotIn(K, json.dumps(hits))
        finally:
            caso.doCleanups()


class SocRadar(Base):
    def _registros(self, clave, *registros):
        c = socradar.SocRadar(D, company_id="1", api_key="k")
        return c._seccion({"status": "ok", "registros": list(registros), "total": len(registros), "consulta": estado.consulta(estado.OK)}, clave)[clave]

    def test_registros_y_alarmas(self):
        filas = self._registros("records", {"username": ANA, "password": "a****z", "url": LOGIN}, {"email": AJENO, "password": "b****y"},
                                {"username": ANA, "password": K}, {"username": ANA, "password": "none"})
        self.assertEqual([[p["pista"] for p in pc.de(f)] for f in filas], [["a****z"], [], [PISTA], []])
        self.assertEqual((filas[0][pc.CAMPO][0]["pagina"], filas[2]["password"]), ("panel.ejemplo.com/login", "***"))
        alarma = "Email: a****a@{} Date: 2026-01-02 Source: https://t.me/x/1 Password: {} Type: raw"
        de_ana = [{"key": "email", "value": ANA}]
        filas = self._registros("incidents", {"alarm_id": 1, "alarm_text": alarma.format(D, "A****!"), "alarm_related_assets": de_ana},
                                {"alarm_id": 2, "alarm_text": alarma.format("malo.example", "A****!")},
                                {"alarm_id": 3, "alarm_text": alarma.format(D, "A****!"), "alarm_related_assets": de_ana + [{"key": "email", "value": LUIS}]})
        self.assertEqual([pc.de(f) for f in filas], [[{"cuenta": ANA, "pagina": "", "pista": "A****!"}], [], []])
        self.assertNotIn("A****!", filas[0]["alarm_text"])
        texto = self._registros("findings", {"content": f"{LOGIN}:{ANA}:{K}", "date": "2026-01-02"})[0]
        self.assertEqual(texto[pc.CAMPO], Fuentes.FICHA)
        self.assertNotIn(K, json.dumps(texto))

    def test_la_alarma_tiene_que_ser_de_un_solo_registro(self):
        de_ana = {"alarm_related_assets": [{"key": "email", "value": ANA}]}
        for texto, extra in ((f"Email: {AJENO} Password: Otono-2077 Source: x Email: {ANA} Password: {K} Type: raw", de_ana),
                             (f"Email: {ANA} Date: 2026-01-01 Email: {AJENO} Password: Otono-2077 Source: x", {}), (f"Email: {LUIS} Password: {K} Type: raw", de_ana),
                             (f"Email: l***s@{D} Password: {K} Type: raw", de_ana), (f"Password: {K} Type: raw", de_ana), (f"Email: {ANA} Username: pepe Password: {K} Type: raw", de_ana),
                             (f"Username: {AJENO} Password: {K} Source: x Email: {ANA} Type: raw", {}), (f"Password: {K} Source: x Email: {ANA} Type: raw", de_ana)):
            with self.subTest(texto):
                self.assertEqual(pc.de(self._registros("incidents", {"alarm_id": 1, "alarm_text": texto, **extra})[0]), [])
        self.assertEqual([p["pista"] for p in pc.de(self._registros("incidents", {"alarm_id": 1, "alarm_text": f"Email: {ANA} Password: {K} Type: raw"})[0])], [PISTA])

    def test_la_contrasena_no_sale_en_otro_campo(self):
        filas = self._registros("records", {"user": f"ana:{K}", "url": LOGIN, "password": K}, {"user": "ana:Otono-2077", "url": LOGIN, "password": K}, {"username": K, "url": LOGIN, "password": K},
                                {"username": "ana", "url": f"https://panel.ejemplo.com/reset/{K}", "password": K}, {"username": ANA, "password": "Luna****"})
        self.assertEqual([[p["pista"] for p in pc.de(f)] for f in filas], [[], [], [], [], ["Lu******"]])
        filas = self._registros("records", {"email": ANA, "username": AJENO, "password": K}, {"email": ANA, "username": "ana.perez", "password": K}, {"email": ANA, "password": K, "old_password": K2})
        self.assertEqual([[p["cuenta"] for p in pc.de(f)] for f in filas], [[], [ANA], []])
        fila = self._registros("records", {"username": "ana", "password": K, "url": LOGIN, "domain": "panel.ejemplo.com"})[0]
        self.assertEqual(fila[pc.CAMPO], [{"cuenta": "ana", "pagina": "panel.ejemplo.com/login", "pista": PISTA}])

    def test_apagada(self):
        self.poner(False)
        self.assertEqual(self._registros("records", {"username": ANA, "password": "a****z"}), [{"username": ANA, "password": "a****z"}])


# ============================================================
# Dónde sale y dónde no
# ============================================================
def _vigilancia():
    hits = [vig._hit(tv.item(D, "dominio"), "telegram", "Telegram: canal", f"{AJENO}:{K2}\n{LOGIN}:{ANA}:{K}", [D], url="https://t.me/c/1", fecha="2025-12-10")]
    for h in hits:
        h["clase"] = vig.clase_de(h, [D], {})
    return {"status": "ok", "nombre": "prueba", "fecha": "2025-12-17 09:00:00", "elementos": [tv.item(D, "dominio")], "coincidencias": hits,
            "resumen": vig.graduar(hits), "cobertura": []}


def _correos(v):
    fila = {"correo": ANA}
    with mock.patch.object(vig, "buscar", return_value={**copy.deepcopy(v), "coincidencias": [{**h, "termino": ANA} for h in v["coincidencias"]]}), \
            mock.patch.object(cc, "_recorrer", return_value=({}, [])), mock.patch.object(cc, "fuente_infostealer", return_value=({}, [])):
        return cc.comprobar([fila], usar_tor=False, propios=[D])


class DondeSale(Base):
    def _paginas(self):
        v = _vigilancia()
        r = _correos(v)
        inc = informe_incidente.bloques({"fecha": "17-12-2025", "vigilancia": v, "correos": r, "dominios": {}})
        informes = {D: {"dominio_analizado": D, "discovery": {}, "threat_intel": {"vigilancia": v}}}
        mod = informe_unico.construir([], informes, "17-12-2025", {}, [], lambda d: [], correos=r)
        caso = ti.TestInforme("generar")
        caso.setUp()
        self.addCleanup(caso.doCleanups)
        md, html = caso.generar({"domain": D}, {"vigilancia": v, "darkweb": {"dark_sources": {
            "telegram_hits": [menciones._extract_hits(f"<p>{Fuentes.TEXTO}</p>", [D], "P", "u")[0]]}}})
        return {"vigilancia md": vig.a_markdown(v), "vigilancia html": vig.a_html(v), "correos md": cc.a_markdown(r), "correos html": cc.a_html(r),
                "incidente md": informe_incidente.a_markdown(inc), "incidente html": informe_incidente.a_html(inc), "dominio md": md, "dominio html": html,
                "informe": informe_unico.a_html(mod)}, mod

    def test_en_lo_que_lee_seguridad(self):
        paginas, mod = self._paginas()
        for nombre, t in paginas.items():
            with self.subTest(nombre):
                self.assertIn(PISTA, t)
                self.assertIn("panel.ejemplo.com/login", t)
                self.assertIn("No pruebes la contraseña entrando en la cuenta", t)
                self.assertNotIn(K, t)
                self.assertNotIn("In••", t)
        self.assertIn("en panel.ejemplo.com/login", paginas["vigilancia html"])
        for t in (informe_unico.para_ia_md(mod), informe_unico.para_ia_json(mod)):
            self.assertNotIn("••", t)
            self.assertNotIn(pc.CAMPO, t)

    def test_apagada_ni_con_lo_ya_guardado(self):
        v = _vigilancia()
        self.assertIn(pc.CAMPO, v["coincidencias"][0])
        limpia = copy.deepcopy(v)
        limpia["coincidencias"][0].pop(pc.CAMPO)
        self.poner(False)
        self.assertEqual((vig.a_markdown(v), vig.a_html(v)), (vig.a_markdown(limpia), vig.a_html(limpia)))
        for t in self._paginas()[0].values():
            self.assertNotIn("•••", t)
            self.assertNotIn("Pista de la contraseña", t)
            self.assertNotIn("No pruebes la contraseña", t)

    def test_no_cuela_html(self):
        h = {pc.CAMPO: [{"cuenta": "<img src=x>|a", "pagina": "p", "pista": "<b>*** (9 caracteres)"}], "extracto": "x"}
        v = _vigilancia()
        v["coincidencias"][0].update(h)
        for t in (vig.a_markdown(v), vig.a_html(v)):
            self.assertNotIn("<img", t)
            self.assertNotIn("<b>***", t)


class Carpeta(Base):
    """La cadena entera, del JSON de un día a sus ficheros."""

    def test_que_ficheros_la_llevan(self):
        caso = tr._ConCarpeta("_guardar")
        caso.setUp()
        self.addCleanup(caso.doCleanups)
        caso._guardar(tr._informe([tr._activo(puertos_abiertos=[tr._puerto()])], threat={"vigilancia": _vigilancia()}))
        self.assertEqual(cli.generar(caso.dir, "17-12-2025")["status"], "ok")
        con, excel = set(), 0
        for raiz, _, nombres in os.walk(caso.dir):
            for n in nombres:
                if "_activos_" in n:
                    continue                # el JSON del que se rehacen los informes
                ruta = os.path.join(raiz, n)
                if n.endswith(".xlsx"):
                    excel += 1
                    texto = " ".join(str(c) for ws in openpyxl.load_workbook(ruta) for f in ws.iter_rows(values_only=True) for c in f)
                else:
                    with open(ruta, encoding="utf-8", errors="replace") as fh:
                        texto = fh.read()
                self.assertNotIn(K, texto, n)
                if "••" in texto or pc.CAMPO in texto:
                    con.add(n)
        self.assertEqual((con, excel), ({"INFORME.html"}, 1))


if __name__ == "__main__":
    unittest.main()
