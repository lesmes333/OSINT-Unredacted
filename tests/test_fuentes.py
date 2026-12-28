"""Pruebas de la revisión de las fuentes de exposición.

Sin red y con nombres inventados. Tres preguntas en todas: ¿se pierde una mención que
está?, ¿parece comprobado lo que no lo está?, ¿queda una contraseña a la vista?
"""
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.modules import codigo_org, comprobar_correos, darkweb_monitor, estado, exposure, github_org  # noqa: E402
from scripts.modules import darkweb_forums as df, darkweb_sources as dw, dominios_parecidos as dp, pastes  # noqa: E402
from scripts.modules import identidad, ioc_extractor, pivot, socradar, tor_utils, vigilancia as vig  # noqa: E402

D = "acme.com"
CLAVE, CLAVE2 = "Verano" + "2026!", "Clave" + "9876"
VOLCADO = f"juan@acme.com:{CLAVE} maria@acme.com:{CLAVE2} dump completo de acme.com"


class R:
    def __init__(self, cuerpo="", codigo=200, url=""):
        self._c, self.status_code, self.url, self.headers = cuerpo, codigo, url, {}
        self.text = cuerpo if isinstance(cuerpo, str) else json.dumps(cuerpo)

    def json(self):
        if isinstance(self._c, str):
            raise ValueError("no es JSON")
        return self._c


class Base(unittest.TestCase):
    def setUp(self):
        dw.olvidar_memoria()
        self.addCleanup(dw.olvidar_memoria)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        p = mock.patch.object(time, "sleep")
        p.start()
        self.addCleanup(p.stop)


def monitor():
    m = exposure.ExposureMonitor.__new__(exposure.ExposureMonitor)
    m.domain, m.session, m.github_token = D, mock.Mock(), "t"
    return m


# ============================================================
# Quién es la víctima
# ============================================================
class TestVictimas(Base):
    def _ransomlook(self, publicaciones, recientes):
        def api(url, params=None, timeout=25, **_k):
            return ({"posts": publicaciones} if url.endswith("/posts") else recientes if "recent" in url else []), ""
        with mock.patch.object(dw, "json_publico", side_effect=api):
            return dw.buscar_ransomlook(D)

    def test_titulo_con_la_marca_y_dominio_en_la_descripcion_es_la_victima(self):
        ficha = {"post_title": "Acme", "group_name": "g"}
        r = self._ransomlook([ficha], [{**ficha, "description": "Acme (www.acme.com) is a company. 200 GB of data"}])
        self.assertEqual([(h["victima"], h["coincidencia"]) for h in r["hits"]], [("Acme", "dominio")])
        self.assertEqual(r["a_revisar"], [])            # la otra lista, sin descripción, no la deja además en dudas

    def test_tambien_por_el_enlace_y_sin_dominio_sigue_siendo_dudosa(self):
        r = self._ransomlook([], [{"post_title": "Acme Group", "group_name": "g", "link": "https://www.acme.com/"},
                                  {"post_title": "Acme Fontaneros", "group_name": "g", "link": "/post/acme.com", "description": "tubos"}])
        self.assertEqual([(h["victima"], h["coincidencia"]) for h in r["hits"]], [("Acme Group", "dominio")])
        self.assertEqual([h["victima"] for h in r["a_revisar"]], ["Acme Fontaneros"])

    def test_con_la_web_de_otro_la_victima_es_ese_otro(self):
        self.assertEqual(dw.casar_victima("acme-fontaneros.example", "Acme Fontaneros", "proveedor de acme.com", D), "mencion")

    def _capa(self, victimas):
        rw = {"victims": victimas, "cyberattacks": [], "a_revisar": [], "cobertura": [], "consulta": estado.consulta(estado.OK)}
        rl = {"hits": [], "a_revisar": [], "revisadas": 0, "desde": "", "consulta": estado.consulta(estado.OK)}
        m = monitor()
        with mock.patch.object(m, "_ransomware_live_search", return_value=rw), \
                mock.patch.object(m, "_ransomlook_search", return_value=rl), mock.patch.object(m, "_maltiverse_check", return_value={}):
            return m.layer_ransomware()["infostealer"]

    def test_los_infectados_de_otra_victima_no_son_nuestros(self):
        ajena = {"victima": "Otra", "coincidencia": "mencion", "infostealer": {"employees": 14, "users": 320, "thirdparties": 3}}
        self.assertEqual(self._capa([ajena]), {})
        propias = [{"victima": D, "coincidencia": "dominio", "infostealer": {"employees": n, "users": 1}} for n in (5, 2)]
        self.assertEqual(self._capa(propias + [ajena])["empleados_comprometidos"], 5)


# ============================================================
# Coincidencias
# ============================================================
class TestCoincidencias(Base):
    def test_volcados_con_prefijo(self):
        for t in ("30K-acme.com.txt", "passwords-acme.com.txt", "combo ES-acme.com", "2026-acme.com.zip", "stealer-acme.com",
                  "sql-acme.com", "full-acme.com", "correos-acme.com", "es-acme.com.txt", "mail-acme.com.zip"):
            self.assertGreaterEqual(dw._buscar_variante(t, D), 0, t)
        for t in ("otra-acme.com", "otra-acme.com.txt", "es-acme.com", "ES-ACME.COM", "mail-acme.com", "feria2026-acme.com"):
            self.assertEqual(dw._buscar_variante(t, D), -1, t)

    def test_lineas_largas_de_infostealer(self):
        ruta = "/auth/realms/main/protocol/openid-connect/auth?client_id=web&redirect_uri=x"
        linea = f"https://panel.acme.com{ruta}:juan@acme.com:{CLAVE}"
        self.assertTrue(vig.aparece(linea, D))
        self.assertTrue(vig.aparece(linea, "juan@acme.com"))
        self.assertTrue(vig.aparece(f"https://otro.example{ruta}:juan@acme.com:{CLAVE}", "juan@acme.com"))
        self.assertTrue(vig.aparece(f"juan@acme.com;{CLAVE};Madrid;" + "x" * 90, D))
        self.assertEqual(len(dw._extract_hits(f"<p>{linea}</p>", [D], "F", "u")), 1)
        self.assertFalse(vig.aparece("https://otro.example/" + "a" * 90 + "?ref=acme.com&b=1", D))      # un parámetro perdido


class TestGithub(Base):
    def _buscar(self, trozo):
        m = monitor()
        m.session.get.return_value = R({"total_count": 1, "items": [{
            "repository": {"full_name": "ajeno/uno"}, "path": "f", "html_url": "u", "text_matches": [{"fragment": trozo}]}]})
        with mock.patch.dict(os.environ, {"GITHUB_ORG": ""}):
            return m._github_code_search()[0]

    def test_configuracion_con_claves_no_es_una_lista_de_dominios(self):
        (i,) = self._buscar(f"spring.datasource.url=jdbc:mysql://db.acme.com:3306/prod\nspring.datasource.password={CLAVE2}\n"
                            f"server.port=8080\nspring.mail.host=smtp.acme.com\nspring.mail.password={CLAVE2}\n"
                            "spring.jpa.show=false\nspring.mail.port=25\nspring.app.name=x")
        self.assertEqual((i["listado"], i["credenciales"]), (False, True))

    def test_cadenas_de_conexion_y_url_largas(self):
        for t in (f"DB_URL=jdbc:mysql://db.acme.com:3306/prod?useSSL=false&user=root&password={CLAVE2}&characterEncoding=utf8",
                  "curl https://api.acme.com/v1/export?token=" + "a1B2" * 14):
            (i,) = self._buscar(t)
            self.assertTrue(i["credenciales"], t)

    def test_una_lista_sigue_siendo_una_lista(self):
        (i,) = self._buscar("\n".join(f"{n}.ejemplo{n}.ru" for n in range(8)) + "\nacme.com\npassword.com\ntoken: ${TOKEN}")
        self.assertEqual((i["listado"], i["credenciales"]), (True, False))


# ============================================================
# Contraseñas
# ============================================================
class TestContrasenas(Base):
    def _sin_claves(self, x):
        t = json.dumps(x, ensure_ascii=False)
        self.assertNotIn(CLAVE, t)
        self.assertNotIn(CLAVE2, t)

    def test_el_escaneo_del_dominio_no_las_guarda(self):
        vacio = {"status": "error", "hits": []}
        foro = {"name": "ForoA", "lang": "en", "onion": "http://foro.example", "search_path": "/s?q={q}", "method": "search"}
        pagina = R(f"<ul><li>{VOLCADO}</li></ul>")
        with mock.patch.object(dw, "buscar_ransomlook", return_value=vacio), mock.patch.object(dw, "check_hudson_rock", return_value=vacio), \
                mock.patch.object(dw, "check_pulsedive", return_value=vacio), mock.patch.object(dw, "search_telegram", return_value=vacio), \
                mock.patch.object(df, "load_forum_targets", return_value=[foro]), mock.patch.object(pastes, "con_buscador", return_value=True), \
                mock.patch.object(pastes, "SITIOS", [("A", "https://a.example/{q}")]), mock.patch.object(pastes, "request_with_retry", return_value=pagina), \
                mock.patch.object(dw, "request_with_retry", return_value=pagina), mock.patch.object(df, "request_with_retry", return_value=pagina):
            r = dw.run_full_darkweb_scan(D, use_tor=False)
        self.assertTrue(r["forum_hits"] and r["paste_hits"])
        self.assertTrue(all(h["incluye_contrasena"] and D in h["extracto"] for h in r["forum_hits"] + r["paste_hits"]))
        self._sin_claves(r)

    def test_leak_sites_y_motores(self):
        h = dw._mencion_en_leaksite({"group": "g", "onion": "o"}, "<p>" + "x " * 300 + VOLCADO + "</p>", D)
        self.assertTrue(h["incluye_contrasena"])
        motor, otro = "m" * 56 + ".onion", "o" * 56 + ".onion"
        m = dw._resultados_de_motor(f'<li><a href="http://{otro}/">lista</a> {VOLCADO}</li>', "M", f"http://{motor}/?q={{q}}", [D], D)
        self.assertEqual(len(m), 1)
        self._sin_claves([h, m])

    def test_mencion_al_final_de_un_bloque_largo(self):
        (h,) = dw._extract_hits("<p>" + "relleno del mensaje " * 40 + "volcado de acme.com a la venta</p>", [D], "F", "u")
        self.assertIn(D, h["extracto"])

    def test_formatos_sin_dos_puntos_y_otros_idiomas(self):
        c = "Secreta" + "123"
        for t in (f"juan@acme.com {c}", f"juan@acme.com\t{c}", f"juan@acme.com,{c},ES", f"juan@acme.com / {c}", f"juan@acme.com - {c}",
                  f"Login: juan Пароль: {c}", f"PW: {c}", f"passwort: {c}", f"mot de passe : {c}", f"senha: {c}", f"Password {c}"):
            limpio, hay = ioc_extractor.ocultar_credenciales(t)
            self.assertNotIn(c, limpio, t)
            self.assertTrue(hay, t)
            self.assertEqual(ioc_extractor.ocultar_credenciales(limpio), (limpio, True))
        self.assertEqual(vig.sanear(f"acme.com dump: juan@acme.com {c}", [D])[1], True)
        self.assertEqual(ioc_extractor.extract_iocs(f"juan@acme.com {c}", D)["credenciales"], {"juan@acme.com (contraseña oculta)"})

    def test_lo_que_va_detras_de_un_correo_no_siempre_es_una_clave(self):
        for t in ("ana@acme.com, luis1@acme.com", "ana@acme.com 2026-01-01T10:00Z", "ana@acme.com lista2026.txt", "ana@acme.com v1.2.3",
                  "ana@acme.com +34600123123", "ana@acme.com gracias!", "ana@acme.com www2.acme.com", "sitio.pw:8080", "password caducada 2026"):
            self.assertEqual(ioc_extractor.ocultar_credenciales(t), (t, False))

    def test_socradar(self):
        clave = "P*ssw" + "ord1"
        r = socradar._sin_contrasenas({"password": clave, "passwords": [clave], "otra": {"Password": "a****z"}})
        self.assertEqual(r, {"password": "***", "passwords": ["***"], "otra": {"Password": "a****z"}})

    def test_cadenas_de_conexion_y_otras_formas(self):
        c = "Secreta" + "99"
        for t in (f"smtp://juan@acme.com:{c}@smtp.acme.com:587", f"juan@acme.com:{c}@smtp.acme.com", f"admin:{c.lower()}@db.acme.com:3306",
                  f"admin:{c.lower()}@db.acme.com:27017", f"user:{c}@db.acme.com", f"la contraseña es {c}", f"password is {c}", f"juan@acme.com pass {c}",
                  f"juan@acme.com => {c}", f"juan@acme.com -> {c}", f"juan@acme.com ({c})", f"juan:P@{c}", f"Password: ${c}"):
            limpio, _ = ioc_extractor.ocultar_credenciales(t)
            self.assertNotIn(c.lower(), limpio.lower(), t)
            self.assertEqual(ioc_extractor.ocultar_credenciales(limpio)[0], limpio)
            iocs = {k: sorted(v) for k, v in ioc_extractor.extract_iocs(t, D).items()}
            fuera = pivot.collect_pivot_seeds({"iocs": iocs}, D)        # lo que la segunda vuelta busca en foros ajenos
            self.assertNotIn(c.lower(), json.dumps([iocs, fuera]).lower(), t)

    def test_lo_que_se_parece_y_no_es_una_clave(self):
        for t in ("juan@acme.com (Madrid)", "juan@acme.com = responsable", "juan@acme.com => lista2026.txt", "password is required", "password was changed 2026-01-01",
                  "user:juan99@acme.com", "Contacto:juan1@acme.com", "canal:@listas2026", "https://a.example:443/@user/p1", "ssh juan@db.acme.com:/ruta",
                  "Password: $DB_PASS1", "Password: ${DbPass1}", "Password: %(DbPass1)s"):
            self.assertEqual(ioc_extractor.ocultar_credenciales(t), (t, False))
        # Se tapa por si acaso, pero no convierte la mención en crítica.
        for t in ("juan@acme.com (Modelo15)", "pass Modelo15", "contraseña - Modelo15"):
            limpio, hay = ioc_extractor.ocultar_credenciales(t)
            self.assertEqual(("Modelo15" in limpio, hay), (False, False), t)

    def test_el_corte_del_extracto_no_deja_una_clave_sin_su_correo(self):
        """«verano.madrid» solo se sabe que es una contraseña por el correo que lleva delante."""
        for n in range(60, 130):
            t = "z " * 110 + "ana@otro.example verano.madrid " + "x" * n + " vendo acme.com barato" + " y" * 200
            for antes in (100, 120):
                extracto, _ = dw.extracto_seguro(t, D, antes=antes)
                self.assertIn(D, extracto)
                self.assertFalse([d for d in ioc_extractor.extract_iocs(extracto, D)["dominios"] if d.endswith("madrid")], extracto)

    def test_socradar_volcado_en_cualquier_campo(self):
        c = "Secreta" + "99"
        hallazgo = {"content": f"juan@acme.com:{c}", "title": f"Password: mi {c} Type: raw", "pwd": c, "lista": [f"combo juan:{c}"], "date": "2026-01-06 10:00:00",
                    "url": "https://foro.example:8443/hilo/12"}
        cliente = socradar.SocRadar(D, company_id="1", api_key="k")
        with mock.patch.object(cliente, "_paginar", return_value={"status": "ok", "total": 1, "registros": [hallazgo], "consulta": estado.consulta(estado.OK)}):
            for r in (cliente.get_dark_web_monitoring(), cliente.get_surface_web_monitoring(), cliente.get_vip_protection(), cliente.get_asm_vulnerabilities()):
                filas = r.get("findings") or [{**r["records"][0], "lista": "", "title": ""}]       # fuera del texto libre solo se tapa lo seguro
                self.assertNotIn(c, json.dumps(filas))
                self.assertEqual((filas[0]["date"], filas[0]["url"]), (hallazgo["date"], hallazgo["url"]))
        # Los datos técnicos no se estropean.
        ficha = {"cpe": "cpe:2.3:a:apache:http_server:2.4.49", "ip": "2001:db8::a1", "texto": "nginx:1.25.3-alpine en 2001:db8::a1"}
        self.assertEqual(socradar._sin_contrasenas(ficha), ficha)

    ALARMA = ("employee credentials on hacker forums. Email: j****n@acme.com Date: 2026-01-02 UTC "
              "Source: https://t.me/Listas/123 Password: {} Type: raw")

    def _incidentes(self, *alarmas):
        c = socradar.SocRadar(D, company_id="1", api_key="k")
        with mock.patch.object(c, "_paginar", return_value={"status": "ok", "total": len(alarmas), "registros": list(alarmas),
                                                            "consulta": estado.consulta(estado.OK)}):
            return c.get_incidents()

    def test_la_contrasena_del_texto_de_una_alarma_no_se_guarda(self):
        from scripts.modules import personas
        alarmas = [{"alarm_id": n, "alarm_risk_level": "HIGH", "date": "2026-01-06 10:00:00", "alarm_text": self.ALARMA.format(c),
                    "alarm_related_assets": [{"key": "email", "value": "juan@acme.com"}]}
                   for n, c in enumerate((CLAVE, "V****!", "\xa0" + CLAVE2, "ab"))]
        r = self._incidentes(*alarmas)
        for i in r["incidents"]:
            for resto in (CLAVE, CLAVE2, "V****!", "Password: ab"):
                self.assertNotIn(resto, i["alarm_text"])
            # Lo que hace falta para actuar sigue estando.
            for resto in ("j****n@acme.com", "Date: 2026-01-02", "Source: https://t.me/Listas/123", "Type: raw"):
                self.assertIn(resto, i["alarm_text"])
            self.assertEqual(i["date"], "2026-01-06 10:00:00")
        # Sin la contraseña no hay pista que dar: la marca no es una contraseña.
        filas = personas.personas_a_avisar({"socradar": {"incidents": r}})
        self.assertEqual(len(filas[0]["motivos"]), 4)
        self.assertNotIn("empieza por", json.dumps(filas, ensure_ascii=False))

    def test_una_contrasena_con_espacios_se_tapa_entera(self):
        for texto, queda in (("Source: x Password: mi clave 1 Type: raw", "Type: raw"), ("Email: j@acme.com Password: mi clave 1", "j@acme.com"),
                             ("Password:\nmi clave 1\nType: raw", "Type: raw"), ("Passwords: mi clave 1 Type: raw", "Type: raw")):
            t = self._incidentes({"alarm_id": 1, "alarm_text": texto})["incidents"][0]["alarm_text"]
            self.assertNotRegex(t, r"\bmi\b|clave|1", texto)
            self.assertIn(queda, t)

    def test_tapar_una_alarma_no_borra_a_que_afecta(self):
        """Sin espacio tras los dos puntos, el nombre y el CVE parecían contraseñas."""
        from scripts.modules import recomendaciones
        for t in ("Subdomain:panel1.acme.com CVE:CVE-2026-11111 Patched Versions: 6.9.5",
                  "Hostname:panel1.acme.com Default password: none CVE-2026-11111 affects this"):
            i = self._incidentes({"alarm_id": 1, "alarm_text": t})["incidents"][0]
            self.assertEqual(i["alarm_text"], t)
            alarma = recomendaciones.leer_alarma(i)
            self.assertEqual((alarma["nombres"], alarma["cves"]), (["panel1.acme.com"], ["CVE-2026-11111"]))
        t = self._incidentes({"alarm_id": 1, "alarm_text": "Password: nonechuck 1"})["incidents"][0]["alarm_text"]
        self.assertNotIn("chuck", t)

    def test_direccion_correo_contrasena_dice_de_quien_es(self):
        """«https://sitio:correo:clave» no es «https://usuario:clave@servidor»."""
        for texto in ("https://portal.ejemplo.com:ana@ejemplo.com:Cl@ve123", "https://portal.ejemplo.com:443:ana@ejemplo.com:Clave123",
                      "https://portal.ejemplo.com:8443|ana@ejemplo.com|Clave123"):
            tapado, hay = ioc_extractor.ocultar_credenciales(texto)
            self.assertTrue(hay)
            self.assertNotIn("ve123", tapado, texto)
            self.assertEqual(ioc_extractor.ocultar_credenciales(tapado), (tapado, True))
            iocs = ioc_extractor.extract_iocs(texto, "ejemplo.com")
            self.assertEqual(iocs["emails_dominio"], {"ana@ejemplo.com"}, texto)
            self.assertEqual(iocs["credenciales"], {"ana@ejemplo.com (contraseña oculta)"}, texto)
        self.assertEqual(ioc_extractor.extract_iocs("victima:ana.perez2@ejemplo.com", "ejemplo.com")["emails_dominio"],
                         {"ana.perez2@ejemplo.com"})

    def test_la_contrasena_de_una_url_no_se_lleva_el_servidor(self):
        oculta = ioc_extractor.CLAVE_OCULTA
        for texto, espera in (("https://u:p4ss@ejemplo.com,juan@otro.example", f"https://u:{oculta}@ejemplo.com,juan@otro.example"),
                              ("ftp://ana:cl@ve@ejemplo.com", f"ftp://ana:{oculta}@ejemplo.com"),
                              ("postgres://ana:a@b.co,9@db.ejemplo.com", f"postgres://ana:{oculta}@db.ejemplo.com"),
                              ("https://ana.perez:p4ss@ejemplo.com:Otra99", f"https://ana.perez:{oculta}@ejemplo.com:{oculta}")):
            self.assertEqual(ioc_extractor.ocultar_credenciales(texto), (espera, True))

    def test_una_alarma_sin_credenciales_no_se_toca(self):
        t = "None Company Subdomain: w.acme.com CVE: CVE-2026-0001 Affected Versions: 1.2.3 Patched Versions: 1.2.4 Password policy"
        self.assertEqual(self._incidentes({"alarm_id": 1, "alarm_text": t})["incidents"][0]["alarm_text"], t)

    def test_incidentes_abiertos_son_los_mismos_que_en_las_recomendaciones(self):
        from scripts.modules import recomendaciones
        r = self._incidentes(*({"alarm_id": n, "status": s} for n, s in enumerate(
            ("OPEN", None, "RESOLVED", "FALSE_POSITIVE", "false positive", "MITIGATED", "CLOSED", "ARCHIVED"))))
        self.assertEqual((r["abiertos"], r["total"]), (2, 8))
        self.assertEqual(set(socradar.ALARMA_CERRADA), set(recomendaciones._ALARMA_CERRADA))


# ============================================================
# Foros
# ============================================================
class TestForos(Base):
    FORO = {"name": "ForoA", "onion": "http://foro.example", "search_path": "/s?q={q}", "method": "search"}
    HILO = f"<li>{VOLCADO}</li>"

    def _buscar(self, html, **k):
        with mock.patch.object(df, "request_with_retry", return_value=R(html, **k)):
            return df.search_forum(self.FORO, D, terms=[D])

    def test_con_resultados_a_la_vista_un_aviso_no_los_descarta(self):
        for extra in ("<p>Log in or register to reply</p>", "<p>You must be registered to see the links</p>",
                      "<script src='/cdn-cgi/challenge-platform/scripts/jsd/main.js'></script>",
                      "<form>user <input name=\"captcha\"></form>"):
            self.assertEqual(len(self._buscar(self.HILO + extra) or []), 1, extra)

    def test_la_frase_con_la_que_se_niega_no_es_un_resultado(self):
        relleno = "<div>" + "sección del foro " * 120 + "</div>"
        for t in ("<p>You must be logged in to search acme.com</p>", "<p>Search acme.com: you do not have permission to do that</p>"):
            self.assertIsNone(self._buscar(relleno + t), t)
        self.assertIsNone(self._buscar("<p>Please solve the captcha to search for acme.com</p>"))
        self.assertIsNone(self._buscar(relleno + self.HILO, url="http://foro.example/login?next=x"))

    def test_guion_normal_de_cloudflare_y_reto_de_verdad(self):
        base = "<p>texto</p><script src='/cdn-cgi/challenge-platform/{}'></script>"
        self.assertFalse(df._looks_blocked(base.format("h/g/scripts/jsd/ab12/main.js")))
        self.assertTrue(df._looks_blocked(base.format("h/b/orchestrate/chl_page/v1")))


# ============================================================
# Lo que no se ha podido mirar
# ============================================================
class TestSinComprobar(Base):
    def test_un_404_cualquiera_no_es_limpio(self):
        for resp in (R("<html>404 Not Found</html>", 404), R({"message": "Cannot GET /x", "statusCode": 404}, 404),
                     R({"detail": "Not Found"}, 404)):
            with mock.patch("requests.get", return_value=resp):
                cache = vig.Cache()
                self.assertIsNone(vig._hudson("search-by-email", {"email": "a@acme.com"}, cache))
                self.assertEqual(cache.datos, {})
                self.assertRaises(comprobar_correos._SinRespuesta, comprobar_correos._xon_correo, "a@acme.com")
                self.assertEqual(dw.check_hudson_rock(D)["consulta"]["estado"], estado.NO_COMPROBADO)
        with mock.patch("requests.get", return_value=R({"Error": "Not found", "email": None}, 404)):
            self.assertEqual(comprobar_correos._xon_correo("a@acme.com"), [])

    def _pivot(self, pedir):
        with mock.patch.object(dw, "request_with_retry", side_effect=pedir), mock.patch.object(dw, "_token_formulario", return_value=""), \
                mock.patch.object(df, "search_all_forums", return_value={"hits": [], "consulta": estado.consulta(estado.OK)}):
            return pivot.run_pivot(D, {"iocs": {"emails_dominio": ["juan@acme.com"]}}, use_tor=True)

    def test_pivoting_con_los_motores_caidos(self):
        r = self._pivot(lambda *a, **k: None)
        n = len(dw.TOR_SEARCH_ENGINES)
        self.assertEqual((r["consulta"]["estado"], r["consulta"]["hechas"], r["consulta"]["previstas"]), (estado.PARCIAL, 1, n + 1))
        self.assertEqual(self._pivot(lambda *a, **k: R("<html></html>"))["consulta"]["estado"], estado.OK)

    def test_pivoting_no_cuenta_un_motor_que_no_busca(self):
        nombre, plantilla = dw.TOR_SEARCH_ENGINES[0]
        dw._una_vez(f"motor|{nombre}|{plantilla}", lambda: ("sin_busqueda", "x"))
        self.assertEqual(self._pivot(lambda *a, **k: R("<html></html>"))["consulta"]["estado"], estado.PARCIAL)

    CTX = {"tor": True, "presupuestos": {"onion": 20, "pastes": 20}}

    def _vigilar(self, pagina):
        motores = [(n, f"http://{n.lower() * 56}.onion/?q={{q}}") for n in "AB"]
        from urllib.parse import unquote_plus
        with mock.patch.object(dw, "TOR_SEARCH_ENGINES", motores), mock.patch.object(dw, "_token_formulario", return_value=""), \
                mock.patch.object(dw, "request_with_retry", side_effect=lambda s, u, **k: pagina(unquote_plus(u))), \
                mock.patch.object(tor_utils, "request_with_retry", side_effect=lambda s, u, **k: pagina(unquote_plus(u))):
            return vig.fuente_buscadores_onion([{"valor": "AcmeChecker", "tipo": "termino"}], [], self.CTX)[1]

    def test_vigilancia_no_cuenta_un_motor_que_solo_da_su_portada(self):
        est = self._vigilar(lambda u: R("<html>portada</html>") if "bbb" in u else None)
        self.assertEqual((est["estado"], est["terminos_buscados"], est["consulta"]["estado"]), ("error", [], estado.NO_COMPROBADO))

    def test_vigilancia_un_motor_de_dos_es_parcial(self):
        def pagina(u):
            if "aaa" not in u:
                return None
            return R(f'<li><a href="http://{"o" * 56}.onion/">bitcoin mixer</a></li>' if "bitcoin" in u else "<html></html>")
        est = self._vigilar(pagina)
        self.assertEqual((est["terminos_buscados"], est["fuentes_caidas"]), (["AcmeChecker"], ["tor_search:B"]))
        self.assertEqual((est["consulta"]["estado"], est["consulta"]["hechas"], est["consulta"]["previstas"]), (estado.PARCIAL, 1, 2))

    def test_vigilancia_pastes_cuenta_todos_los_sitios(self):
        with mock.patch.object(pastes, "SITIOS", [("A", "https://a.example/{q}"), ("B", "https://b.example/{q}")]), \
                mock.patch.object(pastes, "con_buscador", side_effect=lambda n, _t: n == "A"), \
                mock.patch.object(pastes, "request_with_retry", return_value=R("<html></html>")):
            est = vig.fuente_pastes([{"valor": "AcmeChecker", "tipo": "termino"}], [], self.CTX)[1]
        self.assertEqual((est["consulta"]["estado"], est["consulta"]["previstas"]), (estado.PARCIAL, 2))

    def test_socradar_sin_datos_hay_que_decirlo(self):
        c = socradar.SocRadar(D, company_id="1", api_key="k")
        for cuerpo, esperado in (({"message": "Internal error, try later", "data": None}, "error"),
                                 ({"is_success": True, "data": None}, "ok"), ({"data": []}, "ok")):
            with mock.patch.object(c, "_get", return_value={"status": "ok", "json": cuerpo}):
                self.assertEqual(c._paginar("/x")["status"], esperado, cuerpo)

    def test_identidad_un_aviso_no_es_un_perfil_ni_su_ausencia(self):
        aviso = R("<html>Checking your browser</html>")
        with mock.patch.object(identidad, "_get", return_value=aviso):
            self.assertEqual({fn("aliasraro99")["estado"] for fn in identidad.POR_ALIAS}, {identidad.SIN_COMPROBAR})
        with mock.patch.object(identidad, "_get", return_value=R({"username": "AliasRaro99", "login": "AliasRaro99"})):
            self.assertEqual(identidad.POR_ALIAS[-1]("aliasraro99")["estado"], identidad.EXISTE)
            self.assertEqual(identidad._github("otro_alias")["estado"], identidad.SIN_COMPROBAR)


class TestIntelx(Base):
    def _tres_pasadas(self, registros, est):
        res = {"registros": registros, "consulta": estado.consulta(est)}
        with mock.patch.object(dw, "consultar_intelx", return_value=res) as c:
            for _ in range(3):
                dw.olvidar_memoria()
                r = dw.intelx_del_dominio(D, "clave", self.dir)
        return c.call_count, r["consulta"]["estado"], len(r["registros"])

    def test_vacio_y_lleno_se_reutilizan_el_mismo_dia(self):
        self.assertEqual(self._tres_pasadas([], estado.OK), (1, estado.OK, 0))

    def test_el_maximo_de_registros_se_reutiliza_con_su_marca(self):
        cien = [{"nombre": str(n), "cubo": "leaks.logs", "medio": "x", "fecha": ""} for n in range(100)]
        self.assertEqual(self._tres_pasadas(cien, estado.PARCIAL), (1, estado.PARCIAL, 100))

    def test_una_lectura_cortada_se_repite(self):
        self.assertEqual(self._tres_pasadas([{"nombre": "a", "cubo": "leaks.logs"}], estado.PARCIAL)[0], 3)

    def test_sin_cuota_no_se_pregunta(self):
        vig.intelx_apuntar(vig.Cache(self.dir))
        with mock.patch.dict(os.environ, {"VIGILANCIA_INTELX_DIA": "1"}), \
                mock.patch.object(dw, "consultar_intelx", side_effect=AssertionError("no queda cuota")):
            r = dw.intelx_del_dominio(D, "clave", self.dir)
        self.assertEqual(r["consulta"]["estado"], estado.NO_COMPROBADO)


# ============================================================
# Nivel, código y dominios parecidos
# ============================================================
class TestNivel(Base):
    def test_credenciales_de_pago_cuentan(self):
        reg = [{"email": f"u{n}@acme.com", "incluye_contrasena": True} for n in range(3)] + [{"email": "U0@acme.com, x@otro.example"}]
        d = {"keyword": D, "summary": {}, "breaches": {"dehashed": reg, "leakcheck": [{"error": "auth"}], "results": [
            {"email": "u1@acme.com", "found": True}]}}
        exposure.valorar(d)
        self.assertEqual(d["summary"]["nivel_exposicion"], "HIGH")
        exposure.ExposureMonitor._contar_correos(d["breaches"], D)
        self.assertEqual(d["breaches"]["compromised_emails"], 3)
        solo_error = {"keyword": D, "summary": {}, "breaches": {"leakcheck": [{"error": "auth"}]}}
        exposure.valorar(solo_error)
        self.assertEqual(solo_error["summary"]["nivel_exposicion"], "LOW")

    def test_pagina_onion_con_formulario_de_acceso(self):
        m = darkweb_monitor.DarkWebMonitor(D)

        def nivel(html):
            with mock.patch.object(tor_utils, "request_with_retry", return_value=R(html)):
                r = m._crawl_single("http://x.onion/")
            return r["threat_level"], r["keywords_found"]
        empresas = "<p>Empresas: beta.com acme.com gamma.com</p>"
        self.assertEqual(nivel("<form>Username <input> Password <input></form>" + empresas), ("MEDIUM", []))
        self.assertEqual(nivel(empresas + "<p>" + "relleno " * 60 + "database leak de otra</p>")[0], "MEDIUM")
        self.assertEqual(nivel("<form><div>full database acme.com</div></form>"), ("HIGH", ["database"]))
        self.assertEqual(nivel(empresas + "x " * 400 + "<p>dump de acme.com</p>"), ("HIGH", ["dump"]))      # la segunda mención


class TestCodigo(Base):
    def test_nombres_con_comodin_o_variable_delante(self):
        for texto, host in (("\nserver_name *.app.acme.com;", "app.acme.com"), ('\nhosts = ["*.pre.acme.com"]', "pre.acme.com"),
                            ('\nhost: "${var.env}.api.acme.com"', "api.acme.com"),
                            ("\nHost(`{subdomain:.+}.tienda.acme.com`)", "tienda.acme.com")):
            self.assertEqual(codigo_org.analizar_fichero("r", "x.tf", texto, [D])["hosts"], {host: "r:x.tf:2"})
            self.assertEqual(github_org._rx_hosts(D).findall(github_org.sin_comodines(texto)), [host])

    def test_la_cache_anterior_se_vuelve_a_leer(self):
        with open(os.path.join(self.dir, github_org.CACHE_NAME), "w", encoding="utf-8") as fh:
            json.dump({"org": "o", "version": 2, "dominios": {}, "blobs": {"s": {D: ["a.acme.com"]}}}, fh)
        self.assertEqual(github_org.GithubOrg("t", "o", self.dir)._cache["blobs"], {})

    def _secretos(self, valor):
        return codigo_org.analizar_fichero("r", "app/settings.py", f"DB_PASSWORD = '{valor}'", [D])["secretos"]

    def test_contrasenas_que_parecian_un_ejemplo(self):
        for v in ("Pa$$w0rd" + "2026x", "Test1234" + "!xyz", "tu-Clave" + "9876", "{Ab12" + "cd34}", "Todo2026" + "segura"):
            self.assertTrue(self._secretos(v), v)

    def test_los_ejemplos_y_las_variables_siguen_fuera(self):
        for v in ("${DB_PASS1}", "$DB_PASS1", "{{ x.pass1 }}", "%(pass1)s", "{db_password1}", "pre-${env}-a1", "test1234", "test_password_1",
                  "your-api-key-123", "yourpassword1", "tu_clave_aqui1", "your-256-bit-secret", "$2b$10$abcdef123456", "TODO_change1"):
            self.assertFalse(self._secretos(v), v)


class _Dns:
    """Registros simulados. `confirmados`: los que TODOS los servidores dan por libres."""

    def __init__(self, registrados, confirmados=()):
        self.registrados, self.confirmados = registrados, confirmados

    def __call__(self, _limite):
        return self

    def preguntar(self, nombre, tipo):
        if nombre not in self.registrados:
            return dp.LIBRE, []
        return dp.REGISTRADO, {"NS": ["ns1.dns.ejemplo."], "MX": ["10 mx.ejemplo."], "A": ["198.51.100.7"]}.get(tipo, [])

    def confirmar_libre(self, nombre):
        return nombre in self.confirmados


class TestParecidos(Base):
    X = "acme-login.com"

    def _pasa(self, *a):
        with mock.patch.object(dp, "_Dns", _Dns(*a)):
            return dp.ejecutar(D, self.dir, revisados=os.path.join(self.dir, "no.txt"))

    def test_un_no_existe_sin_confirmar_no_cambia_nada(self):
        self._pasa([self.X])
        r = self._pasa([])
        self.assertEqual((r["desaparecidos"], r["sin_comprobar"]), ([], 1))
        self.assertEqual(dp.a_cambios(self._pasa([self.X])), [])

    def test_el_que_vuelve_no_es_nuevo(self):
        self._pasa([self.X])
        ruta = os.path.join(self.dir, dp.FICHERO)
        with open(ruta, encoding="utf-8") as fh:
            memoria = json.load(fh)
        memoria[D]["vistos"][self.X]["primera_vez"] = "2026-01-02"
        with open(ruta, "w", encoding="utf-8") as fh:
            json.dump(memoria, fh)
        self.assertEqual(self._pasa([], [self.X])["desaparecidos"], [self.X])
        r = self._pasa([self.X])
        self.assertEqual((r["nuevos"], r["reaparecidos"], r["registrados"][0]["primera_vez"]), ([], [self.X], "2026-01-02"))
        (c,) = dp.a_cambios(r)
        self.assertEqual((c["severidad"], c["clave"]), ("media", f"dominio_parecido_vuelve:{self.X}"))
        self.assertIn("REAPARECE", dp.a_markdown(r))

    def test_confirmar_pregunta_a_cada_servidor(self):
        import dns.exception
        import dns.resolver
        cliente = dp._Dns(time.monotonic() + 60)
        cliente.servidores = ["192.0.2.1", "192.0.2.2"]
        no = dns.resolver.NXDOMAIN()
        for respuestas, esperado in (([no, no], True), ([no, mock.Mock()], False), ([no, dns.exception.Timeout()], False)):
            with mock.patch.object(dns.resolver.Resolver, "resolve", side_effect=respuestas):
                self.assertEqual(cliente.confirmar_libre("x.example"), esperado)


if __name__ == "__main__":
    unittest.main()
