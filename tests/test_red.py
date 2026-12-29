"""Lo que la herramienta no debe creerse: dominios que no existen, redes que se meten por
medio y ceros que solo significan que no se ha mirado."""
import os
import socket
import ssl
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import requests  # noqa: E402

from scripts.modules import asset_inventory as ai, cambios_amenazas as ca, correo_dns as cd, estado, rdap, red, salud  # noqa: E402
from scripts.modules import recomendaciones as rec  # noqa: E402
from scripts.modules.utils import motivo_de_red  # noqa: E402

PROXY = "Inspección de Ejemplo"


def _tls(emisor, **mas):
    return {**ai._TLS_VACIO, "comprobado": True, "valido": True, "emisor": emisor, "cn": "ejemplo.com",
            "nombres": ["ejemplo.com"], "caduca_el": "2027-01-22", "dias_restantes": 10, "huella": "ab",
            "problema": "caduca en 10 días (2027-01-22)", **mas}


class DominioQueNoExiste(unittest.TestCase):
    def test_no_se_dice_que_se_puede_suplantar(self):
        r = cd.analizar_correo_dns("no-existe.example", lambda n, t: cd.Respuesta(cd.AUSENTE, inexistente=True))
        self.assertEqual(r["suplantable"], "sin_comprobar")
        self.assertEqual(r["problemas"], [])
        self.assertNotIn("suplantar:", r["veredicto"])
        self.assertFalse(estado.comprobado(r))
        self.assertTrue(all(c["estado"] == "sin_comprobar" for c in r["controles"].values()))
        self.assertEqual(rec._de_correo({"discovery": {"correo_dns": r}}, "no-existe.example"), [])

    def test_si_existe_y_no_tiene_dmarc_se_sigue_diciendo(self):
        # El nombre _dmarc no existe (NXDOMAIN) pero el dominio sí: eso es que falta de verdad.
        r = cd.analizar_correo_dns("ejemplo.com", lambda n, t: cd.Respuesta(cd.PRESENTE, ("10 mx.ejemplo.com.",))
                                   if (n, t) == ("ejemplo.com", "MX") else cd.Respuesta(cd.AUSENTE, inexistente=n != "ejemplo.com"))
        self.assertEqual(r["suplantable"], "si")

    def test_la_consulta_real_distingue_los_dos_casos(self):
        import dns.resolver
        for error, esperado in ((dns.resolver.NXDOMAIN(), True), (dns.resolver.NoAnswer.__new__(dns.resolver.NoAnswer), False)):
            with mock.patch.object(dns.resolver.Resolver, "resolve", side_effect=error):
                self.assertIs(cd.consultar_dns("ejemplo.com", "MX").inexistente, esperado)


class HttpsInspeccionado(unittest.TestCase):
    def _inventario(self, activos, inspectores):
        inv = ai.AssetInventory("ejemplo.com", [a["host"] for a in activos])
        with mock.patch.object(red, "inspectores", return_value=inspectores), \
                mock.patch.object(ai, "check_tls", side_effect=lambda h, *a: dict(next(x["_t"] for x in activos if x["host"] == h))):
            inv._check_certs(activos)
        return inv

    def test_el_certificado_de_la_red_no_es_del_dominio(self):
        activos = [{"host": h, "resuelve": True, "_t": _tls(PROXY)} for h in ("ejemplo.com", "www.ejemplo.com")]
        inv = self._inventario(activos, [PROXY])
        self.assertTrue(all(a["tls"]["interceptado"] and not a["tls"]["comprobado"] for a in activos))
        self.assertEqual(ca.certificados({"dominio": "ejemplo.com", "activos": activos}), [])
        self.assertEqual(inv.cobertura["tls"]["estado"], estado.NO_COMPROBADO)
        self.assertIn(PROXY, inv.cobertura["tls"]["motivo"])

    def test_solo_se_descarta_lo_que_firma_la_red(self):
        activos = [{"host": "a.ejemplo.com", "resuelve": True, "_t": _tls(PROXY)},
                   {"host": "b.ejemplo.com", "resuelve": True, "_t": _tls("Autoridad Pública")}]
        inv = self._inventario(activos, [PROXY])
        self.assertTrue(activos[1]["tls"]["comprobado"])
        self.assertEqual(inv.cobertura["tls"]["estado"], estado.PARCIAL)

    def test_una_autoridad_interna_con_la_red_limpia_se_sigue_avisando(self):
        activos = [{"host": "a.ejemplo.com", "resuelve": True, "_t": _tls("CA interna")}]
        inv = self._inventario(activos, [])
        self.assertTrue(activos[0]["tls"]["comprobado"])
        self.assertEqual(inv.cobertura["tls"]["estado"], estado.OK)


class Salida(unittest.TestCase):
    def setUp(self):
        red._controles.cache_clear()
        self.addCleanup(red._controles.cache_clear)
        for p in (mock.patch.object(red.urllib.request, "getproxies", return_value={}),
                  mock.patch.dict(os.environ, {"COMPROBAR_RED": "1"})):        # el .env de quien las pasa puede tenerla a 0
            p.start()
            self.addCleanup(p.stop)

    def test_sin_red_no_se_empieza(self):
        with mock.patch.object(red.socket, "create_connection", side_effect=socket.gaierror("no")):
            filas = salud.red_y_dns()
        self.assertEqual([f["estado"] for f in filas], [salud.ERROR])
        with mock.patch.object(salud, "red_y_dns", return_value=filas):
            self.assertTrue(salud.comprobar(con_tor=False, con_docker=False)["bloquea"])
            self.assertFalse(any(f["que"] == "Red" for f in salud.comprobar(con_tor=False, con_docker=False, con_red=False)["filas"]))

    def test_con_proxy_o_apagado_no_se_afirma_que_falte_la_red(self):
        with mock.patch.object(red.socket, "create_connection", side_effect=OSError):
            with mock.patch.object(red.urllib.request, "getproxies", return_value={"https": "http://proxy.example:3128"}):
                self.assertTrue(red.hay_salida())
            with mock.patch.dict(os.environ, {"COMPROBAR_RED": "0"}):
                self.assertTrue(red.hay_salida())
                self.assertEqual(red.inspectores(), [])

    def _con_fallo(self, codigo):
        e = ssl.SSLCertVerificationError("x")
        e.verify_code = codigo
        ctx = mock.Mock()
        ctx.wrap_socket.side_effect = e
        with mock.patch.object(red.socket, "create_connection"), mock.patch.object(red, "contexto_publico", return_value=ctx), \
                mock.patch.object(red, "emisor_servido", return_value=PROXY):
            return red.inspectores()

    def test_inspeccion_solo_si_firma_un_desconocido(self):
        self.assertEqual(self._con_fallo(20), [PROXY])
        red._controles.cache_clear()
        self.assertEqual(self._con_fallo(10), [])       # caducado: el reloj del equipo va mal

    def test_dns_que_miente_bloquea_y_dns_callado_avisa(self):
        for r, esperado in ((cd.Respuesta(cd.AUSENTE, inexistente=True), salud.ERROR), (cd.Respuesta(cd.SIN_RESPUESTA), salud.AVISO),
                            (cd.Respuesta(cd.PRESENTE, ("a.",)), salud.BIEN)):
            with mock.patch.object(red, "hay_salida", return_value=True), mock.patch.object(red, "inspectores", return_value=[]), \
                    mock.patch.object(cd, "consultar_dns", return_value=r):
                self.assertEqual(salud.red_y_dns()[0]["estado"], esperado)


class DominioInexistente(unittest.TestCase):
    NO, SI, CALLA = cd.Respuesta(cd.AUSENTE, inexistente=True), cd.Respuesta(cd.AUSENTE), cd.Respuesta(cd.SIN_RESPUESTA)

    def setUp(self):
        p = mock.patch.dict(os.environ, {"COMPROBAR_RED": "1"})      # el .env de quien las pasa puede tenerla a 0
        p.start()
        self.addCleanup(p.stop)

    def _con(self, respuestas):
        vistas = []

        def consultar(d, _t):
            vistas.append(d)
            r = respuestas[d]
            return r[(vistas.count(d) - 1) % len(r)]
        with mock.patch.object(cd, "consultar_dns", side_effect=consultar):
            return red.inexistentes(list(respuestas))

    def test_solo_si_todas_las_respuestas_coinciden(self):
        self.assertEqual(self._con({"mal.example": [self.NO], "bien.example": [self.SI], "callado.example": [self.CALLA],
                                    "duda.example": [self.NO, self.NO, self.SI], "corte.example": [self.NO, self.CALLA]}), ["mal.example"])
        with mock.patch.dict(os.environ, {"COMPROBAR_RED": "0"}):
            self.assertEqual(self._con({"mal.example": [self.NO]}), [])

    def test_no_se_analiza_y_los_demas_siguen(self):
        import main
        with tempfile.TemporaryDirectory() as d:
            for malos, analizados, codigo in ((["mal.example"], ["bien.example"], main.SALIDA_ERROR),
                                              (["mal.example", "bien.example"], None, main.SALIDA_PREVIA)):
                args = main.parse_args(["-y", "--no-portscan"])
                args.output_dir = d
                with mock.patch.object(main, "collect_domains", return_value=["mal.example", "bien.example"]), \
                        mock.patch.object(main, "_comprobaciones_previas", return_value=True), \
                        mock.patch.object(red, "inexistentes", return_value=malos), mock.patch.object(main, "_cerrar_lote"), \
                        mock.patch.object(main, "_escanear") as escanear:
                    self.assertEqual(main.run_escaneo(args), codigo)
                if analizados is None:
                    escanear.assert_not_called()
                else:
                    self.assertEqual(escanear.call_args.args[0], analizados)


class NoTranquilizarSinMirar(unittest.TestCase):
    def test_personas(self):
        ok = {"consultados": 5, "consulta": estado.consulta(estado.OK)}
        parte = {"consultados": 5, "sin_comprobar": ["a@ejemplo.com"], "consulta": estado.consulta(estado.PARCIAL)}
        nada = {"consultados": 0, "consulta": estado.consulta(estado.OMITIDO)}
        for c, dice in ((None, "No se ha comprobado ninguno"), (nada, "No se ha comprobado ningún correo"), (parte, "que no es todo"),
                        (ok, "Ninguno de los 5")):
            for texto in (rec.a_html([], "01-01-2026", ["ejemplo.com"], personas=[], comprobacion=c),
                          rec.personas_markdown([], [], c or {}, "01-01-2026")):
                self.assertIn(dice if c else "No se ha comprobado ningún correo", texto)

    def test_titulo_de_mejoras_menores(self):
        def ficha(prioridad, suplantable):
            return rec._de_correo({"discovery": {"correo_dns": {
                "suplantable": suplantable, "veredicto": "v", "controles": {"tls_rpt": {"estado": "falta"}},
                "problemas": [{"control": "TLS-RPT", "prioridad": prioridad, "texto": "t", "accion": "a"}]}}}, "ejemplo.com")[0]
        menor = ficha("Baja", "no")
        self.assertEqual(menor["titulo"], "Mejoras menores en la protección del correo")
        self.assertIn("ya está protegido", rec.a_html([{**menor, "n": 1}], "01-01-2026", ["ejemplo.com"]))
        self.assertIn("ya van a no deseados", ficha("Baja", "en_parte")["por_que"])
        self.assertIn("no está bien protegido", ficha("Alta", "si")["titulo"])
        self.assertIn("no está bien protegido", ficha("Alta", "en_parte")["titulo"])
        self.assertIn("no está bien protegido", ficha("Baja", "si")["titulo"])


class Entornos(unittest.TestCase):
    def test_nombre_interno_y_supuesto(self):
        lan = ai.classify_environment("lan.ejemplo.com", "ejemplo.com")
        self.assertEqual((lan["entorno"], lan["nombre_interno"], lan["supuesto"]), ("", True, False))
        self.assertEqual(ai.classify_environment("dev.lan.ejemplo.com", "ejemplo.com")["entorno"], "desarrollo")
        self.assertFalse(ai.classify_environment("planes.ejemplo.com", "ejemplo.com")["nombre_interno"])
        normal = ai.classify_environment("tienda.ejemplo.com", "ejemplo.com")
        self.assertEqual((normal["entorno"], normal["supuesto"]), ("produccion", True))
        self.assertFalse(ai.classify_environment("www.ejemplo.com", "ejemplo.com")["supuesto"])

    def test_en_pantalla_no_queda_un_hueco(self):
        import inspect
        from scripts.modules import ui
        fuente = inspect.getsource(ui)
        self.assertNotIn('get("entorno", "")', fuente)
        self.assertNotIn("get('entorno', '')", fuente)
        self.assertEqual(ui._entorno(""), "sin determinar")

    def test_el_riesgo_dice_por_que(self):
        r = ai.evaluar_riesgo({"entorno_info": ai.classify_environment("lan.ejemplo.com", "ejemplo.com"), "fuentes": ["certspotter"]})
        self.assertEqual(r["nivel"], "BAJO")
        self.assertIn("registros públicos de certificados", r["motivos"][0])


class Rdap(unittest.TestCase):
    def test_se_usa_si_falla_el_whois(self):
        from scripts.modules.discovery import PassiveDiscovery
        falso = mock.Mock(whois=mock.Mock(side_effect=ConnectionRefusedError("x")))
        respuestas = {rdap.REGISTRO: {"services": [[["com"], ["https://rdap.example/"]]]},
                      "https://rdap.example/domain/ejemplo.com": {
                          "events": [{"eventAction": "expiration", "eventDate": "2027-05-01T00:00:00Z"}],
                          "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Registrador"]]]}],
                          "nameservers": [{"ldhName": "NS1.EJEMPLO.NET."}]}}
        d = PassiveDiscovery.__new__(PassiveDiscovery)
        d.domain = "ejemplo.com"
        with mock.patch.dict(sys.modules, {"whois": falso}):
            with mock.patch.object(rdap.requests, "get", side_effect=lambda u, **k: mock.Mock(status_code=200, json=lambda: respuestas[u])):
                w = d.query_whois()
            self.assertEqual((w["fuente"], w["registrar"], w["expiration_date"], w["name_servers"]),
                             ("RDAP", "Registrador", "2027-05-01", ["ns1.ejemplo.net"]))
            with mock.patch.object(rdap.requests, "get", side_effect=requests.ConnectionError("HTTPSConnectionPool(…)")):
                w = d.query_whois()
        self.assertEqual(w["error"], "WHOIS: sin conexión; RDAP: sin conexión")
        self.assertFalse(estado.comprobado(w))


class ErroresLegibles(unittest.TestCase):
    def test_motivos(self):
        for e, dice in ((requests.ConnectionError("HTTPSConnectionPool(host='x'): Max retries exceeded"), "sin conexión"),
                        (requests.ReadTimeout("x"), "tiempo agotado"), (ConnectionRefusedError("x"), "sin conexión"),
                        (requests.exceptions.SSLError("CERTIFICATE_VERIFY_FAILED"), "certificado no válido (¿inspecciona el HTTPS tu red?)")):
            self.assertEqual(motivo_de_red(e), dice)

    def test_internetdb_no_ensena_el_error_de_python(self):
        from scripts.modules.shodan_intel import ShodanIntel
        s = ShodanIntel.__new__(ShodanIntel)
        s.session = mock.Mock()
        s.session.get.side_effect = requests.ConnectionError("HTTPSConnectionPool(host='internetdb.example', port=443)")
        self.assertEqual(s.internetdb("192.0.2.1")["message"], "sin conexión")


if __name__ == "__main__":
    unittest.main()
