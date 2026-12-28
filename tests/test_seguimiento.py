# -*- coding: utf-8 -*-
"""Seguimiento de los hallazgos en el Excel y por fechas, datos personales fuera del
informe técnico y fichas que faltaban o se repetían.

Sin red y con datos inventados (ejemplo.com, 203.0.113.x)."""

import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts import recomendaciones as cli                                                    # noqa: E402
from scripts.modules import asset_inventory as ai, hallazgos as hz, mapa_dns, personas        # noqa: E402
from scripts.modules import recomendaciones as rec                                            # noqa: E402
from scripts.modules.report import ReportGenerator                                            # noqa: E402
from tests.test_recomendaciones import DOM, M1, M2, M3, _activo, _ConCarpeta, _de, _informe, _puerto  # noqa: E402

IP = "203.0.113.5"
CLAVE = f"puerto:{IP}"
DEVEL = {"entorno": "desarrollo", "no_productivo": True, "etiqueta_detectada": "devel"}


def _con_riesgo(a):
    a["riesgo"] = ai.evaluar_riesgo(a)
    return a


def _sin_barrer(**kw):
    """Informe con --no-portscan de un activo cuyo Redis se vio abierto otro día."""
    a = _activo(puertos_comprobados=False, barrido_motivo="escaneo sin barrido de puertos (--no-portscan)", **kw,
                puertos_historicos=[dict(ai.describir_puerto(IP, 6379), visto_el=M1, otra_ip=False)])
    return _informe([_con_riesgo(a)], {"sin_portscan": True}, fecha=M2, inventario={"puertos_lista": []})


class TestPuertosSinBarrer(_ConCarpeta):
    def _abierto(self):
        return _informe([_con_riesgo(_activo(puertos_abiertos=[dict(ai.describir_puerto(IP, 6379), ip=IP)]))], fecha=M1)

    def test_no_sale_otra_ficha_como_panel(self):
        """El puerto que ya se conocía sigue siendo UNA tarea, y no es una novedad."""
        self._guardar(self._abierto())
        cli.generar(self.dir, "10-12-2025")
        self._guardar(_sin_barrer())
        r = cli.generar(self.dir, "14-12-2025")
        self.assertEqual([x["clave"] for x in r["recomendaciones"] if x["tipo"] in ("puerto_expuesto", "panel_expuesto")], [CLAVE])
        s = _de(r["recomendaciones"], "puerto_expuesto")[0]["seguimiento"]
        self.assertIn("sin comprobar desde 10-12-2025", s["texto"])
        self.assertFalse(s["nueva"])
        self._guardar(_informe([_con_riesgo(_activo())], fecha=M3, inventario={"puertos_lista": [443, 6379]}))
        r = cli.generar(self.dir, "17-12-2025")
        self.assertEqual([h["clave"] for h in r["seguimiento"]["resueltas"]], [CLAVE])

    def test_sin_historial_de_hallazgos_sale_la_ficha_del_puerto(self):
        """Si nadie lo tenía apuntado, no se pierde: sale como puerto y diciendo que hoy no se ha mirado."""
        self._guardar(_sin_barrer())
        r = cli.generar(self.dir, "14-12-2025")
        ficha, = [x for x in r["recomendaciones"] if x["tipo"] in ("puerto_expuesto", "panel_expuesto")]
        self.assertEqual((ficha["clave"], ficha["plazo"]), (CLAVE, "HOY"))
        self.assertIn("no comprobado hoy", " ".join(ficha["evidencia"]))
        self.assertIn("sin comprobar desde 10-12-2025", ficha["seguimiento"]["texto"])
        self.assertFalse(ficha["seguimiento"]["nueva"])

    def test_el_puerto_que_estaba_en_otra_ip_no_se_duplica(self):
        self._guardar(self._abierto())
        cli.generar(self.dir, "10-12-2025")
        d = _sin_barrer(ips=("203.0.113.99",))
        d["discovery"]["inventario"]["activos"][0]["puertos_historicos"][0]["otra_ip"] = True
        self._guardar(d)
        r = cli.generar(self.dir, "14-12-2025")
        self.assertEqual([x["clave"] for x in _de(r["recomendaciones"], "puerto_expuesto")], [CLAVE])

    def test_cerrado_en_la_ip_vieja_y_sin_mirar_en_la_nueva_sigue_en_la_lista(self):
        """El nombre se muda, la IP vieja se barre por otro nombre y está cerrada, y el barrido
        de la nueva falla: el Redis no puede quedar resuelto en una y callado en la otra."""
        self._guardar(self._abierto())
        cli.generar(self.dir, "10-12-2025")
        nueva = "203.0.113.99"
        d = _sin_barrer(ips=(nueva,))
        inv = d["discovery"]["inventario"]
        inv["activos"][0]["puertos_historicos"][0]["otra_ip"] = True
        inv.update(puertos_lista=[443, 6379], barrido={"ips_barridas": [IP, nueva], "errores": {nueva: 3}, "puertos_extra": {}})
        self._guardar(d)
        r = cli.generar(self.dir, "14-12-2025")
        self.assertEqual([h["clave"] for h in r["seguimiento"]["resueltas"]], [CLAVE])
        ficha, = _de(r["recomendaciones"], "puerto_expuesto")
        self.assertEqual((ficha["clave"], ficha["plazo"], ficha["elementos"]), (f"puerto:{nueva}", "HOY", ["6379"]))
        self.assertNotIn(f"La IP {nueva} tenía", ficha["resumen"])          # en esa IP no se ha visto nunca
        self.assertFalse(ficha["seguimiento"]["nueva"])

    def test_lo_cerrado_a_mano_no_vuelve_por_un_dato_viejo(self):
        self._guardar(self._abierto())
        cli.generar(self.dir, "10-12-2025")
        with contextlib.redirect_stdout(io.StringIO()):
            hz.main(["--outputs", self.dir, "cerrar", CLAVE, "--motivo", "regla retirada"])
        self._guardar(_sin_barrer())
        self.assertEqual(_de(cli.generar(self.dir, "14-12-2025")["recomendaciones"], "puerto_expuesto"), [])

    def test_barrido_en_un_dominio_y_no_en_el_otro(self):
        """Si en uno de los dominios sí se ha barrido la IP, la ficha es de hoy."""
        hoy = self._abierto()
        for orden in ((hoy, _sin_barrer()), (_sin_barrer(), hoy)):
            ficha, = _de(rec.fusionar([rec.desde_informe(copy.deepcopy(d)) for d in orden]), "puerto_expuesto")
            self.assertNotIn("historica", ficha)
            self.assertIn("tiene abiertos", ficha["resumen"])
            self.assertNotIn("no comprobado hoy", " ".join(ficha["evidencia"]))


class TestMismoRiesgoQueElInventario(unittest.TestCase):
    def _ficha(self, num, **kw):
        a = _con_riesgo(_activo("api-devel.ejemplo.com", puertos_abiertos=[dict(ai.describir_puerto(IP, num), ip=IP)],
                                **{"entorno_info": DEVEL, **kw}))
        return a["riesgo"]["nivel"], _de(rec.desde_informe(_informe([a])), "puerto_expuesto")

    def test_desarrollo_sube_un_escalon(self):
        nivel, fichas = self._ficha(8080)
        self.assertEqual((nivel, [f["plazo"] for f in fichas]),
                         ("CRÍTICO", ["HOY"]) if ai.PORT_CATALOG[8080][1] == "alto" else ("ALTO", ["ESTA SEMANA"]))
        nivel, fichas = self._ficha(8443)
        self.assertEqual((nivel, fichas[0]["plazo"], fichas[0]["niveles"]), ("CRÍTICO", "HOY", {"8443": 3}))
        nivel, fichas = self._ficha(22)
        self.assertEqual((nivel, fichas[0]["plazo"]), ("ALTO", "ESTA SEMANA"))
        self.assertIn("no es de producción", " ".join(fichas[0]["evidencia"]))

    def test_produccion_y_web_como_antes(self):
        self.assertEqual(self._ficha(22, entorno_info={"entorno": "produccion"})[1], [])
        self.assertEqual(self._ficha(443)[1], [])
        self.assertEqual(self._ficha(8443, entorno_info={"entorno": "produccion"})[1][0]["plazo"], "ESTA SEMANA")

    def test_un_nombre_de_pruebas_no_cambia_una_maquina_de_produccion(self):
        def _plazos(num, nombres):
            activos = [_activo(h, ips=[IP], puertos_abiertos=[dict(ai.describir_puerto(IP, num), ip=IP)],
                               entorno_info=dict(DEVEL) if "beta" in h else {"entorno": "produccion"}) for h in nombres]
            ai.marcar_maquinas_de_produccion(activos)
            activos = [_con_riesgo(a) for a in activos]
            fichas = _de(rec.desde_informe(_informe(activos)), "puerto_expuesto")
            return {a["riesgo"]["nivel"] for a in activos}, [f["plazo"] for f in fichas]
        self.assertEqual(_plazos(8443, ["www.ejemplo.com", "ejemplo.com", "app-beta.ejemplo.com"]), ({"ALTO"}, ["ESTA SEMANA"]))
        self.assertEqual(_plazos(22, ["www.ejemplo.com", "ejemplo.com", "app-beta.ejemplo.com"]), ({"MEDIO"}, []))
        self.assertEqual(_plazos(8443, ["www.ejemplo.com", "app-beta.ejemplo.com", "x-beta.ejemplo.com"])[1], ["HOY"])

    def test_manda_el_nombre_mas_grave_de_la_misma_ip(self):
        """Orden de los nombres y de los dominios: da igual cuál se mire antes."""
        def a(host, dominio, **kw):
            return _con_riesgo(_activo(host, puertos_abiertos=[dict(ai.describir_puerto(IP, 8443), ip=IP)], **kw)), dominio
        prod, devel = a("www.ejemplo.com", DOM), a("x-devel.ejemplo.com", DOM, entorno_info=DEVEL)
        for par in ((prod, devel), (devel, prod)):
            ficha, = _de(rec.desde_informe(_informe([x for x, _ in par])), "puerto_expuesto")
            self.assertEqual((ficha["plazo"], ficha["niveles"]), ("HOY", {"8443": 3}))
            ficha, = _de(rec.fusionar([rec.desde_informe(_informe([x], dominio=f"d{n}.com"))
                                       for n, (x, _) in enumerate(par)]), "puerto_expuesto")
            self.assertEqual((ficha["plazo"], ficha["niveles"]), ("HOY", {"8443": 3}))

    def test_ningun_activo_alto_o_critico_sin_ficha(self):
        casos = {
            "puerto": _activo("a.ejemplo.com", entorno_info=DEVEL, puertos_abiertos=[_puerto(22, "medio")]),
            "puerto confirmado sin riesgo": _activo("b.ejemplo.com", entorno_info=DEVEL, puertos_abiertos=[_puerto(8099, "bajo")]),
            "cname colgante": _activo("c.ejemplo.com", (), cname_colgante=True, estado_dns="cname_colgante",
                                      cnames=["x.proveedor.net"]),
            "certificado": _activo("d.ejemplo.com", tls={"comprobado": True, "problema": "CADUCADO el 2025-12-01"}),
            "panel": _activo("e.ejemplo.com", http=[{"status": 200, "titulo": "Grafana", "url": "https://e.ejemplo.com/"}]),
            "historico": _activo("f.ejemplo.com", puertos_historicos=[dict(ai.describir_puerto(IP, 8443), visto_el=M1)]),
        }
        for nombre, a in casos.items():
            _con_riesgo(a)
            self.assertIn(a["riesgo"]["nivel"], ("ALTO", "CRÍTICO"), nombre)
            mal = [{"host": a["host"], "problema": a["tls"]["problema"]}] if a["tls"] else []
            recs = rec.desde_informe(_informe([a], inventario={"certificados_con_problemas": mal}))
            suyas = [r for r in recs if a["host"] in (r.get("hosts") or []) + [h for o in r["origen"] for h in o.get("hosts") or []]]
            self.assertEqual(len(suyas), 1, (nombre, [r["clave"] for r in recs]))
            self.assertIn(suyas[0]["plazo"], ("HOY", "ESTA SEMANA"), nombre)

    def test_servicio_identificado_por_nmap_en_un_puerto_sin_catalogar(self):
        """Como lo deja el inventario: un Redis en el 16379, hoy o en un barrido anterior."""
        p = dict(ai.describir_puerto(IP, 16379), servicio="redis 7.0.5", riesgo_base="critico", identificacion="confirmado",
                 motivo="base de datos sin contraseña (identificado por nmap el 10-12-2025)")
        self.assertEqual(ai.describir_puerto(IP, 16379)["riesgo_base"], "medio")
        for kw in ({"puertos_abiertos": [p]}, {"puertos_historicos": [dict(p, visto_el=M1)]}):
            ficha, = _de(rec.desde_informe(_informe([_con_riesgo(_activo(**kw))])), "puerto_expuesto")
            self.assertEqual((ficha["clave"], ficha["plazo"], ficha["niveles"]), (CLAVE, "HOY", {"16379": 3}))
            self.assertIn("redis 7.0.5", " ".join(ficha["evidencia"]))
            self.assertIn("identificado por nmap", " ".join(ficha["evidencia"]))

    def test_el_puerto_alto_de_un_tercero_sigue_sin_ser_tarea_nuestra(self):
        for quien in ("es_tercero", "tras_cdn"):
            a = _con_riesgo(_activo(puertos_abiertos=[dict(ai.describir_puerto(IP, 8443), ip=IP)], **{quien: True}))
            self.assertEqual(a["riesgo"]["nivel"], "ALTO")
            self.assertEqual([r["clave"] for r in rec.desde_informe(_informe([a])) if IP in r["clave"]], [])

    def test_lo_que_ya_tiene_ficha_no_se_repite(self):
        a = _con_riesgo(_activo("c.ejemplo.com", (), cname_colgante=True, estado_dns="cname_colgante", cnames=["x.proveedor.net"]))
        hig = {"status": "success", "acciones": {"borrar": [{"host": a["host"], "motivo": "CNAME colgante"}]}}
        recs = rec.desde_informe(_informe([a], discovery={"higiene_dns": hig}))
        self.assertEqual([r["clave"] for r in recs if r["tipo"] in ("dns_borrar", "servicio_abandonado", "panel_expuesto")],
                         [f"dns_borrar:{DOM}"])


class TestEstados(_ConCarpeta):
    """INF-5: «en curso», «falso positivo» y la evolución por fechas."""

    def _rec(self, clave=CLAVE, elementos=("15020",), **kw):
        return {"tipo": "puerto_expuesto", "clave": clave, "titulo": "t", "resumen": "r", "equipo": "Sistemas", "apoyo": "",
                "plazo": "HOY", "evidencia": ["e"], "dominios": [DOM], "elementos": list(elementos),
                "origen": [{"fuente": "puertos", "dominio": DOM, "ip": IP, "puertos": [15020]}], **kw}

    def _pasar(self, est, recs, momento, ok=True):
        return hz.actualizar(est, recs, lambda h: (ok, "motivo"), momento)

    def test_en_curso_sigue_en_la_lista_y_se_cierra_solo(self):
        est, _, _ = self._pasar(hz.vacio(), [self._rec()], M1)
        est["hallazgos"][CLAVE].update({"estado": "en curso", "responsable": "Ana"})
        est, act, res = self._pasar(est, [self._rec()], M2)
        self.assertEqual(est["hallazgos"][CLAVE]["estado"], "en curso")
        self.assertIn("EN CURSO", act[0]["seguimiento"]["texto"])
        self.assertIn("VENCIDA", act[0]["seguimiento"]["texto"])
        self.assertEqual((res["abiertas"], res["en_curso"]), (1, 1))
        _, act, _ = self._pasar(est, [], M3, ok=False)               # sin mirar no se cierra
        self.assertEqual(len(act), 1)
        est, act, res = self._pasar(est, [], M3)
        self.assertEqual((act, est["hallazgos"][CLAVE]["estado"], len(res["resueltas"])), ([], "resuelto", 1))

    def test_falso_positivo_no_vuelve_salvo_que_cambie(self):
        est, _, _ = self._pasar(hz.vacio(), [self._rec()], M1)
        h = est["hallazgos"][CLAVE]
        h["estado"] = "falso positivo"
        self.assertEqual(len(self._pasar(est, [self._rec()], M2)[1]), 1)          # sin motivo no vale
        h["motivo"] = "es un señuelo"
        est, act, res = self._pasar(est, [self._rec()], M2)                       # y sin fecha de caducidad
        self.assertEqual((act, len(res["falsos_positivos"]), res["abiertas"]), ([], 1, 0))
        est, _, _ = self._pasar(est, [], M3)                                      # desaparece y vuelve: sigue descartado
        self.assertEqual(est["hallazgos"][CLAVE]["estado"], "falso positivo")
        est, act, _ = self._pasar(est, [self._rec()], "2025-12-20 09:00:00")
        self.assertEqual(act, [])
        _, act, _ = self._pasar(est, [self._rec(elementos=("5432", "15020"))], "2025-12-21 09:00:00")
        self.assertIn("5432", act[0]["seguimiento"]["reabierto_por"])
        self.assertIn("falso positivo", act[0]["seguimiento"]["reabierto_por"])

    def test_se_entiende_lo_escrito_a_mano(self):
        for texto, vale in (("En_curso", "en curso"), ("falso_positivo", "falso positivo"), ("Falso Positivo", "falso positivo"),
                            ("abierta", "abierto")):
            est, _, _ = self._pasar(hz.vacio(), [self._rec()], M1)
            est["hallazgos"][CLAVE]["estado"] = texto
            self.assertEqual(hz.sanear(est), [], texto)
            self.assertEqual(est["hallazgos"][CLAVE]["estado"], vale)

    def test_consola(self):
        est, _, _ = self._pasar(hz.vacio(), [self._rec()], M1)
        hz.guardar(self.dir, est)
        salida = io.StringIO()
        with contextlib.redirect_stdout(salida):
            hz.main(["--outputs", self.dir, "en-curso", IP, "--a", "Ana"])
            hz.main(["--outputs", self.dir, "anotar", IP, "--nota", "cambio pedido"])
            h = hz.cargar(self.dir)["hallazgos"][CLAVE]
            self.assertEqual((h["estado"], h["responsable"], h["nota"]), ("en curso", "Ana", "cambio pedido"))
            hz.main(["--outputs", self.dir, "falso-positivo", IP, "--motivo", "señuelo"])
            hz.main(["--outputs", self.dir, "evolucion"])
        h = hz.cargar(self.dir)["hallazgos"][CLAVE]
        self.assertEqual((h["estado"], h["motivo"], h["aceptado_con"]["elementos"]), ("falso positivo", "señuelo", ["15020"]))
        self.assertIn("10-12-2025", salida.getvalue())

    def test_evolucion_por_fecha(self):
        est, _, _ = self._pasar(hz.vacio(), [self._rec()], M1)
        est, _, _ = self._pasar(est, [self._rec(), self._rec("panel:x")], M2)
        est, _, _ = self._pasar(est, [self._rec("panel:x")], M3)
        est, _, res = self._pasar(est, [self._rec("panel:x")], M3)                # repetir el día no cuenta dos veces
        filas = [(f["fecha"], f["abiertas"], f["nuevas"], f["resueltas"]) for f in res["evolucion"]]
        self.assertEqual(filas, [(M1[:10], 1, 0, 0), (M2[:10], 2, 1, 0), (M3[:10], 1, 0, 1)])

    def test_un_fichero_de_antes_se_sigue_leyendo(self):
        """Sin «evolucion» no se inventa el pasado: la cuenta empieza hoy."""
        est, _, _ = self._pasar(hz.vacio(), [self._rec()], M1)
        est.pop("evolucion")
        est["hallazgos"][CLAVE].update({"responsable": "Ana", "nota": "n"})
        hz.guardar(self.dir, est)
        est, act, res = self._pasar(hz.cargar(self.dir), [self._rec()], M2)
        self.assertEqual([f["fecha"] for f in res["evolucion"]], [M2[:10]])
        self.assertEqual((act[0]["seguimiento"]["responsable"], act[0]["seguimiento"]["nota"]), ("Ana", "n"))
        est["evolucion"] = ["roto"]
        self.assertEqual(len(self._pasar(est, [self._rec()], M3)[2]["evolucion"]), 1)

    def test_sale_en_la_carpeta(self):
        for f in (M1, M3):
            self._guardar(_informe([_activo(puertos_abiertos=[_puerto()])], fecha=f))
        cli.generar(self.dir, "10-12-2025")
        with contextlib.redirect_stdout(io.StringIO()):
            hz.main(["--outputs", self.dir, "falso-positivo", CLAVE, "--motivo", "señuelo"])
        r = cli.generar(self.dir, "17-12-2025")
        self.assertEqual(_de(r["recomendaciones"], "puerto_expuesto"), [])
        for nombre in ("00_TODAS.md", "recomendaciones_17-12-2025.html"):
            with open(os.path.join(r["destino"], nombre), encoding="utf-8") as fh:
                texto = fh.read()
            for x in ("Evolución", "10-12-2025", "Falsos positivos (1)", "señuelo"):
                self.assertIn(x, texto, nombre)


class TestExcel(_ConCarpeta):
    """INF-5: la hoja «Tareas» dice en qué estado está cada una, quién la lleva y qué se ha apuntado."""

    HIG = {"status": "success", "acciones": {
        "borrar": [{"host": "viejo.ejemplo.com", "motivo": "huérfano en el balanceador", "accion": "borrar"}],
        "revisar": [{"host": "duda.ejemplo.com", "motivo": "no responde a nada", "accion": "confirmar"}],
        "arreglar": [{"host": f"n{i}.ejemplo.com", "motivo": "certificado caducado", "accion": "renovar"} for i in range(4)]}}

    def _datos(self):
        tls = {"comprobado": True, "cn": "*.ejemplo.com", "caduca_el": "2025-12-01", "dias_restantes": -13, "cubre_nombre": True,
               "problema": "CADUCADO el 2025-12-01"}
        acts = [_activo("viejo.ejemplo.com", estado_web="sin_backend"), _activo("duda.ejemplo.com", estado_web="sin_web")]
        acts += [_activo(f"n{i}.ejemplo.com", tls=dict(tls)) for i in range(4)]
        return _informe(acts, fecha=M2, discovery={"higiene_dns": self.HIG}, inventario={
            "certificados_con_problemas": [{"host": f"n{i}.ejemplo.com", "problema": tls["problema"]} for i in range(4)]})

    def _tareas(self):
        import openpyxl
        d = self._datos()["discovery"]
        ruta = os.path.join(self.dir, "x.xlsx")
        mapa_dns.escribir_excel_dominio(ruta, d["inventario"], self.HIG, DOM, "14-12-2025", self.dir)
        ws = openpyxl.load_workbook(ruta)["Tareas"]
        filas = [[c if c is not None else "" for c in f] for f in ws.iter_rows(min_row=4, values_only=True)]
        return {("cert" if "certificado" in f["Nombre"] else f["Nombre"]): f for f in (dict(zip(filas[0], x)) for x in filas[1:])}

    def test_columnas(self):
        t = self._tareas()                                   # el primer día aún no hay seguimiento
        self.assertEqual({(f["Estado"], f["Responsable"], f["Comentario"]) for f in t.values()}, {("abierto", "", "")})
        self._guardar(self._datos())
        cli.generar(self.dir, "14-12-2025")
        est = hz.cargar(self.dir)
        est["hallazgos"][f"dns_borrar:{DOM}"].update({"estado": "en curso", "responsable": "Ana", "nota": "pedido", "tique": "T-1"})
        est["hallazgos"]["cert:*.ejemplo.com:2025-12-01"].update({"estado": "aceptado", "motivo": "se apaga", "caduca": "2099-01-31"})
        hz.guardar(self.dir, est)
        t = self._tareas()
        f = t["viejo.ejemplo.com"]
        self.assertEqual((f["Estado"], f["Responsable"], f["Comentario"]), ("en curso", "Ana", "pedido · tique T-1"))
        self.assertEqual(f["Clave en hallazgos.json"], f"dns_borrar:{DOM}")
        self.assertEqual((t["cert"]["Estado"], t["cert"]["Comentario"]), ("aceptado hasta el 31-01-2099", "se apaga"))
        self.assertEqual((t["duda.ejemplo.com"]["Estado"], t["duda.ejemplo.com"]["Clave en hallazgos.json"]), ("abierto", ""))
        est["hallazgos"]["cert:*.ejemplo.com:2025-12-01"]["caduca"] = "2020-01-31"
        hz.guardar(self.dir, est)
        self.assertEqual(self._tareas()["cert"]["Estado"], "abierto")      # la aceptación caducó

    def test_ilegible_no_es_abierto(self):
        with open(hz.ruta(self.dir), "w", encoding="utf-8") as fh:
            fh.write("{,}")
        self.assertEqual({f["Estado"] for f in self._tareas().values()}, {"sin datos (hallazgos.json no se puede leer)"})


class TestDatosPersonales(unittest.TestCase):
    """INF-10: el informe técnico no lleva la pista de la contraseña ni los correos enteros."""

    CORREOS = ("luis.gomez@ejemplo.com", "ana.perez@ejemplo.com", "dev@ejemplo.com")

    def _threat(self):
        t = {"socradar": {"status": "success", "incidents": {"status": "ok", "total": 1, "incidents": [
                {"alarm_id": 7, "alarm_risk_level": "HIGH", "status": "OPEN", "date": "2025-12-11",
                 "alarm_text": "Employee credential found. Date: 2025-01-02 UTC Source: https://t.me/CanalDeListas/123 "
                               "Password: Q****! Type: raw",
                 "alarm_related_assets": [{"key": "email", "value": "Luis.Gomez@ejemplo.com"}]}]}},
             "darkweb": {"status": "success", "breaches": {"status": "success", "checked_emails": 2, "results": [
                 {"email": "ana.perez@ejemplo.com", "found": True, "breaches": ["ServicioX"]}]}},
             "infostealer_correos": {"consultados": 3, "infectados": {"dev@ejemplo.com": [{"fecha": "2025-01-03", "equipo": "PORTATIL-7"}]}},
             "hunter": {"status": "ok", "total_emails": 2, "emails": [{"value": "ana.perez@ejemplo.com"}, {"value": "info@ejemplo.com"}]},
             "entities": {"entities": [{"type": "correo", "value": "luis.gomez@ejemplo.com", "grade": "A"}], "relations": []}}
        t["personas_a_avisar"] = personas.personas_a_avisar(t)
        return t

    def _informes(self, t):
        datos = _informe([_activo()], t)
        recs = rec.ordenar(rec.desde_informe(datos))
        cambios = {"status": "ok", "amenazas": {"cambios": [
            {"severidad": "alta", "categoria": "Correos en brechas", "titulo": "1 correo nuevo", "clave": "correos_brecha",
             "evidencia": ["otra.persona@ejemplo.com: ServicioY", "actor@ajeno.example"]}]}}
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            g = ReportGenerator(d, DOM, "17-12-2026_09h00")
            out = []
            for f in (g.to_html, g.to_markdown):
                with open(f({"domain": DOM, **datos["discovery"]}, t, changes=cambios, recomendaciones=recs), encoding="utf-8") as fh:
                    out.append(fh.read().replace("\\", ""))
        return out

    def test_ni_pista_ni_correo_entero(self):
        t = self._threat()
        antes = json.dumps(t, sort_keys=True)
        for texto in self._informes(t):
            bajo = texto.lower()
            for c in self.CORREOS + ("otra.persona@ejemplo.com", "luis gomez"):
                self.assertNotIn(c, bajo)
            for x in ("empieza por", "Q****!"):
                self.assertNotIn(x, texto)
            for x in ("l***z@ejemplo.com", "alarma 7", "PERSONAS_A_AVISAR.md", "info@ejemplo.com", "actor@ajeno.example"):
                self.assertIn(x, texto)                      # se puede seguir la pista, y lo que no es de una persona queda igual
        self.assertEqual(json.dumps(t, sort_keys=True), antes)      # el JSON no cambia: de él sale el fichero de personas

    def test_un_informe_con_la_pista_dentro_del_detalle(self):
        """Los JSON de antes la traían en el texto."""
        t = self._threat()
        for p in t["personas_a_avisar"]:
            for m in p["motivos"]:
                if m.pop("pista", ""):
                    m["detalle"] += " · la contraseña empieza por «Q» y acaba en «!»"
        for texto in self._informes(t):
            self.assertNotIn("empieza por", texto)
        self.assertIn("empieza por «Q» y acaba en «!»", rec.personas_markdown(t["personas_a_avisar"], [], {}, "x"))

    def test_el_fichero_de_personas_lo_trae_todo(self):
        texto = rec.personas_markdown(self._threat()["personas_a_avisar"], [], {}, "17-12-2025").replace("\\", "")
        for x in ("luis.gomez@ejemplo.com", "Luis Gomez", "empieza por «Q» y acaba en «!»", "alarma 7"):
            self.assertIn(x, texto)

    def test_correos_escritos_de_otra_forma(self):
        for texto, queda in (("https://x.example/?q=luis.gomez%40ejemplo.com&p=1", "https://x.example/?q=l***z%40ejemplo.com&p=1"),
                             ("mailto%3Aluis.gomez%40ejemplo.com", "mailto%3Al***z%40ejemplo.com"),
                             ("josé.muñoz@ejemplo.com", "j***z@ejemplo.com"), ("pat.o'hara@ejemplo.com", "p***a@ejemplo.com"),
                             ("volcado ana@ejemplo.com.txt", "volcado a***a@ejemplo.com.txt"), ("ana@ejemplo.com-2026", "a***a@ejemplo.com-2026"),
                             ("ana@ejemplo.community", "ana@ejemplo.community"), ("info%40ejemplo.com", "info%40ejemplo.com"),
                             ('"password": "Hola2026x"', '"password": "(oculta)"'), ("Contraseña: Hola2026x", "Contraseña: (oculta)"),
                             ("Cambiar la contraseña: hoy", "Cambiar la contraseña: hoy")):
            self.assertEqual(personas.sin_datos_personales(texto, {}, DOM), queda)

    def test_el_usuario_de_un_registro_no_descubre_el_correo_tapado(self):
        t = self._threat()
        t["darkweb"]["breaches"]["dehashed"] = [{"email": "luis.gomez@ejemplo.com", "username": "luis.gomez", "database": "ServicioZ"},
                                                {"email": "", "username": "alias99", "database": "ServicioZ"}]
        for texto in self._informes(t):
            self.assertNotIn("luis.gomez", texto.lower())
            self.assertIn("alias99", texto)
            self.assertIn("ServicioZ", texto)

    def test_el_diagnostico_de_las_fuentes_tampoco_lleva_correos(self):
        from scripts.modules.report import Informe
        inf = Informe({"domain": DOM}, {}, {"keys_to_fix": [{"name": "X", "action": "Sin comprobar: ana.perez@ejemplo.com sin permiso"}]}, {}, None)
        self.assertNotIn("ana.perez", json.dumps(inf.diag))

    def test_enmascarar(self):
        self.assertEqual(personas.enmascarar("Luis.Gomez@ejemplo.com"), "L***z@ejemplo.com")
        self.assertEqual(personas.enmascarar("ab@ejemplo.com"), "***@ejemplo.com")


class TestTareaConVariosHallazgos(_ConCarpeta):
    def test_un_falso_positivo_no_tapa_lo_que_sigue_abierto(self):
        def _h(clave, tipo, estado, **k):
            return {"clave": clave, "tipo": tipo, "estado": estado, "elementos": [f"x.{DOM}"], "hosts": [f"x.{DOM}"],
                    "titulo": "t", "alta": "2025-12-01 10:00:00", "primera_vez": "2025-12-01 10:00:00", **k}
        est = hz.vacio()
        est["hallazgos"] = {h["clave"]: h for h in (
            _h(f"caidos:{DOM}", "servicio_caido", hz.FALSO, motivo="mantenimiento"),
            _h("cert:x:2025-12-20", "cert_caducado", hz.ABIERTO, responsable="Ana"))}
        with open(os.path.join(self.dir, "hallazgos.json"), "w", encoding="utf-8") as fh:
            json.dump(est, fh)
        s, = mapa_dns.seguimiento([{"codigo": "ARREGLAR", "host": f"x.{DOM}", "tecnico": ""}], self.dir)
        self.assertEqual((s[0], s[1], s[3]), (hz.ABIERTO, "Ana", "cert:x:2025-12-20"))


if __name__ == "__main__":
    unittest.main()
