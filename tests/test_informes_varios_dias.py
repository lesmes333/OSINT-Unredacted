#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Lo que cuentan los informes de un día para otro: cambios, avisos, plazos y tareas que vuelven.

Sin red y con datos inventados (ejemplo.com, 203.0.113.x)."""

import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts import informe_incidente, inventario_unificado, recomendaciones as cli                          # noqa: E402
from scripts.modules import avisos, cambios_amenazas as ca, diario, hallazgos as hz                         # noqa: E402
from scripts.modules import informe_unico as iu, recomendaciones as rec, recomendaciones_texto as rt        # noqa: E402
from tests.test_recomendaciones import DOM, _activo, _ConCarpeta, _de, _informe, _puerto, _tls              # noqa: E402

D1, D2, D3, D4 = (f"2025-12-{d} 09:00:00" for d in (10, 14, 17, 20))


class _Dias(_ConCarpeta):
    def dia(self, momento, *activos, **k):
        """Guarda el escaneo de un día y genera sus recomendaciones."""
        self._guardar({**_informe(activos, fecha=momento, **k), "changes_since_last_scan": {"status": "ok"}})
        a, m, d = momento[:10].split("-")
        self.fecha = f"{d}-{m}-{a}"
        return cli.generar(self.dir, self.fecha)

    def leer(self, nombre):
        with open(os.path.join(self.dir, nombre), encoding="utf-8") as fh:
            return fh.read()


class TestIncidente(_Dias):
    def test_sin_respuesta_no_es_limpia(self):
        def fila(quien, **k):
            return {"correo": f"{quien}@ejemplo.com", "comprometido": False, "tipo": "", "hallazgos": [], "pistas": [], **k}
        pista = {"fuente": "GitHub", "extracto": "x"}
        filas = [fila("ana", sin_comprobar_en=["LeakCheck"]), fila("luis", sin_comprobar_en=[]), fila("eva"),
                 fila("sol", sin_comprobar_en=[], pistas=[pista])]
        os.makedirs(os.path.join(self.dir, "correos_10-12-2025"))
        with open(os.path.join(self.dir, "correos_10-12-2025", "comprobacion_correos.json"), "w", encoding="utf-8") as fh:
            json.dump({"status": "ok", "filas": filas, "fuentes": ["LeakCheck"], "motivos_sin_comprobar": {"LeakCheck": "HTTP 429"}}, fh)
        informe_incidente.generar(self.dir, "10-12-2025")
        t = self.leer("incidente_10-12-2025/INFORME_INCIDENTE.md")
        for quien, veredicto in (("ana", "sin concluir"), ("luis", "no"), ("eva", "no")):
            self.assertRegex(t, rf"\| {quien}@ejemplo\.com \| {veredicto} \|")
        self.assertIn("0 de 4 comprometidas; 1 sin concluir", t)
        self.assertIn("ana@ejemplo.com: no contestaron LeakCheck (HTTP 429)", t)
        self.assertIn("Sin ningún hallazgo en ninguna fuente: luis@ejemplo.com, eva@ejemplo.com.", t)
        self.assertIn("pero 1 está sin concluir", t)


class TestInventarioEnElNombre(_Dias):
    def test_el_dominio_no_desaparece(self):
        raro = "inventario-ejemplo.org"
        self._guardar(_informe([_activo()], fecha=D1))
        r = self.dia(D1, _activo(f"www.{raro}", puertos_abiertos=[_puerto()]), dominio=raro)
        self.assertEqual(_de(r["recomendaciones"], "puerto_expuesto")[0]["dominios"], [raro])
        carpeta = next(c for c in os.listdir(self.dir) if c.startswith("inventario-ejemplo"))
        # El inventario suelto que se guarda al lado sigue sin contar como informe.
        with open(os.path.join(self.dir, carpeta, "inventario-ejemplo_org_inventario_activos_10-12-2025.json"), "w") as fh:
            json.dump({"dominio_analizado": "falso", "timestamp": D1}, fh)
        self.assertEqual(set(informe_incidente.cargar(self.dir, "10-12-2025")["dominios"]), {DOM, raro})
        self.assertEqual([d["dominio_analizado"] for d in diario.anteriores(self.dir, raro, "2025-12-14")], [raro])


class TestQueHaCambiado(_Dias):
    def test_puerto_nuevo_en_una_ip_que_ya_tenia_ficha(self):
        self.dia(D1, _activo(puertos_abiertos=[_puerto(3306)]))
        nuevo = _activo(puertos_abiertos=[_puerto(3306), _puerto(6379, es_nuevo=True)])
        r = self.dia(D2, nuevo)
        self.assertEqual([c for c in r["portada"]["cambios"] if "6379" in c],
                         ["[CRÍTICA] Puerto 6379 (Redis) abierto a Internet en 203.0.113.5, que antes no lo estaba"])
        self.assertNotIn("Sin cambios", self.leer(f"informe_{self.fecha}/PARA_LA_IA.md"))
        d = _informe([nuevo])
        for ch, veces in (({"status": "ok", "puertos_nuevos": ["203.0.113.5:6379"]}, 1), ({"status": "desactivado"}, 0)):
            frases = [t for _, t in rt._cambios_de({**d, "changes_since_last_scan": ch})]
            self.assertEqual(sum("6379" in t for t in frases), veces, frases)

    def test_lo_resuelto_que_vuelve_se_dice(self):
        abierto, cerrado = _activo(puertos_abiertos=[_puerto()]), _activo()
        self.dia(D1, abierto)
        self.dia(D2, cerrado)
        r = self.dia(D3, abierto)
        self.assertTrue(any("De vuelta en la lista" in c and "14-12-2025" in c for c in r["portada"]["cambios"]), r["portada"]["cambios"])
        self.assertIn("REABIERTA: se dio por resuelto el 14-12-2025", self.leer(f"informe_{self.fecha}/PARA_LA_IA.md"))
        self.assertIn("Reabierta (se dio por resuelto", self.leer(f"informe_{self.fecha}/INFORME.html"))
        r = self.dia(D4, abierto)               # al día siguiente ya no es noticia
        self.assertFalse(any("De vuelta en la lista" in c for c in r["portada"]["cambios"]))
        self.assertNotIn("REABIERTA", self.leer(f"informe_{self.fecha}/PARA_LA_IA.md"))

    def _titulos(self, clave, hoy, *antes):
        """Títulos de los cambios de `clave`. Cada día: {nombre: "ok", "caido", "" (no se miró), "vence" o "vencido"}."""
        def inf(n, dia):
            acts, mal = [], []
            for h, e in dia.items():
                tls = _tls(-3 if e == "vencido" else 90) if e.startswith("venc") else {}
                acts.append(_activo(h, estado_web="ok" if tls else e, tls=tls))
                mal += [{"host": h, "problema": "CADUCADO el 2025-12-14", "dias_restantes": -3}] if e == "vencido" else []
            return _informe(acts, fecha=f"2025-12-{20 - n} 09:00:00", inventario={
                "servicios_caidos": [h for h, e in dia.items() if e == "caido"], "certificados_con_problemas": mal})
        cs = ca.comparar(inf(0, hoy), [inf(n, d) for n, d in enumerate(antes, 1)])["cambios"]
        return [c["titulo"] for c in cs if c["clave"] == clave]

    def test_no_se_afirma_como_estaba_lo_que_no_se_miro(self):
        a, b = "a.ejemplo.com", "b.ejemplo.com"
        for hoy, antes, espera in (
                ("caido", [{a: "ok", b: "ok"}], "servicio(s) que antes no fallaba(n)"),
                ("caido", [{b: "ok"}], "visto(s) por primera vez devuelve(n) error"),
                ("caido", [{a: "", b: "ok"}], "no consta cómo estaba(n)"),
                ("caido", [{}], "no consta cómo estaba(n)"),
                ("caido", [{a: "sin_backend"}], "no consta cómo estaba(n)"),    # tampoco funcionaba
                ("caido", [{b: "ok"}, {a: "caido"}], None),             # ayer no se miró y antes ya fallaba
                ("caido", [{a: "ok"}, {a: "caido"}], "servicio(s) que antes no fallaba(n)"),
                ("vencido", [{a: "vence"}], "que antes no lo estaba(n)"),
                ("vencido", [{b: "vence"}], "visto(s) por primera vez con el certificado caducado"),
                ("vencido", [{a: "ok"}], "no consta cómo estaba(n)"),
                ("vencido", [{a: "ok"}, {a: "vencido"}], None)):
            titulos = self._titulos("servicios_caidos" if hoy == "caido" else "cert_caducado", {a: hoy}, *antes)
            self.assertEqual(len(titulos), int(bool(espera)), (hoy, antes, titulos))
            self.assertIn(espera or "", "".join(titulos), (hoy, antes))


class TestAvisosQueSeRepiten(unittest.TestCase):
    def _huellas(self, clave, evidencia, **k):
        c = {"severidad": "alta", "clave": clave, "titulo": "x", "evidencia": evidencia, **k}
        return avisos.desde_cambios([c], DOM)[0]["huellas"]

    def test_cada_caida_y_cada_tramo_del_certificado(self):
        for clave, campo, uno, otro in (("servicios_caidos", "base", "2025-12-10", "2025-12-14"),
                                        ("cert:x:2026-01-10", "plazo", "ESTA SEMANA", "HOY")):
            with self.subTest(clave):
                primero = self._huellas(clave, ["a.ejemplo.com"], **{campo: uno})
                self.assertEqual(primero, self._huellas(clave, ["a.ejemplo.com"], **{campo: uno}))
                self.assertFalse(set(primero) & set(self._huellas(clave, ["a.ejemplo.com"], **{campo: otro})))

    def test_la_segunda_caida_llega_con_otra_huella(self):
        def inf(dia, caido):
            return _informe([_activo(estado_web="caido" if caido else "ok")], fecha=f"2025-12-{dia} 09:00:00",
                            inventario={"servicios_caidos": ["www.ejemplo.com"] if caido else []})
        dias = [inf(10, False), inf(11, True), inf(12, False), inf(13, True)]
        salen = [avisos.desde_cambios(ca.comparar(d, dias[:n][::-1])["cambios"], DOM) for n, d in enumerate(dias)]
        (primera,), (segunda,) = salen[1], [a for a in salen[3] if a["gravedad"] == "alta"]
        self.assertFalse(set(primera["huellas"]) & set(segunda["huellas"]))

    def test_el_aviso_de_un_certificado_recien_caducado_es_de_hoy(self):
        problema = {"host": "www.ejemplo.com", "problema": "CADUCADO el 2025-12-14", "dias_restantes": -3}
        antes, hoy = _informe([_activo(tls=_tls(90))], fecha=D1), _informe([_activo(tls=_tls(-3))], fecha=D3, inventario={
            "certificados_con_problemas": [problema]})
        aviso, = avisos.desde_cambios(ca.comparar(hoy, [antes])["cambios"], DOM)
        self.assertEqual(aviso["plazo"], "HOY")


class TestPlazosYEquipos(unittest.TestCase):
    def test_un_certificado_recien_caducado_sigue_siendo_de_hoy(self):
        for dias, estado_web, plazo in ((-1, "ok", "HOY"), (-7, "ok", "HOY"), (-8, "ok", "ESTA SEMANA"), (-200, "ok", "ESTA SEMANA"),
                                        (-1, "sin_backend", "ESTE MES")):
            caduca = (hz.a_fecha(D3) + hz._dt.timedelta(days=dias)).isoformat()
            problema = f"CADUCADO el {caduca}"
            a = _activo(estado_web=estado_web, tls=_tls(dias, caduca=caduca, problema=problema))
            for quita in ({}, {"cn": ""}):          # con y sin nombre de certificado
                a["tls"].update(quita)
                r, = _de(rec.desde_informe(_informe([a], fecha=D3, inventario={"certificados_con_problemas": [
                    {"host": a["host"], "problema": problema, "dias_restantes": dias}]})), "cert_caducado")
                self.assertEqual(r["plazo"], plazo, (dias, estado_web, r["clave"]))

    def test_el_apoyo_no_es_el_mismo_equipo(self):
        for origen, equipos in (([], ("Desarrollo", "Sistemas")), (["cabecera HTTP"], ("Sistemas", "Desarrollo"))):
            v = {"results": [{"technology": "jQuery", "version": "1.12.4", "hosts": ["www.ejemplo.com"], "origen": origen,
                              "cves": [{"id": "CVE-2020-11022", "severity": "MEDIUM"}]}]}
            r, = _de(rec.desde_informe(_informe([_activo()], {"vulnerabilities": v})), "software_vulnerable")
            self.assertEqual((r["equipo"], r["apoyo"]), equipos)


class TestPanelQueCambiaDeIP(_Dias):
    def _panel(self, *ips, host="dev.ejemplo.com"):
        return _activo(host, ips, riesgo={"nivel": "ALTO", "nivel_num": 2, "motivos": [f"panel ‘Grafana’ accesible en https://{host}:443/"]})

    def _tareas(self, r):
        return _de(r["recomendaciones"], "panel_expuesto")

    def test_es_una_sola_tarea_que_acaba_venciendo(self):
        clave = "panel:203.0.113.5"
        self.dia(D1, self._panel("203.0.113.5"))
        for momento, ip in ((D2, "203.0.113.6"), (D3, "203.0.113.5"), (D4, "203.0.113.7")):
            r = self.dia(momento, self._panel(ip))
            t, = self._tareas(r)
            self.assertEqual((t["clave"], r["seguimiento"]["resueltas"]), (clave, []), momento)
            self.assertIn(ip, t["resumen"])
            self.assertFalse(t["seguimiento"]["nueva"])
        self.assertEqual((t["seguimiento"]["dias"], t["seguimiento"]["vencida"]), (10, True))
        self.assertIn(": dev.ejemplo.com\n", self.leer(f"informe_{self.fecha}/PARA_LA_IA.md"))      # y no la IP del primer día
        r = self.dia("2025-12-22 09:00:00", _activo("dev.ejemplo.com", ("203.0.113.8",)))
        self.assertEqual((self._tareas(r), [h["clave"] for h in r["seguimiento"]["resueltas"]]), ([], [clave]))

    def test_varios_nombres_y_lo_que_puso_una_persona(self):
        a, b = "a.ejemplo.com", "b.ejemplo.com"
        self.dia(D1, self._panel("203.0.113.5", host=a), self._panel("203.0.113.5", host=b))
        est = hz.cargar(self.dir)
        est["hallazgos"]["panel:203.0.113.5"].update(estado="aceptado", motivo="solo lectura", caduca="2026-12-31")
        hz.guardar(self.dir, est)
        # Cada nombre sale hoy en una IP distinta: sigue siendo la misma ficha, y sigue aceptada.
        r = self.dia(D2, self._panel("203.0.113.6", host=a), self._panel("203.0.113.7", host=b))
        self.assertEqual((self._tareas(r), len(r["seguimiento"]["aceptadas"])), ([], 1))
        self.assertIn("(203.0.113.6 203.0.113.7, 2 nombre(s))", r["seguimiento"]["aceptadas"][0]["resumen"])
        # Un panel de otro nombre sí es otra tarea.
        r = self.dia(D3, self._panel("203.0.113.6", host=a), self._panel("203.0.113.9", host="c.ejemplo.com"))
        self.assertEqual([t["clave"] for t in self._tareas(r)], ["panel:203.0.113.9"])

    def test_dos_paneles_que_se_cruzan_la_ip(self):
        a, b = "a.ejemplo.com", "b.ejemplo.com"
        self.dia(D1, self._panel("203.0.113.5", host=a), self._panel("203.0.113.6", host=b))
        r = self.dia(D2, self._panel("203.0.113.6", host=a), self._panel("203.0.113.5", host=b))
        self.assertEqual({t["clave"]: t["hosts"] for t in self._tareas(r)}, {"panel:203.0.113.5": [a], "panel:203.0.113.6": [b]})
        r = self.dia(D3, self._panel("203.0.113.6", host=a), _activo(b, ("203.0.113.8",)))       # el de b se arregló y su IP la tiene ahora a
        self.assertEqual(([t["hosts"] for t in self._tareas(r)], [h["clave"] for h in r["seguimiento"]["resueltas"]]), ([[a]], ["panel:203.0.113.6"]))

    def test_el_informe_suelto_tampoco_lo_repite(self):
        self.dia(D1, self._panel("203.0.113.5"))
        inf = {**_informe([self._panel("203.0.113.6")], fecha=D2), "changes_since_last_scan": {"status": "ok"}}
        recs = hz.para_informe(rec.desde_informe(inf), self.dir, lambda h: rec.comprobado_hoy(h, {DOM: inf}), D2, DOM)
        self.assertEqual([t["clave"] for t in _de(recs, "panel_expuesto")], ["panel:203.0.113.5"])

    def test_el_seguimiento_no_lo_da_por_resuelto(self):
        h = {"tipo": "panel_expuesto", "clave": "panel:203.0.113.5", "origen": [{"fuente": "web", "dominio": DOM, "hosts": ["dev.ejemplo.com"]}]}
        for activo, espera in ((self._panel("203.0.113.6"), None), (_activo("dev.ejemplo.com"), True)):
            self.assertIs(rec.comprobado_hoy(h, {DOM: _informe([activo])})[0], espera)


class TestInformeUnico(unittest.TestCase):
    def _modelo(self, *recs):
        base = {"equipo": "Sistemas", "apoyo": "", "dominios": [DOM], "origen": [], "resumen": "x", "evidencia": []}
        return iu.construir([{**base, "n": n, "clave": f"{r['tipo']}:{DOM}", "titulo": rec.GUIAS[r["tipo"]]["titulo"], **r}
                             for n, r in enumerate(recs, 1)], {DOM: _informe()}, "10-12-2025", rec.GUIAS, rec.PLAZOS, lambda d: [])

    def test_el_texto_de_otros_va_marcado_y_escapado(self):
        malo = "HTTP 500 </td><img src=x> [pulsa](http://malo.example)"
        for tipo, ev, ajeno in (("servicio_caido", malo, True), ("cert_por_caducar", malo, True), ("dns_borrar", malo, True),
                                ("puerto_expuesto", "Shodan ve en el puerto 80: «x»", True), ("puerto_expuesto", "Puerto 80/tcp", False)):
            m = self._modelo({"tipo": tipo, "plazo": "HOY", "evidencia": [ev]})
            t = iu.para_ia_md(m)
            self.assertIn(f"- texto_de_terceros: {'sí' if ajeno else 'no'}\n", t, (tipo, ev))
            self.assertNotIn("<img", t)
            self.assertNotIn("[pulsa](", t)

    def test_la_tarjeta_cuenta_lo_mismo_que_ensena(self):
        def r(plazo, vencida):
            return {"tipo": "servicio_caido", "plazo": plazo, "seguimiento": {"vencida": vencida, "dias": 9}}
        for recs in ([r("HOY", True), r("HOY", False), r("ESTE MES", True)], [r("HOY", True)], [r("ESTE MES", False)]):
            h = iu.a_html(self._modelo(*recs))
            tarjeta = re.search(r"data-fil='\|TARDE'[^>]*><b>(\d+)</b><span>con retraso<", h)
            self.assertEqual(int(tarjeta.group(1)), h.count("data-v='1'"))

    def test_la_leyenda_dice_la_regla_de_verdad(self):
        def plazo(gravedad):
            return rec._plazo_software([{"id": "CVE-2020-0001", "severity": gravedad, "explotada_activamente": True}], [], True, {})[0]
        self.assertEqual((plazo("CRITICAL"), plazo("HIGH")), ("HOY", "ESTA SEMANA"))
        t = iu.para_ia_md(self._modelo())
        self.assertIn("un fallo crítico que ya se está atacando. ESTA SEMANA es grave, o un fallo no crítico que se está atacando", t)


class TestLeemeEInventario(_Dias):
    def test_leyenda_del_leeme(self):
        self.dia(D1, _activo())
        self.assertRegex(self.leer(f"recomendaciones_{self.fecha}/LEEME.txt"), r"HOY .*un fallo crítico que ya se está atacando\n")

    def test_los_corchetes_no_hacen_enlaces(self):
        for malo in ("[ver](http://malo.example)", "\\[ver\\](http://malo.example)", "![x](http://malo.example)"):
            t = inventario_unificado._md(malo)
            self.assertIsNone(re.search(r"(?<!\\)(?:\\\\)*[\[\]]", t), t)


if __name__ == "__main__":
    unittest.main()
