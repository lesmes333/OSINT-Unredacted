#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Informes de un escaneo: JSON, CSV, Markdown y HTML.

El HTML y el Markdown salen de las mismas secciones (`Informe`), montadas con las
piezas de informe_bloques.py, que son las que escapan el texto ajeno.

El orden es el de quien lo lee: qué hay que hacer hoy, qué ha cambiado, qué NO se
pudo comprobar y, detrás y plegado, el detalle.

Regla de las cifras: un cero solo se escribe si la fuente se consultó de verdad. Si
no, se dice «sin comprobar» con su motivo (estado.py). Para eso, ninguna sección
escribe un recuento a pelo: pasa por `cifra` o por `frase`.
"""

import csv
import io
import json
import os
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import enlaces, estado
from .informe_bloques import (Aviso, Cod, Crudo, Enl, Eti, Gris, H, Ir, Jun, Lin, Neg, Nota, P, Pleg, Puntos, Seccion,
                              Tabla, grafo, pagina, texto_plano)
from .diffing import nombres_nuevos
from .personas import a_medias, sin_datos_personales
from .recomendaciones import fuente_unica, para_hoy, sin_constar, una_por_fuente
from .utils import escribir_atomico, get_logger, ocultar_secretos

log = get_logger()

_NIVEL = {"CRITICAL": ("CRÍTICO", "crit"), "HIGH": ("ALTO", "high"), "MEDIUM": ("MEDIO", "med"),
          "LOW": ("BAJO", "low")}
_PLAZO = {"HOY": "crit", "ESTA SEMANA": "high", "ESTE MES": "med"}
_GRAVEDAD = {"critica": ("CRÍTICO", "crit"), "alta": ("ALTO", "high"), "media": ("MEDIO", "med"),
             "info": ("INFO", "unk"), "mejora": ("MEJORA", "low")}
_RIESGO = {"CRÍTICO": "crit", "ALTO": "high", "MEDIO": "med", "BAJO": "low", "SIN EVALUAR": "med"}
_ORDEN_GRAVEDAD = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
# Estados del diagnóstico de cada API (diagnostics.py).
_API = {"ok": ("OK", "low"), "no_api_key": ("sin clave", "unk"), "invalid_key": ("inválida o caducada", "crit"),
        "quota_exceeded": ("cuota agotada", "high"), "error": ("error", "high"),
        "parcial": ("respuesta incompleta", "med"),
        "plan": ("el plan no lo permite", "unk"), "timeout": ("sin respuesta a tiempo", "high"),
        "skipped": ("no se pidió", "unk")}
_ESTADO_WEB = {
    "ok": ("ok", "low"), "redirige": ("redirige", "low"), "migrado": ("migrado", "med"),
    "redirige_fuera": ("redirige fuera", "med"), "sin_backend": ("sin servicio en el balanceador", "crit"),
    "sitio_por_defecto": ("sitio por defecto", "high"), "caido": ("caído", "high"),
    "backend_apagado": ("servicio apagado", "med"), "solo_http": ("solo HTTP", "med"),
    "restringido": ("restringido", "unk"), "sin_contenido": ("404 en la raíz", "med"),
    "sin_web": ("sin web", "unk"), "no_resuelve": ("no resuelve", "unk")}
_FUENTES = {"virustotal": "VirusTotal", "shodan": "Shodan / InternetDB (IP del dominio)",
            "shodan_domain": "Shodan (dominio)",
            "abuseipdb": "AbuseIPDB (IP del dominio)", "alienvault": "AlienVault OTX", "hunter": "Hunter.io",
            "urlscan": "urlscan.io",
            "github": "GitHub", "gitlab": "GitLab", "censys": "Censys", "ipinfo": "IPinfo"}
_RIESGO_PD = {"critical": "crítico", "high": "alto", "medium": "medio", "low": "bajo"}
_ANTIGUO = "informe antiguo: no guardaba qué fuentes contestaron"


# ============================================================
# Lectura tolerante: los JSON antiguos y las APIs no siempre traen lo esperado
# ============================================================
def _d(x: Any) -> Dict:
    return x if isinstance(x, dict) else {}


def _l(x: Any) -> List:
    return list(x) if isinstance(x, (list, tuple, set)) else [x] if isinstance(x, str) and x else []


def _dd(x: Any) -> List[Dict]:
    return [i for i in _l(x) if isinstance(i, dict)]


def _n(x: Any) -> int:
    try:
        return int(x or 0)
    except (TypeError, ValueError):
        return 0


def _corto(x: Any, n: int) -> str:
    t = " ".join(texto_plano(x).split())
    return t if len(t) <= n else t[:n].rstrip() + "..."


def _lista(xs: Any, n: int = 6) -> str:
    xs = [texto_plano(x) for x in _l(xs)]
    return ", ".join(xs[:n]) + (f" y {len(xs) - n} más" if len(xs) > n else "")


_ENTORNO = {"produccion": "producción", "preproduccion": "preproducción"}


def _entorno(x: Any) -> str:
    return _ENTORNO.get(str(x or ""), str(x or "")) or "sin determinar"


def _titulo_web(x: Dict) -> str:
    est, tit = texto_plano(x.get("status")), _corto(x.get("titulo"), 60)
    return ": ".join(t for t in (est, tit[len(est):].strip() if est and tit.startswith(est) else tit) if t)


def _cods(xs: Any, n: int = 40) -> Any:
    xs = _l(xs)
    if not xs:
        return Gris("-")
    return Lin(*[Cod(x) for x in xs[:n]], *([Gris(f"y {len(xs) - n} más")] if len(xs) > n else []))


# ============================================================
# Cifras que no mienten
# ============================================================
def consulta_de(res: Any) -> Dict:
    """`estado.leer`, sabiendo además que «no_api_key» es que falta configurarla."""
    res = _d(res)
    if "consulta" not in res and res.get("status") == "no_api_key":
        return estado.consulta(estado.NO_CONFIGURADO, str(res.get("message") or "falta la clave"))
    return estado.leer(res)


def en_texto(c: Dict) -> str:
    return ocultar_secretos(estado.texto({"consulta": c}))


def cifra(n: Any, c: Dict) -> str:
    """Un número corto (tarjetas, tablas). El cero, solo si se comprobó."""
    n = _n(n)
    if c["estado"] == estado.OK:
        return str(n)
    return f"{n} o más" if n else estado.TEXTO[c["estado"]]


def frase(n: Any, c: Dict, que: str, cero: str) -> str:
    """«3 correos», «ningún correo» o «sin comprobar (HTTP 429)», según lo que se sepa."""
    n = _n(n)
    if n:
        return f"{n} {que}" + ("" if c["estado"] == estado.OK else f" ({en_texto(c)})")
    return cero if c["estado"] == estado.OK else en_texto(c)


def _nivel(v: Any) -> Eti:
    txt, clase = _NIVEL.get(str(v or "").upper(), (str(v or "sin dato"), "unk"))
    return Eti(txt, clase)


def orden_cve(cve: Dict) -> Tuple:
    """Lo que se atiende antes: explotación activa, probabilidad (EPSS) y gravedad."""
    return (not cve.get("explotada_activamente"), -(cve.get("epss") or 0),
            _ORDEN_GRAVEDAD.get(str(cve.get("severity") or "").upper(), 4))


def puertos_barridos(inv: Dict, threat: Optional[Dict] = None) -> bool:
    """¿Este escaneo miró puertos? Si no, «0 expuestos» no significa nada."""
    if _d(threat).get("sin_portscan"):
        return False
    propia = _d(_d(inv.get("cobertura")).get("puertos"))
    if propia.get("estado") in (estado.OMITIDO, estado.NO_COMPROBADO):
        return False
    return bool(_n(inv.get("puertos_barridos")) or _l(inv.get("puertos_lista")))


# ============================================================
# Las secciones
# ============================================================
class Informe:
    def __init__(self, discovery: Dict, threat: Dict, diagnostics: Optional[Dict], changes: Optional[Dict],
                 recomendaciones: Optional[List[Dict]]):
        self.disc, self.ti = _d(discovery), _d(threat)
        self.domain = str(self.disc.get("domain") or self.disc.get("dominio") or "N/D")
        # Este informe se reparte: los correos van a medias y sin pistas de contraseñas. Se hace
        # aquí, con los datos, para que ninguna sección tenga que acordarse. Los de la zona DNS
        # (DMARC, WHOIS) son de configuración: solo se tapan si son de alguien afectado.
        quitar = lambda datos, dominio=self.domain: sin_datos_personales(datos, _d(threat), dominio)  # noqa: E731
        config = {k: v for k, v in self.ti.items() if k == "correo_dns"}
        self.disc = quitar(self.disc, "")
        self.ti = {**quitar({k: v for k, v in self.ti.items() if k not in config}), **quitar(config, "")}
        self.ch, self.diag = quitar(_d(changes)), quitar(_d(diagnostics))
        self.recs = None if recomendaciones is None else quitar(_dd(recomendaciones))
        self.inv, self.hig = _d(self.disc.get("inventario")), _d(self.disc.get("higiene_dns"))
        self.inv_cambios = _d(self.disc.get("inventario_cambios"))
        self.fp, self.vuln = _d(self.ti.get("fingerprinting")), _d(self.ti.get("vulnerabilities"))
        self.dw = _d(self.ti.get("darkweb"))
        self.correo = _d(self.ti.get("correo_dns")) or _d(self.disc.get("correo_dns"))
        self.inv_ok = self.inv.get("status") == "success"
        self.hig_ok = self.hig.get("status") == "success"
        self.con_puertos = puertos_barridos(self.inv, self.ti)
        self.cobertura = self._cobertura()
        self._por_clave = {f["clave"]: f for f in self.cobertura}
        self.c_fp = self.con("fingerprinting", self.fp)
        self.c_vuln = self.con("vulnerabilities", self.vuln)
        self.nivel_incompleto = self._nivel_incompleto()
        self._mapa_filas = self._mapa_resumen = None
        self._mapa_error = ""
        if self.inv_ok and self.hig_ok:
            try:
                from . import mapa_dns
                self._mapa_filas = mapa_dns.construir(self.inv, self.hig, self.domain)
                self._mapa_resumen = mapa_dns.resumen(self._mapa_filas)
            except Exception as e:  # noqa: BLE001
                self._mapa_error = f"{type(e).__name__}: {e}"

    # ---------- estados ----------
    def _cobertura(self) -> List[Dict]:
        filas = _dd(self.ti.get("cobertura"))
        if not filas:
            try:
                from .recomendaciones import cobertura
                filas = _dd(cobertura({"discovery": self.disc, "threat_intel": self.ti}))
            except Exception as e:  # noqa: BLE001
                log.warning("   [!] Informe: tabla de cobertura sin calcular (%s)", type(e).__name__)
                filas = [{"clave": "cobertura", "fuente": "Tabla de fuentes consultadas",
                          "estado": estado.NO_COMPROBADO, "motivo": f"no se pudo calcular ({type(e).__name__})"}]
        filas = [{**f, "clave": str(f.get("clave") or f.get("fuente") or ""), "fuente": str(f.get("fuente") or ""),
                 "motivo": ocultar_secretos(str(f.get("motivo") or ""))}
                 for f in filas if f.get("estado") in estado.ESTADOS]
        return una_por_fuente(filas)

    def con(self, clave: str, res: Any) -> Dict:
        """La tabla de cobertura manda: reconoce fallos que los informes antiguos daban por buenos."""
        return self._por_clave.get(fuente_unica(clave)) or consulta_de(res)

    def _nivel_incompleto(self) -> bool:
        res = _d(self.dw.get("summary"))
        if "nivel_incompleto" in res:
            return bool(res["nivel_incompleto"])
        # Informes antiguos: no lo decían, pero sí se sabe si falló alguna fuente que lo cambia.
        return bool(res) and res.get("nivel_exposicion") != "CRITICAL" and any(
            f["estado"] in (estado.NO_COMPROBADO, estado.PARCIAL) for k, f in self._por_clave.items()
            if k in ("brechas", "hudson_rock", "darkweb"))

    def capa(self, clave: str) -> Dict:
        """Estado de una capa de la dark web. Los informes antiguos decían «success»
        aunque no hubiera contestado nadie: su cero no se da por bueno."""
        capa = _d(self.dw.get(clave))
        c = consulta_de(capa)
        if c["estado"] == estado.OK and "consulta" not in capa:
            return estado.consulta(estado.PARCIAL, _ANTIGUO)
        return c

    def fuente_dw(self, clave: str, *otras: str) -> Dict:
        ds = _d(self.dw.get("dark_sources"))
        for k in (clave, *otras):
            c = _d(_d(ds.get("cobertura")).get(k))
            if c.get("estado") in estado.ESTADOS:
                return c
        if clave == "hudson_rock":
            return consulta_de(ds.get("infostealer"))
        return estado.consulta(estado.PARCIAL, _ANTIGUO) if ds else estado.consulta(estado.NO_COMPROBADO, "sin datos")

    def seccion(self, fn: Callable[[], Optional[Seccion]], ancla: str, titulo: str) -> Optional[Seccion]:
        """Un dato con forma inesperada no puede dejar sin informe: se dice y se sigue."""
        try:
            return fn()
        except Exception as e:  # noqa: BLE001
            log.warning("   [!] Informe: la sección «%s» no se pudo montar (%s)", titulo, type(e).__name__)
            log.debug("sección %s", ancla, exc_info=True)
            return Seccion(ancla, titulo, [Aviso(
                f"Esta sección no se pudo montar ({type(e).__name__}: {_corto(ocultar_secretos(str(e)), 120)}). "
                "Que falte no significa que no haya nada: mira el JSON.")],
                "no se pudo montar", abierta=ancla in ("recomendaciones", "cambios", "sin-comprobar"))

    def portada(self) -> List[Seccion]:
        return [s for s in (self.seccion(self.s_hoy, "recomendaciones", "Qué hay que hacer hoy"),
                            self.seccion(self.s_cambios, "cambios", "Qué ha cambiado"),
                            self.seccion(self.s_sin_comprobar, "sin-comprobar", "Qué NO se pudo comprobar")) if s]

    def detalle(self) -> List[Seccion]:
        partes = [
            (self.s_personas, "personas", "Personas a avisar"),
            (self.s_vigilancia, "vigilancia", "Vigilancia e incidentes"),
            (self.s_mapa, "mapa", "Qué hay que hacer con cada nombre"),
            (self.s_resumen, "resumen", "Resumen ejecutivo"),
            (self.s_hallazgos, "hallazgos", "Seguimiento de los hallazgos"),
            (self.s_inventario, "inventario", "Inventario de activos"), (self.s_higiene, "higiene", "Higiene DNS"),
            (self.s_cves, "cve", "Vulnerabilidades (CVE)"), (self.s_incibe, "incibe",
                                                             "Alerta temprana de INCIBE-CERT"),
            (self.s_tecnologias, "tech", "Tecnologías detectadas"),
            (self.s_darkweb, "darkweb", "Exposición y dark web"),
            (self.s_correo, "correo-dns", "Protección del correo"),
            (self.s_parecidos, "parecidos", "Dominios parecidos"),
            (self.s_sin_vigilar, "sin-vigilar", "Dominios propios sin vigilar"),
            (self.s_certificados, "certificados", "Certificados nuevos"),
            (self.s_reputacion, "reputacion", "Reputación y datos públicos"),
            (self.s_socradar, "socradar", "SOCRadar"), (self.s_bevigil, "bevigil", "BeVigil: apps móviles"),
            (self.s_netlas, "netlas", "Netlas: servicios vistos desde Internet"),
            (self.s_subdominios, "sub", "Subdominios"), (self.s_dns, "dns", "Registros DNS y WHOIS"),
            (self.s_entidades, "entidades", "Entidades correlacionadas"),
            (self.s_cobertura, "cobertura", "Qué se ha buscado y qué no"),
            (self.s_diagnostico, "diag", "Diagnóstico del escaneo"),
            (self.s_tiempos, "tiempos", "Tiempos del escaneo")]
        return [s for s in (self.seccion(*p) for p in partes) if s]

    # ============================================================
    # Portada
    # ============================================================
    @staticmethod
    def _seguimiento(r: Dict) -> Dict:
        return _d(r.get("seguimiento"))

    def _estado_rec(self, r: Dict) -> Any:
        s = self._seguimiento(r)
        extra = [x for x in (s.get("responsable") and f"Lleva: {s['responsable']}", s.get("tique")
                             and f"Tique: {s['tique']}",
                             s.get("nota") and f"Nota: {s['nota']}") if x]
        return Lin(*([s["texto"]] if s.get("texto") else []), *[Gris(x) for x in extra])

    def s_hoy(self) -> Seccion:
        titulo = "Qué hay que hacer hoy"
        if self.recs is None:
            return Seccion("recomendaciones", titulo, [Aviso(
                "Las recomendaciones no se han calculado en este informe. No significa que no haya nada que hacer: "
                "mira la carpeta recomendaciones_<fecha>/ del escaneo.")], abierta=True)
        hoy, vencidas = para_hoy(self.recs)
        resto = [r for r in self.recs if r not in hoy and r not in vencidas]
        bloques: List[Any] = []

        def puntos(recs: List[Dict]) -> Puntos:
            return Puntos([("crit", Lin(
                Jun(Eti(r.get("plazo") or "SIN PLAZO", _PLAZO.get(r.get("plazo"), "unk")), " ",
                    Neg(r.get("titulo", ""))),
                r.get("resumen", ""),
                Gris(". ".join(x for x in (
                    f"Le toca a: {r.get('equipo')}" if r.get("equipo") else "",
                    f"Estado: {self._seguimiento(r).get('texto')}" if self._seguimiento(r).get("texto") else "",
                    f"Lo lleva: {self._seguimiento(r).get('responsable')}" if self._seguimiento(r).get("responsable")
                    else "")
                    if x)))) for r in recs])
        if hoy:
            bloques.append(puntos(hoy))
        else:
            faltan = len(self._sin_comprobar())
            bloques.append(P("No hay ninguna acción para hoy entre lo que se ha podido comprobar"
                             + (f". Ojo: {faltan} fuente(s) no se comprobaron o quedaron a medias (abajo)." if faltan
                                else ".")))
        if vencidas:
            bloques += [P(Neg(f"Con el plazo vencido, aunque no era de hoy ({len(vencidas)})")), puntos(vencidas)]
        personas = _l(self.ti.get("personas_a_avisar"))
        if personas:
            bloques.append(P(Neg(f"Personas a avisar: {len(personas)}. "),
                             Ir("personas", "Ver a quién y qué decirle")))
        if resto:
            bloques.append(Pleg(f"Resto de acciones ({len(resto)})", Tabla(
                ["Plazo", "Estado", "A quién le toca", "Acción"],
                [[Eti(r.get("plazo") or "SIN PLAZO", _PLAZO.get(r.get("plazo"), "unk")), self._estado_rec(r),
                  r.get("equipo", ""),
                  Lin(Neg(r.get("titulo", "")), Gris(r.get("resumen", "")))] for r in resto], tope_md=200)))
        if self.recs:
            bloques.append(P("Cada acción tiene su ficha, con la evidencia y los pasos, en la carpeta ",
                             Cod("recomendaciones_<fecha>/"), " que se genera junto a los informes.", clase="muted"))
        cifras = f"{len(hoy)}" + (f", y {len(vencidas)} más con el plazo vencido" if vencidas else "")
        return Seccion("recomendaciones", titulo + (f" ({cifras})" if hoy or vencidas else ""), bloques, abierta=True)

    def s_cambios(self) -> Seccion:
        titulo, ch = "Qué ha cambiado desde el último escaneo", self.ch
        if ch.get("status") != "ok":
            motivo = {"desactivado": "la comparación se desactivó en este escaneo",
                      "": "no se ha hecho la comparación",
                      "sin_referencia": "no hay uno anterior (servirá de referencia para el próximo)"}.get(str(ch.get("status") or ""), str(ch.get("message") or ch.get("mensaje") or ch.get("status")))
            extra, bloques = self._cambios_extra()
            return Seccion("cambios", titulo,
                           [P(f"Sin comparar con el escaneo anterior: {ocultar_secretos(motivo)}.")]
                           + ([Puntos(extra)] if extra else []) + bloques, abierta=True)
        am = _d(ch.get("amenazas"))
        items: List[Any] = []
        bases = sorted({str(b) for b in _d(am.get("bases")).values()})

        def evidencia(c: Dict) -> List[Gris]:
            veces: Dict[str, int] = {}
            for e in _l(c.get("evidencia")):
                veces[_corto(e, 220)] = veces.get(_corto(e, 220), 0) + 1
            out = [Gris(e + (f" ({n} veces)" if n > 1 else "")) for e, n in list(veces.items())[:6]]
            return out + ([Gris(f"y {len(veces) - 6} más en el JSON")] if len(veces) > 6 else [])
        # Lo que la herramienta ve ahora y no antes sin que conste que sea nuevo: se dice, pero no como alarma.
        dudosos = sin_constar(self.recs or [])
        for c in _dd(am.get("cambios")):
            if str(c.get("clave") or "").lower() in dudosos:
                c = {**c, "severidad": "info", "titulo": f"{c.get('titulo', '')} (primera vez que se ve; no consta que sea nuevo)"}
            txt, clase = _GRAVEDAD.get(c.get("severidad"), ("INFO", "unk"))
            items.append((c.get("severidad", ""), Lin(
                Jun(Eti(txt, clase), " ", Neg(c.get("titulo", "")), " ", Gris(f"({c.get('categoria', '')})")
                    if c.get("categoria") else ""),
                *([c["detalle"]] if c.get("detalle") else []), *evidencia(c),
                *([Gris(f"Comparado con el escaneo del {c['base']}")] if c.get("base") and len(bases) > 1 else []))))
        for rotulo, clave, sev in (("Subdominios nuevos", "subdominios_nuevos", "media"),
                                   ("Subdominios que ya no aparecen", "subdominios_eliminados", "info"),
                                   ("Puertos nuevos (Shodan)", "puertos_nuevos", "alta"),
                                   ("CVE nuevos", "cves_nuevos", "alta")):
            # La misma definición de «nuevo» que las recomendaciones: un informe antiguo
            # traía en la lista nombres que no existen en el DNS.
            vals = nombres_nuevos({"changes_since_last_scan": ch, "discovery": self.disc}) \
                if clave == "subdominios_nuevos" else [v for v in _l(ch.get(clave)) if str(v) not in dudosos]
            if vals:
                items.append((sev, Lin(Jun(Eti(*_GRAVEDAD[sev]), " ", Neg(f"{rotulo}: {len(vals)}")),
                                       Gris(_lista(vals, 25)))))
        extra, bloques_extra = self._cambios_extra()
        items += extra
        bloques: List[Any] = []
        previo = ch.get("previo_timestamp")
        if bases or previo:
            bloques.append(P("Comparado con el último escaneo de otro día en que se ejecutó cada sección ("
                             + (", ".join(bases) or str(previo)) + ").", clase="muted"))
        a_medias = [t for t in (
            _l(am.get("no_ejecutadas")) and "sin ejecutar en este escaneo: " + ", ".join(map(str,
                    am["no_ejecutadas"])),
            _l(am.get("parciales")) and "consultado a medias: " + ", ".join(map(str, am["parciales"])),
            _l(am.get("sin_referencia")) and "sin escaneo anterior con el que comparar: " + ", ".join(map(str,
                    am["sin_referencia"]))) if t]
        # Lo informativo no compite con lo que hay que mirar.
        avisan, informan = [i for i in items if i[0] not in ("info", "")], [i for i in items if i[0] in ("info", "")]
        if avisan:
            bloques.append(Puntos(avisan, tope_md=100))
        if informan:
            bloques.append(Pleg(f"Cambios informativos ({len(informan)})", Puntos(informan, tope_md=40)))
        if not items:
            bloques.append(P("Sin cambios en lo que se ha podido comparar." if a_medias else
                             "Sin cambios en amenazas ni en superficie desde el escaneo anterior."))
        if a_medias:
            bloques.append(P("Lo que no se ha podido comparar: " + "; ".join(a_medias) + ".", clase="muted"))
        sin_resolver = _l(ch.get("subdominios_nuevos_sin_resolver"))
        if sin_resolver:
            bloques.append(Pleg(f"Nombres nuevos que no existen en el DNS ({len(sin_resolver)})",
                                P(Gris(_lista(sin_resolver, 200)))))
        return Seccion("cambios", titulo, bloques + bloques_extra, abierta=True)

    def _cambios_extra(self) -> Tuple[List[Any], List[Any]]:
        """Novedades que no pasan por la comparación general: inventario, certificados y
        dominios parecidos."""
        items: List[Any] = []
        ic = self.inv_cambios
        for rotulo, clave, sev, pinta in (
                ("Activos nuevos en el inventario", "activos_nuevos", "media", lambda c: _d(c).get("host", c)),
                ("Puertos abiertos nuevos", "puertos_nuevos", "alta",
                 lambda c: f"{_d(c).get('host')}:{_d(c).get('puerto')} {_d(c).get('servicio', '')}")):
            vals = _l(ic.get(clave)) if not ic.get("es_primer_escaneo") else []
            if clave == "activos_nuevos":       # los mismos nombres ya salen como subdominios nuevos
                vals = [c for c in vals if _d(c).get("host", c) not in _l(self.ch.get("subdominios_nuevos"))]
            if vals:
                items.append((sev, Lin(Jun(Eti(*_GRAVEDAD[sev]), " ", Neg(f"{rotulo}: {len(vals)}. "),
                                           Ir("inventario", "Ver el inventario")),
                                       Gris(_lista([pinta(c) for c in vals], 15)))))
        raros = [c for c in _dd(_d(self.disc.get("certificados_ct")).get("nuevos")) if c.get("emisor_nuevo")]
        if raros:
            items.append(("alta", Lin(Jun(Eti("ALTO", "high"), " ",
                                          Neg(f"Certificados de una autoridad que nunca habíamos usado: {len(raros)}. "),
                                          Ir("certificados", "Ver cuáles")),
                                      Gris("; ".join(f"{_lista(c.get('nombres'), 3)} ({c.get('emisor', '')})"
                                                     for c in raros[:5])))))
        par = _d(self.ti.get("dominios_parecidos"))
        nuevos = [f for f in _dd(par.get("registrados")) if f.get("nuevo") and not f.get("revisado")]
        if nuevos and not par.get("primera_pasada"):
            items.append(("media", Lin(Jun(Eti("MEDIO", "med"), " ",
                                           Neg(f"Dominios parecidos recién registrados: {len(nuevos)}. "),
                                           Ir("parecidos", "Ver la lista")),
                                       Gris(_lista([f.get("dominio") for f in nuevos], 10)))))
        bloques: List[Any] = []
        info = {k: v for k, v in _d(ic.get("informativos")).items() if _l(v)}
        if info:
            nombres = {"nuevos_sin_resolver": "nuevos que no resuelven", "reaparecidos": "reaparecidos",
                       "cambios_ip_rutinarios": "cambios de IP rutinarios", "no_vistos": "no vistos esta vez",
                       "dns_sin_respuesta": "sin respuesta del DNS",
                       "sin_buscar_antes": "que ninguna pasada anterior había buscado"}
            bloques.append(P("Movimientos de rutina del inventario, sin tarea: "
                             + ", ".join(f"{len(_l(v))} {nombres.get(k, k)}" for k, v in info.items()) + ".",
                             clase="muted"))
        return items, bloques

    def _sin_comprobar(self) -> List[List[Any]]:
        """Filas de lo que no se miró o quedó a medias: de aquí salen la tabla y su recuento."""
        filas = [f for f in self.cobertura if f["estado"] in (estado.NO_COMPROBADO, estado.PARCIAL)]
        filas.sort(key=lambda f: f["estado"] != estado.NO_COMPROBADO)
        tabla = [[f["fuente"], self._eti_estado(f), f.get("motivo") or "sin detalle"] for f in filas]
        dentro_dw = {"brechas", "hudson_rock", "foros", "tor", "leaksites", "telegram", "intelx", "pastes"} & {f["clave"] for f in filas}
        for clave, rotulo, res in (("correo_dns", "Protección del correo", self.correo),
                                   ("whois", "WHOIS", _d(self.disc.get("whois"))),
                                   ("certificados_ct", "Certificados emitidos", _d(self.disc.get("certificados_ct"))),
                                   ("higiene_dns", "Higiene DNS", self.hig),
                                   ("netlas", "Netlas", _d(self.disc.get("netlas"))),
                                   ("bevigil", "BeVigil", _d(self.disc.get("bevigil"))),
                                   ("darkweb", "Exposición y dark web", self.dw),
                                   ("socradar", "SOCRadar", _d(self.ti.get("socradar"))),
                                   *((k, n, _d(self.ti.get(k))) for k, n in _FUENTES.items())):
            # Las que están bien ya tienen su fila; la dark web es la suma de otras, y la
            # higiene que solo hereda el hueco del inventario no es otra fuente.
            if fuente_unica(clave) in self._por_clave or not res or (clave == "whois" and "error" not in res and "consulta" not in res):
                continue
            c = consulta_de(res)
            if self.cobertura and (clave == "darkweb" and dentro_dw
                                   or clave == "higiene_dns" and str(c.get("motivo")).startswith("inventario")):
                continue
            if c["estado"] in (estado.NO_COMPROBADO, estado.PARCIAL):
                tabla.append([rotulo, self._eti_estado(c), ocultar_secretos(c.get("motivo") or "sin detalle")])
        return tabla

    def s_sin_comprobar(self) -> Seccion:
        titulo = "Qué NO se pudo comprobar"
        tabla = self._sin_comprobar()
        bloques: List[Any] = []
        if self.disc.get("modo_ligero"):
            bloques.append(Aviso(Jun(Neg("Este dominio se ha escaneado en modo ligero. "), "Que no haya hallazgos no "
                                     f"significa que esté limpio: {str(self.disc['modo_ligero']).split(': ', 1)[-1]}.")))
        if not self.con_puertos and self.inv:
            bloques.append(Aviso("En este escaneo no se barrieron puertos: no se sabe qué hay abierto a Internet y el riesgo de "
                                 "cada activo está calculado sin ese dato."))
        resumen = _d(self.dw.get("summary"))
        if self.nivel_incompleto:
            bloques.append(Aviso(Jun("El nivel de exposición (", _nivel(resumen.get("nivel_exposicion")),
                                     ") puede ser más alto: faltan fuentes que lo cambiarían.")))
        for a in _dd(self.diag.get("keys_to_fix")):
            bloques.append(Aviso(Jun(Neg(f"Clave de {a.get('name', '')}: {str(a.get('label', '')).lower()}. "),
                                     str(a.get("action") or "").lstrip("⚠️ "))))
        if tabla:
            bloques.append(P("Un cero en estas fuentes no significa «no hay nada»: no se llegó a mirar, o solo en parte.", clase="muted"))
            bloques.append(Tabla(["Fuente", "Estado", "Por qué"], tabla, tope_md=200))
        elif self.cobertura:
            bloques.append(P(f"Todo lo que estaba previsto se ha comprobado ({sum(f['estado'] == estado.OK for f in self.cobertura)} fuentes)."))
        else:
            bloques.append(P("No consta qué fuentes se consultaron en este escaneo: no se puede afirmar que falte ni que no falte nada."))
        otras = [f for f in self.cobertura if f["estado"] in (estado.NO_CONFIGURADO, estado.OMITIDO)]
        if otras:
            bloques.append(P("Además, sin configurar o sin pedir: " + ", ".join(f["fuente"] for f in otras) + ". ",
                             Ir("cobertura", "Ver la tabla completa"), clase="muted"))
        return Seccion("sin-comprobar", titulo + (f" ({len(tabla)})" if tabla else ""), bloques, abierta=True)

    @staticmethod
    def _eti_estado(c: Dict) -> Eti:
        clase = {estado.OK: "low", estado.PARCIAL: "med", estado.NO_COMPROBADO: "high"}.get(c["estado"], "unk")
        t = estado.TEXTO[c["estado"]]
        if c["estado"] == estado.PARCIAL and c.get("previstas"):
            t += f" {c.get('hechas', 0)}/{c['previstas']}"
        return Eti(t, clase)

    # ============================================================
    # Tarjetas y resumen
    # ============================================================
    def tarjetas(self) -> List[Tuple[str, str, str, str]]:
        """(rótulo, valor, ancla, aclaración). Nunca un cero sin comprobar."""
        out: List[Tuple[str, str, str, str]] = []

        def pon(rotulo: str, n: Any, c: Dict, ancla: str) -> None:
            out.append((rotulo, cifra(n, c), ancla, en_texto(c)))
        c_inv, ok = consulta_de(self.inv), estado.consulta(estado.OK)
        if self.recs is not None:
            hoy, vencidas = para_hoy(self.recs)
            out.append(("Acciones para hoy", str(len(hoy)), "recomendaciones",
                        (f"y {len(vencidas)} más con el plazo vencido; " if vencidas else "")
                        + "calculadas con lo que se ha podido comprobar"))
        personas = self.ti.get("personas_a_avisar")
        if personas is not None:
            pon("Personas a avisar", len(_l(personas)), self._c_personas() or ok, "personas")
        out.append(("Fuentes sin comprobar del todo", str(len(self._sin_comprobar()))
                    if self.cobertura else "no consta", "sin-comprobar", "sin comprobar o comprobadas en parte"))
        out.append(("Subdominios", cifra(self._total_sub(), self._c_descubrimiento()), "sub",
                    en_texto(self._c_descubrimiento())))
        if self.inv:
            pon("Activos inventariados", self.inv.get("total"), c_inv, "inventario")
            out.append(("Activos con puertos abiertos", cifra(self.inv.get("expuestos"), self._c_puertos())
                        if self.con_puertos or not self.inv_ok
                        else "sin barrer", "inventario", en_texto(self._c_puertos())))
        if self._mapa_resumen:
            pon("Tareas DNS pendientes", self._mapa_resumen["n_tareas"], consulta_de(self.hig), "mapa")
            cert = _d(self._mapa_resumen.get("certificados"))
            pon("Nombres con problema de certificado", cert.get("nombres"), self._c_tls(), "higiene")
        elif self.inv_ok:
            pon("Nombres con problema de certificado", len(_l(self.inv.get("certificados_con_problemas"))),
                self._c_tls(), "inventario")
        if self.fp:
            pon("Tecnologías", self.fp.get("total_technologies"), self.c_fp, "tech")
        if self.vuln or self.fp:
            pon("CVE", self.vuln.get("total_cves"), self.c_vuln, "cve")
            pon("Con exploit público", self.vuln.get("total_exploits"), self.c_exploit(), "cve")
        if self.dw:
            res = _d(self.dw.get("summary"))
            txt = _NIVEL.get(str(res.get("nivel_exposicion") or ""), ("sin dato", ""))[0].capitalize()
            inc = self.nivel_incompleto
            out.append(("Nivel de exposición", txt + (" (incompleto)" if inc else ""), "darkweb",
                        "faltan fuentes que podrían subirlo" if inc else ""))
        return out

    def _total_sub(self) -> int:
        return _n(self.disc.get("total_subdomains")) or len(_l(self.disc.get("subdomains")))

    def _c_descubrimiento(self) -> Dict:
        f = self._por_clave.get("descubrimiento")
        if f:
            return f
        if isinstance(self.disc.get("consulta"), dict):
            return consulta_de(self.disc)
        return estado.consulta(estado.OK) if self._total_sub() else estado.consulta(estado.NO_COMPROBADO,
                "sin datos del descubrimiento")

    def _c_puertos(self) -> Dict:
        if not self.inv_ok:
            return consulta_de(self.inv)
        if not self.con_puertos:
            propia = self._por_clave.get("puertos") or {}
            return propia if propia.get("estado") == estado.NO_COMPROBADO \
                else estado.consulta(estado.OMITIDO, "este escaneo no barrió puertos")
        return self.con("puertos", self.inv)

    def _c_tls(self) -> Dict:
        c = _d(_d(self.inv.get("cobertura")).get("tls"))
        return c if c.get("estado") in estado.ESTADOS else consulta_de(self.inv)

    def c_exploit(self) -> Dict:
        c = _d(_d(self.vuln.get("fuentes")).get("exploitdb"))
        if c.get("estado") in (estado.NO_COMPROBADO, estado.PARCIAL, estado.NO_CONFIGURADO):
            return c
        return self.c_vuln

    def s_resumen(self) -> Seccion:
        items: List[Tuple[str, Any]] = []
        res = _d(self.hig.get("resumen"))
        ac = _d(self.hig.get("acciones"))
        if self.hig_ok:
            for clave, clase, que in (("borrar", "high", "registro(s) DNS que ya no sirven a nadie"),
                                      ("arreglar", "high",
                                       "activo(s) en uso con un fallo (certificado, servicio caído o sin HTTPS)"),
                                      ("revisar", "warn",
                                       "registro(s) DNS dudosos, por confirmar con su responsable")):
                if _n(res.get(clave)):
                    items.append((clase, Jun(Neg(res[clave]), f" {que}: ", Cod(_lista([x.get("host")
                            for x in _dd(ac.get(clave))], 4)),
                                             ". ", Ir("higiene", "Ver la higiene DNS"))))
        if self.inv_ok:
            for clave, clase, que in (("criticos", "crit",
                                       "activo(s) con exposición CRÍTICA (bases de datos, administración o paneles abiertos a Internet)"),
                                      ("altos", "high", "activo(s) con exposición ALTA"),
                                      ("no_productivos_expuestos", "high",
                                       "activo(s) de entornos no productivos accesibles desde Internet"),
                                      ("sin_evaluar", "warn",
                                       "activo(s) SIN EVALUAR: no se han mirado sus puertos ni hay historial")):
                vals = _l(self.inv.get(clave))
                if vals:
                    items.append((clase, Jun(Neg(len(vals)), f" {que}: ", Cod(_lista(vals, 5)), ". ", Ir("inventario",
                            "Ver el inventario"))))
            if not self.con_puertos:
                items.append(("warn",
                              "Puertos sin barrer en este escaneo: no se sabe cuántos activos están expuestos."))
        graves = [c for t in _dd(self.vuln.get("results")) for c in _dd(t.get("cves"))
                  if str(c.get("severity")).upper() in ("CRITICAL", "HIGH")]
        kev = sum(1 for t in _dd(self.vuln.get("results")) for c in _dd(t.get("cves"))
                  if c.get("explotada_activamente"))
        if graves or kev:
            items.append(("crit", Jun(Neg(len(graves)), " vulnerabilidad(es) críticas o altas",
                                      f", {kev} en explotación activa" if kev else "",
                                      ". ", Ir("cve", "Ver las vulnerabilidades"))))
        elif self.vuln or self.fp:
            items.append(("ok", "Sin vulnerabilidades críticas ni altas en las tecnologías detectadas.")
                         if self.c_vuln["estado"] == estado.OK
                         else ("warn", f"Vulnerabilidades: {en_texto(self.c_vuln)}."))
        if self.correo:
            v = self.correo.get("veredicto")
            items.append(({"no": "ok", "si": "crit", "sí": "crit"}.get(str(self.correo.get("suplantable")), "warn"),
                          Jun("Correo: ", v or en_texto(consulta_de(self.correo)), ". ",
                              Ir("correo-dns", "Ver la protección del correo"))))
        if self.dw:
            r = _d(self.dw.get("summary"))
            clase = {"CRITICAL": "crit", "HIGH": "high", "MEDIUM": "warn"}.get(str(r.get("nivel_exposicion")), "ok")
            items.append(("warn" if clase == "ok" and self.nivel_incompleto else clase, Jun(
                "Exposición en filtraciones y dark web: ", _nivel(r.get("nivel_exposicion")),
                " (incompleto: hay fuentes sin comprobar). " if self.nivel_incompleto else ". ",
                Ir("darkweb", "Ver el detalle"))))
        items += self._resumen_vigilancia()
        sr = _d(self.ti.get("socradar"))
        if sr.get("status") == "success":
            asm, dwm = _d(sr.get("asm")), _d(sr.get("dark_web"))
            items.append(("warn" if _n(dwm.get("total")) or consulta_de(dwm)["estado"] != estado.OK else "ok", Jun(
                "SOCRadar: ", frase(asm.get("total"), consulta_de(asm), "activo(s) en la superficie externa",
                                    "ningún activo"), "; dark web: ",
                frase(dwm.get("total"), consulta_de(dwm), "hallazgo(s)", "sin hallazgos"), ". ",
                Ir("socradar", "Ver SOCRadar"))))
        act = _d(_d(self.disc.get("activos")).get("resumen"))
        trozos = [frase(self._total_sub(), self._c_descubrimiento(), "subdominios", "ningún subdominio")
                  + (f", {_n(act.get('activos'))} con respuesta" if act else "")]
        hu = _d(self.ti.get("hunter"))
        if _n(hu.get("total_emails")):
            trozos.append(f"{hu['total_emails']} correo(s) públicos (Hunter)")
        provs = [p for p in _d(self.inv.get("por_proveedor")) if p not in ("no resuelve", "desconocido")][:4]
        if provs:
            trozos.append("alojados en " + ", ".join(provs))
        items.append(("", "Superficie: " + "; ".join(trozos) + "."))
        return Seccion("resumen", "Resumen ejecutivo", [Puntos(items)])

    def _resumen_vigilancia(self) -> List[Tuple[str, Any]]:
        v = _d(self.ti.get("vigilancia"))
        if v.get("status") != "ok":
            return []
        from . import vigilancia as vig
        clases = vig.por_clase(_dd(v.get("coincidencias")))
        propias, pistas = clases["propia"], len(clases["pista"])
        # Las citas de los atacantes y las menciones sueltas no hablan de nosotros.
        falta = vig.consulta_global(_dd(v.get("cobertura")))
        cola = (f", y {pistas} pista(s) sin verificar" if pistas else "") + (
            f"; búsqueda incompleta ({en_texto(falta)})" if falta["estado"] != estado.OK else "") + ". "
        ir = Ir("vigilancia", "Ver la vigilancia")
        if propias:
            terminos = sorted({str(x.get("termino")) for x in propias})
            return [("crit" if any(x.get("incluye_contrasena") for x in propias) else "warn",
                     Jun("Lista de vigilancia: ", Neg(len(propias)),
                         f" coincidencia(s) verificadas sobre nosotros ({_lista(terminos)}){cola}", ir))]
        return [("ok" if falta["estado"] == estado.OK else "warn",
                 Jun("Lista de vigilancia: sin coincidencias verificadas sobre nosotros" + cola, ir))]

    # ============================================================
    # Personas, vigilancia, seguimiento
    # ============================================================
    def _c_personas(self) -> Optional[Dict]:
        ic = _d(self.ti.get("infostealer_correos"))
        if ic and "consulta" not in ic:      # informes antiguos: solo los recuentos
            sin = len(_l(ic.get("sin_comprobar")))
            return estado.por_cobertura(_n(ic.get("consultados")), _n(ic.get("consultados")) + sin,
                                        "límite del servicio" if sin else "")
        return consulta_de(ic) if ic else None

    def s_personas(self) -> Optional[Seccion]:
        pers, cli = self.ti.get("personas_a_avisar"), _d(self.ti.get("clientes_sin_identificar"))
        if pers is None and not cli:
            return None
        pers = _dd(pers)
        ic, c = _d(self.ti.get("infostealer_correos")), self._c_personas()
        tipo = {"infostealer": ("EQUIPO INFECTADO", "crit"), "credencial_publicada": ("CREDENCIAL PUBLICADA", "high"),
                "brecha": ("EN UNA BRECHA", "med")}
        bloques: List[Any] = []
        if pers:
            bloques.append(Tabla(["A quién", "Qué le ha pasado y qué tiene que hacer"], [
                [Neg(p.get("correo", "")),
                 Lin(*[x for mo in _dd(p.get("motivos")) for x in (
                     Jun(Eti(*tipo.get(mo.get("tipo"), ("AVISO", "unk"))), " ", Neg(mo.get("que", "")),
                         f", {mo['fecha']}" if mo.get("fecha") else ""),
                     *([Gris(mo["detalle"])] if mo.get("detalle") else []),
                     *([Jun("Qué hacer: ", mo["que_hacer"])] if mo.get("que_hacer") else []))])] for p in pers],
                                 tope_md=300))
            bloques.append(P("El correo completo, el nombre y las pistas para cada persona están en ", Cod("PERSONAS_A_AVISAR.md"),
                             ", en la carpeta de recomendaciones.", clase="muted"))
        else:
            brechas = self.con("brechas",
                               self.dw.get("breaches")) if self.dw else estado.consulta(estado.NO_COMPROBADO,
                                       "sin datos")
            completo = c is not None and c["estado"] == estado.OK and brechas["estado"] == estado.OK
            bloques.append(P("Ningún correo corporativo conocido aparece comprometido." if completo else
                             "Ningún correo corporativo aparece comprometido en lo que se ha podido comprobar, que no es todo."))
        if c is not None:
            bloques.append(P(f"Correos corporativos comprobados contra la fuente de infostealers: {_n(ic.get('consultados'))}. "
                             + (f"Quedan {len(_l(ic.get('sin_comprobar')))}: {en_texto(c)}. "
                                if c["estado"] != estado.OK else "")
                             + "Solo se comprueban los correos que la herramienta conoce; para cubrir a toda la plantilla, ponlos en ",
                             Cod("MONITOR_EMAILS"), ".", clase="muted"))
        if cli:
            bloques += [H(f"Clientes: {_n(cli.get('total'))} cuenta(s) robadas, sin identificar"),
                        P("Son usuarios de la aplicación con el equipo infectado. La fuente gratuita dice cuántos son y en qué dirección, "
                          "no quiénes. Para identificarlos hace falta el plan de pago o cruzar con los registros de acceso.", clase="muted"),
                        Puntos([Jun(Cod(u.get("url")), f": {texto_plano(u.get('cuentas'))} cuenta(s)")
                                for u in _dd(cli.get("urls"))])]
        return Seccion("personas", f"Personas a avisar ({len(pers)})" if pers else "Personas a avisar", bloques,
                       "" if pers or c is None or c["estado"] == estado.OK else en_texto(c))

    def s_vigilancia(self) -> Optional[Seccion]:
        v = _d(self.ti.get("vigilancia"))
        if not v:
            return None
        if v.get("status") != "ok":
            c = consulta_de(v)
            return None if c["estado"] in (estado.OMITIDO, estado.NO_CONFIGURADO) else Seccion(
                "vigilancia", "Vigilancia e incidentes", [Aviso(f"Lista de vigilancia: {en_texto(c)}.")],
                estado.TEXTO[c["estado"]])
        from . import vigilancia as vig
        texto = vig.a_markdown(v, "Vigilancia", breve=True).split("\n", 1)[-1].strip()
        clases = vig.por_clase(_dd(v.get("coincidencias")))
        falta = vig.consulta_global(_dd(v.get("cobertura")))
        pie = "La búsqueda completa (cada fuente, IP de los atacantes y huellas) está en la carpeta vigilancia_<fecha>/."
        return Seccion("vigilancia", "Vigilancia e incidentes",
                       [None if falta["estado"] == estado.OK
                        else Aviso(f"La búsqueda no está completa: {en_texto(falta)}."),
                        Crudo(vig.a_html(v, "Lista de vigilancia", breve=True), texto), P(pie, clase="muted")],
                       (f"{len(clases['propia'])} verificadas, {len(clases['pista'])} pistas" if clases["propia"]
                        or clases["pista"]
                        else "sin coincidencias en lo comprobado" if falta["estado"] != estado.OK
                        else "sin coincidencias")
                       + ("" if falta["estado"] == estado.OK else ", búsqueda incompleta"))

    def s_mapa(self) -> Optional[Seccion]:
        titulo = "Qué hay que hacer con cada nombre"
        if self._mapa_error:
            return Seccion("mapa", titulo,
                           [Aviso(f"No se pudo montar el mapa de nombres ({_corto(self._mapa_error, 160)}). La lista está en la higiene DNS.")],
                           "no se pudo montar")
        if not self._mapa_filas:
            return None
        from . import mapa_dns
        r = self._mapa_resumen
        tareas = Tabla(["Prioridad", "Nombre", "Qué le pasa", "Qué hacer"],
                       [[t.get("prioridad", ""), Cod(t.get("host", "")), t.get("frase", ""), t.get("accion", "")]
                        for t in _dd(r.get("tareas"))], tope_md=60)
        texto = "\n\n".join(x for x in (Puntos(r.get("frases") or []).md(), tareas.md() if tareas.filas else "") if x)
        return Seccion("mapa", titulo, [Crudo(mapa_dns.html_bloque(self._mapa_filas, titulo="Mapa de nombres"),
                                              texto)],
                       cifra(r["n_tareas"], consulta_de(self.hig)) + " tarea(s)")

    def s_hallazgos(self) -> Optional[Seccion]:
        filas = _dd(self.ti.get("hallazgos"))
        if not filas:
            return None

        def estado_de(x: Dict) -> str:
            if self._seguimiento(x).get("texto"):
                return str(self._seguimiento(x)["texto"])
            t = str(x.get("estado") or "abierto")
            if x.get("sin_comprobar_desde"):
                t += f", sin comprobar desde {x['sin_comprobar_desde']}"
            return t + (f", hasta {x['caduca']}" if x.get("caduca") else "")
        orden = {"abierto": 0, "aceptado": 1, "resuelto": 2}
        filas.sort(key=lambda x: orden.get(str(x.get("estado") or "abierto"), 0))
        abiertos = sum(1 for x in filas if str(x.get("estado") or "abierto") == "abierto")
        return Seccion("hallazgos", "Seguimiento de los hallazgos", [
            Tabla(["Estado", "Desde", "Quién lo lleva", "Hallazgo"], [
                [estado_de(x), str(x.get("primera_vez") or self._seguimiento(x).get("primera_vez") or "")[:10],
                 x.get("responsable") or self._seguimiento(x).get("responsable") or x.get("equipo") or "",
                 Lin(Neg(x.get("titulo") or x.get("clave") or ""),
                     *([Gris(x["motivo"])] if x.get("motivo") else []))] for x in filas], tope_md=100)],
            f"{abiertos} abiertos de {len(filas)}")

    # ============================================================
    # Inventario
    # ============================================================
    def s_inventario(self) -> Optional[Seccion]:
        inv = self.inv
        if not inv:
            return None
        if not self.inv_ok:
            c = consulta_de(inv)
            return Seccion("inventario", "Inventario de activos", [P(f"Inventario: {en_texto(c)}.")],
                           estado.TEXTO[c["estado"]])
        c_p = self._c_puertos()
        bloques: List[Any] = [P(
            f"{_n(inv.get('total_resuelven'))} activos resuelven a {_n(inv.get('total_ips'))} IP únicas. "
            + (f"Perfil de puertos {inv.get('perfil_puertos', '')}, {_n(inv.get('puertos_barridos'))} por IP: "
               + frase(inv.get("expuestos"), c_p, "activo(s) con algún puerto abierto",
                       "ningún activo con puertos abiertos")
               if self.con_puertos else "Puertos sin barrer en este escaneo: no se sabe qué hay abierto") + ".",
            clase="muted")]
        c = consulta_de(inv)
        if c["estado"] != estado.OK:
            bloques.append(Aviso(f"Inventario: {en_texto(c)}."))
        if _l(inv.get("sin_evaluar")):
            bloques.append(Aviso(f"{len(inv['sin_evaluar'])} activo(s) sin evaluar: no se han mirado sus puertos ni hay historial. {_lista(inv['sin_evaluar'], 15)}"))
        bloques += self._inventario_peligros() + self._inventario_cambios()
        ent = _d(inv.get("por_entorno"))
        if ent:
            bloques.append(P("Por entorno: " + ", ".join(f"{_entorno(k)} {v}" for k,
                                                         v in sorted(ent.items(), key=lambda kv: -_n(kv[1]))) + "."))
        bloques += [H("Dónde está alojado"), Tabla(["Proveedor", "Activos", "IP", "País o región", "Ejemplos"], [
            [Neg(p), _n(d.get("activos")), _n(d.get("total_ips")),
             Gris(", ".join(map(str, _l(d.get("paises")) + _l(d.get("regiones"))[:3]))),
             Cod(", ".join(map(str, _l(d.get("hosts"))[:4])))] for p, d in _d(inv.get("por_proveedor")).items()
            if isinstance(d, dict)])]
        bloques += [H("Listado completo"), Tabla(
            ["Activo", "Entorno", "Hosting", "Destino", "Puertos y servicios", "Web y certificado", "Riesgo"],
            [self._fila_activo(a) for a in _dd(inv.get("activos"))], tope=3000, tope_md=1000)]
        return Seccion("inventario", f"Inventario de activos ({_n(inv.get('total'))})", bloques,
                       ("con puertos abiertos: " + cifra(inv.get("expuestos"), c_p)) if self.con_puertos
                       else "puertos sin barrer")

    def _inventario_peligros(self) -> List[Any]:
        inv, out = self.inv, []
        rec = _dd(inv.get("cnames_reclamables"))
        if rec:
            out += [H(f"Nombres que un tercero podría reclamar hoy ({len(rec)})"),
                    Tabla(["Nombre", "Servicio", "Apunta a", "Se puede reclamar"], [
                [Cod(x.get("host")), x.get("servicio", ""), Cod(x.get("cname")),
                 Lin({"si": "sí", "posible": "quizá"}.get(x.get("reclamable"), ""), Gris(x.get("nota", "")))]
                for x in rec])]
        muertos = [(a.get("host"), _d(a.get("servicio_abandonado"))) for a in _dd(inv.get("activos"))
                   if _d(a.get("servicio_abandonado")).get("reclamable") == "no"]
        if muertos:
            out.append(Pleg(f"Alias a un recurso borrado que nadie más puede reclamar ({len(muertos)})", Tabla(
                ["Nombre", "Servicio", "Apunta a"],
                [[Cod(h), s.get("servicio", ""), Cod(s.get("cname"))] for h, s in muertos])))
        col = _dd(inv.get("cnames_colgantes"))
        if col:
            out += [H(f"Alias que apuntan a un destino inexistente ({len(col)}): riesgo de secuestro"),
                    Puntos([("high", Jun(Cod(x.get("host")), " apunta a ", Cod(x.get("cname")))) for x in col])]
        fic = _dd(inv.get("ficheros_expuestos"))
        if fic:
            out += [H(f"Ficheros que no deberían estar publicados ({len(fic)})"),
                    Tabla(["Activo", "Dirección", "Qué es"], [
                [Cod(x.get("host")), Cod(x.get("url")), x.get("que", "")] for x in fic])]
        sec = _dd(inv.get("security_txt"))
        if sec:
            bien = sum(x.get("estado") == "publicado" for x in sec)
            out.append(Pleg(f"security.txt, a quién avisar de un fallo de seguridad ({bien} de {len(sec)} webs lo publican)",
                            Tabla(["Activo", "Estado", "Caduca", "Detalle"],
                                  [[Cod(x.get("host")), x.get("estado", ""), x.get("caduca", ""), x.get("detalle", "")]
                                   for x in sec])))
        ext = [x for x in _dd(inv.get("puertos_externos_sin_confirmar")) if _n(x.get("puerto")) not in (80, 443)]
        if ext:
            out.append(Pleg(f"Puertos que ven otras fuentes y nuestro barrido no confirma ({len(ext)})",
                            P("Pueden estar filtrados para nosotros o haberse cerrado ya: son para mirarlos, no una certeza.", clase="muted"),
                            Tabla(["IP", "Puerto", "Quién lo vio"],
                                  [[Cod(x.get("ip")), x.get("puerto"), x.get("fuentes", "")] for x in ext])))
        cab = _dd(inv.get("cabeceras_web"))
        if cab:
            out.append(Pleg(f"Cabeceras de seguridad que faltan, por aplicación ({len(cab)})", Tabla(
                ["Aplicación", "Nombres", "Faltan", "Cookies sin proteger"],
                [[Lin(x.get("aplicacion", ""), Cod(x.get("ip", ""))),
                  Lin(str(len(_l(x.get("hosts")))), Gris(_lista(x.get("hosts"), 5))),
                  _lista(x.get("faltan"), 10), _lista(x.get("cookies_sin_proteger"), 10)] for x in cab])))
        extra = _l(inv.get("nombres_en_certificados"))
        if extra:
            out.append(P("Nombres del dominio vistos solo en los certificados que sirven nuestros equipos (entran como activos en la próxima pasada): ",
                         Cod(_lista(extra, 60))))
        return out

    def _inventario_cambios(self) -> List[Any]:
        ic = self.inv_cambios
        if not ic:
            return []
        out: List[Any] = [H("Cambios desde el inventario anterior")]
        if ic.get("status") in ("error", "sin_datos"):
            return out + [Aviso(f"No se han podido calcular: {ocultar_secretos(str(ic.get('message') or 'sin detalle'))}.")]
        if ic.get("es_primer_escaneo"):
            return out + [P("Primer inventario registrado: queda como referencia para la próxima revisión.",
                            clase="muted")]
        filas = []
        for rotulo, clave, pinta in (
                ("Activos nuevos", "activos_nuevos",
                 lambda c: f"{c.get('host')} ({c.get('proveedor', '')}, {_entorno(c.get('entorno'))})"),
                ("Puertos abiertos nuevos", "puertos_nuevos",
                 lambda c: f"{c.get('host')}:{c.get('puerto')} {c.get('servicio', '')}"),
                ("Puertos ya cerrados", "puertos_cerrados", lambda c: f"{c.get('host')}:{c.get('puerto')}"),
                ("Activos desaparecidos", "activos_desaparecidos", str),
                ("Cambio de proveedor", "cambios_proveedor",
                 lambda c: f"{c.get('host')}: de {c.get('antes')} a {c.get('ahora')}"),
                ("Cambio de IP", "cambios_ip",
                 lambda c: f"{c.get('host')}: de {' '.join(_l(c.get('antes')))} a {' '.join(_l(c.get('ahora')))}")):
            vals = _l(ic.get(clave))
            if vals:
                textos = [pinta(v) if isinstance(v, dict) or pinta is str else str(v) for v in vals]
                filas.append([Neg(f"{rotulo} ({len(vals)})"),
                              Lin(*textos[:25], *([Gris(f"y {len(vals) - 25} más")] if len(vals) > 25 else []))])
        if filas:
            return out + [Tabla(["Cambio", "Detalle"], filas)]
        nota = "" if self.con_puertos else " Los puertos no se han comparado: este escaneo no los barrió."
        return out + [P("Sin cambios en el inventario." + nota, clase="muted")]

    def _fila_activo(self, a: Dict) -> List[Any]:
        ent, ries, tls = _d(a.get("entorno_info")), _d(a.get("riesgo")), _d(a.get("tls"))
        meta = ", ".join(x for x in (f"AS{a['asn']}" if a.get("asn") else "", str(a.get("pais") or ""),
                                     str(a.get("rdns") or "")) if x)
        if a.get("resuelve"):
            dest = _cods((_l(a.get("ips")) + _l(a.get("ipv6"))), 3)
        elif _l(a.get("cnames")):
            dest = Jun("alias de ", Cod(a["cnames"][0]))
        else:
            dest = Gris("el DNS no contestó" if a.get("estado_dns") == "sin_respuesta" else "no resuelve")
        # --- puertos ---
        pu: List[Any] = []
        for p in _dd(a.get("puertos_abiertos")):
            pu.append(Eti(f"{p.get('puerto')} {p.get('servicio', '')}" + (" (nuevo)" if p.get("es_nuevo") else ""),
                          {"critico": "crit", "alto": "high", "medio": "med"}.get(p.get("riesgo_base"), "low")))
        for p in _dd(a.get("puertos_historicos")):
            pu.append(Gris(f"{p.get('puerto')} {p.get('servicio', '')}, visto el {p.get('visto_el', '')}, hoy sin mirar"))
        for p in _dd(a.get("puertos_externos")):
            if not p.get("confirmado") and _n(p.get("puerto")) not in (80, 443):
                pu.append(Gris(f"{p.get('puerto')} sin confirmar (lo ve {_lista(p.get('fuentes'), 3)})"))
        if "puertos_comprobados" in a:
            if not a["puertos_comprobados"] and a.get("resuelve"):
                pu.append(Gris(("no procede barrerlo" if a.get("barrido_no_procede")
                                else "sin barrer") + f": {a.get('barrido_motivo') or 'sin detalle'}"))
            elif not pu and a.get("resuelve"):
                pu.append(Gris("ninguno abierto"))
        elif not pu and a.get("resuelve"):
            pu.append(Gris("ninguno abierto" if self.con_puertos else "sin barrer"))
        for x in _dd(a.get("http"))[:4]:
            pu.append(Jun(Enl(x.get("url", "")), " ", Gris(_titulo_web(x))))
        # --- web y certificado ---
        web: List[Any] = []
        ew = str(a.get("estado_web") or "")
        if ew:
            web.append(Eti(*_ESTADO_WEB.get(ew, (ew, "unk"))))
            if a.get("estado_web_detalle") and ew != "ok":
                web.append(Gris(_corto(a["estado_web_detalle"], 80)))
        if tls.get("comprobado"):
            if tls.get("problema"):
                web.append(Eti("Certificado: " + _corto(tls["problema"], 60), "crit"
                               if str(tls["problema"]).startswith("CADUCADO") else "high"))
            else:
                web.append(Gris(f"certificado correcto, caduca {tls.get('caduca_el', '')} ({_corto(tls.get('emisor'), 24)})"))
        nivel = str(ries.get("nivel") or "SIN EVALUAR")
        motivos = [str(x) for x in _l(ries.get("motivos"))]
        if nivel == "BAJO" and a.get("resuelve") and not self.con_puertos and "puertos_comprobados" not in a:
            motivos.append("calculado sin barrer puertos: puede ser mayor")
        if _l(a.get("cve_sin_confirmar")):
            motivos.append(f"CVE que Shodan deduce por la versión, sin confirmar: {_lista(a['cve_sin_confirmar'], 5)}")
        host = [Cod(a.get("host", ""))] + ([Eti("nuevo", "high")] if a.get("es_nuevo") else [])
        return [Lin(Jun(host[0], *([" ", host[1]] if len(host) > 1 else [])), Gris(meta)),
                Eti(_entorno(ent.get("entorno")) + (" (supuesto)" if ent.get("supuesto") else ""), "high" if ent.get("no_productivo") else "low"),
                Lin(a.get("proveedor", ""), *[Gris(x) for x in (a.get("servicio_cloud")
                                                                if a.get("servicio_cloud") != a.get("proveedor")
                                                                else "", a.get("infra_conocida"),
                                                                "tras CDN o WAF" if a.get("tras_cdn") else "") if x]),
                dest, Lin(*pu) if pu else Gris("-"), Lin(*web) if web else Gris("-"),
                Lin(Eti(nivel, _RIESGO.get(nivel, "unk")), *[Gris(x) for x in motivos])]

    # ============================================================
    # Higiene DNS
    # ============================================================
    def s_higiene(self) -> Optional[Seccion]:
        hig = self.hig
        if not hig:
            return None
        if not self.hig_ok:
            c = consulta_de(hig)
            return Seccion("higiene", "Higiene DNS", [P(f"Higiene DNS: {en_texto(c)}.")], estado.TEXTO[c["estado"]])
        r, ac = _d(hig.get("resumen")), _d(hig.get("acciones"))
        c = consulta_de(hig)
        bloques: List[Any] = [P(f"{_n(r.get('total'))} nombres analizados ({_n(r.get('resuelven'))} resuelven): {_n(r.get('borrar'))} a borrar, "
                                f"{_n(r.get('arreglar'))} a arreglar, {_n(r.get('revisar'))} a revisar, {_n(r.get('migrados'))} migrados, "
                                f"{_n(r.get('ok'))} correctos y {_n(r.get('inactivos'))} que ya no existen.")]
        if hig.get("ruta_txt"):
            bloques.append(P("Lista para pegar en un tique: ", Cod(os.path.basename(str(hig["ruta_txt"]))),
                             clase="muted"))
        if c["estado"] != estado.OK or c.get("motivo"):
            bloques.append(Aviso(f"Higiene DNS: {en_texto(c)}."))
        cert = _d(_d(self._mapa_resumen).get("certificados"))
        if cert.get("texto"):
            bloques.append(P(f"Certificados: {cert['texto']}."))
        bloques.append(Nota(Neg("Borrar"),
                            ": el nombre lleva a un balanceador que no tiene servicio para él, o a un alias inexistente. ",
                            Neg("Arreglar"), ": está en uso, con el certificado mal, caído o sin HTTPS. ",
                            Neg("Revisar"),
                            ": dudoso, hay que confirmarlo con su responsable. ", Neg("Migrado"),
                            ": redirige a otro dominio de la casa."))
        propias = _dd(ac.get("inventariar"))
        if propias:
            bloques += [H(f"IP propias sin declarar en infra_conocida.json ({len(propias)})"),
                        P("Sirven un certificado nuestro y la herramienta no las tiene inventariadas. El bloque para pegar está al final del TXT.", clase="muted"),
                        Tabla(["IP", "Proveedor", "Nombres", "Certificado"], [
                            [Cod(e.get("ip")), e.get("proveedor") or "?",
                             f"{len(_l(e.get('hosts')))}: {_lista(e.get('hosts'), 6)}", Cod(e.get("certificado"))]
                            for e in propias])]

        def tabla(filas: Sequence[Dict], accion: bool = True) -> Tabla:
            cab = ["Activo", "Entorno", "Motivo"] + (["Acción propuesta"] if accion else [])
            return Tabla(cab, [[Lin(Cod(x.get("host")), Gris(", ".join(str(v) for v in (x.get("ip"), x.get("donde"))
                    if v))),
                                _entorno(x.get("entorno")), x.get("motivo", "")] + ([Gris(x.get("accion", ""))]
                                        if accion else []) for x in filas], tope_md=400)
        for rotulo, clave in (("Borrar", "borrar"), ("Arreglar", "arreglar"), ("Revisar", "revisar"),
                              ("Migrados a otro dominio propio", "migrados")):
            filas = _dd(ac.get(clave))
            bloques += [H(f"{rotulo} ({len(filas)})"), tabla(filas) if filas
                        else P("Ninguno entre lo comprobado.", clase="muted")]
        bloques += self._comparativa() + self._zona()
        for rotulo, clave in (("Correctos", "ok"), ("Ya no existen en el DNS", "inactivos")):
            filas = _dd(ac.get(clave))
            if filas:
                bloques.append(Crudo(html=Pleg(f"{rotulo} ({len(filas)})", tabla(filas, False)).html()))
        return Seccion("higiene", "Higiene DNS, detalle técnico para Sistemas", bloques,
                       f"{_n(r.get('borrar'))} borrar, {_n(r.get('arreglar'))} arreglar, {_n(r.get('revisar'))} revisar"
                       + ("" if c["estado"] == estado.OK else f" ({estado.TEXTO[c['estado']]})"))

    def _comparativa(self) -> List[Any]:
        cmp_ = _d(self.hig.get("comparativa"))
        if not cmp_.get("disponible"):
            return []

        def t(x: Any, *campos: str) -> str:
            return ": ".join(str(v) for v in [_d(x).get("host", x)] + [_d(x).get(k) for k in campos]
                             if v) if isinstance(x, dict) else str(x)
        filas = []
        for rotulo, clave, campos in (
                ("Limpiados: antes resolvían y ya no existen", "limpiados", ("antes",)),
                ("Borrados y confirmados en vivo", "borrados", ("antes",)),
                ("Restos que ya no aparecen", "olvidados", ()), ("Nuevos", "nuevos", ()),
                ("Mencionados por alguna fuente, pero no existen en el DNS", "nuevos_sin_dns", ()),
                ("Vuelven a aparecer, ya se conocían", "redescubiertos", ()),
                ("No salieron en este escaneo, pero siguen resolviendo (no borrados)", "ausentes_vivos", ("ahora",)),
                ("Reaparecidos", "reaparecidos", ("ahora",)),
                ("Sin comprobar: el DNS no contestó (no se dan por borrados)", "sin_comprobar", ("motivo",))):
            vals = _l(cmp_.get(clave))
            if vals:
                filas.append([Neg(f"{rotulo} ({len(vals)})"),
                              Lin(*[t(x, *campos) for x in vals[:30]],
                                  *([Gris(f"y {len(vals) - 30} más")] if len(vals) > 30 else []))])
        return [H(f"Cambios desde el inventario del {cmp_.get('fecha_anterior', '')} ({_n(cmp_.get('total_anterior'))} nombres entonces, {_n(cmp_.get('total_actual'))} ahora)"),
                Tabla(["Cambio", "Nombres"], filas) if filas else P("Sin cambios de nombres.", clase="muted")]

    def _zona(self) -> List[Any]:
        z = _d(self.hig.get("zona"))
        if not z.get("disponible"):
            return [Nota("Sin la zona DNS autoritativa. Si se exporta a ", Cod("dns_zones/<dominio>.json"),
                         ", cada registro se comprueba uno a uno.")]
        zr = _d(z.get("resumen"))

        def reg(x: Any) -> str:
            x = _d(x)
            return f"{x.get('host')} ({x.get('tipo', '')} a {x.get('destino_zona', '')}) {x.get('detalle', '')}"
        filas = []
        for rotulo, clave, pinta in (("Registros de la zona que no resuelven en vivo", "zona_no_resuelve", reg),
                                     ("Lo que resuelve no coincide con la zona", "zona_discrepa", reg),
                                     ("En la zona, pero ninguna fuente externa los conoce", "solo_en_zona", str),
                                     ("Vivos y fuera de la zona (otro DNS)", "fuera_de_zona_vivos",
                                      lambda x: f"{_d(x).get('host')} a {_d(x).get('destino')}"),
                                     ("Muertos y fuera de la zona", "fuera_de_zona_muertos", str)):
            vals = _l(z.get(clave))
            if vals:
                filas.append([Neg(f"{rotulo} ({len(vals)})"),
                              Lin(*[pinta(v) for v in vals[:40]],
                                  *([Gris(f"y {len(vals) - 40} más")] if len(vals) > 40 else []))])
        out: List[Any] = [H("Zona DNS autoritativa frente a lo que se ve desde fuera"),
                          P(f"{_n(zr.get('total_registros'))} registros, {_n(z.get('en_zona'))} nombres con destino. ",
                            Cod(os.path.basename(str(zr.get("ruta") or ""))), clase="muted")]
        parcial = "parcial" in str(zr.get("formato", ""))
        if parcial:
            out.append(Aviso("La zona está incompleta (el JSON no trae todos los registros)."))
        if _l(z.get("comodines")):
            out.append(P(f"Comodines: {_lista(z['comodines'], 20)}."))
        if filas:
            return out + [Tabla(["Diferencia", "Nombres"], filas)]
        return out + [P("Lo comparado coincide." if parcial else "La zona y la realidad coinciden.", clase="muted")]

    # ============================================================
    # Vulnerabilidades y tecnologías
    # ============================================================
    def s_cves(self) -> Optional[Seccion]:
        v, c = self.vuln, self.c_vuln
        if not v and not self.fp:
            return None
        res = _dd(v.get("results"))
        planas = sorted(((t, x) for t in res for x in _dd(t.get("cves"))), key=lambda p: orden_cve(p[1]))
        fuentes = _d(v.get("fuentes"))
        c_kev = _d(fuentes.get("kev")) if _d(fuentes.get("kev")).get("estado") in estado.ESTADOS else c
        bloques: List[Any] = []
        if c["estado"] != estado.OK:
            bloques.append(Aviso(f"Búsqueda de vulnerabilidades: {en_texto(c)}."))
        sin = [f"{n}: {en_texto(f)}" for k, n in (("nvd", "NVD"), ("kev", "explotación activa (CISA KEV)"), ("epss",
                "probabilidad (EPSS)"),
                                                ("exploitdb", "exploits (Exploit-DB)"), ("incibe", "INCIBE-CERT"))
               for f in [_d(fuentes.get(k))] if f.get("estado") in (estado.PARCIAL, estado.NO_COMPROBADO,
                                                                    estado.NO_CONFIGURADO)]
        if sin:
            bloques.append(P("Fuentes que faltan: " + "; ".join(sin) + ".", clase="muted"))
        if planas:
            bloques += [P(f"{len(planas)} CVE; en explotación activa: {cifra(v.get('total_kev'), c_kev)}; con exploit público: "
                          f"{cifra(v.get('total_exploits'), self.c_exploit())}; equipos afectados: {_n(v.get('hosts_afectados'))}. "
                          "Primero lo que se está explotando y después lo más probable (EPSS)."),
                        self._tabla_cves(planas)]
        elif c["estado"] == estado.OK:
            bloques.append(P("No se encontraron CVE asociados a las tecnologías con versión detectada."))
        else:
            bloques.append(P("No se puede afirmar que no haya vulnerabilidades."))
        posibles = sorted(((t, x) for t in res for x in _dd(t.get("cves_posibles"))), key=lambda p: orden_cve(p[1]))
        if posibles:
            bloques.append(Pleg(f"CVE posibles, sin contar en el total ({len(posibles)})",
                                P("Solo se conoce la rama de la versión: hay que mirar la versión completa en el servidor.", clase="muted"),
                                self._tabla_cves(posibles)))
        fichas = []
        for t in res:
            porip = _d(t.get("hosts_por_ip"))
            fichas.append([Jun(Neg(f"{texto_plano(t.get('technology'))} {texto_plano(t.get('version'))}"),
                               *([" ", Gris(f"({t['nota_version']})")] if t.get("nota_version") else [])),
                           _n(t.get("total_cves_tecnologia")) or len(_l(t.get("cves"))),
                           Lin(*[Jun(Cod(ip), f": {_lista(hs, 12)}") for ip, hs in porip.items()]) if porip
                           else _lista(t.get("hosts"), 25)])
        if fichas:
            bloques.append(Pleg(f"En qué equipos está cada tecnología ({len(fichas)})",
                                Tabla(["Tecnología", "CVE", "Equipos"], fichas)))
        return Seccion("cve", "Vulnerabilidades (CVE)", bloques, cifra(len(planas), c))

    def _tabla_cves(self, planas: Sequence[Tuple[Dict, Dict]]) -> Tabla:
        exploit_ok = self.c_exploit()["estado"] == estado.OK
        filas = []
        for t, x in planas:
            inc = _d(x.get("incibe"))
            exp: Any = Eti("sí", "crit") if x.get("exploit_available") else Gris("no" if exploit_ok
                    else "sin comprobar")
            filas.append([
                Lin(Cod(x.get("id", "")), *([Eti("EXPLOTACIÓN ACTIVA", "crit")] if x.get("explotada_activamente")
                                            else [])),
                _nivel(x.get("severity") or "sin nota"),
                "-" if x.get("epss") is None else f"{float(x['epss']):.1%}".replace(".", ","),
                Lin(f"{texto_plano(t.get('technology'))} {texto_plano(t.get('version'))}",
                    Gris(f"{len(_l(t.get('hosts')))} equipo(s)")),
                Lin(_corto(x.get("description"), 160), *[Gris(f"{r}: {x[k]}") for r, k in (("Solo si", "condicion"),
                        ("Versiones", "rango")) if x.get(k)]),
                exp, Enl(inc.get("url"), "alerta temprana" if inc.get("en_alerta_temprana") else "ficha")
                if inc.get("disponible") else "-"])
        return Tabla(["CVE", "Gravedad", "EPSS", "Tecnología", "Descripción", "Exploit público", "INCIBE-CERT"],
                     filas, tope_md=150)

    def s_incibe(self) -> Optional[Seccion]:
        ew = _dd(self.vuln.get("incibe_early_warning"))
        if not ew:
            return None
        n = _n(self.vuln.get("incibe_feed_avisos"))
        return Seccion("incibe", "Alerta temprana de INCIBE-CERT", [
            P("Avisos recientes que nombran tecnologías detectadas aquí" + (f", sobre los {n} avisos más recientes"
                    if n else "") + ".", clase="muted"),
            Tabla(["CVE", "Gravedad", "CVSS", "Fecha", "Ficha"], [
                [Cod(e.get("cve", "")), e.get("gravedad_31") or e.get("gravedad_40") or "-", e.get("cvss_31")
                 or e.get("cvss_40") or "-",
                 e.get("fecha_publicacion") or "-", Enl(e.get("url"), "ver")] for e in ew], tope=25, tope_md=20)],
                       str(len(ew)))

    def s_tecnologias(self) -> Optional[Seccion]:
        fp, c = self.fp, self.c_fp
        if not fp:
            return None
        bloques: List[Any] = []
        if c["estado"] != estado.OK:
            bloques.append(Aviso(f"Detección de tecnologías: {en_texto(c)}."
                                 + (f" {ocultar_secretos(str(fp['message']))}" if fp.get("message")
                                    and str(fp["message"]) not in str(c.get("motivo")) else "")))
        copias = {str(g.get("representante")): _l(g.get("hosts")) for g in _dd(fp.get("grupos"))}
        por_url: Dict[str, set] = {}
        for it in _dd(fp.get("results")):
            if it.get("igual_que"):     # misma aplicación que otro nombre: va en su fila
                continue
            ver = texto_plano(it.get("version"))
            nombre = texto_plano(it.get("technology"))
            por_url.setdefault(str(it.get("url") or ""), set()).add(f"{nombre} {ver}".strip() if ver and ver != "N/A"
                                                                    else nombre)
        if por_url:
            filas = []
            for u, ts in por_url.items():
                host = u.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
                iguales = copias.get(host) or []
                filas.append([Lin(Enl(u),
                                  *([Gris(f"mismo resultado en {len(iguales)} nombre(s) más: {_lista(iguales, 6)}")]
                                    if iguales else [])),
                              ", ".join(sorted(ts))])
            bloques.append(Tabla(["Dirección", "Tecnologías"], filas, tope_md=150))
        elif c["estado"] == estado.OK:
            bloques.append(P("No se detectó ninguna tecnología."))
        serv = _dd(fp.get("servicios_dominio"))
        if serv:
            bloques += [H("Servicios del dominio, según el DNS"), Tabla(["Dominio", "Servicio", "Evidencia"], [
                [Cod(s.get("dominio")), s.get("technology", ""), _lista(s.get("evidencia"), 3)
                 or ("" if s.get("confirmado") else "sin confirmar")] for s in serv])]
        sin = _dd(fp.get("urls_no_analizadas"))
        if sin:
            bloques.append(Pleg(f"Webs sin analizar ({len(sin)})",
                                Tabla(["Dirección", "Por qué"],
                                      [[Cod(s.get("url")), s.get("motivo", "")] for s in sin])))
        return Seccion("tech", "Tecnologías detectadas", bloques, cifra(fp.get("total_technologies"), c))

    # ============================================================
    # Exposición y dark web
    # ============================================================
    def s_darkweb(self) -> Optional[Seccion]:
        dw = self.dw
        if not dw:
            return None
        if dw.get("status") not in ("success", "partial"):
            c = consulta_de(dw)
            return Seccion("darkweb", "Exposición y dark web", [P(f"Exposición y dark web: {en_texto(c)}.")],
                           estado.TEXTO[c["estado"]])
        r = _d(dw.get("summary"))
        incompleto = self.nivel_incompleto
        antiguo = "cobertura" not in r
        bloques: List[Any] = [P(Neg("Nivel de exposición: "), _nivel(r.get("nivel_exposicion")),
                                " (incompleto: hay fuentes sin comprobar que podrían subirlo)" if incompleto else "")]
        if _l(r.get("sin_comprobar")):
            bloques += [P("Sin comprobar del todo:"), Puntos([("warn", ocultar_secretos(str(x)))
                                                              for x in r["sin_comprobar"]])]
        if antiguo:
            bloques.append(Nota("Este informe sale de un JSON antiguo, que no guardaba qué fuentes contestaron: sus ceros no se dan por comprobados."))
        bloques += self._capa_brechas() + self._capa_onion() + self._capa_abiertas() + self._capa_ransomware() + self._capa_foros()
        bloques += self._a_revisar() + self._rastreo() + self._iocs() + self._pivote() + self._direcciones_onion()
        nivel = _NIVEL.get(str(r.get("nivel_exposicion") or ""), ("sin dato", ""))[0].lower()
        return Seccion("darkweb", "Exposición y dark web", bloques,
                       f"nivel {nivel}" + (", incompleto" if incompleto else ""))

    def _capa_brechas(self) -> List[Any]:
        b = _d(self.dw.get("breaches"))
        c = self.con("brechas", b)
        filas = [x for x in _dd(b.get("results")) if x.get("found")]
        out: List[Any] = [H("Correos en filtraciones")]
        rev = _n(b.get("checked_emails"))
        out.append(P(frase(len(filas), c, "correo(s) aparecen en filtraciones",
                           f"Ninguno de los {rev} correos revisados aparece en filtraciones"
                           if rev else "Ningún correo conocido aparece en filtraciones") + "."))
        if filas:
            out.append(Tabla(["Correo", "Filtraciones"], [[Cod(x.get("email")), _lista(x.get("breaches"), 8)]
                                                          for x in filas], tope_md=200))
        db = _d(b.get("domain_breaches"))
        if db:
            out.append(P("Filtraciones a nivel de dominio (XposedOrNot): "
                         + frase(db.get("count"), consulta_de(db) if db.get("status") or "consulta" in db else c,
                                 "en total", "ninguna") + "."))
            if _l(db.get("breaches")):
                out.append(Puntos([_corto(x, 200) for x in db["breaches"][:20]]))
        fuentes = _d(b.get("fuentes"))
        lc = [x for x in _dd(b.get("leakcheck")) if not x.get("error")]
        if lc:
            out += [P(Neg(f"LeakCheck: {len(lc)} credenciales filtradas del dominio")),
                    Tabla(["Correo o usuario", "Fuentes"], [
                [Cod(x.get("email") or x.get("username")), _lista(x.get("source"), 3)] for x in lc], tope=40,
                    tope_md=20)]
        elif _d(fuentes.get("leakcheck")).get("estado") in estado.ESTADOS:
            out.append(P(f"LeakCheck: {frase(0, fuentes['leakcheck'], '', 'sin credenciales del dominio')}.",
                         clase="muted"))
        elif _d(b.get("leakcheck_error")).get("error"):
            out.append(P(f"LeakCheck: sin comprobar ({ocultar_secretos(str(b['leakcheck_error'].get('message') or b['leakcheck_error']['error']))}).", clase="muted"))
        elif b:
            out.append(P("LeakCheck: sin configurar. La búsqueda por dominio exige una clave (LEAKCHECK_API_KEY) de plan de pago (Enterprise).", clase="muted"))
        dh = _dd(b.get("dehashed"))
        if dh:
            out += [P(Neg(f"Dehashed: {len(dh)} registros del dominio")),
                    Tabla(["Correo", "Usuario", "Base de datos"], [
                # El usuario suele ser el nombre de la persona: entero, desharía lo tapado en su correo.
                [Cod(x.get("email")), a_medias(str(x["username"])) if x.get("email") and x.get("username")
                 else x.get("username", ""), x.get("database", "")] for x in dh], tope=40,
                    tope_md=20)]
        elif _d(fuentes.get("dehashed")).get("estado") in (estado.NO_COMPROBADO, estado.PARCIAL):
            out.append(P(f"Dehashed: {en_texto(fuentes['dehashed'])}.", clase="muted"))
        return out

    def _capa_onion(self) -> List[Any]:
        a, c = _d(self.dw.get("ahmia")), self.capa("ahmia")
        out: List[Any] = [H("Buscadores de la dark web"), P(frase(a.get("total"), c, "mención(es) en páginas .onion",
                                                                  "Sin menciones del dominio")
                                                            + (f" [{texto_plano(a.get('method'))}]"
                                                               if a.get("method") else "") + ".")]
        links = _dd(a.get("links"))
        if links:
            out.append(Tabla(["Título", "Dirección .onion", "Fuente"],
                             [[_corto(x.get("title"), 80), Cod(x.get("onion")), x.get("source", "")] for x in links],
                             tope=20, tope_md=10))
        return out

    def _capa_abiertas(self) -> List[Any]:
        p, c = _d(self.dw.get("pastes")), self.capa("pastes")
        cred = _n(p.get("github_credenciales"))
        partes = [f"{n}: {cifra(p.get(k), c)}" for n, k in (("urlscan", "urlscan_count"), ("GitHub", "github_total"),
                                                            ("Pastebin", "pastebin_count"),
                                                          ("IntelX", "intelx_count")) if k in p]
        out: List[Any] = [H("Fuentes abiertas (GitHub, pastes, urlscan)"), P(
            (", ".join(partes) + ".") if any(_n(p.get(k)) for k in ("urlscan_count", "github_total", "pastebin_count",
                                                                    "intelx_count"))
            else (frase(0, c, "", "Sin menciones en fuentes abiertas") + "."))]
        if c["estado"] != estado.OK and partes:
            out.append(P(f"Estado de la búsqueda: {en_texto(c)}.", clase="muted"))
        if cred:
            out.append(Aviso(f"{cred} mención(es) de GitHub van acompañadas de algo con forma de credencial."))
        for nota in _l(p.get("notas")):
            out.append(P(ocultar_secretos(str(nota)), clase="muted"))
        gh = _dd(p.get("github_sample"))
        if gh:
            out.append(Tabla(["Repositorio", "Fichero", "Fuente"],
                             [[Cod(x.get("repo")), Enl(x.get("url"), _corto(x.get("file"), 90) or "ver"),
                               x.get("source", "")] for x in gh], tope=30, tope_md=20))
        otros = [x for x in _dd(p.get("pastes")) if "github" not in str(x.get("tags",
                "")).lower()] if gh else _dd(p.get("pastes"))
        if otros:
            out.append(Pleg(f"Referencias encontradas ({len(otros)})", Tabla(["Fecha", "Fuente", "Dirección"], [
                [x.get("date") or "-", str(x.get("tags", "")).split("|")[0].strip(), Cod(x.get("url"))]
                for x in otros], tope=60, tope_md=30)))
        return out

    def _capa_ransomware(self) -> List[Any]:
        w, c = _d(self.dw.get("ransomware")), self.capa("ransomware")
        vic, ataques, rl = _dd(w.get("victims")), _dd(w.get("cyberattacks")), _dd(w.get("ransomlook"))
        n = len(vic) + len(ataques) + len(rl)
        out: List[Any] = [H("Ransomware y ciberataques"), P(
            Jun(_nivel(w.get("nivel_riesgo")), " ") if n else "",
            frase(n, c, "referencia(s)", "Sin presencia en los listados de víctimas de ransomware") + ".")]
        if n:
            out.append(Tabla(["Tipo", "Grupo", "Víctima o noticia", "Fecha"], [
                *[["víctima", v.get("grupo", ""), _corto(v.get("victima"), 80), v.get("publicado") or v.get("fecha")
                   or ""] for v in vic],
                *[["víctima (RansomLook)", v.get("grupo", ""), _corto(v.get("victima"), 80), v.get("fecha") or ""]
                  for v in rl],
                *[["noticia", a.get("dominio", ""), _corto(a.get("titulo"), 100), a.get("fecha") or ""]
                  for a in ataques]], tope=30, tope_md=20))
        inf = _d(w.get("infostealer"))
        if vic and inf:
            out.append(P(f"Datos de infostealer de esa ficha: {_n(inf.get('empleados_comprometidos'))} empleados, "
                         f"{_n(inf.get('usuarios_comprometidos'))} usuarios y {_n(inf.get('terceros_afectados'))} terceros."))
        mal = _d(w.get("maltiverse"))
        if mal.get("clasificacion"):
            out.append(P(f"Maltiverse clasifica el dominio como «{mal['clasificacion']}»"
                         + (f"; listas negras: {_lista(mal.get('blacklist'), 3)}" if _l(mal.get("blacklist"))
                            else "") + ".", clase="muted"))
        return out

    def _capa_foros(self) -> List[Any]:
        ds = _d(self.dw.get("dark_sources"))
        if not ds:
            return []
        out: List[Any] = [H("Infostealers (Hudson Rock)")]
        hr, c = _d(ds.get("infostealer")), self.fuente_dw("hudson_rock", "infostealer")
        emp, usr = _n(hr.get("employees")), _n(hr.get("users"))
        if emp or usr:
            out.append(P(Neg(f"{emp} empleado(s) y {usr} usuario(s) o cliente(s)"),
                         " con credenciales robadas por programas espía"
                         + ("" if c["estado"] == estado.OK else f" ({en_texto(c)})")
                         + (f". Familias: {_lista(hr.get('stealers'), 5)}" if _l(hr.get("stealers")) else "") + "."))
        elif c["estado"] == estado.OK:
            out.append(P("Sin credenciales robadas por infostealers."))
        else:
            ud = _d(hr.get("ultimo_dato"))
            out.append(Aviso(f"Hudson Rock no ha contestado: {en_texto(c)}." + (
                f" Último dato bueno, del {ud.get('fecha', '')}: {_n(ud.get('employees'))} empleado(s) y {_n(ud.get('users'))} usuario(s)." if ud else
                " No hay un dato anterior.")))
        if _dd(hr.get("urls")):
            out += [Nota("Cada fila es una dirección de inicio de sesión nuestra hallada en equipos infectados. «Equipos» son los infectados distintos."),
                    Tabla(["Dirección", "De quién es el equipo", "Equipos"],
                          [[Cod(u.get("url")), {"User": "usuario o cliente", "Employee": "empleado",
                                                "Third Party": "tercero"}.get(u.get("tipo"), u.get("tipo", "")),
                            u.get("ocurrencias", "")] for u in _dd(hr["urls"])], tope=30, tope_md=20)]
        # --- resto de fuentes: siempre en la tabla, con lo que se sabe de cada una ---
        total, vistos = _n(ds.get("leaksites_total")), _n(ds.get("leaksites_scanned"))
        filas, detalle = [], []
        for rotulo, lista, claves in (("Sitios donde publican los grupos de ransomware", "leaksites_hits",
                                       ("leaksites",)), ("RansomLook", "ransomlook_hits", ("ransomlook",)),
                                      ("Foros", "forum_hits", ("foros", "forum_registry")),
                                      ("Buscadores .onion", "tor_search_hits", ("tor_engines",)),
                                      ("Telegram", "telegram_hits", ("telegram",)),
                                      ("Pastes", "paste_hits", ("paste_sites",)),
                                      ("IntelX", "intelx_hits", ("intelx",))):
            hits = _dd(ds.get(lista))
            cf = self.fuente_dw(*claves)
            if rotulo == "IntelX" and not hits and cf.get("motivo") == _ANTIGUO:
                continue
            txt = frase(len(hits), cf, "resultado(s)", "sin menciones")
            if lista == "leaksites_hits" and vistos:
                txt += f"; {vistos}{f' de {total}' if total else ''} sitios consultados"
            filas.append([rotulo, txt])
            for x in hits[:30]:
                detalle.append([rotulo, x.get("grupo") or x.get("fuente") or x.get("foro") or x.get("motor") or "",
                                Cod(x.get("variante") or x.get("termino") or x.get("victima") or ""),
                                x.get("fecha") or x.get("fecha_publicacion") or "",
                                Lin(_corto(x.get("contexto") or x.get("extracto") or x.get("texto")
                                           or x.get("victima"), 160),
                                                                                     *([Cod(_corto(x.get("url")
                                                                                             or x.get("enlace"),
                                                                                             120))] if x.get("url")
                                                                                       or x.get("enlace") else []))])
        out += [H("Leak sites, foros y Telegram"), Tabla(["Fuente", "Resultado"], filas)]
        mudos = _d(ds.get("foros_sin_respuesta"))
        if mudos:
            out.append(Pleg(f"Foros que no se pudieron mirar ({len(mudos)}; contestaron {len(_l(ds.get('foros_respondieron')))})",
                            Tabla(["Foro", "Por qué"], [[k, ocultar_secretos(texto_plano(v))] for k, v in mudos.items()])))
        if detalle:
            out.append(Tabla(["Fuente", "Sitio", "Coincide", "Fecha", "Extracto"], detalle, tope=100, tope_md=60))
        pd = _d(ds.get("pulsedive"))
        if pd:
            riesgo = str(pd.get("risk") or "")
            cp = self.fuente_dw("pulsedive")
            out.append(P("Pulsedive: " + (f"riesgo {_RIESGO_PD.get(riesgo, riesgo)}" + (f", listas: {_lista(pd.get('feeds'), 3)}" if _l(pd.get("feeds")) else "")
                                          if riesgo and riesgo not in ("none", "unknown", "error")
                                          else frase(0, cp, "", "sin riesgo conocido")) + ".", clase="muted"))
        return out

    def _a_revisar(self) -> List[Any]:
        filas = _dd(self.dw.get("a_revisar")) or _dd(_d(self.dw.get("dark_sources")).get("a_revisar"))
        if not filas:
            return []
        return [H(f"Menciones a revisar, posibles homónimos ({len(filas)})"),
                P("Solo coincide la marca suelta: puede ser otra empresa que se llame igual. No suben el nivel.",
                  clase="muted"),
                Tabla(["Tipo", "Dónde", "Qué dice", "Contexto"], [
                    [x.get("tipo", ""), x.get("grupo") or x.get("fuente") or x.get("motor") or "",
                     _corto(x.get("victima") or x.get("variante"), 80),
                     _corto(x.get("contexto") or x.get("extracto") or x.get("texto"), 160)] for x in filas], tope=60,
                      tope_md=40)]

    def _rastreo(self) -> List[Any]:
        an = _dd(self.dw.get("analyzed_threats"))
        tor = _d(self.dw.get("tor"))
        c = consulta_de(tor)
        if not an:
            return [P(f"Lectura de páginas .onion: {en_texto(c)}.",
                      clase="muted")] if tor and c["estado"] in (estado.NO_COMPROBADO, estado.PARCIAL) else []
        return [H(f"Páginas .onion leídas ({len(an)})"), Tabla(["Página", "Título", "Riesgo", "Correos nuestros"], [
            [Cod(_corto(a.get("url"), 90)), _corto(a.get("title"), 60),
             Gris(f"sin leer: {_corto(a['error'], 60)}") if a.get("error") else _nivel(a.get("threat_level")),
             _lista(a.get("emails"), 3)] for a in an], tope=40, tope_md=20)]

    def _iocs(self) -> List[Any]:
        d = _d(self.dw.get("iocs"))
        if not _n(d.get("total")):
            return []
        nombres = {"emails_dominio": "Correos del dominio", "emails": "Correos",
                   "credenciales": "Credenciales (sin la contraseña)", "subdominios_objetivo": "Subdominios nuestros",
                   "dominios": "Dominios", "ips": "IPv4", "ipv6": "IPv6", "cve": "CVE", "onion": "Direcciones .onion"}
        from .ioc_extractor import sin_contrasena
        filas = []
        for t, vals in _d(d.get("iocs")).items():
            vals = [sin_contrasena(str(v)) for v in _l(vals)] if t == "credenciales" else _l(vals)
            if vals:
                filas.append([nombres.get(t, t.upper()), _n(_d(d.get("counts")).get(t)) or len(vals),
                              Cod(_lista(vals, 50))])
        return [Pleg(f"Indicadores extraídos ({_n(d.get('total'))})",
                     P("Exportados también en <dominio>_iocs_<fecha>.json y .csv.", clase="muted"),
                     Tabla(["Tipo", "Cuántos", "Valores"], filas))]

    def _pivote(self) -> List[Any]:
        p = _d(self.dw.get("pivoting"))
        if p.get("status") in (None, "", "desactivado"):
            return []
        hits, c = _dd(p.get("hits")), consulta_de(p)
        out = [P(f"Segunda búsqueda con los indicadores hallados: {frase(len(hits), c, 'resultado(s), por validar a mano', 'sin resultados nuevos')}.")]
        if hits:
            out.append(Tabla(["Fuente", "Semilla", "Extracto"],
                             [[x.get("fuente") or x.get("foro", ""), Cod(x.get("variante") or x.get("termino")),
                               _corto(x.get("extracto"), 200)] for x in hits], tope=30, tope_md=20))
        return out

    def _direcciones_onion(self) -> List[Any]:
        """Mantenimiento de la herramienta: no habla del dominio, va plegado."""
        ds, out = _d(self.dw.get("dark_sources")), []
        salud, semillas = _dd(ds.get("onion_health")), _dd(ds.get("onion_seeds"))
        if salud:
            e = {"ok": Eti("funciona", "low"), "blocked": Eti("bloqueado", "med"), "down": Eti("caído", "high")}
            orden = {"down": 0, "blocked": 1, "ok": 2}
            malas = sum(x.get("estado") != "ok" for x in salud)
            out.append(Crudo(html=Pleg(f"Direcciones .onion que vigila la herramienta ({len(salud)}, {malas} sin funcionar)",
                                       P("Cambian a menudo: las nuevas se ponen en ", Cod("darkweb_onions.json"), ".",
                                         clase="muted"),
                                       Tabla(["Servicio", "Categoría", "Estado", "Dirección", "Nota"], [
                                           [x.get("servicio", ""), x.get("categoria", ""),
                                            e.get(x.get("estado"), "?"), Cod(x.get("onion")),
                                            _corto(x.get("nota"), 120)]
                                           for x in sorted(salud,
                                                           key=lambda x: orden.get(x.get("estado"), 3))])).html(),
                             md=f"Direcciones .onion que vigila la herramienta: {len(salud)}, {malas} sin funcionar (lista en el HTML)."))
        if semillas:
            out.append(Crudo(html=Pleg(f"Direcciones .onion encontradas en directorios ({len(semillas)})",
                                       P("Sirven para refrescar las que vigila la herramienta. No son menciones del dominio.", clase="muted"),
                                       Tabla(["Dirección", "Título", "Fuente"],
                                             [[Cod(x.get("onion")), _corto(x.get("titulo"), 80), x.get("fuente", "")]
                                              for x in semillas], tope=60)).html()))
        return out

    # ============================================================
    # Correo, dominios y certificados
    # ============================================================
    def s_correo(self) -> Optional[Seccion]:
        r = self.correo
        if not r:
            return None
        c = consulta_de(r)
        if c["estado"] == estado.OMITIDO:
            return None
        bloques: List[Any] = []
        if c["estado"] != estado.OK:
            bloques.append(Aviso(f"Protección del correo: {en_texto(c)}."))
        if r.get("veredicto"):
            bloques.append(P(Neg(r["veredicto"])))
        pro = _dd(r.get("problemas"))
        if pro:
            bloques.append(Tabla(["Prioridad", "Control", "Qué pasa", "Qué hacer"], [
                [str(p.get("prioridad", "")).capitalize(), str(p.get("control", "")).upper(), p.get("texto", ""),
                 p.get("accion", "")] for p in pro]))
        kinds = {"ok": "low", "debil": "med", "falta": "high", "error": "crit"}
        nombres = {"debil": "débil", "sin_comprobar": "sin comprobar", "no_comprobado": "sin comprobar"}
        con = {k: v for k, v in _d(r.get("controles")).items() if isinstance(v, dict)}
        if con:
            bloques += [H("Controles"), Tabla(["Control", "Estado", "Detalle"], [
                [str(k).upper().replace("_", "-"), Eti(nombres.get(str(v.get("estado")), str(v.get("estado")
                        or "sin comprobar")), kinds.get(str(v.get("estado")), "unk")),
                 v.get("detalle", "")] for k, v in con.items()])]
        return Seccion("correo-dns", "Protección del correo", bloques,
                       (f"{len(pro)} problema(s)" if pro else "sin problemas" if c["estado"] == estado.OK
                        else estado.TEXTO[c["estado"]]))

    def s_parecidos(self) -> Optional[Seccion]:
        r = _d(self.ti.get("dominios_parecidos"))
        if r.get("status") in (None, "", "disabled", "skipped"):
            return None
        c, regs = consulta_de(r), _dd(r.get("registrados"))
        pend = [f for f in regs if not f.get("revisado")]
        bloques: List[Any] = []
        if c["estado"] != estado.OK:
            bloques.append(Aviso(f"Dominios parecidos: {en_texto(c)}."))
        if r.get("status") != "error":
            bloques.append(P(f"{_n(r.get('comprobadas'))} de {_n(r.get('generadas'))} variantes comprobadas, {len(regs)} registradas por alguien."
                             + (" Primera pasada: sirve de referencia, aún no puede haber nuevas."
                                if r.get("primera_pasada") else "")))
        if pend:
            bloques.append(Tabla(["Dominio", "Prioridad", "Recibe correo", "Desde", "Por qué"], [
                [Jun(Cod(f.get("dominio")), *([" ", Gris(f"({f['unicode']})")] if f.get("unicode")
                                              and f["unicode"] != f.get("dominio") else []),
                     *([" ", Eti("NUEVO", "high")] if f.get("nuevo") else [])),
                 str(f.get("prioridad", "")).capitalize(),
                 "sin comprobar" if f.get("mx") is None else "sí" if f["mx"] else "no",
                 f.get("creado") or (f"{f['primera_vez']} (visto)" if f.get("primera_vez") else "sin dato"),
                 _lista(f.get("motivos"), 6)] for f in pend], tope=200, tope_md=30))
        if regs:
            bloques.append(P("Que un dominio se parezca no prueba nada: con nombres cortos la mayoría son empresas legítimas.", clase="muted"))
        return Seccion("parecidos", "Dominios parecidos", bloques,
                       cifra(len(pend), c) + (" por revisar" if pend else ""))

    def s_sin_vigilar(self) -> Optional[Seccion]:
        filas = _dd(self.ti.get("dominios_sin_vigilar")) or _dd(self.disc.get("dominios_sin_vigilar"))
        if not filas:
            return None
        clase = {"alta": "high", "media": "med"}
        lectura = _d(self.disc.get("codigo_frescura"))
        return Seccion("sin-vigilar", "Dominios propios sin vigilar", [
            Aviso(f"Puede estar desfasado: {lectura.get('texto', '')}.") if lectura.get("caducada") else None,
            P("Parecen de la organización y no están entre los vigilados. Es una propuesta: no se ha consultado ni escaneado ninguno.", clase="muted"),
            Tabla(["Dominio", "Confianza", "Por qué", "Ejemplos", "Propuesta"], [
                [Cod(f.get("dominio")), Eti(f.get("confianza", ""), clase.get(f.get("confianza"), "unk")),
                 _lista(f.get("motivos"), 5), _lista(f.get("ejemplos"), 4), f.get("propuesta", "")]
                for f in filas], tope=200)], f"{len(filas)} propuesta(s)")

    def s_certificados(self) -> Optional[Seccion]:
        r = _d(self.disc.get("certificados_ct"))
        if not r:
            return None
        c, nuevos = consulta_de(r), _dd(r.get("nuevos"))
        bloques: List[Any] = []
        if c["estado"] != estado.OK:
            bloques.append(Aviso(f"Registro público de certificados: {en_texto(c)}."))
        if r.get("comparado") is False:
            bloques.append(P("Primera foto de los certificados emitidos: aún no hay con qué comparar."))
            nuevos, cifra_ = [], "primera foto, sin comparación"
        else:
            cifra_ = cifra(len(nuevos), c)
            if not nuevos and c["estado"] == estado.OK:
                bloques.append(P("Ningún certificado nuevo desde el escaneo anterior."))
        if nuevos:
            nuevos.sort(key=lambda x: not x.get("emisor_nuevo"))
            bloques += [P("Una renovación con la autoridad de siempre es normal. Lo que hay que mirar es una autoridad que nunca se había usado.", clase="muted"),
                        Tabla(["Nombres", "Quién lo emite", "Desde", "Hasta"], [
                            [_lista(x.get("nombres"), 5), Jun(x.get("emisor", ""), *([" ", Eti("AUTORIDAD NUEVA",
                                    "crit")] if x.get("emisor_nuevo") else [])),
                             str(x.get("desde") or "")[:10], str(x.get("hasta") or "")[:10]] for x in nuevos],
                              tope=150, tope_md=60)]
        return Seccion("certificados", "Certificados nuevos", bloques, cifra_)

    # ============================================================
    # Fuentes externas
    # ============================================================
    def s_reputacion(self) -> Optional[Seccion]:
        ti, filas = self.ti, []

        def fila(clave: str, bien: Callable[[Dict], Any]) -> None:
            nombre, r = _FUENTES[clave], _d(ti.get(clave))
            if not r:
                return
            c = self.con(clave, r)
            if r.get("status") in ("ok", "success", "partial"):
                filas.append([Neg(nombre), Lin(bien(r), *([Gris(en_texto(c))] if c["estado"] != estado.OK else []))])
            elif c["estado"] != estado.OMITIDO:
                filas.append([Neg(nombre), Gris(en_texto(c))])

        def vt(r: Dict) -> Any:
            s = _d(r.get("last_analysis_stats"))
            if not s:
                return "sin análisis en la respuesta"
            mal, sos = _n(s.get("malicious")), _n(s.get("suspicious"))
            return Jun(Eti(f"{mal} motor(es) lo dan por malicioso", "crit") if mal
                       else "ningún motor lo da por malicioso",
                       f", {sos} sospechoso, {_n(s.get('harmless'))} limpio. Reputación {texto_plano(r.get('reputation', 'N/D'))}.")

        def shodan(r: Dict) -> Any:
            ver = _l(r.get("vulns_verificadas"))
            sin = _l(r.get("vulns_sin_verificar")) if "vulns_sin_verificar" in r else [x
                    for x in _l(r.get("vulnerabilities")) if x not in ver]
            return Lin(f"Puertos abiertos: {_lista(r.get('ports'), 20) or 'ninguno'}.",
                       *([Jun(Eti("CVE verificados", "crit"), " ", Cod(_lista(ver, 10)))] if ver else []),
                       *([f"CVE que asocia por la versión, sin verificar ({len(sin)}): {_lista(sin, 8)}"] if sin
                         else []),
                       *([f"Nombres: {_lista(r.get('hostnames'), 3)}"] if _l(r.get("hostnames")) else []))
        fila("virustotal", vt)
        fila("shodan", shodan)
        sd = _d(ti.get("shodan_domain"))
        if sd:
            rs = _d(sd.get("resumen"))
            fila("shodan_domain", lambda r: Lin(
                f"{_n(rs.get('ips_inspeccionadas'))} IP inspeccionadas. Puertos: {_lista(rs.get('puertos'), 25) or 'ninguno'}.",
                *([Jun(Eti("CVE verificados", "crit"), " ", Cod(_lista(rs["vulnerabilidades_verificadas"], 15)))]
                  if _l(rs.get("vulnerabilidades_verificadas")) else []),
                *([f"CVE que asocia por la versión, sin verificar ({len(s)}): {_lista(s, 10)}"]
                  if (s := _l(rs.get("vulnerabilidades_sin_verificar", rs.get("vulnerabilidades")))) else [])))
        ab = _d(ti.get("abuseipdb"))
        fila("abuseipdb",
             lambda r: f"Nota {_n(r.get('abuse_score'))} %, {_n(r.get('total_reports'))} denuncia(s), país {r.get('country', '')}.")
        # Las demás IP se consultan aunque falle la del dominio.
        for at in _dd(ab.get("atacantes")):
            filas.append([Eti("IP PROPIA DENUNCIADA", "crit"), Lin(
                Jun(Cod(at.get("ip")),
                    f" ({_lista(at.get('hosts'), 6)}): {_n(at.get('total_reports'))} denuncia(s) de {texto_plano(at.get('distinct_reporters', '?'))} fuente(s), "
                    f"nota {_n(at.get('abuse_score'))} %, última {texto_plano(at.get('last_reported'))}"),
                "Terceros han visto ataques salir de esta IP: revisar procesos, tareas programadas y tráfico saliente.",
                *[Gris(f"{texto_plano(x.get('fecha'))}: {_corto(x.get('comentario'), 200)}")
                  for x in _dd(at.get("reports"))[:4]])])
        if ab.get("ips_consultadas") is not None or _d(ab.get("ips_sin_consultar")):
            sin = _d(ab.get("ips_sin_consultar"))
            filas.append([Neg("AbuseIPDB (IP propias)"),
                          Lin(f"{_n(ab.get('ips_consultadas'))} IP consultadas, {len(_dd(ab.get('atacantes')))} con denuncias.",
                          *([f"Sin consultar {len(sin)} (no se dan por limpias): " + ocultar_secretos("; ".join(f"{ip}: {mo}" for ip, mo in list(sin.items())[:10]))] if sin else []))])
        fila("alienvault", lambda r: f"{_n(r.get('pulse_count'))} informe(s) de la comunidad lo citan.")
        fila("hunter", lambda r: Lin(f"{_n(r.get('total_emails'))} correo(s) públicos.", Cod(_lista([e.get("value")
                for e in _dd(r.get("emails"))], 8))))
        fila("urlscan", lambda r: f"{_n(r.get('total'))} análisis guardados.")
        fila("github", lambda r: f"{_n(r.get('total_count'))} mención(es) en código público ajeno.")
        fila("gitlab", lambda r: f"{_n(r.get('total_count'))} proyecto(s).")
        fila("censys", lambda r: "consultado.")
        fila("ipinfo", lambda r: ", ".join(texto_plano(r[k]) for k in ("org", "city", "country") if r.get(k))
             or "consultado.")
        return Seccion("reputacion", "Reputación y datos públicos", [Tabla(["Fuente", "Resultado"], filas)],
                       f"{len(_dd(ab.get('atacantes')))} IP propias denunciadas" if _dd(ab.get("atacantes"))
                       else "") if filas else None

    def s_socradar(self) -> Optional[Seccion]:
        sr = _d(self.ti.get("socradar"))
        if not sr:
            return None
        if sr.get("status") != "success":
            c = consulta_de(sr)
            return None if c["estado"] == estado.OMITIDO else Seccion("socradar", "SOCRadar",
                                                                      [P(f"SOCRadar: {en_texto(c)}.")],
                                                                      estado.TEXTO[c["estado"]])
        ov, asm = _d(sr.get("overview")), _d(sr.get("asm"))
        inc = _d(sr.get("incidents"))
        bloques: List[Any] = [P(f"Plan {texto_plano(ov.get('plan')) or 'sin dato'}, caduca {texto_plano(ov.get('expire_date')) or 'sin dato'}. "
                                f"Créditos gastados en este escaneo: {_n(sr.get('credits_spent'))}. Saldo: "
                                + (", ".join(f"{k} {v}" for k, v in _d(ov.get("credits")).items())
                                   or "sin dato") + ".", clase="muted")]
        n_inc = inc.get("abiertos", inc.get("total"))
        partes = [("Superficie externa (ASM)", asm, asm.get("total"), "activo(s)", "ningún activo"),
                  ("Dark web de la empresa", _d(sr.get("dark_web")), None, "hallazgo(s)", "sin hallazgos"),
                  ("Vulnerabilidades", _d(sr.get("vulnerabilities")), None, "vulnerabilidad(es)", "ninguna"),
                  ("Menciones en la web abierta", _d(sr.get("surface_web")), None, "mención(es)", "ninguna"),
                  ("Directivos", _d(sr.get("vip_protection")), None, "hallazgo(s)", "sin hallazgos"),
                  ("Incidentes abiertos" if "abiertos" in inc else "Incidentes (abiertos y cerrados)", inc, n_inc,
                   "incidente(s)", "ninguno")]
        bloques.append(Tabla(["Módulo", "Resultado"], [[t, frase(r.get("total") if n is None else n, consulta_de(r),
                                                                 que, cero)] for t, r, n, que, cero in partes]))
        hall = _l(_d(sr.get("dark_web")).get("findings"))
        if hall:
            bloques.append(Pleg(f"Hallazgos de dark web ({len(hall)})",
                                Puntos([_corto(ocultar_secretos(texto_plano(x)), 260) for x in hall[:30]])))
        if _d(asm.get("by_type")):
            bloques.append(Pleg("Activos de la superficie externa",
                                P(", ".join(f"{k}: {v}" for k, v in asm["by_type"].items())),
                                Tabla(["Tipo", "Activos"], [[t, Cod(_lista(asm.get(k), 60))] for t, k in (("Dominios",
                                        "domains"), ("Webs", "websites"), ("IP", "ips"),
                                        ("Tecnologías", "technologies")) if _l(asm.get(k))])))
        ident = _d(sr.get("identity_intelligence"))
        if ident:
            bloques += [H("Identidades filtradas (consume créditos)"),
                        P(f"Consulta: {en_texto(consulta_de(ident))}.", clase="muted")]
            filas = [[Cod(x.get("target")), frase(rr.get("registros"), consulta_de(x), "registro(s)", "ninguno"),
                      rr.get("usuarios_distintos", "-"), rr.get("primer_registro") or "-", rr.get("ultimo_registro")
                      or "-"]
                     if (rr := _d(x.get("resumen"))) else [Cod(x.get("target")), en_texto(consulta_de(x)), "-", "-",
                                                           "-"] for x in _dd(ident.get("results"))]
            if filas:
                bloques.append(Tabla(["Objetivo", "Registros", "Usuarios distintos", "Primero", "Último"], filas))
        return Seccion("socradar", "SOCRadar", bloques, "incidentes: " + cifra(n_inc, consulta_de(inc)) if inc
                       else "")

    def s_bevigil(self) -> Optional[Seccion]:
        bv = _d(self.disc.get("bevigil"))
        if not bv:
            return None
        c = consulta_de(bv)
        if bv.get("status") not in ("success", "partial"):
            return None if c["estado"] == estado.OMITIDO else Seccion(
                "bevigil", "BeVigil: apps móviles", [P(f"BeVigil: {en_texto(c)}.")], estado.TEXTO[c["estado"]])
        apps = _dd(bv.get("apps"))
        if bv.get("sin_creditos") and c["estado"] == estado.OK:
            c = estado.consulta(estado.PARCIAL, "sin créditos este mes")
        bloques: List[Any] = [P(frase(len(apps), c, "app(s) publicadas hablan del dominio",
                                      "Ninguna app publicada habla del dominio")
                                + f". Créditos gastados: {_n(bv.get('creditos_gastados'))}.")]
        if bv.get("mensaje"):
            bloques.append(Aviso(ocultar_secretos(str(bv["mensaje"]))))
        if _l(bv.get("recortes")):
            bloques.append(P("Recortado: " + "; ".join(map(str, bv["recortes"])) + ".", clase="muted"))
        if apps:
            bloques.append(Tabla(["App", "Nombres", "API", "S3, Firebase e IP"], [
                [Lin(Neg(a.get("app_name") or a.get("package_id")),
                     Gris(f"{texto_plano(a.get('package_id'))} v{texto_plano(a.get('app_version'))}")),
                 _cods(a.get("hosts"), 30), _cods(a.get("rest_api"), 30),
                 _cods(_l(a.get("s3")) + _l(a.get("firebase")) + _l(a.get("ips")), 20)] for a in apps]))
        filas = [[Neg(t), _cods(bv.get(k), 40)] for t, k in (("Nombres propios", "hosts_propios"),
                                                             ("Nombres de terceros", "hosts_terceros"),
                                                             ("Buckets S3", "s3_buckets"),
                                                            ("Correos en la app", "emails"),
                                                             ("Direcciones del dominio", "urls")) if _l(bv.get(k))]
        if filas:
            bloques.append(Tabla(["Dato", "Valores"], filas))
        return Seccion("bevigil", "BeVigil: apps móviles", bloques, cifra(len(apps), c) + (" app(s)" if apps else ""))

    def s_netlas(self) -> Optional[Seccion]:
        nl, titulo = _d(self.disc.get("netlas")), "Netlas: servicios vistos desde Internet"
        if not nl:
            return None
        c = consulta_de(nl)
        if nl.get("parado") and c["estado"] == estado.OK:       # informes antiguos: se paró a medias y decía «success»
            c = estado.consulta(estado.PARCIAL, str(nl["parado"]))
        if nl.get("status") not in ("success", "partial"):
            return None if c["estado"] == estado.OMITIDO else Seccion("netlas", titulo,
                                                                      [P(f"Netlas: {en_texto(c)}.")],
                                                                      estado.TEXTO[c["estado"]])
        srv, sin = _dd(nl.get("servicios")), _dd(nl.get("servicios_sin_nombre"))
        bloques: List[Any] = [P(frase(len(srv), c, f"servicio(s) en {len(_l(nl.get('ips')))} IP",
                                      "Ningún servicio asociado al dominio") + ".")]
        ch = _d(nl.get("consulta_hosts"))
        if ch.get("estado") in (estado.NO_COMPROBADO, estado.PARCIAL):
            bloques.append(P(f"Fichas de las IP: {en_texto(ch)}.", clase="muted"))
        if sin:
            bloques.append(Aviso(f"{len(sin)} servicio(s) presentan un certificado nuestro sin nombre propio (equipos que no están en el DNS): {_lista(sorted({str(s.get('ip')) for s in sin}), 10)}."))
        if srv:
            bloques.append(Tabla(["IP y puerto", "Nombre", "Título", "Certificado", "Tecnologías", "Visto"], [
                [Cod(f"{texto_plano(s.get('ip'))}:{texto_plano(s.get('port'))}"), s.get("host") or Gris("por IP"),
                 _corto(s.get("titulo"), 80), s.get("cert_cn") or "", _lista(s.get("tags"), 8),
                 Gris(f"{texto_plano(s.get('organizacion') or s.get('isp'))} {texto_plano(s.get('pais'))} {texto_plano(s.get('fecha'))}")] for s in srv], tope=150, tope_md=60))
        hosts = _dd(nl.get("hosts"))
        if hosts:
            bloques.append(Pleg(f"Ficha de las IP propias ({len(hosts)})",
                                Tabla(["IP", "Puertos vistos", "Programas", "Dominios", "Indicador de compromiso"], [
                [Cod(x.get("ip")), _lista(x.get("puertos"), 30),
                 "; ".join(_lista(sw.get("tags"), 6) for sw in _dd(x.get("software"))), _lista(x.get("dominios"), 8),
                 Neg(x["ioc"]) if x.get("ioc") else "sin comprobar: no lo incluye el plan"
                 if x.get("ioc_no_disponible") else "-"] for x in hosts])))
        return Seccion("netlas", titulo, bloques, cifra(len(srv), c) + (" servicio(s)" if srv else ""))

    # ============================================================
    # Datos de base
    # ============================================================
    def s_subdominios(self) -> Seccion:
        subs = _l(self.disc.get("subdomains"))
        det = {x.get("host"): x for x in _dd(_d(self.disc.get("activos")).get("resultados_detallados"))}
        src, c = _d(self.disc.get("subdomain_sources")), self._c_descubrimiento()
        bloques: List[Any] = [P(frase(self._total_sub(), c, "subdominios", "No se encontró ningún subdominio") + ".")]
        act = _d(_d(self.disc.get("activos")).get("resumen"))
        if act:
            bloques.append(P(f"Con respuesta: {_n(act.get('activos'))} de {_n(act.get('total_hosts'))} ({_n(act.get('detectados_por_icmp'))} por ping y "
                             f"{_n(act.get('detectados_por_tcp'))} por conexión). Que uno no responda no prueba que esté apagado.", clase="muted"))

        def est(s: Any) -> Any:
            r = _d(det.get(s))
            if r.get("estado") == "ACTIVA":
                return Eti("responde" + (f" ({r['metodo_deteccion']})" if r.get("metodo_deteccion") else ""), "low")
            return Gris("no responde") if r.get("estado") else Gris("sin comprobar")
        if subs:
            bloques.append(Tabla(["Subdominio", "Estado", "Fuentes"],
                                 [[Cod(s), est(s), Gris(", ".join(map(str, _l(src.get(s)))) or "sin dato")]
                                  for s in subs], tope=5000, tope_md=60))
        bloques += self._nombres_del_codigo()
        ceros = _dd(self.disc.get("fuentes_a_cero"))
        if ceros:
            bloques.append(P("Fuentes que llevan varios escaneos sin aportar un nombre (puede ser normal, o una avería que no da error): "
                             + ", ".join(f"{x.get('fuente')} ({x.get('escaneos')})" for x in ceros) + ".",
                             clase="muted"))
        por = _d(self.disc.get("consulta_fuentes"))
        if por:
            cuenta = _d(self.disc.get("source_counts"))
            bloques.append(Pleg(f"Fuentes del descubrimiento ({len(por)})",
                                Tabla(["Fuente", "Estado", "Nombres", "Detalle"], [
                [f, self._eti_estado(x), cifra(cuenta.get(f), x), ocultar_secretos(str(x.get("motivo") or ""))] for f,
                x in por.items() if _d(x).get("estado") in estado.ESTADOS])))
        return Seccion("sub", "Subdominios", bloques, cifra(self._total_sub(), c))

    def _nombres_del_codigo(self) -> List[Any]:
        """De qué fichero sale cada nombre que declara el código de la organización: es a
        donde hay que ir para corregirlo o borrarlo."""
        gh, out = _d(self.disc.get("github_org")), []
        sin = _d(gh.get("sin_resolver"))
        mudos = _l(self.disc.get("github_org_sin_comprobar"))
        if sin:
            out.append(Pleg(f"Declarados en el código y que no existen en el DNS ({len(sin)})", Tabla(
                ["Nombre", "Dónde"], [[Cod(k), _cods(v, 5)] for k, v in sin.items()], tope=300, tope_md=40)))
        if mudos:
            out.append(P(f"Del código, sin comprobar porque el DNS no contestó ({len(mudos)}): ",
                         Cod(_lista(mudos, 30)), clase="muted"))
        origen = _d(gh.get("origen"))
        if origen:
            out.append(Pleg(f"En qué fichero del código está cada nombre ({len(origen)})", Tabla(
                ["Nombre", "Dónde"], [[Cod(k), _cods(v, 5)] for k, v in origen.items()], tope=500, tope_md=40)))
        return out

    def s_dns(self) -> Seccion:
        fallos = _d(self.disc.get("dns_records_fallidos"))
        filas = [[Neg(k), Eti(f"sin comprobar ({fallos[k]})", "high") if k in fallos and not v
                  else Cod(", ".join(map(str, _l(v)[:12]))) if v else Gris("no tiene")]
                 for k, v in _d(self.disc.get("dns_records")).items()]
        filas += [[Neg(k), Eti(f"sin comprobar ({v})", "high")] for k, v in fallos.items()
                  if k not in _d(self.disc.get("dns_records"))]
        w = _d(self.disc.get("whois"))
        nombres = (("registrar", "Registrador"), ("creation_date", "Creado"), ("expiration_date", "Caduca"),
                   ("name_servers", "Servidores DNS"), ("emails", "Correos"), ("fuente", "Leído por"))
        cw = consulta_de(w) if "consulta" in w or "error" in w or not w else estado.consulta(estado.OK)
        return Seccion("dns", "Registros DNS y WHOIS", [
            Tabla(["Tipo", "Valores"], filas) if filas
            else P("Registros DNS sin comprobar: no hay datos en este informe."), H("WHOIS"),
            P(f"WHOIS: {en_texto(cw)}.") if cw["estado"] != estado.OK
            else Tabla(["Campo", "Valor"], [[Neg(t), _corto(w.get(k), 300)] for k, t in nombres if w.get(k)])])

    def s_entidades(self) -> Optional[Seccion]:
        ent = _d(self.ti.get("entities"))
        ents = _dd(ent.get("entities"))
        if not ents:
            return None
        st = _d(ent.get("stats"))
        clase, rotulo = {"A": "low", "B": "med", "C": "high"}, {"A": "A, confirmado", "B": "B, verificado",
                                                                "C": "C, una sola fuente", "D": "D, deducido"}
        bloques: List[Any] = [
            P(f"Todo lo hallado con un grado de confianza según cuántas fuentes lo corroboran. {_n(st.get('relations'))} relaciones.", clase="muted"),
            P(", ".join(f"{rotulo[g]}: {_d(st.get('by_grade')).get(g)}" for g in "ABCD"
                        if _d(st.get("by_grade")).get(g)) + "."),
            P(", ".join(f"{t}: {n}" for t, n in sorted(_d(st.get("by_type")).items(), key=lambda x: -_n(x[1]))) + ".",
              clase="muted")]
        if "new_entities" in st:
            bloques.append(P(f"Nuevas en este escaneo: {_n(st.get('new_entities'))}. Ya conocidas: {_n(st.get('seen_before'))}."))
        ids, nodos = {}, []
        color = {"A": "#3fb950", "B": "#58a6ff", "C": "#d29922"}
        for i, e in enumerate(ents[:250]):
            ids[(str(e.get("type")), str(e.get("value")))] = i
            nodos.append({"id": i, "label": str(e.get("value", ""))[:26],
                          "color": color.get(e.get("grade"), "#8b949e"),
                          "title": f"{e.get('type', '')}: {e.get('value', '')} (grado {e.get('grade', '?')}, {_n(e.get('n_sources'))} fuentes)",
                          "search": f"{e.get('type', '')} {e.get('value', '')}".lower()})
        aristas = []
        for r in _dd(ent.get("relations")):
            de, a = [ids.get((str(_d(r.get(k)).get("type")), str(_d(r.get(k)).get("value")))) for k in ("from", "to")]
            if de is not None and a is not None:
                aristas.append({"from": de, "to": a, "label": str(r.get("rel", "")), "arrows": "to"})
        if len(nodos) > 1:
            bloques += [Crudo(html="<div class='help'>Cada punto es una entidad y cada línea une las relacionadas. Verde: confirmado. Azul: verificado. Ámbar: una sola "
                                   "fuente. Gris: deducido. Pulsa un punto para ver solo sus conexiones; acerca con Ctrl y la rueda o con los botones.</div>"), grafo(nodos, aristas)]
        bloques.append(Tabla(["Tipo", "Valor", "Confianza", "Visto", "Fuentes"], [
            [e.get("type", ""), Cod(_corto(e.get("value"), 120)),
             Eti(e.get("grade", ""), clase.get(e.get("grade"), "unk")),
             Eti("nuevo", "low") if e.get("is_new") else str(e.get("first_seen") or "")[:10],
             Gris(f"{_n(e.get('n_sources'))}: {_lista(e.get('sources'), 6)}")] for e in ents], tope=200, tope_md=80))
        return Seccion("entidades", "Entidades correlacionadas", bloques, str(_n(st.get("total")) or len(ents)))

    def s_cobertura(self) -> Optional[Seccion]:
        if not self.cobertura:
            return None
        orden = [estado.NO_COMPROBADO, estado.PARCIAL, estado.NO_CONFIGURADO, estado.OMITIDO, estado.OK]
        filas = sorted(self.cobertura, key=lambda f: orden.index(f["estado"]))
        bien = sum(f["estado"] == estado.OK for f in filas)
        return Seccion("cobertura", "Qué se ha buscado y qué no",
                       [Tabla(["Fuente", "Estado", "Detalle"],
                              [[f["fuente"], self._eti_estado(f), f.get("motivo", "")] for f in filas], tope_md=300)],
                       f"{bien} de {len(filas)} comprobadas del todo")

    def s_diagnostico(self) -> Optional[Seccion]:
        d = self.diag
        if not d:
            return None
        apis, tools = _dd(d.get("apis")), _dd(d.get("tools"))
        bloques: List[Any] = [Tabla(["API", "Estado", "Qué hacer"], [
            [a.get("name", ""), Eti(*_API.get(a.get("status"), (str(a.get("label") or a.get("status")), "unk"))),
             ocultar_secretos(str(a.get("action") or "-")).lstrip("⚠️ ")] for a in apis])]
        if tools:
            bloques += [H("Herramientas externas"), Tabla(["Herramienta", "Estado", "Aporta", "Cómo solucionarlo"], [
                [t.get("tool", ""), Eti("disponible", "low") if t.get("ok") else Eti("no disponible", "high"),
                 t.get("impact", ""), "" if t.get("ok") else t.get("fix", "")] for t in tools])]
        try:
            from .diagnostics import pago_html, pago_markdown
            bloques.append(Crudo(pago_html(d), pago_markdown(d)))
        except Exception as e:  # noqa: BLE001
            log.debug("fuentes de pago: %s", e)
        return Seccion("diag", "Diagnóstico del escaneo", bloques,
                       f"{_n(d.get('apis_ok'))} de {_n(d.get('apis_total'))} API correctas")

    def s_tiempos(self) -> Optional[Seccion]:
        t = _d(self.ti.get("tiempos"))
        fases = _dd(t.get("fases"))
        if not fases:
            return None
        from .tiempos import duracion
        filas = [[str(f.get("fase", "")) + (f" ({f['dominio']})" if f.get("dominio") and f["dominio"] != self.domain
                                            else ""), duracion(float(f.get("segundos") or 0)),
                  "; ".join(x for x in ("agotó su tiempo" if f.get("agotado") else "", "sin terminar"
                                        if f.get("sin_terminar") else "",
                                        f"error: {ocultar_secretos(str(f['error']))}" if f.get("error") else "",
                                        str(f.get("nota") or "")) if x)]
                 for f in sorted(fases, key=lambda f: -float(f.get("segundos") or 0))]
        return Seccion("tiempos", "Tiempos del escaneo", [Tabla(["Fase", "Duración", "Notas"], filas, tope_md=20)],
                       duracion(float(t.get("total_s") or 0)))


# ============================================================
# Ficheros
# ============================================================
class ReportGenerator:
    """Escribe los informes de un escaneo en su carpeta, con permisos 600: llevan
    correos y nombres. Todos comparten el mismo sello de tiempo."""

    def __init__(self, output_dir: str = "outputs", dominio: str = None, timestamp: str = None):
        self.output_dir = output_dir
        # Sello europeo (día-mes-año). Se inyecta desde fuera para que todos los
        # archivos del mismo escaneo lleven el mismo.
        self.timestamp = timestamp or datetime.now().strftime("%d-%m-%Y_%Hh%M")
        self.dominio_slug = dominio.replace('.', '_') if dominio else "unknown"
        os.makedirs(output_dir, exist_ok=True)

    def _ruta(self, que: str, ext: str) -> str:
        return f"{self.output_dir}/{self.dominio_slug}_{que}_{self.timestamp}.{ext}"

    def to_json(self, data: Dict, filename: str = None) -> str:
        filename = filename or self._ruta("activos", "json")
        escribir_atomico(filename, json.dumps(data, indent=2, ensure_ascii=False, default=str))
        print(f"[✓] JSON guardado en: {filename}")
        return filename

    def _inventario_csv_con(self, subdomains: List[str]) -> str:
        """Ruta del CSV del inventario de este mismo escaneo si ya trae TODOS estos
        nombres (con sus fuentes, estado e IP); si no, ""."""
        ruta = self._ruta("inventario_activos", "csv")
        try:
            with open(ruta, encoding="utf-8-sig", newline="") as fh:
                hosts = {(f.get("host") or "").lower() for f in csv.DictReader(fh, delimiter=";")}
        except (OSError, csv.Error, UnicodeDecodeError):
            return ""
        return ruta if hosts and {str(s).lower() for s in subdomains} <= hosts else ""

    def to_csv(self, subdomains: List[str], filename: str = None, sources: Dict = None) -> str:
        """Lista de subdominios. No se repite si el CSV del inventario ya los trae todos."""
        ya = "" if filename else self._inventario_csv_con(subdomains)
        if ya:
            print(f"[✓] Subdominios: ya están, con más datos, en {ya}")
            return ya
        filename = filename or self._ruta("subdominios", "csv")
        fh = io.StringIO(newline="")
        writer = csv.writer(fh)
        writer.writerow(['subdominio', 'fecha_deteccion', 'fuentes'])
        for sub in subdomains:
            writer.writerow([sub, self.timestamp, ",".join(_d(sources).get(sub) or []) or "desconocida"])
        escribir_atomico(filename, fh.getvalue().encode("utf-8"))
        print(f"[✓] CSV guardado en: {filename}")
        return filename

    def to_markdown(self, discovery_data: Dict, threat_data: Dict, diagnostics: Dict = None, filename: str = None,
                    changes: Dict = None, recomendaciones: List[Dict] = None) -> str:
        inf = Informe(discovery_data, threat_data, diagnostics, changes, recomendaciones)
        partes = [f"# Informe OSINT de {Cod(inf.domain).md()}",
                  P("IP: ", Cod(_d(threat_data).get("ip_address") or "sin dato"),
                    f". Generado el {datetime.now():%d-%m-%Y %H:%M}.").md()]
        partes += [s.md() for s in inf.portada()]
        partes.append("## Cifras\n\n" + Tabla(["Indicador", "Valor", "Aclaración"], [
            [t, v, "" if nota in ("", estado.TEXTO[estado.OK]) else nota] for t, v, _a, nota in inf.tarjetas()]).md())
        partes += [s.md() for s in inf.detalle()]
        filename = filename or self._ruta("informe", "md")
        escribir_atomico(filename, "\n\n".join(partes) + "\n")
        print(f"[✓] Informe Markdown guardado en: {filename}")
        return filename

    def to_html(self, discovery_data: Dict, threat_data: Dict, diagnostics: Dict = None, filename: str = None,
                changes: Dict = None, recomendaciones: List[Dict] = None) -> str:
        inf = Informe(discovery_data, threat_data, diagnostics, changes, recomendaciones)
        meta = Jun("IP: ", Neg(_d(threat_data).get("ip_address") or "sin dato"),
                   f". Generado el {datetime.now():%d-%m-%Y %H:%M}. ",
                   "Primero lo que hay que hacer; el detalle va plegado debajo.")
        filename = filename or self._ruta("informe", "html")
        escribir_atomico(filename, pagina(f"Informe OSINT de {inf.domain}", meta, inf.portada(), inf.tarjetas(),
                                          inf.detalle(), enlaces.ips_de({"discovery": discovery_data, "threat_intel": threat_data})))
        print(f"[✓] Informe HTML guardado en: {filename}")
        return filename
