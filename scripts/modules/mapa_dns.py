#!/usr/bin/env python3
"""
Mapa DNS en lenguaje llano: qué hay que hacer con cada nombre.

Convierte el inventario + la higiene DNS (datos técnicos) en UNA respuesta por
nombre que pueda leer cualquiera: «correcto», «borrar», «renovar certificado»,
«arreglar», «confirmar», «migrado» o «ya no existe», con una frase que dice por
qué y otra que dice qué hacer.

Las mismas filas alimentan los tres entregables, para que no se contradigan:
  · la sección «Qué hay que hacer» del informe HTML de cada dominio,
  · el Excel de cada dominio  (<dominio>_resumen_dns_<fecha>.xlsx),
  · el Excel y el HTML unificados (scripts/resumen_dns.py).

Un certificado compartido (el comodín del balanceador) que caduca es UNA tarea,
no una por nombre: se agrupa y se cuenta como tal.
"""
from __future__ import annotations

import io
import re
from collections import Counter, OrderedDict
from html import escape
from typing import Dict, List, Optional, Tuple

from . import enlaces, estado
from .cambios_amenazas import TRAMOS_CERT, certificados as certificados_propios, tramo_cert
from .guias import GUIAS
from .utils import escribir_atomico

# código → (orden, qué hacer, color Excel, color web, explicación para cualquiera)
ESTADOS: "OrderedDict[str, Tuple[int, str, str, str, str]]" = OrderedDict([
    ("BORRAR", (1, "Borrar", "F4B6A6", "#e5534b",
                "Nombre muerto: sigue en el DNS pero apunta a algo que ya no existe. Hay que borrar el registro.")),
    ("CERT", (2, "Corregir certificado", "FFD966", "#d4a017",
              "El certificado (el candado del navegador) está caducado, a punto de caducar, mal instalado o es de otro nombre.")),
    ("ARREGLAR", (3, "Arreglar", "F8CBAD", "#e0823d",
                  "Se usa, pero algo falla: el servicio no responde, no tiene HTTPS o publica una dirección interna.")),
    ("REVISAR", (4, "Confirmar si se usa", "FFF2CC", "#b08800",
                 "No está claro si alguien lo sigue usando. Preguntar al responsable: si no se usa, se borra.")),
    ("MIGRADO", (5, "Nada por ahora (migrado)", "DDEBF7", "#4a90d9",
                 "Ya redirige al dominio nuevo. Se mantiene mientras haya enlaces antiguos; se borrará al acabar la migración.")),
    ("OK", (6, "Nada (correcto)", "C6E0B4", "#3fa55b",
            "En uso y funcionando. No hay que tocarlo.")),
    ("NO_EXISTE", (7, "Nada (ya no existe)", "D9D9D9", "#8b949e",
                   "Ya está borrado del DNS. Solo aparece porque quedó apuntado en listas o registros históricos.")),
])
ACCIONABLES = ("BORRAR", "CERT", "ARREGLAR", "REVISAR")
PRIORIDADES = {"URGENTE": 0, "ALTA": 1, "MEDIA": 2, "BAJA": 3, "": 4}
NOMBRE_PRIORIDAD = {"URGENTE": "Crítica", "ALTA": "Alta", "MEDIA": "Media", "BAJA": "Baja"}     # la escala de todos los Excel
_DE_PLAZO = {"HOY": "URGENTE", "ESTA SEMANA": "ALTA", "ESTE MES": "MEDIA", "CUANDO SE PUEDA": "BAJA"}
COLOR_PRIORIDAD = {"URGENTE": "FF7C80", "ALTA": "F8CBAD", "MEDIA": "FFE699", "BAJA": "E7E6E6"}
ENTORNOS = {"produccion": "Producción", "desarrollo": "Pruebas / desarrollo",
            "preproduccion": "Preproducción", "": "—"}
WEB = {
    "ok": "Responde bien", "redirige": "Redirige a otra página nuestra",
    "migrado": "Redirige al dominio nuevo", "redirige_fuera": "Redirige a un dominio ajeno",
    "sin_backend": "El balanceador no tiene nada para este nombre",
    "sitio_por_defecto": "Responde lo mismo que un nombre inventado",
    "restringido": "Pide usuario y contraseña", "sin_contenido": "Página no encontrada (404)",
    "caido": "Caído (error del servidor)", "backend_apagado": "Apagado (sin servicio detrás)",
    "solo_http": "Solo sin cifrar (HTTP)", "sin_web": "No tiene web", "": "Sin comprobar", "no_resuelve": "No existe en DNS",
}
# «No resuelve» son cosas distintas: solo el NXDOMAIN dice que el nombre no existe.
SIN_IP = {
    "sin_respuesta": "No se sabe: el DNS no contestó", "sin_registro_a": "Existe en el DNS, pero no es una web",
    "cname_sin_ip": "Es un alias que no lleva a ninguna máquina", "cname_colgante": "Es un alias de algo que ya no existe",
}
# Un certificado que comparten al menos estos nombres se trata como una sola tarea.
MIN_GRUPO_CERT = 4


def _fecha(iso: str) -> str:
    """2026-01-02 → 02-01-2026."""
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})", iso or "")
    return f"{m.group(3)}-{m.group(2)}-{m.group(1)}" if m else (iso or "")


def _dias(n) -> str:
    n = abs(int(n))
    return "1 día" if n == 1 else f"{n} días"


def _dentro_de(n) -> str:
    return "hoy" if n == 0 else f"en {_dias(n)}"


def _cuenta(n: int, uno: str, varios: str) -> str:
    return f"{n} {uno if n == 1 else varios}"


def _mayus(s: str) -> str:
    s = (s or "").strip()
    return s[:1].upper() + s[1:] if s else s


# ============================================================
# Certificado de un nombre
# ============================================================
def certificado(a: Dict, propio: bool = False) -> Dict:
    """Estado del certificado en palabras: {tipo, texto, caduca, dias, cn, emisor}.

    `propio`: lo renovamos nosotros, así que cuenta como «pronto» desde que hay tarea de renovarlo."""
    t = a.get("tls") or {}
    out = {"tipo": "", "texto": "—", "caduca": _fecha(t.get("caduca_el", "")),
           "dias": t.get("dias_restantes"), "cn": t.get("cn", ""), "emisor": t.get("emisor", ""),
           "cubre": t.get("cubre_nombre"), "host": a.get("host", ""), "propio": propio}
    if not a.get("resuelve"):
        return dict(out, caduca="", dias=None)
    if not t.get("comprobado"):
        return dict(out, texto="No se pudo comprobar")
    prob = (t.get("problema") or "").lower()
    dias = t.get("dias_restantes")
    if prob.startswith("caducado"):
        return dict(out, tipo="caducado",
                    texto=f"CADUCADO hace {_dias(dias)} ({out['caduca']})" if dias is not None else "CADUCADO")
    if prob.startswith("caduca ") or not prob and propio and tramo_cert(dias, out["emisor"]):
        return dict(out, tipo="pronto", texto=f"Caduca {_dentro_de(dias)} ({out['caduca']})")
    if "no cubre" in prob:
        return dict(out, tipo="no_cubre", texto=f"No vale para este nombre (es de {t.get('cn') or 'otro nombre'})")
    if "sin tls" in prob or "sin respuesta" in prob:
        return dict(out, tipo="sin_https", texto="Sin HTTPS")
    if prob:
        return dict(out, tipo="otro", texto=_mayus(t.get("problema", "")))
    return dict(out, tipo="ok", texto=f"Válido hasta {out['caduca']}" if out["caduca"] else "Válido")


# ============================================================
# Veredicto en lenguaje llano
# ============================================================
_REVISAR = (
    # Nombres sin servicio web que no se proponen para borrar: primero qué pasa y
    # después cada duda que lo impide.
    ("es el dominio principal", "Es el dominio principal, así que no se propone quitarlo"),
    ("no tiene web", "No tiene página web"),
    ("no se propone borrar", "El servidor no tiene ninguna web para este nombre, pero no hay certeza de que esté muerto"),
    ("tiene otros puertos abiertos (", "La máquina tiene abiertos otros puertos: puede ser una VPN u otro servicio que no es una web"),
    ("otras fuentes ven puertos abiertos", "Desde fuera se ha visto otro puerto abierto en esa máquina: puede ser una VPN u otro servicio que no es una web"),
    ("en el último barrido tenía", "La última vez que se miró tenía otro servicio que no es una web"),
    ("no se han comprobado sus puertos", "Hoy no se ha mirado si tiene otros servicios"),
    ("no se ha podido contrastar", "Hoy no se ha podido contrastar con Shodan qué servicios tiene"),
    ("otros registros dns apuntan a él", "Otro registro DNS depende de este nombre: borrarlo rompería ese otro"),
    ("no se ha consultado el código", "No se ha podido mirar si aparece en nuestro código"),
    ("sin configuración propia", "El servidor responde lo mismo que a un nombre inventado: no tiene nada configurado para él"),
    ("el código lo menciona", "Está en la lista de dominios del código pero el balanceador no lo sirve: alta o baja a medias"),
    ("el nombre sugiere", "Por el nombre parece de pruebas, pero está publicado en el balanceador de producción (o al revés)"),
    ("fuera de la infraestructura conocida", "Apunta a una máquina que no está en nuestro inventario"),
    ("no tiene ninguna ip", "Es un alias de otro nombre que hoy no lleva a ninguna máquina"),
    ("el dns no contestó", "No se pudo comprobar: el DNS no contestó a tiempo"),
    ("no responde a nada", "Existe en el DNS pero la máquina no contesta"),
    ("servicio de terceros", "Depende de un proveedor externo y no responde como debería"),
    ("dominio ajeno", "Redirige a un dominio que no es nuestro"),
    ("aplicación retirada", "La dirección existe pero la página da «no encontrado»"),
)


def _prioridad_cert(c: Dict) -> str:
    """La misma prisa que lleva la tarea de Sistemas (recomendaciones._de_certificados): si cada
    informe pone la suya, el mismo certificado sale «Crítica» en uno y «Alta» en otro."""
    if c["tipo"] == "caducado":
        reciente = c["dias"] is not None and -c["dias"] <= TRAMOS_CERT[0][0]
        plazo = "ESTE MES" if not c.get("vivo", True) else "HOY" if reciente else GUIAS["cert_caducado"]["plazo"]
    elif c["tipo"] == "pronto":
        tramo = tramo_cert(c["dias"], c["emisor"])
        plazo = next((p for tope, _, p in TRAMOS_CERT if tope == tramo), GUIAS["cert_por_caducar"]["plazo"])
    else:
        plazo = GUIAS["cert_cadena"]["plazo"]
    return _DE_PLAZO[plazo]


def _veredicto(cat: str, x: Dict, a: Dict, cert: Dict) -> Tuple[str, str, str, str]:
    """(código, en pocas palabras, qué hacer, prioridad)."""
    motivo = x.get("motivo", "") or ""
    m = motivo.lower()
    accion = _mayus(x.get("accion", ""))
    prod = (a.get("entorno_info") or {}).get("entorno", "") == "produccion"
    est = a.get("estado_web", "")
    detalle = a.get("estado_web_detalle", "") or ""

    if cat in ("ok", "migrados") and cert["propio"] and cert["tipo"] in ("caducado", "pronto") and not _de_otro(cert):
        return "CERT", _frase_cert(cert), _accion_cert(cert), _prioridad_cert(cert)

    if cat in ("inactivos", "sin_comprobar"):       # en los JSON de antes iban juntos
        if "sin a/aaaa" in m:
            return "NO_EXISTE", "Existe en el DNS pero no apunta a ninguna máquina (solo correo o verificación).", "Nada.", ""
        if "no contestó" in m:
            return "REVISAR", "No se pudo comprobar: el DNS no contestó a tiempo.", "Nada: se comprueba en el próximo escaneo.", "BAJA"
        return "NO_EXISTE", "Ya no está en el DNS: se borró o nunca llegó a publicarse.", "Nada.", ""

    if cat == "borrar":
        if a.get("cname_colgante") or "cname colgante" in m:
            destino = (a.get("cnames") or ["?"])[0].rstrip(".")
            if x.get("comodin_dudoso"):
                return ("BORRAR", f"Apunta a un servicio externo que ya no existe ({destino}). Peligro: otra persona podría registrarlo y "
                        f"publicar una web con nuestro nombre. Hay además un comodín ({x['comodin']}) que tampoco lleva a ningún sitio.",
                        f"Borrar cuanto antes el registro {x['comodin']} y, si este nombre tiene registro propio, borrarlo también.", "URGENTE")
            if x.get("comodin"):
                return ("BORRAR", f"El DNS contesta a cualquier nombre con un comodín ({x['comodin']}) que apunta a un servicio que ya no "
                        f"existe ({destino}). Peligro: otra persona podría registrarlo y publicar webs con nuestro nombre.",
                        f"Borrar cuanto antes el registro {x['comodin']}: uno solo quita todos los nombres que dependen de él.", "URGENTE")
            if "riesgo de secuestro" in m and "sin riesgo" not in m:
                return ("BORRAR", f"Apunta a un servicio externo que ya no existe ({destino}). Peligro: otra persona "
                        "podría registrarlo y publicar una web con nuestro nombre.",
                        "Borrar el registro DNS cuanto antes.", "URGENTE")
            return ("BORRAR", f"Apunta a un servicio externo que el proveedor ya retiró ({destino}).",
                    "Borrar el registro DNS.", "MEDIA")
        codigo = re.search(r"\(HTTP (\d+)\)", detalle)
        quien = "El balanceador" if "balanc" in (x.get("donde", "") or "").lower() else "El servidor"
        return ("BORRAR", f"{quien} no lo tiene dado de alta: contesta" + (f" {codigo.group(1)}," if codigo else "")
                + " lo mismo que a un nombre inventado. No da servicio, pero sigue publicado en el DNS"
                + (", y no aparece en ninguna configuración ni repositorio." if "ningún repositorio" in m else "."),
                "Borrar el registro DNS (confirmar antes que nadie lo usa).", "MEDIA")

    if cat == "arreglar" and x.get("www_de"):
        return "ARREGLAR", _mayus(motivo) + ".", _mayus(accion) + ".", "MEDIA"
    if cat == "arreglar":
        if a.get("cname_reclamable") or "riesgo de secuestro" in m:
            rec = a.get("cname_reclamable") or {}
            return ("ARREGLAR", f"Apunta a un recurso de {rec.get('servicio') or 'un proveedor externo'} que ya no existe "
                    f"({rec.get('cname') or '?'}). Peligro: otra persona puede crearlo y publicar una web con nuestro nombre.",
                    "Volver a crear el recurso hoy mismo, o retirar el registro DNS si ya no se usa.", "URGENTE")
        if "ip privada" in m:
            return ("ARREGLAR", f"Publica en Internet una dirección de la red interna ({x.get('ip', '')}). "
                    "No funciona desde fuera y enseña cómo está numerada la red.",
                    "Mover el registro al DNS interno o borrarlo del DNS público.", _DE_PLAZO[GUIAS["ip_privada_dns"]["plazo"]])
        frases, que = [], []
        if est in ("caido", "backend_apagado") or "servicio caído" in m or "sin backend activo" in m:
            frases.append(f"El servicio no responde ({detalle or 'error del servidor'}).")
            que.append("Levantar el servicio, o borrar el registro si ya no se usa.")
        if "sin https" in m:
            frases.append("Solo funciona sin cifrar (HTTP): no tiene HTTPS.")
            que.append("Publicarlo por HTTPS con un certificado.")
        prioridad = "ALTA" if prod else "MEDIA"
        if cert["tipo"] in ("caducado", "pronto", "no_cubre", "otro"):
            frases.append(_frase_cert(cert))
            que.append(_accion_cert(cert))
            if len(frases) == 1:
                return "CERT", frases[0], que[0], _prioridad_cert(cert)
            prioridad = min(prioridad, _prioridad_cert(cert), key=PRIORIDADES.get)
        if frases:
            return "ARREGLAR", " ".join(frases), " ".join(que), prioridad
        return "ARREGLAR", _mayus(motivo), accion, prioridad

    if cat == "revisar":
        frases = [frase for clave, frase in _REVISAR if clave in m]
        if cert["tipo"] in ("caducado", "no_cubre") and "certificado" in m:
            frases.append(_frase_cert(cert).rstrip("."))
        return "REVISAR", (". ".join(frases) + ".") if frases else _mayus(motivo), accion or "Confirmar si sigue en uso.", "BAJA"

    if cat == "migrados":
        destino = re.search(r"\((https?://[^)]+)\)", motivo)
        return ("MIGRADO", "Redirige al dominio nuevo" + (f" ({destino.group(1)})." if destino else "."),
                "Nada: es el dominio principal, conviene conservarlo." if "dominio principal" in (x.get("accion") or "")
                else "Nada por ahora. Borrar cuando termine la migración.", "")

    # ok
    if "no productivo apagado" in m:
        frase = "Entorno de pruebas apagado ahora mismo. Es normal: no hay nada expuesto."
    elif "servicio de terceros" in m:
        frase = "Servicio de correo / Microsoft 365: funciona como debe (no es una web)."
    elif m.startswith("en uso: declarado"):
        frase = ("En uso: está en la configuración del servidor de pruebas." if "cualquier nombre" in m else
                 "En uso: está en la configuración del balanceador. Es una API o una conexión entre equipos, no una web.")
    elif est == "restringido":
        frase = "En uso: pide usuario y contraseña."
    elif est == "redirige":
        frase = "En uso: redirige a otra página nuestra."
    else:
        titulo = re.search(r"\((.+)\)", motivo)
        titulo = titulo.group(1).strip() if titulo and est == "ok" else ""
        frase = f"En uso: contesta {titulo}." if re.match(r"HTTP 4\d\d\b", titulo) else \
            "En uso y funcionando" + (f" («{titulo}»)." if titulo else ".")
    return "OK", frase, "Nada.", ""


# Lo que toca hacer con un certificado: «renovar» solo cuando es la fecha lo que falla.
ETIQUETAS_CERT = ("Renovar certificado", "Instalar el certificado nuevo", "Poner otro certificado", "Completar el certificado", "Revisar el certificado")


def cubre(cn: str, host: str) -> bool:
    """Si un certificado de `cn` vale para `host`. El asterisco solo cubre un nivel."""
    cn, host = cn.lower(), host.lower()
    return bool(cn) and (cn == host or cn.startswith("*.") and host.partition(".")[2] == cn[2:])


def _de_otro(c: Dict) -> bool:
    return c["tipo"] == "no_cubre" or c["tipo"] in ("caducado", "pronto") and c.get("cubre") is False


def _etiqueta_cert(c: Dict) -> str:
    if _de_otro(c) or "autofirmado" in c["texto"].lower() or "autoridad no reconocida" in c["texto"].lower():
        return ETIQUETAS_CERT[2]
    if c["tipo"] in ("caducado", "pronto"):
        return ETIQUETAS_CERT[1 if c.get("nuevo") else 0]
    return ETIQUETAS_CERT[3 if "cadena incompleta" in c["texto"].lower() else 4]


def _frase_cert(c: Dict) -> str:
    if _de_otro(c):
        frase = f"El servidor entrega el certificado de «{c['cn'] or 'otro nombre'}», que no vale para este nombre: el navegador da error."
        if c["cn"].startswith("*.") and c.get("host", "").endswith(c["cn"][1:]):
            frase += " El asterisco solo cubre un nivel."
        return frase + (f" Además está caducado desde el {c['caduca']}." if c["tipo"] == "caducado" else "") + " Renovar ese no lo arregla."
    if c["tipo"] == "caducado":
        return f"El certificado caducó el {c['caduca']}" + (f" (hace {_dias(c['dias'])})." if c["dias"] is not None else ".") \
            + " Los navegadores avisan de «sitio no seguro»." \
            + (f" Ya hay uno nuevo (hasta el {c['nuevo']}) en otros servidores, pero en este no se ha cambiado." if c.get("nuevo") else "")
    if c["tipo"] == "pronto":
        return f"El certificado caduca el {c['caduca']} ({_dentro_de(c['dias'])})." \
            + (f" Ya hay uno nuevo (hasta el {c['nuevo']}) en otros servidores, pero en este no se ha cambiado." if c.get("nuevo") else "")
    if "cadena incompleta" in c["texto"].lower():
        return (("El certificado es válido" + (f" hasta el {c['caduca']}" if c["caduca"] else "") + ": no es un problema de fecha. ")
                + "El servidor lo entrega incompleto: falta el intermedio, el fichero que lo une con la autoridad que lo emitió"
                + (f" ({c['emisor']})" if c["emisor"] else "") + ". El navegador suele abrir la web igual, pero aplicaciones, "
                "integraciones y monitores pueden rechazarla.")
    return c["texto"] + "."


def _accion_cert(c: Dict) -> str:
    """Cómo se arregla. `c["expuesto"]` y `c["evitar"]`: la clave de ese certificado está en el código (dónde se cuenta)."""
    if _de_otro(c):
        padre = c.get("host", "").partition(".")[2]
        ejemplo = f" (por ejemplo, uno de «*.{padre}»)" if padre.count(".") else ""
        return (f"Instalar en ese servidor un certificado que incluya este nombre{ejemplo}, o borrar el registro si ya no se usa."
                + (f" No poner el actual de «{c['evitar'][0]}»: su clave está en el código ({c['evitar'][1]})." if c.get("evitar") else ""))
    if c["tipo"] in ("caducado", "pronto"):
        if c.get("nuevo") and c.get("nuevo_expuesto"):
            return f"Instalar aquí uno emitido con otra clave: la del nuevo que ya hay está en el código ({c['nuevo_expuesto']})."
        if c.get("nuevo"):
            return f"Instalar aquí el nuevo de «{c['cn']}», sin pedir otro." \
                + ("" if "nuevo_expuesto" in c else " Mirar antes en las recomendaciones que su clave no esté expuesta.")
        return f"Renovar el certificado «{c['cn']}»." if c["cn"] else "Renovar el certificado."
    if c["tipo"] == "otro":
        # El certificado vale para el nombre: emitir otro no arregla la cadena.
        texto = c["texto"].lower()
        if "cadena incompleta" in texto:
            de = f" de {c['emisor']}" if c["emisor"] else ""
            if c.get("expuesto"):
                return (f"Este certificado hay que cambiarlo de todas formas, porque su clave está en el código ({c['expuesto']}). "
                        f"Al instalar el que lo sustituya, poner también los intermedios{de} (fichero «fullchain»; en Plesk, la casilla «Certificado CA»).")
            return (f"Añadir en ese servidor los intermedios{de}: instalar el fichero «fullchain» o, en Plesk, rellenar la casilla "
                    "«Certificado CA». No hace falta pedir otro certificado.")
        if "autofirmado" in texto or "autoridad no reconocida" in texto:
            return "Sustituir el certificado por uno de una autoridad reconocida."
        return "Revisar cómo está instalado el certificado."
    return "Instalar un certificado que incluya este nombre (o borrar el registro si ya no se usa)."


def completar_cert(c: Dict, nuevos: Dict[str, str], expuestos: Optional[Dict[Tuple[str, str], str]]) -> Dict:
    """Añade a un certificado lo que se sabe de los demás: si ya hay uno nuevo y si alguna clave está en el código.

    `nuevos`: {cn: caducidad} de los que se sirven en vigor. `expuestos`: {(cn, caducidad): dónde se cuenta}, o None si no se sabe."""
    nuevo = nuevos.get(c["cn"], "") if c["tipo"] in ("caducado", "pronto") else ""
    if nuevo and nuevo != c["caduca"]:
        c = dict(c, nuevo=nuevo, **({} if expuestos is None else {"nuevo_expuesto": expuestos.get((c["cn"], nuevo), "")}))
    if expuestos:
        evitar = next(((cn, sitio) for (cn, _), sitio in expuestos.items() if cubre(cn, c["host"])), None)
        c = dict(c, expuesto=expuestos.get((c["cn"], c["caduca"]), ""), evitar=evitar)
    return c


def _declarado(x: Dict, consultado: bool) -> str:
    if x.get("declarado"):
        return ("Sí, en la configuración: " if x.get("declarado_en_config") else "Solo mencionado en: ") + x["declarado"]
    return "No aparece en ningún repositorio" if consultado else ""


# ============================================================
# Filas
# ============================================================
# Lo que se puede quitar del DNS, de lo más claro a lo que hay que preguntar.
LIMPIEZA = ("Borrar", "Pasar al DNS interno", "Redirigir o borrar", "Preguntar antes de borrar")


def limpieza(codigo: str, x: Dict, a: Dict) -> str:
    """Qué hacer con el nombre en una limpieza del DNS, o "" si no es candidato.

    «Confirmar si se usa» mezcla nombres sin nada detrás con webs que funcionan y solo tienen un
    nombre raro: aquí entran los primeros. Lo confirmado en uso no entra nunca."""
    m = (x.get("motivo") or "").lower()
    if x.get("en_uso"):
        return ""
    if codigo == "BORRAR":
        return LIMPIEZA[0]
    if codigo == "ARREGLAR" and "ip privada" in m:
        return LIMPIEZA[1]
    if x.get("www_de"):
        return LIMPIEZA[2]
    if codigo == "REVISAR" and (a.get("estado_web") in ("sin_backend", "sitio_por_defecto") or "no responde a nada" in m
                                or "no tiene ninguna ip" in m) and "es el dominio principal" not in m:
        return LIMPIEZA[3]
    return ""


def antes_de_quitar(que: str, x: Dict, a: Dict) -> str:
    """Qué hay que comprobar antes de tocar el registro, para no cortar algo que se usa."""
    if que == LIMPIEZA[0]:
        return "Avisar al equipo por si alguien lo usa. No se ha encontrado nada que dependa de él."
    if que == LIMPIEZA[1]:
        return "Crearlo primero en la zona interna: puede que lo usen máquinas de dentro."
    if que == LIMPIEZA[2]:
        return _mayus(x.get("accion") or "") + "."
    if que != LIMPIEZA[3]:
        return ""
    if a.get("estado_web") == "sitio_por_defecto":
        return ("Mirar en la máquina si recibe conexiones con ese nombre: una API o unos equipos conectados no se ven desde la web, "
                "y al borrarlo se cortarían.")
    if a.get("estado_web") == "sin_backend":
        return "Preguntar si se está dando de alta. Si sobra, quitarlo también del código."
    if a.get("estado_dns") == "cname_sin_ip":
        return "Mirar si el servicio al que apunta sigue contratado."
    return "Mirar si la máquina existe todavía y para qué era."


def construir(inventario: Dict, higiene: Dict, dominio: str = "", expuestos: Optional[Dict[Tuple[str, str], str]] = None) -> List[Dict]:
    """Una fila por nombre, con el veredicto en lenguaje llano. `expuestos`: ver `completar_cert`."""
    dominio = dominio or higiene.get("dominio") or inventario.get("dominio", "")
    por_host = {a["host"]: a for a in inventario.get("activos", []) or []}
    consultado = bool((higiene.get("resumen") or {}).get("codigo_consultado"))
    nuevos = set((higiene.get("comparativa") or {}).get("nuevos", []))
    hay_anterior = bool((higiene.get("comparativa") or {}).get("disponible"))
    consulta = higiene.get("consulta") or {}
    parcial = "" if consulta.get("estado") == estado.OK else consulta.get("motivo") or "la comprobación no fue completa"
    nuevos_cert: Dict[str, str] = {}
    for t in sorted((a.get("tls") or {} for a in por_host.values()), key=lambda t: t.get("caduca_el") or ""):
        if t.get("cn") and (t.get("dias_restantes") or 0) > TRAMOS_CERT[-1][0]:
            nuevos_cert[t["cn"]] = _fecha(t["caduca_el"])
    propios = {h for c in certificados_propios({**inventario, "dominio": inventario.get("dominio") or dominio}) for h in c["hosts"]}
    # La prisa es del certificado: con que un nombre vivo lo sirva, corre en todos.
    vivos = {(t.get("cn"), t.get("caduca_el")) for a in por_host.values() if a.get("estado_web") != "sin_backend"
             for t in [a.get("tls") or {}]}
    filas: List[Dict] = []
    for cat, lista in (higiene.get("acciones") or {}).items():
        if cat == "inventariar":
            continue
        for x in lista:
            a = por_host.get(x["host"], {})
            tls = a.get("tls") or {}
            cert = completar_cert(certificado(a, x["host"] in propios), nuevos_cert, expuestos)
            cert["vivo"] = (tls.get("cn"), tls.get("caduca_el")) in vivos
            codigo, frase, que, prioridad = _veredicto(cat, x, a, cert)
            if x.get("en_uso"):
                # Confirmado en uso por la casa: fuera cualquier «o borrar el registro».
                que = re.sub(r",? ?\(?o borrar(lo)?[^.)]*\)?", "", que).strip()
                if "no borrar" not in que.lower():
                    que = f"{que} No borrar el registro: está en uso ({x['en_uso']}).".strip()
            if a.get("es_tercero") and codigo == "OK" and cert["tipo"] in ("no_cubre", "sin_https", "otro"):
                cert = dict(cert, tipo="", texto="Lo gestiona el proveedor")
            ent = (a.get("entorno_info") or {}).get("entorno", x.get("entorno", ""))
            filas.append({
                "dominio": dominio, "host": x["host"], "codigo": codigo,
                "que_hacer": _etiqueta_cert(cert) if codigo == "CERT" else ESTADOS[codigo][1], "prioridad": prioridad,
                "frase": frase, "accion": que,
                "entorno": ENTORNOS.get(ent, _mayus(ent)) or "Sin determinar",
                "donde": x.get("donde", "") if a.get("resuelve") or a.get("cnames") else "—",
                "ip": x.get("ip", ""),
                "cname": ((a.get("cnames") or [""])[0] or "").rstrip("."), "region": a.get("region") or "",
                "limpieza": (quitar := limpieza(codigo, x, a)), "antes": antes_de_quitar(quitar, x, a),
                "web": (SIN_IP.get(a.get("estado_dns", "")) if a.get("estado_web") == "no_resuelve" else "")
                       or WEB.get(a.get("estado_web", ""), a.get("estado_web", "")),
                "sin_dns": cat in ("inactivos", "sin_comprobar") and codigo == "REVISAR", "higiene_parcial": parcial,
                "cert": cert, "cert_texto": cert["texto"],
                "declarado": _declarado(x, consultado),
                "nuevo": "Sí" if x["host"] in nuevos and hay_anterior else "",
                "primera_vez": _fecha((a.get("primera_vez") or "")[:10]),
                "fuentes": ", ".join(a.get("fuentes") or []),
                # Lo que funciona trae de motivo «ok»: si aun así hay que cambiarle el certificado, lo cuenta la nota.
                "tecnico": codigo == "CERT" and cat in ("ok", "migrados") and x.get("nota") or x.get("motivo", ""),
                "tercero": bool(a.get("es_tercero")),
                "certeza": ("" if codigo != "BORRAR" else
                            "Seguro: el destino ya no existe" if a.get("cname_colgante")
                            else "Probable: confirmar antes con el equipo"),
                "grupo_cert": "",
            })
    _agrupar_certificados(filas)
    filas.sort(key=lambda f: (ESTADOS[f["codigo"]][0], PRIORIDADES[f["prioridad"]], f["host"]))
    return filas


def _clave_cert(f: Dict) -> Tuple[str, str, str]:
    c = f["cert"]
    return (f["dominio"], c["cn"], c["caduca"])


def _agrupar_certificados(filas: List[Dict]) -> None:
    """Marca los nombres cuyo ÚNICO problema es un certificado compartido que caduca."""
    grupos = Counter(_clave_cert(f) for f in filas
                     if f["codigo"] == "CERT" and f["cert"]["tipo"] in ("caducado", "pronto") and not _de_otro(f["cert"]))
    for f in filas:
        if f["codigo"] == "CERT" and f["cert"]["tipo"] in ("caducado", "pronto") \
                and not _de_otro(f["cert"]) and grupos[_clave_cert(f)] >= MIN_GRUPO_CERT:
            f["grupo_cert"] = "|".join(_clave_cert(f))


def grupos_certificado(filas: List[Dict]) -> List[Dict]:
    """Certificados compartidos con problema: una tarea por certificado."""
    out: "OrderedDict[str, Dict]" = OrderedDict()
    for f in filas:
        if not f["grupo_cert"]:
            continue
        c = f["cert"]
        g = out.setdefault(f["grupo_cert"], {
            "clave": f["grupo_cert"], "dominio": f["dominio"], "cn": c["cn"], "caduca": c["caduca"],
            "dias": c["dias"], "tipo": c["tipo"], "emisor": c["emisor"], "hosts": [], "donde": Counter(),
            "prioridad": "MEDIA", "cert": c, "que_hacer": f["que_hacer"]})
        g["hosts"].append(f["host"])
        g["donde"][f["donde"]] += 1
        if PRIORIDADES[f["prioridad"]] < PRIORIDADES[g["prioridad"]]:
            g["prioridad"] = f["prioridad"]
    for g in out.values():
        g["donde"] = ", ".join(d for d, _ in g["donde"].most_common(3))
        g["frase"] = (f"El certificado «{g['cn']}» "
                      + (f"caducó el {g['caduca']} (hace {_dias(g['dias'])})" if g["tipo"] == "caducado"
                         else f"caduca el {g['caduca']} ({_dentro_de(g['dias'])})")
                      + f". Lo usan {len(g['hosts'])} nombres"
                      + (": cuando caduque, todos darán error de seguridad a la vez." if g["tipo"] == "pronto"
                         else ": todos dan ya error de seguridad."))
        g["accion"] = (f"{_accion_cert(g['cert'])} Está en {g['donde'] or 'el servidor'}." if g["cert"].get("nuevo") else
                       f"Renovar el certificado «{g['cn']}» e instalarlo en {g['donde'] or 'el servidor'}. Una sola renovación arregla los {len(g['hosts'])}.")
    return sorted(out.values(), key=lambda g: (PRIORIDADES[g["prioridad"]], g["dias"] if g["dias"] is not None else 0))


def inventario_certificados(filas: List[Dict]) -> List[Dict]:
    """Todos los certificados propios vistos, del que antes caduca al que más dura."""
    out: Dict[Tuple, Dict] = {}
    for f in filas:
        c = f["cert"]
        if f["tercero"] or not c["cn"] or not c["caduca"]:
            continue
        g = out.setdefault((c["cn"], c["caduca"], c["emisor"]), {
            "cn": c["cn"], "caduca": c["caduca"], "emisor": c["emisor"], "dias": c["dias"],
            "hosts": [], "no_vale": [], "dominios": set(), "donde": Counter()})
        g["expuesto"] = c.get("expuesto") or ""
        g["nuevo"] = g.get("nuevo") or c.get("nuevo") or ""
        g["nuevo_expuesto"] = g.get("nuevo_expuesto") or c.get("nuevo_expuesto") or ""
        (g["no_vale"] if _de_otro(c) else g["hosts"]).append(f["host"])
        g["dominios"].add(f["dominio"])
        g["donde"][f["donde"]] += 1
    for g in out.values():
        d = g["dias"]
        g["estado"] = ("CADUCADO" if d is not None and d < 0 else
                       "Caduca pronto" if tramo_cert(d, g["emisor"]) else "Válido")
        g["donde"] = ", ".join(x for x, _ in g["donde"].most_common(3))
        g["dominios"] = ", ".join(sorted(g["dominios"]))
    return sorted(out.values(), key=lambda g: g["dias"] if g["dias"] is not None else 9999)


def tareas(filas: List[Dict]) -> List[Dict]:
    """Lista de trabajo: lo accionable, con los certificados compartidos como una sola tarea."""
    out = [{"prioridad": g["prioridad"], "codigo": "CERT", "que_hacer": g["que_hacer"],
            "host": f"{len(g['hosts'])} nombres de {g['dominio']} (certificado {g['cn']})",
            "frase": g["frase"], "accion": g["accion"], "entorno": "Varios", "donde": g["donde"],
            "cert_texto": ("CADUCADO" if g["tipo"] == "caducado" else "Caduca") + f" el {g['caduca']}",
            "dominio": g["dominio"], "tecnico": ", ".join(g["hosts"]), "declarado": "", "grupo": g["clave"]}
           for g in grupos_certificado(filas)]
    out += [dict(f, grupo="") for f in filas if f["codigo"] in ACCIONABLES and not f["grupo_cert"]]
    out.sort(key=lambda t: (PRIORIDADES[t["prioridad"]], ESTADOS[t["codigo"]][0], t["dominio"], t["host"]))
    return out


# Tipos de recomendación que hablan de cada clase de tarea.
_TIPOS_TAREA = {"BORRAR": ("dns_borrar", "servicio_abandonado"), "REVISAR": ("servicio_abandonado",),
                "CERT": ("cert_caducado", "cert_por_caducar", "cert_cadena"),
                "ARREGLAR": ("servicio_caido", "www_sin_destino", "ip_privada_dns", "cert_caducado", "cert_por_caducar", "cert_cadena")}


def seguimiento(lista: List[Dict], output_dir: Optional[str]) -> List[Tuple[str, str, str, str]]:
    """(estado, responsable, comentario, clave) de cada tarea según hallazgos.json, que es donde
    se apuntan. Sin entrada todavía, «abierto»; si el fichero no se puede leer, se dice."""
    from . import hallazgos
    try:
        est = hallazgos.cargar(output_dir) if output_dir else hallazgos.vacio()
        hallazgos.sanear(est)
    except hallazgos.EstadoIlegible:
        return [("sin datos (hallazgos.json no se puede leer)", "", "", "")] * len(lista)
    entradas = [(h, {str(x).split(" → ")[0] for x in [*(h.get("elementos") or []), *(h.get("hosts") or []),
                                                      *(n for o in h.get("origen") or [] for n in o.get("hosts") or [])]})
                for h in est["hallazgos"].values()]
    out = []
    for t in lista:
        nombres = set(t["tecnico"].split(", ")) if t.get("grupo") else {t["host"]}
        tipos = _TIPOS_TAREA[t["codigo"]]
        # Lo resuelto va detrás: si la tarea sale hoy es que el problema sigue o ha vuelto. Y lo
        # apartado (aceptado, falso positivo), detrás de lo pendiente: no tapa otro problema del nombre.
        h = min((h for h, hosts in entradas if h.get("tipo") in tipos and nombres & hosts), default=None,
                key=lambda h: (h["estado"] == hallazgos.RESUELTO, h["estado"] in hallazgos.APARTADOS,
                               tipos.index(h["tipo"]), h["clave"]))
        out.append((*hallazgos.para_tarea(h), h["clave"]) if h else (hallazgos.ABIERTO, "", "", ""))
    return out


def cifras_certificados(filas: List[Dict]) -> Dict:
    """Las cifras de certificados, contadas una sola vez y con lo que mide cada una.

    Cada informe daba la suya (una en las tarjetas, otra en el mapa, otra en una pestaña)
    y todas eran ciertas: contaban cosas distintas sin decirlo.
    """
    malos = ("caducado", "pronto", "no_cubre", "otro")
    con_problema = [f for f in filas if f["cert"]["tipo"] in malos and not f["tercero"]
                    and f["codigo"] != "NO_EXISTE"]
    tarea = [f for f in con_problema if f["codigo"] in ("CERT", "ARREGLAR")]
    out = {"nombres": len(con_problema), "a_corregir": len(tarea),
           "resto": len(con_problema) - len(tarea),
           "tareas": sum(1 for f in tarea if not f["grupo_cert"]) + len({f["grupo_cert"] for f in tarea if f["grupo_cert"]}),
           "terceros": sum(1 for f in filas if f["tercero"] and f["cert"]["tipo"] in malos)}
    out["texto"] = (f"{_cuenta(out['nombres'], 'nombre propio tiene', 'nombres propios tienen')} un problema de certificado: "
                    f"{_cuenta(out['a_corregir'], 'hay que corregirlo', 'hay que corregirlos')} ({_cuenta(out['tareas'], 'tarea', 'tareas')}) y "
                    f"{_cuenta(out['resto'], 'es un nombre por borrar, confirmar o migrado', 'son nombres por borrar, confirmar o migrados')}")
    return out


def _nada_que_borrar(filas: List[Dict]) -> str:
    """Solo se afirma que no queda nada muerto si la higiene de todos los dominios se comprobó entera."""
    motivos: Dict[str, str] = {}
    for f in filas:
        motivos[f["dominio"]] = (motivos.get(f["dominio"]) or f.get("higiene_parcial", "la comprobación no fue completa")
                                 or ("el DNS no contestó por algún nombre" if f.get("sin_dns") else ""))
    parciales = {d: m for d, m in motivos.items() if m}
    if filas and not parciales:
        return "No queda ningún nombre muerto por borrar."
    distintos = list(dict.fromkeys(parciales.values()))
    porque = (": " + distintos[0] if len(distintos) == 1 and len(parciales) == len(motivos) else
              ": " + "; ".join(f"{d} ({m})" for d, m in parciales.items()) if parciales else "")
    return f"Ningún nombre propuesto para borrar, pero no se puede descartar que los haya{porque}."


def resumen(filas: List[Dict]) -> Dict:
    """Cifras y frases de cabecera, calculadas desde las mismas filas de las tablas."""
    dominios = list(OrderedDict.fromkeys(f["dominio"] for f in filas))
    por = {d: Counter(f["codigo"] for f in filas if f["dominio"] == d) for d in dominios}
    total = Counter(f["codigo"] for f in filas)
    grupos = grupos_certificado(filas)
    cert_sueltos = sum(1 for f in filas if f["codigo"] == "CERT" and not f["grupo_cert"])
    lista = tareas(filas)
    urgentes = [t for t in lista if t["prioridad"] in ("URGENTE", "ALTA")]
    mudos = sum(1 for f in filas if f.get("sin_dns"))
    vivos = len(filas) - total["NO_EXISTE"] - mudos
    frases = []
    frases.append(f"{'Se ha' if len(filas) == 1 else 'Se han'} revisado {_cuenta(len(filas), 'nombre', 'nombres')}: "
                  f"{_cuenta(vivos, 'existe', 'existen')} hoy en el DNS y "
                  f"{_cuenta(total['NO_EXISTE'], 'ya estaba borrado', 'ya estaban borrados')}."
                  + (f" De {mudos} no se sabe si {'existe' if mudos == 1 else 'existen'}: el DNS no contestó." if mudos else ""))
    por_caducar = sum(1 for f in filas if f["codigo"] == "CERT" and f["cert"]["tipo"] == "pronto" and not _de_otro(f["cert"]))
    frases.append(f"{_cuenta(total['OK'] + total['MIGRADO'] + por_caducar, 'funciona', 'funcionan')} hoy con normalidad"
                  + (f" ({_cuenta(total['MIGRADO'], 'de ellos ya redirige', 'de ellos ya redirigen')} al dominio nuevo)."
                     if total["MIGRADO"] else "."))
    if total["BORRAR"]:
        seguros = sum(1 for f in filas if f["codigo"] == "BORRAR" and f["certeza"].startswith("Seguro"))
        frases.append(f"{'Queda' if total['BORRAR'] == 1 else 'Quedan'} {_cuenta(total['BORRAR'], 'nombre muerto', 'nombres muertos')} "
                      f"por borrar: {_cuenta(seguros, 'seguro', 'seguros')} y "
                      f"{_cuenta(total['BORRAR'] - seguros, 'probable', 'probables')}, que conviene confirmar antes con el equipo.")
    else:
        frases.append(_nada_que_borrar(filas))
    if grupos or cert_sueltos:
        partes = []
        for g in grupos:
            partes.append(f"el certificado «{g['cn']}» "
                          + (f"caducó el {g['caduca']}" if g["tipo"] == "caducado"
                             else f"caduca el {g['caduca']} ({_dentro_de(g['dias'])})")
                          + f" y lo usan {len(g['hosts'])} nombres")
        if cert_sueltos:
            partes.append(f"{_cuenta(cert_sueltos, 'nombre', 'nombres')} con un certificado propio que renovar o corregir")
        frases.append("Certificados: " + "; ".join(partes) + ".")
    if total["ARREGLAR"]:
        frases.append(f"{_cuenta(total['ARREGLAR'], 'servicio en uso tiene', 'servicios en uso tienen')} un fallo que arreglar.")
    dudosos = total["REVISAR"] - mudos
    if dudosos:
        frases.append(f"{_cuenta(dudosos, 'nombre es dudoso', 'nombres son dudosos')}: hay que confirmar con su responsable si se "
                      f"{'sigue' if dudosos == 1 else 'siguen'} usando.")
    return {"dominios": dominios, "por_dominio": por, "total": total, "grupos_cert": grupos,
            "cert_sueltos": cert_sueltos, "tareas": lista, "urgentes": urgentes, "frases": frases,
            "n_tareas": len(lista), "certificados": cifras_certificados(filas)}


# ============================================================
# HTML (bloque reutilizable: informe individual y página unificada)
# ============================================================
_CSS = """
.mapa{--m-panel:var(--panel,#fff);--m-panel2:var(--panel2,#f6f8fa);--m-border:var(--border,#d0d7de);--m-txt:var(--txt,#1f2328);--m-muted:var(--muted,#656d76)}
.mapa .m-lead{font-size:16px;line-height:1.6;margin:0 0 14px}
.mapa .m-lead li{margin:2px 0}
.mapa .m-tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:14px 0}
.mapa .m-tile{all:unset;box-sizing:border-box;cursor:pointer;display:flex;flex-direction:column;justify-content:flex-start;text-align:left;background:var(--m-panel2);border:1px solid var(--m-border);border-top:4px solid var(--c);border-radius:10px;padding:10px 12px}
.mapa .m-tile:hover,.mapa .m-tile:focus-visible{outline:2px solid var(--c)}
.mapa .m-tile.on{background:color-mix(in srgb,var(--c) 18%,var(--m-panel2));outline:2px solid var(--c)}
.mapa .m-tile .n{font-size:26px;font-weight:700;line-height:1.1;color:var(--m-txt)}
.mapa .m-tile .t{font-size:13px;font-weight:600;color:var(--m-txt);margin-top:2px}
.mapa .m-tile .s{font-size:11.5px;color:var(--m-muted);margin-top:3px;line-height:1.35}
.mapa .m-urg{border:1px solid var(--m-border);border-left:5px solid #e5534b;border-radius:10px;background:var(--m-panel2);padding:12px 16px;margin:14px 0}
.mapa .m-urg h3{margin:0 0 8px;font-size:15px;color:var(--m-txt)}
.mapa .m-urg ol{margin:0;padding-left:20px}
.mapa .m-urg li{margin:6px 0;font-size:14px}
.mapa .m-urg .q{color:var(--m-muted)}
.mapa .m-bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:12px 0}
.mapa .m-bar input,.mapa .m-bar select{background:var(--m-panel);color:var(--m-txt);border:1px solid var(--m-border);border-radius:8px;padding:8px 10px;font-size:14px}
.mapa .m-bar input{flex:1;min-width:220px}
.mapa .m-cuenta{color:var(--m-muted);font-size:13px}
.mapa table{width:100%;border-collapse:collapse;font-size:13.5px}
.mapa th{text-align:left;padding:8px 10px;border-bottom:2px solid var(--m-border);color:var(--m-muted);font-size:12px;text-transform:uppercase;letter-spacing:.03em;white-space:nowrap;position:sticky;top:0;background:var(--m-panel)}
.mapa td{padding:8px 10px;border-bottom:1px solid var(--m-border);vertical-align:top;color:var(--m-txt)}
.mapa td.h{min-width:200px}.mapa td.h b{font-weight:500;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;word-break:break-all}.mapa td.h .m-sub{white-space:nowrap}
.mapa .m-pill{display:inline-block;white-space:nowrap;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:600;border:1px solid var(--c);background:color-mix(in srgb,var(--c) 20%,transparent);color:var(--m-txt)}
.mapa .m-pri{display:inline-block;font-size:10.5px;font-weight:700;border-radius:4px;padding:1px 6px;margin-top:4px;background:#e5534b;color:#fff}
.mapa .m-pri.ALTA{background:#e0823d}.mapa .m-pri.MEDIA{background:#b08800}.mapa .m-pri.BAJA{background:#8b949e}
.mapa .m-acc{color:var(--m-txt);font-weight:600}
.mapa details{margin-top:4px}.mapa summary{cursor:pointer;color:var(--m-muted);font-size:12px}
.mapa details div{color:var(--m-muted);font-size:12px;margin-top:4px;word-break:break-word}
.mapa .m-sub{color:var(--m-muted);font-size:12px}
.mapa .m-wrap{overflow-x:auto;max-height:80vh;overflow-y:auto;border:1px solid var(--m-border);border-radius:10px}
.mapa tr.oculto{display:none}
.mapa .m-leyenda{font-size:13px;color:var(--m-muted);margin-top:14px}
.mapa .m-leyenda dt{font-weight:600;color:var(--m-txt);margin-top:6px}
.mapa .m-leyenda dd{margin:0 0 0 0}
@media print{.mapa .m-bar,.mapa .m-tiles{display:none}.mapa .m-wrap{max-height:none;overflow:visible}.mapa tr.oculto{display:table-row}}
"""

_JS = """
(function(){
  var raiz=document.currentScript.closest('.mapa');if(!raiz)return;
  var filas=[].slice.call(raiz.querySelectorAll('tbody tr'));
  var tiles=[].slice.call(raiz.querySelectorAll('.m-tile'));
  var busca=raiz.querySelector('.m-busca'),dom=raiz.querySelector('.m-dom'),cuenta=raiz.querySelector('.m-cuenta');
  var vista='ACCION';
  function aplica(){
    var q=(busca.value||'').toLowerCase().trim(),d=dom?dom.value:'',n=0;
    filas.forEach(function(tr){
      var e=tr.dataset.e,grupo=tr.dataset.grupo==='1',miembro=tr.dataset.miembro==='1',ok;
      if(vista==='ACCION')ok=tr.dataset.acc==='1'&&!miembro;
      else if(vista==='TODO')ok=!grupo;
      else ok=e===vista&&!grupo;
      if(ok&&d&&tr.dataset.d!==d)ok=false;
      if(ok&&q&&tr.textContent.toLowerCase().indexOf(q)<0)ok=false;
      tr.classList.toggle('oculto',!ok);if(ok)n++;
    });
    cuenta.textContent=n+(n===1?' fila':' filas');
    tiles.forEach(function(t){t.classList.toggle('on',t.dataset.v===vista);});
  }
  tiles.forEach(function(t){t.addEventListener('click',function(){vista=t.dataset.v;aplica();});});
  busca.addEventListener('input',aplica);if(dom)dom.addEventListener('change',aplica);
  aplica();
})();
"""


def _fila_html(f: Dict, grupo: bool = False) -> str:
    codigo = f["codigo"]
    color = ESTADOS[codigo][3]
    pri = f"<br><span class='m-pri {escape(f['prioridad'])}'>{escape(NOMBRE_PRIORIDAD[f['prioridad']])}</span>" if f.get("prioridad") else ""
    tecnico = ""
    extra = " · ".join(x for x in (
        ("Detalle técnico: " + f["tecnico"]) if f.get("tecnico") else "",
        ("En el código: " + f["declarado"]) if f.get("declarado") else "",
        ("IP: " + f["ip"]) if f.get("ip") else "",
        ("Visto por primera vez: " + f["primera_vez"]) if f.get("primera_vez") else "") if x)
    if extra:
        tecnico = f"<details><summary>{'ver los nombres' if grupo else 'detalle técnico'}</summary><div>{escape(extra)}</div></details>"
    nuevo = "<br><span class='m-sub'>nuevo desde el escaneo anterior</span>" if f.get("nuevo") else ""
    nombre = escape(f["host"]) if grupo else f"<b>{escape(f['host'])}</b>"
    return (f"<tr data-e='{codigo}' data-d='{escape(f['dominio'])}' data-acc='{'1' if codigo in ACCIONABLES else '0'}' "
            f"data-grupo='{'1' if grupo else '0'}' data-miembro='{'1' if f.get('grupo_cert') else '0'}'>"
            f"<td><span class='m-pill' style='--c:{color}'>{escape(f['que_hacer'])}</span>{pri}</td>"
            f"<td class='h'>{nombre}{nuevo}</td>"
            f"<td>{escape(f['frase'])}{tecnico}</td>"
            f"<td class='m-acc'>{escape(f['accion'])}</td>"
            f"<td>{escape(f.get('cert_texto', ''))}</td>"
            f"<td>{escape(f.get('entorno', ''))}<br><span class='m-sub'>{escape(f.get('donde', ''))}</span></td></tr>")


def html_bloque(filas: List[Dict], titulo: str = "Qué hay que hacer con cada nombre",
                ancla: str = "mapa", con_estilos: bool = True) -> str:
    """Sección HTML autocontenida (estilos y filtro incluidos)."""
    if not filas:
        return ""
    r = resumen(filas)
    total = r["total"]
    grupos = r["grupos_cert"]
    n_accion = r["n_tareas"]

    def tile(vista, n, texto, sub, color):
        return (f"<button type='button' class='m-tile' data-v='{vista}' style='--c:{color}'>"
                f"<div class='n'>{n}</div><div class='t'>{texto}</div><div class='s'>{sub}</div></button>")

    sub_cert = ESTADOS["CERT"][4]
    if grupos:
        sub_cert = (f"{_cuenta(len(grupos), 'certificado compartido afecta', 'certificados compartidos afectan')} a "
                    f"{sum(len(g['hosts']) for g in grupos)} nombres: una renovación los arregla todos.")
    tiles = [tile("ACCION", n_accion, "Tareas pendientes", "Todo lo que requiere que alguien haga algo, lo más urgente primero.", "#58a6ff")]
    for codigo, (_, etiqueta, _x, color, explica) in ESTADOS.items():
        tiles.append(tile(codigo, total[codigo], etiqueta, sub_cert if codigo == "CERT" else explica, color))
    tiles.append(tile("TODO", len(filas), "Mapa completo", "Todos los nombres, uno por fila.", "#8b949e"))

    urg = ""
    if r["urgentes"]:
        items = "".join(
            f"<li><b>{escape(t['host'])}</b> — {escape(t['frase'])} <br><span class='q'>Qué hacer: {escape(t['accion'])}</span></li>"
            for t in r["urgentes"][:12])
        mas = (f"<p class='m-sub'>… y {len(r['urgentes']) - 12} más en la tabla.</p>" if len(r["urgentes"]) > 12 else "")
        urg = f"<div class='m-urg'><h3>Lo primero ({len(r['urgentes'])})</h3><ol>{items}</ol>{mas}</div>"
    else:
        urg = "<div class='m-urg' style='border-left-color:#3fa55b'><h3>No hay nada urgente</h3></div>"

    cuerpo = "".join(_fila_html(t, grupo=True) for t in r["tareas"] if t.get("grupo"))
    cuerpo += "".join(_fila_html(f) for f in filas)
    selector = ""
    if len(r["dominios"]) > 1:
        selector = ("<select class='m-dom' aria-label='Dominio'><option value=''>Todos los dominios</option>"
                    + "".join(f"<option>{escape(d)}</option>" for d in r["dominios"]) + "</select>")
    leyenda = "".join(f"<dt>{etiqueta}</dt><dd>{explica}</dd>"
                      for _, etiqueta, _x, _c, explica in ESTADOS.values())
    return (
        (f"<style>{_CSS}</style>" if con_estilos else "")
        + f"<section id='{ancla}' class='mapa'><h2>{titulo}</h2>"
        + "<ul class='m-lead'>" + "".join(f"<li>{escape(x)}</li>" for x in r["frases"]) + "</ul>"
        + urg
        + "<p class='m-sub'>Pulsa una tarjeta para ver solo esos nombres.</p>"
        + f"<div class='m-tiles'>{''.join(tiles)}</div>"
        + f"<div class='m-bar'><input class='m-busca' type='search' placeholder='Buscar un nombre, una IP, un certificado…' aria-label='Buscar'>{selector}<span class='m-cuenta'></span></div>"
        + "<div class='m-wrap'><table><thead><tr><th>Qué hacer</th><th>Nombre</th><th>Qué le pasa</th>"
          "<th>Acción concreta</th><th>Certificado</th><th>Entorno · dónde está</th></tr></thead>"
        + f"<tbody>{cuerpo}</tbody></table></div>"
        + f"<dl class='m-leyenda'>{leyenda}</dl>"
        + f"<script>{_JS}</script></section>")


def html_pagina(filas: List[Dict], titulo: str, subtitulo: str = "") -> str:
    """Página HTML completa (para el mapa unificado). Clara u oscura según el sistema."""
    ips = enlaces.ips_de({"discovery": {"inventario": {"activos": [{"ips": re.split(r"[\s,]+", str(f.get("ip") or ""))} for f in filas]}}})
    return enlaces.acabar(f"""<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{escape(titulo)}</title>
<style>
{enlaces.paleta(bg="papel", panel="hoja", panel2="hoja2", border="raya", txt="tinta", muted="gris", accent="link")}
a{{color:var(--accent)}}body{{margin:0;background:var(--bg);color:var(--txt);font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;line-height:1.5}}
main{{max-width:1500px;margin:0 auto;padding:20px 16px 60px}}
h1{{font-size:24px;margin:0 0 2px}} .sub{{color:var(--muted);margin:0 0 18px}}
section{{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:18px 20px}}
h2{{margin:0 0 12px;font-size:19px}}
</style></head><body><main><h1>{escape(titulo)}</h1><p class="sub">{escape(subtitulo)}</p>
{html_bloque(filas)}
</main></body></html>""", ips)


# ============================================================
# Excel
# ============================================================
def _estilos():
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    f = "Arial"
    return {
        "titulo": Font(name=f, bold=True, size=16), "h2": Font(name=f, bold=True, size=12),
        "cab": Font(name=f, bold=True, color="FFFFFF", size=10), "cab_fill": PatternFill("solid", fgColor="1F3864"),
        "txt": Font(name=f, size=10), "negrita": Font(name=f, size=10, bold=True),
        "nota": Font(name=f, italic=True, size=9, color="555555"), "grande": Font(name=f, size=11),
        "num": Font(name=f, size=12, bold=True),
        "wrap": Alignment(wrap_text=True, vertical="top"), "centro": Alignment(horizontal="center", vertical="center"),
        "borde": Border(bottom=Side(style="thin", color="D9D9D9")),
        "fill": lambda c: PatternFill("solid", fgColor=c),
    }


def _celda(ws, row: int, column: int, value=None):
    """Escribe una celda. Un certificado o un título ajeno puede traer caracteres que Excel no
    admite (y dejaban sin libro), o empezar por «=» y pasar por fórmula."""
    from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
    if isinstance(value, str):
        value = ILLEGAL_CHARACTERS_RE.sub("", value)
    c = ws.cell(row=row, column=column, value=value)
    if isinstance(value, str) and value.startswith("="):
        c.data_type = "s"
    return c


def _tabla(ws, r0: int, cabeceras: List[str], anchos: List[int], filas: List[list],
           color_estado: Optional[int] = None, color_prioridad: Optional[int] = None,
           codigos: Optional[List[str]] = None) -> int:
    """Escribe una tabla con cabecera, filtro y primera fila fija. Devuelve la fila siguiente."""
    from openpyxl.utils import get_column_letter
    e = _estilos()
    for j, h in enumerate(cabeceras, 1):
        c = _celda(ws, row=r0, column=j, value=h)
        c.font, c.fill, c.alignment = e["cab"], e["cab_fill"], e["wrap"]
    for i, fila in enumerate(filas):
        r = r0 + 1 + i
        for j, v in enumerate(fila, 1):
            c = _celda(ws, row=r, column=j, value=v)
            c.font, c.alignment, c.border = e["txt"], e["wrap"], e["borde"]
        if color_estado is not None and codigos:
            c = ws.cell(row=r, column=color_estado + 1)
            c.fill, c.font = e["fill"](ESTADOS[codigos[i]][2]), e["negrita"]
        if color_prioridad is not None and fila[color_prioridad] in COLOR_PRIORIDAD:
            c = ws.cell(row=r, column=color_prioridad + 1)
            c.fill, c.font = e["fill"](COLOR_PRIORIDAD[fila[color_prioridad]]), e["negrita"]
            c.value = NOMBRE_PRIORIDAD[fila[color_prioridad]]
    for j, w in enumerate(anchos, 1):
        ws.column_dimensions[get_column_letter(j)].width = w
    ws.freeze_panes = ws.cell(row=r0 + 1, column=1)
    if filas:
        ws.auto_filter.ref = f"A{r0}:{get_column_letter(len(cabeceras))}{r0 + len(filas)}"
    return r0 + len(filas) + 2


def _cabecera_hoja(ws, titulo: str, nota: str, columnas: int) -> int:
    e = _estilos()
    ws["A1"] = titulo
    ws["A1"].font = e["h2"]
    ws["A2"] = nota
    ws["A2"].font, ws["A2"].alignment = e["nota"], e["wrap"]
    ws.merge_cells(start_row=2, start_column=1, end_row=2, end_column=max(3, columnas))
    ws.row_dimensions[2].height = 30 if len(nota) < 220 else 44
    return 4


def libro_excel(filas: List[Dict], titulo: str, novedades: Optional[List[list]] = None, output_dir: Optional[str] = None):
    """Devuelve el Workbook con las pestañas en lenguaje llano (el llamador lo guarda).
    `output_dir`: la carpeta de hallazgos.json, de donde sale el estado de cada tarea."""
    from openpyxl import Workbook
    from openpyxl.utils import get_column_letter
    e = _estilos()
    r = resumen(filas)
    doms = r["dominios"]
    wb = Workbook()

    # ---------- 1. Resumen ----------
    ws = wb.active
    ws.title = "Resumen"
    ws["A1"] = titulo
    ws["A1"].font = e["titulo"]
    fila = 3
    _celda(ws, row=fila, column=1, value="En pocas palabras").font = e["h2"]
    for frase in r["frases"]:
        fila += 1
        c = _celda(ws, row=fila, column=1, value="• " + frase)
        c.font, c.alignment = e["grande"], e["wrap"]
        ws.merge_cells(start_row=fila, start_column=1, end_row=fila, end_column=len(doms) + 3)
        ws.row_dimensions[fila].height = 18 if len(frase) < 110 else 32
    fila += 2
    _celda(ws, row=fila, column=1, value="Cuántos nombres hay de cada tipo").font = e["h2"]
    fila += 1
    cab = ["Qué hay que hacer"] + doms + (["Total"] if len(doms) > 1 else []) + ["Qué significa"]
    for j, h in enumerate(cab, 1):
        c = _celda(ws, row=fila, column=j, value=h)
        c.font, c.fill, c.alignment = e["cab"], e["cab_fill"], e["wrap"]
    for codigo, (_, etiqueta, color, _c, explica) in ESTADOS.items():
        fila += 1
        c = _celda(ws, row=fila, column=1, value=etiqueta)
        c.font, c.fill = e["negrita"], e["fill"](color)
        valores = [r["por_dominio"][d][codigo] for d in doms] + ([r["total"][codigo]] if len(doms) > 1 else [])
        for j, v in enumerate(valores, 2):
            c = _celda(ws, row=fila, column=j, value=v)
            c.font, c.alignment = e["num"], e["centro"]
        c = _celda(ws, row=fila, column=len(valores) + 2, value=explica)
        c.font, c.alignment = e["txt"], e["wrap"]
        ws.row_dimensions[fila].height = 30
    fila += 1
    _celda(ws, row=fila, column=1, value="TOTAL de nombres").font = e["negrita"]
    valores = [sum(r["por_dominio"][d].values()) for d in doms] + ([len(filas)] if len(doms) > 1 else [])
    for j, v in enumerate(valores, 2):
        c = _celda(ws, row=fila, column=j, value=v)
        c.font, c.alignment = e["num"], e["centro"]
    fila += 2
    _celda(ws, row=fila, column=1, value=f"Lo primero ({_cuenta(len(r['urgentes']), 'tarea', 'tareas')} de prioridad crítica o alta)"
            if r["urgentes"] else "No hay nada urgente").font = e["h2"]
    for t in r["urgentes"][:15]:
        fila += 1
        c = _celda(ws, row=fila, column=1, value=f"{NOMBRE_PRIORIDAD[t['prioridad']]}: {t['que_hacer']}")
        c.font, c.fill, c.alignment = e["negrita"], e["fill"](COLOR_PRIORIDAD[t["prioridad"]]), e["wrap"]
        c = _celda(ws, row=fila, column=2, value=f"{t['host']} — {t['frase']}  →  {t['accion']}")
        c.font, c.alignment = e["txt"], e["wrap"]
        ws.merge_cells(start_row=fila, start_column=2, end_row=fila, end_column=len(doms) + 3)
        ws.row_dimensions[fila].height = 44
    if len(r["urgentes"]) > 15:
        fila += 1
        _celda(ws, row=fila, column=1, value=f"… y {len(r['urgentes']) - 15} más en la pestaña «Tareas».").font = e["nota"]
    fila += 2
    _celda(ws, row=fila, column=1, value="Cómo usar este Excel").font = e["h2"]
    for texto in (
        "Este Excel es el mapa de nombres y certificados. Las tareas de todo el escaneo, por equipo, están en TAREAS_SISTEMAS_Y_DESARROLLO.",
        "Pestaña «Tareas»: lo que hay que hacer con los nombres. Solo lo que requiere que alguien haga algo, lo más urgente arriba.",
        "Pestaña «Mapa completo»: TODOS los nombres, uno por fila. Usa el filtro de la columna «Qué hacer».",
        "Pestaña «Borrar»: los nombres muertos que siguen en el DNS, listos para copiar en un ticket.",
        "Pestaña «Certificados»: todos los certificados vistos, del que antes caduca al que más dura.",
        "Pestaña «Ya no existen»: nombres que ya están borrados. No hay que hacer nada con ellos.",
        "La columna «Detalle técnico» es para quien vaya a ejecutar la tarea; el resto se entiende sin ella.",
    ):
        fila += 1
        c = _celda(ws, row=fila, column=1, value="• " + texto)
        c.font, c.alignment = e["txt"], e["wrap"]
        ws.merge_cells(start_row=fila, start_column=1, end_row=fila, end_column=len(doms) + 3)
    ws.column_dimensions["A"].width = 34
    for j in range(2, len(cab)):
        ws.column_dimensions[get_column_letter(j)].width = 15
    ws.column_dimensions[get_column_letter(len(cab))].width = 95

    # ---------- 2. Tareas ----------
    ws = wb.create_sheet("Tareas")
    lista = r["tareas"]
    r0 = _cabecera_hoja(ws, f"Lista de trabajo ({_cuenta(len(lista), 'tarea', 'tareas')})",
                        "Solo lo que requiere una acción, ordenado por prioridad. Un certificado compartido por muchos nombres "
                        "aparece UNA vez: renovarlo los arregla todos (los nombres afectados van en «Detalle técnico»). Estado, responsable y "
                        "comentario salen de hallazgos.json en el momento de crear el Excel: lo que se escriba aquí no vuelve allí.", 15)
    _tabla(ws, r0,
           ["Prioridad", "Qué hacer", "Nombre", "Qué le pasa", "Acción concreta", "Entorno", "Dónde está",
            "Certificado", "Dominio", "Detalle técnico", "¿Está en el código?", "Estado", "Responsable", "Comentario",
            "Clave en hallazgos.json"],
           [11, 22, 40, 62, 52, 20, 26, 30, 13, 60, 46, 22, 22, 50, 40],
           [[t["prioridad"], t["que_hacer"], t["host"], t["frase"], t["accion"], t["entorno"], t["donde"],
             t["cert_texto"], t["dominio"], t["tecnico"], t["declarado"], *s]
            for t, s in zip(lista, seguimiento(lista, output_dir))],
           color_estado=1, color_prioridad=0, codigos=[t["codigo"] for t in lista])

    # ---------- 3. Mapa completo ----------
    ws = wb.create_sheet("Mapa completo")
    r0 = _cabecera_hoja(ws, f"Mapa completo: todos los nombres ({len(filas)})",
                        "Una fila por nombre. Filtra por «Qué hacer» para ver, por ejemplo, solo los que hay que borrar. "
                        "«¿Nuevo?» = no estaba en el escaneo anterior.", 14)
    _tabla(ws, r0,
           ["Dominio", "Nombre", "Qué hacer", "Qué le pasa", "Acción concreta", "Prioridad", "Entorno", "Dónde está",
            "Dirección IP", "Cómo responde la web", "Certificado", "Caduca el", "¿Está en el código?", "¿Nuevo?",
            "Visto por primera vez", "Detalle técnico", "Fuentes"],
           [12, 38, 22, 58, 46, 10, 19, 26, 24, 32, 34, 12, 44, 8, 12, 60, 40],
           [[f["dominio"], f["host"], f["que_hacer"], f["frase"], f["accion"], f["prioridad"], f["entorno"], f["donde"],
             f["ip"], f["web"], f["cert_texto"], f["cert"]["caduca"], f["declarado"], f["nuevo"], f["primera_vez"],
             f["tecnico"], f["fuentes"]] for f in filas],
           color_estado=2, color_prioridad=5, codigos=[f["codigo"] for f in filas])

    # ---------- 4. Borrar ----------
    ws = wb.create_sheet("Borrar")
    muertos = sorted((f for f in filas if f["codigo"] == "BORRAR"),
                     key=lambda f: (not f["certeza"].startswith("Seguro"), f["dominio"], f["host"]))
    r0 = _cabecera_hoja(ws, f"Nombres muertos que siguen en el DNS ({len(muertos)})",
                        "Apuntan a algo que ya no existe. Hay que borrar el registro DNS. Antes de borrar, confirmar con el "
                        "equipo que nadie lo usa: puede haber configuración hecha a mano que no está en ningún repositorio.", 7)
    _tabla(ws, r0, ["Dominio", "Nombre a borrar", "¿Es seguro borrarlo?", "Por qué", "Prioridad", "A dónde apunta hoy",
                    "Entorno", "Detalle técnico"],
           [12, 40, 34, 70, 11, 30, 20, 70],
           [[f["dominio"], f["host"], f["certeza"], f["frase"], f["prioridad"], f["ip"] or f["donde"], f["entorno"],
             f["tecnico"]] for f in muertos], color_prioridad=4)

    # ---------- 5. Certificados ----------
    ws = wb.create_sheet("Certificados")
    certs = inventario_certificados(filas)
    r0 = _cabecera_hoja(ws, f"Certificados ({len(certs)})",
                        "Un certificado es lo que hace que el navegador muestre el candado. Si caduca, todos los nombres que lo "
                        "usan dan error de seguridad. Ordenados del que antes caduca al que más dura. Días en negativo = ya caducado.", 9)
    filas_c = [[g["estado"], g["cn"], g["caduca"], g["dias"], len(g["hosts"]) + len(g["no_vale"]), g["emisor"], g["donde"],
                g["dominios"], ", ".join(g["no_vale"]), ", ".join(g["hosts"])] for g in certs]
    siguiente = _tabla(ws, r0, ["Estado", "Certificado", "Caduca el", "Días que le quedan", "Nombres que lo usan",
                                "Emitido por", "Dónde está instalado", "Dominio", "Nombres para los que NO vale",
                                "Nombres que lo usan (lista)"],
                       [15, 30, 12, 12, 12, 20, 34, 16, 50, 120], filas_c)
    for i, g in enumerate(certs):
        color = {"CADUCADO": "FF7C80", "Caduca pronto": "FFD966", "Válido": "C6E0B4"}[g["estado"]]
        c = ws.cell(row=r0 + 1 + i, column=1)
        c.fill, c.font = e["fill"](color), e["negrita"]
    sueltos = [f for f in filas if f["cert"]["tipo"] in ("no_cubre", "sin_https") and not f["tercero"]
               and f["codigo"] not in ("NO_EXISTE",)]
    if sueltos:
        _celda(ws, row=siguiente, column=1, value=f"Nombres sin certificado válido para ellos ({len(sueltos)})").font = e["h2"]
        for j, h in enumerate(["Qué hacer", "Nombre", "Certificado", "Qué le pasa"], 1):
            c = _celda(ws, row=siguiente + 1, column=j, value=h)
            c.font, c.fill = e["cab"], e["cab_fill"]
        for i, f in enumerate(sueltos):
            for j, v in enumerate([f["que_hacer"], f["host"], f["cert_texto"], f["frase"]], 1):
                c = _celda(ws, row=siguiente + 2 + i, column=j, value=v)
                c.font, c.alignment = e["txt"], e["wrap"]

    # ---------- 6. Ya no existen ----------
    ws = wb.create_sheet("Ya no existen")
    idos = [f for f in filas if f["codigo"] == "NO_EXISTE"]
    r0 = _cabecera_hoja(ws, f"Nombres que ya no existen en el DNS ({len(idos)})",
                        "Ya están borrados: no hay que hacer nada. Aparecen porque siguen apuntados en listas internas, en el "
                        "código o en registros públicos de certificados antiguos.", 5)
    _tabla(ws, r0, ["Dominio", "Nombre", "Situación", "¿Está en el código?", "De dónde sale el nombre"],
           [12, 42, 60, 46, 50], [[f["dominio"], f["host"], f["frase"], f["declarado"], f["fuentes"]] for f in idos])

    # ---------- 7. Novedades ----------
    if novedades is not None:
        ws = wb.create_sheet("Novedades")
        r0 = _cabecera_hoja(ws, f"Qué ha cambiado desde el escaneo anterior ({len(novedades)})",
                            "NUEVO = no estaba la vez anterior. BORRADO = existía y hoy ya no está en el DNS (comprobado en vivo). "
                            "REAPARECIDO = estaba borrado y vuelve a existir.", 5)
        _tabla(ws, r0, ["Dominio", "Cambio", "Nombre", "Detalle", "Qué hacer hoy"], [12, 16, 42, 70, 26], novedades)
    return wb


def novedades(higiene: Dict, filas: List[Dict], dominio: str) -> List[list]:
    """Filas de la pestaña «Novedades» de un dominio."""
    cmp_ = higiene.get("comparativa") or {}
    if not cmp_.get("disponible"):
        return []
    por_host = {f["host"]: f for f in filas if f["dominio"] == dominio}
    out, nuevos = [], []
    for h in cmp_.get("nuevos", []):
        f = por_host.get(h, {})
        nuevos.append([dominio, "NUEVO", h, f.get("frase", ""), f.get("que_hacer", "")])
    for clave, etiqueta in (("borrados", "BORRADO"), ("limpiados", "BORRADO")):
        for x in cmp_.get(clave, []):
            hoy = "Hoy existe, pero no apunta a ninguna máquina." if x.get("ahora") else "Hoy ya no está en el DNS."
            out.append([dominio, etiqueta, x["host"], f"Antes: {x.get('antes', '')}. {hoy}", "Nada"])
    for x in cmp_.get("reaparecidos", []):
        f = por_host.get(x["host"], {})
        out.append([dominio, "REAPARECIDO", x["host"], f"Estaba borrado y vuelve a existir ({x.get('ahora', '')}).",
                    f.get("que_hacer", "")])
    return out + nuevos  # primero lo borrado y reaparecido: suele ser poco y es lo que se busca


def escribir_excel_dominio(ruta: str, inventario: Dict, higiene: Dict, dominio: str, fecha: str,
                            output_dir: Optional[str] = None) -> List[Dict]:
    """Excel de un solo dominio. Devuelve las filas (para reutilizarlas en el HTML)."""
    filas = construir(inventario, higiene, dominio)
    wb = libro_excel(filas, f"Mapa DNS de {dominio} — {fecha}", novedades(higiene, filas, dominio), output_dir)
    guardar_excel(wb, ruta)
    return filas


def guardar_excel(wb, ruta: str) -> None:
    """Guarda el libro entero o deja el que hubiera (nunca un Excel a medias)."""
    from .enlaces import limpio
    for ws in wb:
        for fila in ws.iter_rows():
            for c in fila:
                if c.data_type == "f":      # aquí nadie escribe fórmulas: es texto ajeno que empieza por «=»
                    c.data_type = "s"
                if isinstance(c.value, str) and not c.value.isascii():
                    tipo = c.data_type          # al escribir, openpyxl tomaría por fórmula un texto que empiece por «=»
                    c.value = limpio(c.value).replace("•", "-")
                    c.data_type = tipo
    memoria = io.BytesIO()
    wb.save(memoria)
    escribir_atomico(ruta, memoria.getvalue())
