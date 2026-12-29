#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Recomendaciones: qué hacer con cada hallazgo y a quién le toca.

El informe dice QUÉ se ha encontrado. Este módulo convierte cada hallazgo en una
ficha accionable para el equipo que tiene que resolverlo:

    por qué importa → cómo comprobarlo → cómo contenerlo → cómo corregirlo →
    cuándo se da por cerrado

Hay dos cosas distintas:

  - GUÍAS (`GUIAS`): el catálogo fijo de procedimientos, uno por tipo de hallazgo.
    Sirven aunque hoy no haya pasado nada («qué hacemos si un día pasa»).
  - RECOMENDACIONES: las guías que el escaneo de hoy ha disparado, con la
    evidencia concreta (hosts, IPs, CVEs, fechas) y una prioridad.

No hace peticiones de red: trabaja sobre el dict del informe ya generado.
"""

import copy
import datetime as _dt
import ipaddress
import re
from typing import Dict, List, Optional, Tuple

from . import estado
from .utils import get_logger
from .guias import (  # noqa: F401 (también se usan desde aquí)
    EQUIPOS, GUIAS, PLAZOS,
)
from .cobertura_fuentes import (  # noqa: F401 (también se usan desde aquí)
    _SIN_ESTADO, _bloque, _consulta_fingerprint, _consulta_incidentes, _consulta_puertos,
    _consulta_vulnerabilidades, _corto, _de_seccion, _lista, cobertura, fuente_unica, una_por_fuente,
)
from .recomendaciones_texto import (  # noqa: F401 (también se usan desde aquí)
    _CSS, _DE_PIEZA, _ORDEN_PLAZO, _cambios_de, _h, _identidad, a_html, a_markdown, codigo_markdown,
    escribir_carpeta, para_hoy, partes, personas_markdown, portada, sin_constar, sin_personas, sin_vigilar,
)

log = get_logger()


# Dentro del mismo plazo, lo que puede ser una intrusión va antes que lo demás.
_PESO = ["ip_atacante", "puerto_expuesto", "servicio_abandonado", "vigilancia_hallazgo", "cuentas_clientes_comprobadas", "leaksite", "clave_privada_en_codigo",
         "infostealer_empleados", "credencial_empleado"]
_PESO += [t for t in GUIAS if t not in _PESO]


# ============================================================
# De los datos del escaneo a recomendaciones concretas
# ============================================================
def _rec(tipo: str, clave: str, resumen: str, evidencia: List[str], dominio: str,
         plazo: str = None, equipo: str = None, origen: Dict = None, elementos: List = None,
         niveles: Dict[str, int] = None, marcas: List[str] = None, no_nueva: str = "") -> Dict:
    """Una recomendación. `origen` dice qué fuente la vio (y sobre qué), para saber
    mañana si su ausencia significa «resuelto» o «no se ha mirado». Lo demás sirve para
    notar si empeora después de aceptarla: `elementos` son sus piezas (puertos, CVE,
    alarmas…), `niveles` la gravedad de cada una (0 bajo a 3 crítico) y `marcas` lo que
    la agrava («CVE-… se está explotando», «16379 confirmado», «afecta a host»). `no_nueva`:
    por qué verla hoy por primera vez no significa que haya aparecido ahora."""
    g = GUIAS[tipo]
    return {"tipo": tipo, "clave": clave, "titulo": g["titulo"], "resumen": resumen,
            "equipo": equipo or g["equipo"], "apoyo": g.get("apoyo", ""),
            "plazo": plazo or g["plazo"], "evidencia": [e for e in evidencia if e],
            "dominios": [dominio] if dominio else [], "origen": [origen] if origen else [],
            "elementos": sorted({str(e) for e in elementos or []}),
            "niveles": dict(niveles or {}), "marcas": sorted(set(marcas or [])),
            **({"no_nueva": no_nueva} if no_nueva else {})}


# Estar en la brecha de otra web no es tener la contraseña publicada: ni hay alarma que
# abrir ni consta ninguna clave.
BRECHA_AJENA = {
    "titulo": "El correo de un empleado aparece en la brecha de otra web",
    "por_que": "A otra web donde esta persona se registró con el correo de trabajo le robaron datos. No consta que se haya publicado "
               "ninguna contraseña suya de la empresa, pero si la repite en varios sitios, la de esa web también abriría la nuestra.",
    "pasos": {
        "verificar": ["Mirar en la ficha pública de cada brecha qué datos se llevaron y en qué fecha (si incluía contraseñas).",
                      "Preguntar a la persona si usó en esa web la misma contraseña que en el trabajo."],
        "contener": ["Si la repetía, o no lo recuerda: cambiar la contraseña de la empresa y cerrar sus sesiones."],
        "corregir": ["Comprobar que la cuenta tiene doble factor.",
                     "Recordar que el correo de trabajo no se usa para registrarse en webs ajenas al trabajo."]},
}


def _dias_entre(desde, hasta) -> Optional[int]:
    from .hallazgos import a_fecha
    a, b = a_fecha(desde), a_fecha(hasta)
    return (b - a).days if a and b else None


def _tipo_fuente(fuente: str) -> str:
    """Describe de dónde salió una credencial SIN dar la dirección del volcado:
    quien recibe la ficha tiene que cambiar la contraseña, no ir a buscar la lista."""
    f = (fuente or "").lower()
    if "t.me/" in f or "telegram" in f:
        return "canal de Telegram de listas de credenciales"
    if f.startswith("http"):
        return "página web de listas de credenciales"
    if f:
        return "fichero de credenciales publicado en un foro"
    return "no consta"


def _fichero(dominio: str, cual: str) -> str:
    """Nombre del fichero del escaneo donde está la lista completa."""
    return f"{dominio.replace('.', '_')}_{cual}"


# Días a partir de los cuales una lectura del código se avisa como vieja.
CODIGO_VIEJO_DIAS = 7


def lectura_codigo(codigo: Dict, hoy: str = "") -> List[str]:
    """Con qué fecha se leyó el código y qué quedó sin leer. La lectura se lanza
    aparte del escaneo: sin decirlo, una clave ya corregida parecería de hoy."""
    if not codigo:
        return []
    # Con lectura por repositorio cuenta la más antigua, que es la que puede engañar.
    por_repo = [str(r.get("comprobado_el") or r.get("leido_el") or r.get("fecha") or "")[:10]
                for r in codigo.get("repos") or [] if isinstance(r, dict) and not r.get("desaparecido")]
    fecha = min([f for f in por_repo if f] or [str(codigo.get("fecha") or "")[:10]])
    if not fecha:
        return ["No consta cuándo se leyó el código: confirmar que lo que sigue continúa ahí."]
    dias = _dias_entre(fecha, hoy or _dt.date.today().isoformat())
    out = [f"Código leído el {fecha}" + (f" (hace {dias} días)" if dias else "")
           + (": puede haberse corregido, o haber algo nuevo, desde entonces. Repetir la lectura con "
              "scripts/leer_codigo_org.py antes de darlo por bueno" if (dias or 0) > CODIGO_VIEJO_DIAS else "") + "."]
    if codigo.get("errores"):
        out.append(f"No se pudieron leer {len(codigo['errores'])} repositorio(s) o consultas: de ellos no se sabe nada.")
    return out


def desde_codigo(codigo: Dict, inventario: Dict, dominio: str, hoy: str = "") -> List[Dict]:
    """Recomendaciones que salen de la lectura completa del código de la
    organización (`codigo_org.py`), cruzada con lo que se sirve hoy."""
    if not codigo:
        return []
    from .codigo_org import certificados_en_uso
    recs: List[Dict] = []
    for c in certificados_en_uso(codigo, [inventario or {}]):
        if not (c["hosts"] and c["vigente"]):
            continue
        r = _rec("clave_privada_en_codigo", f"clave_cert:{c['cn']}:{c['caduca_el']}", "",
                 [f"Certificado «{c['cn']}», válido hasta el {c['caduca_el']}; es el mismo que se sirve hoy "
                  f"(misma huella)"]
                 + [f"Clave privada en: {d}" for d in _lista(c.get("claves") or c["donde"], 10)]
                 + lectura_codigo(codigo, hoy), dominio,
                 origen={"fuente": "codigo", "dominio": dominio, "hosts": list(c["hosts"])},
                 elementos=c.get("claves") or c["donde"])
        r["hosts"] = list(c["hosts"])
        r["plantilla"] = (f"La clave privada del certificado «{c['cn']}» (vigente hasta {c['caduca_el']}) "
                          f"está en el repositorio y lo usan {{n}} nombre(s).")
        _recomponer(r)
        recs.append(r)

    graves = [s for s in codigo.get("secretos") or [] if s.get("gravedad") in ("alta", "media")]
    if graves:
        por_tipo: Dict[str, List[str]] = {}
        for s in graves:
            por_tipo.setdefault(s["tipo"], []).append(s["donde"] + (f":{s['linea']}" if s.get("linea") else ""))
        ev = []
        for tipo, sitios in sorted(por_tipo.items(), key=lambda kv: -len(kv[1])):
            unicos = sorted(set(sitios))
            repos = sorted({x.split(":")[0] for x in unicos})
            ev.append(f"{tipo}: {len(unicos)} ubicación(es) en {len(repos)} repositorio(s) ({', '.join(repos[:8])})")
            ev += [f"   {x}" for x in unicos[:12]]
            if len(unicos) > 12:
                ev.append(f"   … y {len(unicos) - 12} más (lista completa en CODIGO_DE_LA_ORGANIZACION.md)")
        # Una lectura incremental mezcla repositorios leídos en días distintos.
        leidos: Dict[str, set] = {}
        for s in graves:
            if s.get("leido_el"):
                leidos.setdefault(str(s["leido_el"])[:10], set()).add(s["donde"].split(":")[0])
        if len(leidos) > 1:
            ev.append("Fecha en que se leyó cada repositorio: " + "; ".join(
                f"{d}: {', '.join(_lista(sorted(rs), 6))}" for d, rs in sorted(leidos.items())))
        info = sum(1 for s in codigo.get("secretos") or [] if s.get("gravedad") == "info")
        if info:
            ev.append(f"Además, {info} claves de API de Google dentro de apps móviles (públicas por diseño: restringirlas, no rotarlas)")
        ficheros = {s["donde"] for s in graves}
        recs.append(_rec("secretos_en_codigo", "secretos_en_codigo",
                         f"{len(ficheros)} fichero(s) con credenciales o datos sensibles en "
                         f"{len({f.split(':')[0] for f in ficheros})} repositorio(s).",
                         lectura_codigo(codigo, hoy) + ev, "", origen={"fuente": "codigo"}, elementos=ficheros))
        recs[-1]["visto"] = _momento_de(codigo.get("fecha"))
    recs += _de_historial(codigo.get("historial") or {})
    return recs


def _momento_de(texto) -> str:
    """Fecha y hora en el formato que se compara (AAAA-MM-DD HH:MM:SS)."""
    return str(texto or "")[:19].replace("T", " ")


def _de_historial(historial: Dict) -> List[Dict]:
    """Credenciales graves que ya no están en el código pero sí en los commits. Solo
    las que consta que se retiraron: si siguen en la versión actual ya tienen su ficha,
    y si no se ha podido comparar no se afirma nada."""
    hs = [h for h in historial.get("hallazgos") or []
          if h.get("gravedad") == "alta" and h.get("en_version_actual") is False]
    if not hs:
        return []
    ev = [f"{h.get('repo')}:{h.get('ruta')} — {h.get('tipo')} · commit {str(h.get('commit') or '?')[:10]}"
          f" del {str(h.get('fecha') or '?')[:10]}"
          + (f" · retirada el {str(h['retirado_el'])[:10]}" if h.get("retirado_el") else "") for h in hs]
    leido = f"Historial leído el {str(historial.get('fecha'))[:10]}." if historial.get("fecha") else ""
    rec = _rec("secretos_en_historial", "secretos_en_historial",
               f"{len(hs)} credencial(es) retirada(s) del código sigue(n) visible(s) en el historial de "
               f"{len({h.get('repo') for h in hs})} repositorio(s).", [leido] + _lista(ev, 25), "",
               origen={"fuente": "historial"},
               elementos=[f"{h.get('repo')}:{h.get('ruta')}:{h.get('tipo')}" for h in hs])
    rec["visto"] = _momento_de(historial.get("fecha"))
    return [rec]


def comprobado_hoy(hallazgo: Dict, informes: Dict[str, Dict], codigo: Dict = None) -> Tuple[Optional[bool], str]:
    """¿Se ha mirado hoy lo que vio este hallazgo? (True, por qué se da por resuelto),
    (False, qué falta por mirar) o (None, en qué sigue) si se ha mirado y el problema
    continúa aunque hoy no salga en la lista. `informes`: {dominio: informe de hoy}.

    Ante la duda, False: un hallazgo abierto de más molesta; uno cerrado en falso
    hace creer que el problema se arregló.
    """
    origenes = hallazgo.get("origen") or []
    if not origenes:
        return False, "no consta qué fuente lo vio"
    motivos = []
    for o in origenes:
        ok, motivo = _origen_comprobado(o, informes, codigo or {}, hallazgo)
        if not ok:
            return ok, motivo
        motivos.append(motivo)
    return True, next((m for m in motivos if m), "")


# El DNS ha contestado que ese nombre ya no lleva a ningún sitio. «sin_respuesta» no
# está aquí: ahí no se sabe.
_DNS_BAJA = ("nxdomain", "sin_registro_a", "cname_sin_ip", "cname_colgante")


def _hosts_revisados(o: Dict, disc: Dict, mirar) -> str:
    """"" si todos los nombres del hallazgo se han vuelto a mirar hoy (o se han dado de
    baja en el DNS); si no, qué falta."""
    inv = disc.get("inventario") or {}
    c = estado.leer(inv)
    if c["estado"] not in (estado.OK, estado.PARCIAL):
        return f"inventario {estado.texto(inv)}"
    activos = {a.get("host"): a for a in inv.get("activos") or [] if isinstance(a, dict)}
    faltan = []
    for h in o.get("hosts") or []:
        a = activos.get(h)
        baja = a is not None and not a.get("resuelve") and a.get("estado_dns") in _DNS_BAJA
        if not baja and (a is None or not mirar(a)):
            faltan.append(h)
    return f"hoy no se ha podido revisar {', '.join(_lista(faltan, 3))}" if faltan else ""


# Cómo tiene que responder un servicio que daba error para decir que se ha arreglado.
_WEB_RESPONDE = ("ok", "redirige", "migrado", "redirige_fuera", "restringido", "sin_contenido", "solo_http")


def _siguen(o: Dict, disc: Dict, mal) -> List[str]:
    """Nombres del hallazgo que hoy existen en el DNS y siguen mal según `mal(activo)`."""
    activos = {a.get("host"): a for a in (disc.get("inventario") or {}).get("activos") or [] if isinstance(a, dict)}
    return [h for h in o.get("hosts") or [] if h in activos
            and not (not activos[h].get("resuelve") and activos[h].get("estado_dns") in _DNS_BAJA) and mal(activos[h])]


def _mismo_certificado(a: Dict, hallazgo: Dict) -> bool:
    """¿Este activo sigue sirviendo el certificado (o el fallo) del hallazgo?"""
    tls, clave = a.get("tls") or {}, str(hallazgo.get("clave") or "")
    problema = str(tls.get("problema") or "")
    if clave.startswith("cert_cadena:"):
        return bool(_RE_CADENA.search(problema)) and "CADUCADO" not in problema.upper()
    if clave.partition(":")[2] == f"{tls.get('cn')}:{tls.get('caduca_el')}":
        return True
    return hallazgo.get("tipo") == "cert_caducado" and clave.endswith(f":{problema}") and bool(problema)


def _sin_version(o: Dict, threat: Dict, disc: Dict, hallazgo: Dict) -> List[str]:
    """Nombres donde el producto sigue ahí pero ya no dice su versión: ocultarla no lo
    actualiza, así que no se puede dar por corregido."""
    producto = re.sub(r"\s+\S+$", "", str(hallazgo.get("clave") or "").partition(":")[2]).lower()
    if not producto:
        return []
    vistas: Dict[str, List[str]] = {}
    for t in (threat.get("fingerprinting") or {}).get("results") or []:
        if isinstance(t, dict) and str(t.get("technology") or "").lower() == producto:
            host = re.sub(r"^https?://", "", str(t.get("url") or "")).split("/")[0].split(":")[0].lower()
            vistas.setdefault(host, []).append(str(t.get("version") or ""))
    for a in (disc.get("inventario") or {}).get("activos") or []:
        for h in (a.get("http") or []) if isinstance(a, dict) else []:
            for campo in ("server", "powered_by"):
                m = re.search(rf"(?<![\w-]){re.escape(producto)}(?![\w-])(?:[/ ]v?(\d[\w.]*))?", str(h.get(campo) or "").lower())
                if m:
                    vistas.setdefault(a.get("host"), []).append(m.group(1) or "")
    return [h for h in o.get("hosts") or [] if h in vistas and not any(re.search(r"\d", v) for v in vistas[h])]


_IP_AUSENTE = "ya no sale en el inventario; comprobar a mano si sigue siendo nuestra"


def _ip_comprobada(o: Dict, data: Dict) -> Tuple[bool, str]:
    """¿Este informe ha vuelto a mirar la IP del hallazgo (sus puertos o su reputación)?"""
    threat, disc = data.get("threat_intel") or {}, data.get("discovery") or {}
    if o.get("fuente") == "abuseipdb":
        ab = threat.get("abuseipdb") or {}
        ficha = (ab.get("ips") or {}).get(o.get("ip")) or (ab if ab.get("ip") == o.get("ip") else None)
        ok = ab.get("status") == "ok" and bool(ficha) and estado.comprobado({"status": "ok", **(ficha or {})})
        if ok:
            return True, "la IP ya no tiene denuncias vigentes"
        inv = disc.get("inventario") or {}
        ausente = inv.get("activos") and not any(o.get("ip") in (a.get("ips") or []) + (a.get("ipv6") or []) for a in inv["activos"])
        return False, "hoy no se ha consultado la reputación de esa IP" + (": " + _IP_AUSENTE if ausente else "")
    c = _consulta_puertos(disc)
    inv = disc.get("inventario") or {}
    ip, barrido = o.get("ip"), inv.get("barrido") or {}
    mirados = set(inv.get("puertos_lista") or [])
    if barrido:
        # El informe dice IP por IP qué se barrió: vale aunque otras quedaran a medias.
        if ip not in (barrido.get("ips_barridas") or []):
            return False, "hoy no se ha barrido esa IP: " + str((barrido.get("ips_no_barridas") or {}).get(
                ip, _IP_AUSENTE))
        if (barrido.get("errores") or {}).get(ip):
            return False, "el barrido de esa IP tuvo errores"
        mirados |= set((barrido.get("puertos_extra") or {}).get(ip) or [])
    elif c["estado"] != estado.OK:
        return False, c.get("motivo") or "el barrido de puertos no terminó"
    elif not any(ip in (a.get("ips") or []) + (a.get("ipv6") or []) for a in inv.get("activos") or []):
        return False, "esa IP ya no sale en el inventario y no se ha vuelto a barrer: comprobar a mano si sigue siendo nuestra"
    if not {int(p) for p in o.get("puertos") or []} <= mirados:
        return False, "hoy no se han barrido esos puertos"
    return True, "el barrido ha vuelto a mirar los puertos y están cerrados"


def _es_ip(texto) -> bool:
    try:
        ipaddress.ip_address(str(texto))
        return True
    except ValueError:
        return False


def _fichas_shodan(threat: Dict, ip: str) -> List[Dict]:
    """Lo que Shodan ha dicho hoy de una IP; [] si no se le ha preguntado o no contestó."""
    una, varias = threat.get("shodan") or {}, threat.get("shodan_domain") or {}
    return [h for h in [una] * (una.get("status") == "ok") + list(varias.get("hosts") or [])
            if isinstance(h, dict) and h.get("ip") == ip and isinstance(h.get("services"), list)]


def _versiones_shodan(threat: Dict, ip: str) -> Optional[set]:
    """{(producto, versión)} que Shodan ve en una IP, o None si hoy no se sabe."""
    from .shodan_intel import tecnologias_de_shodan
    fichas = _fichas_shodan(threat, ip)
    return {(t["technology"].lower(), t["version"]) for t in tecnologias_de_shodan({"hosts": fichas})} if fichas else None


def _servicios_shodan(threat: Dict, ip: str) -> Dict[int, str]:
    """{puerto: qué contesta}, según Shodan, para no dejar en «sin identificar» lo que él sabe."""
    out: Dict[int, str] = {}
    for f in _fichas_shodan(threat, ip):
        for sv in f["services"]:
            web = sv.get("http") or {}
            que = " ".join(str(x) for x in (sv.get("product"), sv.get("version")) if x) or str(web.get("server") or "")
            if que and sv.get("port"):
                visto = str(sv.get("visto") or f.get("last_update") or "")[:10]
                out[int(sv["port"])] = f"Shodan{f' (visto el {visto})' if visto else ''} ve en el puerto {sv['port']} de {ip}: «{que[:80]}»" \
                    + (f", respuesta HTTP {web['status']}" if web.get("status") else "")
    return out


def novedad(rec: Dict, previos: Dict[str, Dict], codigo: Dict = None, claves: Dict[str, str] = None) -> str:
    """"" si consta que lo de `rec` ha aparecido desde el escaneo anterior; si no, por qué
    no se puede afirmar. Que la herramienta aprenda a mirar algo no es una novedad del
    problema: solo lo es si antes se miró y no estaba.

    `previos`: {dominio: su último informe de otro día}; `claves`: {clave de lo que esos
    informes habrían dado con la versión de hoy: fecha}."""
    if rec.get("no_nueva"):
        return rec["no_nueva"]
    if (claves or {}).get(rec["clave"]):
        return f"los datos del {claves[rec['clave']]} ya lo traían"
    origenes = rec.get("origen") or []
    if origenes and all(o.get("fuente") == "puntual" for o in origenes):
        return ""                    # ya sale de comparar con el escaneo anterior
    if not previos:
        return "no hay un escaneo anterior con el que comparar"
    if "ultimo_fichero" in rec:
        antes = min(str(d.get("timestamp") or "")[:10] for d in previos.values())
        if not rec["ultimo_fichero"] or rec["ultimo_fichero"] < antes:
            return "los ficheros son anteriores a la última búsqueda o no tienen fecha: puede que la herramienta lea ahora más resultados"
    motivos, alguna = [], False
    for o in origenes:
        if o.get("fuente") == "codigo" and not o.get("hosts") or o.get("fuente") in ("historial", "lista_de_correos"):
            motivos.append("no se guarda la lectura anterior con la que comparar")
            continue
        ok, motivo = comprobado_hoy({**rec, "origen": [o], "primera_vez": ""}, previos, codigo)
        if ok is None:
            return "en el escaneo anterior ya estaba"
        alguna = alguna or ok
        motivos += [] if ok else [re.sub(r"\bhoy\b", "entonces", motivo)]
    return "" if alguna else "en el escaneo anterior no se miró" + (f": {motivos[0]}" if motivos else "")


def comparador(outputs: str, momento: str, dominios: List[str], codigo: Dict = None, historico: Dict = None):
    """Función rec -> `novedad(rec)` contra el último informe de otro día de cada dominio."""
    from .diffing import _cargar, _previous_reports
    from .hallazgos import a_fecha
    previos = {}
    for d in dominios:
        rutas = _previous_reports(outputs, d.replace(".", "_"), hoy=a_fecha(momento))
        data = next((x for x in map(_cargar, rutas) if x), None)
        if data:
            previos[d] = data
    claves: Dict[str, str] = {}
    for data in previos.values():
        try:
            for x in desde_informe(data, codigo=None, historico_puertos=historico):
                if any(o.get("fuente") != "puntual" for o in x["origen"]):
                    claves[x["clave"]] = _bonita_fecha(data.get("timestamp"))
        except (KeyError, TypeError, ValueError, AttributeError):
            continue                 # un informe de otra versión: basta con la otra comprobación
    return lambda r: novedad(r, previos, codigo, claves)


def _bonita_fecha(texto) -> str:
    from .hallazgos import _bonita
    return _bonita(str(texto or "")[:10])


def _origen_comprobado(o: Dict, informes: Dict[str, Dict], codigo: Dict, hallazgo: Dict) -> Tuple[Optional[bool], str]:
    fuente, dominio = o.get("fuente", ""), o.get("dominio", "")
    if fuente == "puntual":
        return True, "aviso puntual: se da una sola vez"
    if fuente == "lista_de_correos":
        return False, "la lista de correos solo se comprueba cuando se lanza a mano: cerrarlo a mano"
    if fuente == "vigilancia":
        v = next((d["threat_intel"]["vigilancia"] for d in informes.values()
                  if (d.get("threat_intel") or {}).get("vigilancia")), {})
        return _vigilancia_comprobada(o, v)
    if fuente == "codigo":
        if not codigo:
            return False, "no hay lectura del código"
        if codigo.get("errores") or ("consulta" in codigo and not estado.comprobado(codigo)):
            return False, "la última lectura del código quedó incompleta"
        # Que hoy no salga con la MISMA lectura no dice nada del repositorio, salvo que
        # el certificado haya dejado de servirse (eso lo dice el inventario).
        if str(codigo.get("fecha") or "")[:19] <= str(hallazgo.get("primera_vez") or "") and not o.get("hosts"):
            return False, "el código no se ha vuelto a leer"
        if not o.get("hosts"):
            return True, "la nueva lectura del código ya no lo encuentra"
    if fuente == "socradar":
        # La cuenta es de la organización: vale el informe de cualquier dominio.
        cs = [_consulta_incidentes(d.get("threat_intel") or {}) for d in informes.values()]
        ok = any(c["estado"] == estado.OK for c in cs)
        return ok, "la alarma ya no figura como abierta" if ok else "hoy no se han podido leer todas las alarmas"
    if fuente == "diagnostico":
        ok = any(d.get("diagnostics") or (d.get("threat_intel") or {}).get("diagnostics") for d in informes.values())
        return ok, "no queda ninguna fuente con algo que arreglar" if ok else "sin diagnóstico"

    if fuente == "historial":
        hist = codigo.get("historial") or {}
        if not estado.comprobado(hist):
            return False, "el historial de git no se ha leído entero"
        if str(hist.get("fecha") or "")[:10] <= str(hallazgo.get("primera_vez") or "")[:10]:
            return False, "el historial de git no se ha vuelto a leer"
        return True, "la nueva lectura del historial ya no lo encuentra"
    if fuente == "sin_vigilar":
        ok = any(isinstance(sin_vigilar(d), list) for d in informes.values()) and estado.comprobado(codigo)
        return ok, "ya se vigilan o han dejado de aparecer" if ok else "hoy no se ha vuelto a buscar dominios sin vigilar"

    if fuente in ("puertos", "abuseipdb"):
        # Son de la IP, no del dominio: vale que la haya mirado el escaneo de cualquiera.
        suyos = hallazgo.get("dominios") or []
        faltan = [d for d in suyos if d not in informes]
        motivo = f"hoy no se ha escaneado {', '.join(_lista(faltan, 3))}" if faltan else "hoy no se ha escaneado ningún dominio con esa IP"
        en_inventario = False
        for dom, d in informes.items():
            ok, m = _ip_comprobada(o, d)
            if ok:
                return True, m
            if any(o.get("ip") in (a.get("ips") or []) + (a.get("ipv6") or [])
                   for a in ((d.get("discovery") or {}).get("inventario") or {}).get("activos") or []):
                motivo, en_inventario = m, True
            # Que la IP ya no salga solo significa algo si se han escaneado todos los dominios que la tenían.
            elif not (faltan or en_inventario) and (dom in suyos or len(informes) == 1):
                motivo = m
        return False, motivo

    data = informes.get(dominio)
    if data is None:
        return False, f"hoy no se ha escaneado {dominio}"
    threat, disc = data.get("threat_intel") or {}, data.get("discovery") or {}
    dw = threat.get("darkweb") or {}
    ds = dw.get("dark_sources") or {}
    if fuente == "brechas":
        for r in (dw.get("breaches") or {}).get("results") or []:
            if isinstance(r, dict) and r.get("email") == o.get("correo") and not r.get("no_comprobado"):
                return "no_comprobado" in r or "consulta" in (dw.get("breaches") or {}) \
                    or not (dw.get("breaches") or {}).get("unchecked_emails"), "el correo ya no figura en brechas"
        return False, "hoy no se ha comprobado ese correo"
    if fuente == "infostealer":
        ok = estado.comprobado(ds.get("infostealer"))
        return ok, "la fuente ya no da ninguna cuenta" if ok else f"infostealers: {estado.texto(ds.get('infostealer'))}"
    if fuente == "software":
        # Lo que solo ha visto Shodan va por IP, sin nombre: se cierra con Shodan.
        ips = [h for h in o.get("hosts") or [] if _es_ip(h)]
        o = {**o, "hosts": [h for h in o.get("hosts") or [] if h not in ips]}
        producto, _, version = str(hallazgo.get("clave") or "").partition(":")[2].rpartition(" ")
        for ip in ips:
            vistas = _versiones_shodan(threat, ip)
            if vistas is None:
                return False, f"hoy no se ha podido consultar {ip} en Shodan"
            if (producto.lower(), version) in vistas:
                return None, f"Shodan sigue viendo {producto} {version} en {ip}"
        if ips and not o["hosts"]:
            return True, "Shodan ya no ve esa versión en la máquina"
        for c, nombre in ((_consulta_fingerprint(threat), "la detección de tecnologías"),
                          (_consulta_vulnerabilidades(threat), "la búsqueda de CVE")):
            if c["estado"] != estado.OK:
                return False, f"{nombre} no terminó" + (f" ({c['motivo']})" if c.get("motivo") else "")
        falta = _hosts_revisados(o, disc, lambda a: bool(a.get("http")) or a.get("estado_web") not in ("", None, "sin_web"))
        mudos = [] if falta else _sin_version(o, threat, disc, hallazgo)
        if mudos:
            return False, (f"{', '.join(_lista(mudos, 3))} ya no dice su versión, y ocultarla no la actualiza: "
                           f"mirar la versión en la máquina y, si está corregida, cerrarlo a mano")
        return not falta, falta or "ya no se detecta esa versión con fallos conocidos"
    if fuente in ("tls", "codigo"):
        falta = _hosts_revisados(o, disc, lambda a: bool((a.get("tls") or {}).get("comprobado")))
        siguen = _siguen(o, disc, lambda a: (a.get("tls") or {}).get("comprobado") and _mismo_certificado(a, hallazgo))
        # Lo que está en la lista de registros a borrar se sigue desde esa otra ficha.
        borrar = {b.get("host") for b in ((disc.get("higiene_dns") or {}).get("acciones") or {}).get("borrar") or []}
        if set(siguen) - borrar:
            return None, f"sigue con el mismo certificado: {', '.join(_lista(sorted(set(siguen) - borrar), 3))}"
        return not falta, falta or ("los nombres que quedan están en la lista de registros DNS a borrar" if siguen
                                    else "los nombres sirven ya otro certificado o se han dado de baja")
    if fuente == "cname":
        falta = _hosts_revisados(o, disc, lambda a: bool(a.get("http")))
        return not falta, falta or "el nombre ya no lleva a un recurso borrado"
    if fuente == "correo_dns":
        controles = _bloque(data, "correo_dns").get("controles") or {}
        faltan = [c for c in o.get("controles") or [] if not estado.comprobado(controles.get(_control(c)))]
        return not faltan, f"hoy no se ha podido leer {', '.join(faltan)}" if faltan else "el DNS ya lo publica bien"
    if fuente == "parecidos":
        res = _bloque(data, "dominios_parecidos")
        if not estado.comprobado(res):
            return False, "hoy no se han podido mirar todos los dominios parecidos"
        # Que deje de ser «nuevo» no lo resuelve: tiene que haber desaparecido o estar revisado.
        siguen = [f["dominio"] for f in res.get("registrados") or [] if f.get("dominio") in (o.get("nombres") or [])
                  and not (f.get("revisado") or f.get("ip_propia") or f.get("aparcado") or f.get("mx") == [])]
        return not siguen, f"sigue registrado, con correo y sin revisar: {', '.join(siguen[:3])}" if siguen \
            else "ya no están registrados, no tienen correo o están revisados"
    if fuente == "ficheros":
        c = ((disc.get("inventario") or {}).get("cobertura") or {}).get("ficheros") or {}
        if c.get("estado") not in (estado.OK, estado.PARCIAL):
            return False, "hoy no se han buscado ficheros expuestos" + (f" ({c['motivo']})" if c.get("motivo") else "")
        falta = _hosts_revisados(o, disc, lambda a: bool(a.get("ficheros_mirados")))
        return not falta, falta or "se ha vuelto a pedir y ya no se descarga"
    if fuente == "web":
        falta = _hosts_revisados(o, disc, lambda a: bool(a.get("estado_web")))
        if hallazgo.get("tipo") == "servicio_caido":
            # Que deje de contestar del todo es peor que el error, no un arreglo.
            mal = _siguen(o, disc, lambda a: a.get("estado_web") and a["estado_web"] not in _WEB_RESPONDE)
            if mal:
                return None, f"sigue sin responder bien: {', '.join(_lista(mal, 3))}"
            return not falta, falta or "los servicios vuelven a responder o se han dado de baja"
        if hallazgo.get("tipo") == "panel_expuesto":
            # Que el nombre lleve hoy a otra IP (un balanceador las rota) no quita el panel.
            siguen = _siguen(o, disc, lambda a: any(str(m).startswith("panel ") for m in (a.get("riesgo") or {}).get("motivos") or []))
            if siguen:
                return None, f"el panel sigue accesible en {', '.join(_lista(siguen, 3))}"
        return not falta, falta or "los servicios ya no lo muestran"
    if fuente == "higiene":
        ok = estado.comprobado(disc.get("higiene_dns")) and estado.comprobado(disc.get("inventario"))
        return ok, "la higiene DNS ya no lo lista" if ok else "hoy no se ha hecho la higiene DNS"
    if fuente == "leaksites":
        c = _de_seccion(ds, "leaksites", "leaksites_hits")
        ok = bool(c) and c["estado"] == estado.OK
        return ok, "ya no aparece en el sitio" if ok else "hoy no se han podido leer todos los sitios de filtraciones"
    if fuente == "whois":
        ok = bool(_caducidad_dominio(disc))
        return ok, "el dominio está renovado" if ok else "el WHOIS no ha respondido"
    return False, f"fuente desconocida ({fuente})"


def _vigilancia_comprobada(o: Dict, v: Dict) -> Tuple[bool, str]:
    if not v or v.get("status") != "ok":
        return False, "hoy no se ha pasado la lista de vigilancia"
    termino = str(o.get("termino") or "").lower()
    por_capa = {c.get("clave"): c for c in v.get("cobertura") or []}
    for capa in o.get("capas") or []:
        c = por_capa.get(capa) or {}
        buscados = {str(t).lower() for t in c.get("terminos_buscados") or []}
        pendientes = {str(t).lower() for t in c.get("terminos_pendientes") or []}
        if termino not in buscados or termino in pendientes or c.get("estado") not in ("ok", "parcial"):
            return False, f"hoy no se buscó «{o.get('termino')}» en {c.get('fuente') or capa}" \
                + (f" ({c['motivo']})" if c.get("motivo") else "")
    return True, "se ha vuelto a buscar y ya no aparece"


# ------------------------------------------------------------
# Alarmas de la plataforma externa
# ------------------------------------------------------------
_RE_ALARMA_NOMBRE = re.compile(r"\b(?:Domain|Company Subdomain|Subdomain|Hostname|Host|URL)\s*:\s*(?:https?://)?"
                               r"([a-z0-9_*-]+(?:\.[a-z0-9_-]+)+)", re.IGNORECASE)
_RE_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_RE_ALARMA_CORREGIDAS = re.compile(r"Patched Versions?\s*:\s*([0-9][0-9.\s/,]*)", re.IGNORECASE)
_RE_ALARMA_AFECTADAS = re.compile(r"Affected Versions?\s*:\s*(.+?)(?=\s(?:Patched|Exploit|Fixed|Domain|Source|Company)\b|$)", re.IGNORECASE)
_ORDEN_RIESGO = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
_ALARMA_CERRADA = ("RESOLVED", "CLOSED", "FALSE_POSITIVE", "FALSE POSITIVE", "MITIGATED", "ARCHIVED")


def _version(texto: str) -> Tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", str(texto))[:4])


def leer_alarma(i: Dict) -> Dict:
    """Saca de una alarma lo que hace falta para actuar (a qué nombre afecta, qué CVE,
    qué versiones lo corrigen) ANTES de recortar su texto."""
    texto = " ".join(str(i.get("alarm_text") or "").replace("\xa0", " ").split())
    texto = re.sub(r"^None\s+", "", texto)
    contenido = i.get("content") if isinstance(i.get("content"), dict) else {}
    nombres = _RE_ALARMA_NOMBRE.findall(texto)
    nombres += [str(contenido.get(k)) for k in ("subdomain", "domain") if contenido.get(k)]
    activos = [str(a.get("value")) for a in i.get("alarm_related_assets") or [] if isinstance(a, dict) and a.get("value")]
    nombres += [a for a in activos if "@" not in a and re.fullmatch(r"[\w*-]+(\.[\w-]+)+", a)
                and not re.fullmatch(r"[\d.]+", a)]
    tipo = i.get("alarm_type_details") if isinstance(i.get("alarm_type_details"), dict) else {}
    m, af = _RE_ALARMA_CORREGIDAS.search(texto), _RE_ALARMA_AFECTADAS.search(texto)
    return {
        "id": str(i.get("alarm_id") or "?"), "riesgo": str(i.get("alarm_risk_level") or "").upper(),
        "fecha": str(i.get("date") or "")[:10], "titulo": " ".join(str(tipo.get("alarm_generic_title") or "").split()),
        "texto": texto, "correos": [a for a in activos if "@" in a],
        "nombres": list(dict.fromkeys(n.lower() for n in nombres)),
        "cves": list(dict.fromkeys(c.upper() for c in _RE_CVE.findall(texto))),
        "corregidas": [v for v in re.split(r"[\s/,]+", m.group(1)) if re.fullmatch(r"\d+(\.\d+)+", v.strip("."))] if m else [],
        "afectadas": af.group(1).strip()[:120] if af else "", "rangos": _rangos(af.group(1) if af else ""),
    }


def _rangos(texto: str) -> List[Tuple[Tuple[int, ...], Tuple[int, ...]]]:
    """Rangos «6.9.0–6.9.4» de una alarma. Vacío si queda alguna versión escrita de otra
    forma: a medias no se puede decir que una versión no esté afectada."""
    patron = r"(\d+(?:\.\d+)+)\s*(?:[–—-]|to|through)\s*(\d+(?:\.\d+)+)"
    if re.search(r"[\d<>≤≥]", re.sub(patron, "", texto)):
        return []
    return [(_version(a), _version(b)) for a, b in re.findall(patron, texto)]


def _fuera_de_rango(version: str, rangos: List) -> bool:
    """Una versión a medias («6.9») puede ser cualquiera de su rama: solo está fuera si lo está la rama entera."""
    v = _version(version)
    return bool(rangos and v) and not any(a[:len(v)] <= v and v[:len(b)] <= b for a, b in rangos)


def _situacion_version(alarma: Dict, techs: List[Tuple[str, str]]) -> Tuple[str, bool]:
    """Cruza las versiones corregidas de la alarma con lo que se detecta hoy en ese
    nombre. Devuelve (frase, ¿parece corregido?). La alarma no siempre dice de qué
    producto habla: si no lo dice, solo se concluye cuando hay un único candidato."""
    corregidas = [_version(v) for v in alarma["corregidas"]]
    if not corregidas or not techs:
        return "", False
    ficha = (alarma["titulo"] + " " + alarma["texto"]).lower()
    citadas = [t for t in techs if re.search(rf"\b{re.escape(t[0].lower())}\b", ficha)]
    mayores = {v[0] for v in corregidas}
    candidatas = citadas or [t for t in techs if _version(t[1])[:1] and _version(t[1])[0] in mayores and "." in t[1]]
    if len(candidatas) > 1 and all(_fuera_de_rango(v, alarma.get("rangos")) for _, v in candidatas):
        return (f"hoy se ven {', '.join(f'{n} {v}' for n, v in candidatas[:5])}, ninguna entre las versiones afectadas: "
                "probablemente resuelta, confirmar y cerrarla. Que hoy esté corregido no descarta que entraran antes"), True
    if len(candidatas) != 1:
        vistas = ", ".join(f"{n} {v}" for n, v in candidatas[:5])
        return (f"hoy se ven {vistas}: comparar con la versión corregida" if vistas else ""), False
    nombre, ver = candidatas[0]
    v = _version(ver)
    rama = [c for c in corregidas if c[:2] == v[:2]]
    hecha = any(v >= c for c in rama) if rama else v > max(corregidas)
    supuesto = "" if citadas else f"si la alarma se refiere a {nombre}, "
    if hecha:
        return (f"{supuesto}hoy se ve {nombre} {ver}, igual o posterior a la corregida: probablemente resuelta, "
                f"confirmar y cerrarla. Que hoy esté corregido no descarta que entraran antes"), True
    return f"{supuesto}hoy se ve {nombre} {ver}, ANTERIOR a la corregida: sigue afectado", False


def _tecnologias(threat: Dict) -> Dict[str, List[Tuple[str, str]]]:
    """{nombre: [(tecnología, versión)]} de lo detectado hoy, solo con versión."""
    out: Dict[str, List[Tuple[str, str]]] = {}
    for t in (threat.get("fingerprinting") or {}).get("results") or []:
        ver = str(t.get("version") or "") if isinstance(t, dict) else ""
        if not re.search(r"\d", ver):
            continue
        host = re.sub(r"^https?://", "", str(t.get("url") or "")).split("/")[0].split(":")[0].lower()
        par = (str(t.get("technology") or ""), ver)
        if host and par not in out.setdefault(host, []):
            out[host].append(par)
    return out


def _linea_alarma(a: Dict, activos: Dict[str, Dict], techs: Dict[str, List], hoy: str) -> Tuple[str, str]:
    """(línea de evidencia, ¿hoy sigue pareciendo un riesgo?: «si», «no» o «?» si este
    informe no conoce el nombre, que puede ser de otro de los dominios)."""
    dias = _dias_entre(a["fecha"], hoy) if a["fecha"] else None
    trozos = [f"{a['riesgo'] or 'sin nivel'}", ", ".join(a["nombres"]) or "sin nombre concreto",
              f"alarma {a['id']} del {a['fecha'] or '?'}" + (f", abierta hace {dias} días" if dias else ""),
              a["titulo"], " / ".join(a["cves"]),
              f"afecta a {a['afectadas']}" if a["afectadas"] else "",
              f"corregido en {' / '.join(a['corregidas'])}" if a["corregidas"] else ""]
    if not a["cves"]:
        trozos.append(a["texto"][:150])
    vivos, hoy_txt = [] if a["nombres"] else ["si"], []
    for n in a["nombres"]:
        act = activos.get(n)
        if act is None:
            vivos.append("?")
            continue
        if not act.get("resuelve"):
            # Un NXDOMAIN es una baja; un DNS que no contesta no lo es.
            baja = act.get("estado_dns") in _DNS_BAJA
            vivos.append("no" if baja else "?")
            hoy_txt.append(f"{n}: hoy {'no existe en el DNS' if baja else 'no resuelve'}")
            continue
        # «www» y el dominio a secas suelen ser el mismo sitio: solo si comparten IP.
        pareja = n[4:] if n.startswith("www.") else "www." + n
        vistas = list(techs.get(n) or [])
        if set((activos.get(pareja) or {}).get("ips") or []) & set(act.get("ips") or []):
            vistas += [t for t in techs.get(pareja) or [] if t not in vistas]
        frase, corregida = _situacion_version(a, vistas)
        vivos.append("no" if corregida else "si")
        hoy_txt.append(f"{n} ({', '.join((act.get('ips') or [])[:2])}): "
                       + (frase or "sin versión detectada hoy con la que comparar"))
    return " · ".join(t for t in trozos + hoy_txt if t), next(v for v in ("si", "?", "no") if v in vivos)


# ------------------------------------------------------------
# Certificados y dominios
# ------------------------------------------------------------
# Nombres que Microsoft 365 obliga a apuntar a sus servidores: allí nunca hay un
# certificado con nuestro nombre, y no hay nada que arreglar.
_ETIQUETAS_M365 = {"autodiscover", "enterpriseregistration", "enterpriseenrollment", "lyncdiscover", "sip", "msoid"}


def _caducidad_dominio(disc: Dict) -> str:
    """Fecha de caducidad del registro del dominio según el WHOIS (AAAA-MM-DD), o ""."""
    w = disc.get("whois") if isinstance(disc.get("whois"), dict) else {}
    fechas = re.findall(r"\d{4}-\d{2}-\d{2}", str(w.get("expiration_date") or ""))
    # Registro y registrador pueden dar dos; tras renovar, una tarda en ponerse al día.
    return max(fechas) if fechas else ""


_RE_CADENA = re.compile(r"cadena|intermedio|autoridad no reconocida|no cubre|autofirmado|no verificable|negociación", re.IGNORECASE)


def _de_certificados(disc: Dict, dominio: str, hoy: str) -> List[Dict]:
    from . import cambios_amenazas as ca
    recs: List[Dict] = []
    inv = disc.get("inventario") or {}
    activos = {a.get("host"): a for a in inv.get("activos") or [] if isinstance(a, dict)}
    # Un nombre muerto que hay que BORRAR no necesita certificado: no se pide
    # renovar lo que se va a dar de baja.
    a_borrar = {b.get("host") for b in ((disc.get("higiene_dns") or {}).get("acciones") or {}).get("borrar") or []}
    propios = ca.certificados(inv)
    renovado: Dict[str, Dict] = {}
    for c in propios:
        if c["dias"] > 45 and c["dias"] > (renovado.get(c["cn"]) or {}).get("dias", 0):
            renovado[c["cn"]] = c

    def _pista(cn: str) -> str:
        c = renovado.get(cn)
        return (f"Ya hay uno renovado de «{cn}» (caduca el {c['caduca_el']}) en {len(c['hosts'])} nombre(s): "
                f"solo falta instalarlo aquí.") if c else ""

    caducados: Dict[str, List[str]] = {}
    cadena: Dict[str, str] = {}
    problemas = [c for c in inv.get("certificados_con_problemas") or [] if isinstance(c, dict)]
    # Esa lista deja fuera los nombres sin servicio detrás. Si sirven el certificado
    # caducado también cuentan: quien arregle solo los demás creerá haber terminado.
    listados = {c.get("host") for c in problemas}
    problemas += [{"host": h, "problema": a["tls"]["problema"]} for h, a in activos.items()
                  if h not in listados and a.get("estado_web") == "sin_backend" and (a.get("tls") or {}).get("comprobado")
                  and "CADUCADO" in str(a["tls"].get("problema") or "").upper()]
    for c in problemas:
        if c.get("host") in a_borrar:
            continue
        prob, host = str(c.get("problema") or ""), str(c.get("host") or "")
        if "CADUCADO" in prob.upper():
            tls = (activos.get(host) or {}).get("tls") or {}
            clave = f"{tls['cn']}:{tls['caduca_el']}" if tls.get("cn") and tls.get("caduca_el") else f"{dominio}:{prob}"
            caducados.setdefault(clave, []).append(host)
        elif _RE_CADENA.search(prob):
            if host.split(".")[0] not in _ETIQUETAS_M365:
                cadena[host] = f"{host}: {_corto(prob, 110)}"
    for clave, hosts in caducados.items():
        cn, _, cuando = clave.partition(":")
        propio = not clave.startswith(f"{dominio}:CADUCADO")
        donde = {}
        for h in hosts:
            a = activos.get(h) or {}
            donde[h] = {"ip": (a.get("ips") or [""])[0], "cubre": (a.get("tls") or {}).get("cubre_nombre") is not False,
                        "vivo": a.get("estado_web") != "sin_backend"}
        # Recién caducado corre la misma prisa que la víspera; pasada una semana manda el plazo de
        # la guía, para que lo que lleva meses así no tape lo de hoy.
        cuando_caduco = re.search(r"\d{4}-\d{2}-\d{2}", clave)
        hace = _dias_entre(cuando_caduco.group(), hoy) if cuando_caduco else None
        vivo = any(d["vivo"] for d in donde.values())
        # Instalar el renovado solo sirve a los nombres que ese certificado cubre.
        r = _rec("cert_caducado", f"cert:{clave}", "",
                 [_pista(cn) if propio and any(d["cubre"] for d in donde.values()) else ""], dominio,
                 plazo="ESTE MES" if not vivo else "HOY" if hace is not None and hace <= ca.TRAMOS_CERT[0][0] else None,
                 origen={"fuente": "tls", "dominio": dominio, "hosts": sorted(hosts)}, elementos=hosts)
        r["hosts"], r["certificado"] = hosts, donde
        r["plantilla"] = (f"El certificado «{cn}» caducó el {cuando} y sigue instalado en {{n}} nombre(s)." if propio
                          else f"{{n}} nombre(s) de {dominio} con certificado {cuando.lower()}.")
        _recomponer(r)
        recs.append(r)
    for c in propios:
        tramo = ca.tramo_cert(c["dias"], c["emisor"])
        hosts = [h for h in c["hosts"] if h not in a_borrar]
        if not tramo or not hosts:
            continue
        plazo = next(p for tope, _, p in ca.TRAMOS_CERT if tope == tramo)
        r = _rec("cert_por_caducar", f"cert:{c['clave']}", "",
                 [f"Caduca el {c['caduca_el']}: quedan {c['dias']} día(s). Emisor: {c['emisor'] or 'no consta'}.",
                  f"Está en {len(c['ips'])} IP(s) de {dominio}: {', '.join(_lista(c['ips'], 8))}", _pista(c["cn"])],
                 dominio, plazo=plazo, origen={"fuente": "tls", "dominio": dominio, "hosts": hosts}, elementos=[f"{tramo} días"])
        r["hosts"] = hosts
        r["plantilla"] = f"El certificado «{c['cn']}» caduca en {c['dias']} día(s) ({c['caduca_el']}); está en {{n}} nombre(s)."
        _recomponer(r)
        recs.append(r)
    if cadena:
        recs.append(_rec("cert_cadena", f"cert_cadena:{dominio}",
                         f"{len(cadena)} nombre(s) de {dominio} con el certificado mal instalado.",
                         _lista(sorted(cadena.values()), donde=_fichero(dominio, "inventario_activos_*.csv")), dominio,
                         origen={"fuente": "tls", "dominio": dominio, "hosts": sorted(cadena)}, elementos=list(cadena)))
        recs[-1]["plantilla"] = f"{{n}} nombre(s) de {dominio} con el certificado mal instalado."
    caduca = _caducidad_dominio(disc)
    dias = _dias_entre(hoy, caduca) if caduca else None
    if dias is not None and dias <= 45:
        plazo = "HOY" if dias <= 7 else "ESTA SEMANA" if dias <= 21 else "ESTE MES"
        recs.append(_rec("dominio_por_caducar", f"dominio:{dominio}:{caduca}",
                         f"El registro de {dominio} " + (f"caduca en {dias} día(s) ({caduca})." if dias >= 0
                                                        else f"consta como caducado desde el {caduca}."),
                         [f"WHOIS de {dominio}: caducidad {caduca}"], dominio, plazo=plazo,
                         origen={"fuente": "whois", "dominio": dominio}, elementos=[plazo]))
        if dias < 0:
            recs[-1]["titulo"] = "El dominio consta como caducado"
    return recs


# ------------------------------------------------------------
# Puertos y paneles
# ------------------------------------------------------------
def _confirmacion(ip: str, puerto: int) -> Dict:
    """Lo que alguien confirmó con una sonda para ese puerto (confirmaciones_nmap.json)."""
    from .nmap_import import CONFIRMACIONES
    return CONFIRMACIONES.get((ip, "tcp", puerto)) or {}


_ORDEN_PUERTO = {"critico": 0, "alto": 1}
# En la máquina de un proveedor no hay regla nuestra que cerrar: hay que pedírselo.
PUERTO_AJENO = {
    "titulo": "Puerto delicado abierto en la máquina de un proveedor",
    "corto": ("Preguntar a un proveedor por un puerto abierto", "Pedir al proveedor que confirme si ese puerto tiene que estar abierto. No se puede cerrar desde aquí."),
    "pasos": {"contener": ["Nada que cerrar por nuestra parte: la máquina es del proveedor."],
              "corregir": ["Abrir una consulta al proveedor con la IP, el puerto y la fecha, y pedir que lo cierre o explique por qué está abierto.",
                           "Si ya no se usa ese servicio, darlo de baja y borrar los nombres que apuntan a él."]},
}


def _mas_antiguo(p: Dict, q: Optional[Dict]) -> Dict:
    """De dos apuntes de un puerto, la fecha más antigua y, si es la de un nombre y no la de la IP, de cuál."""
    con = [x for x in (p, q or {}) if x.get("desde")]
    x = min(con, key=lambda x: (x["desde"], bool(x.get("desde_en")))) if con else {}
    return {"desde": x.get("desde", ""), "desde_en": x.get("desde_en", "")}


def _peor_puerto(q: Optional[Dict], p: Dict) -> Dict:
    """De dos apuntes del mismo puerto (otro nombre, otro dominio), el que manda: lo visto hoy
    antes que un recuerdo, después lo más grave y, si empatan, el que ya estaba."""
    def _peso(x: Dict) -> Tuple:
        return bool(x.get("visto_el")), _ORDEN_PUERTO.get(x["riesgo"], 2)
    return p if not q or _peso(p) < _peso(q) \
        else {**q, **{k: p[k] for k in ("desde", "desde_en", "nuevo")}}


def _nivel_en_su_entorno(activo: Dict, puerto: int, nivel: str) -> str:
    """El riesgo de un puerto como lo cuenta el inventario (`evaluar_riesgo`): fuera de
    producción, uno que no es web sube un escalón y nunca baja de alto."""
    entorno = activo.get("entorno_info") or {}
    if not entorno.get("no_productivo") or entorno.get("maquina_de_produccion") or puerto in (80, 443):
        return nivel
    return "critico" if nivel in _ORDEN_PUERTO else "alto"


def _de_puertos(disc: Dict, dominio: str, historico: Dict[str, Dict[int, str]] = None,
                threat: Dict = None) -> List[Dict]:
    """Puertos de riesgo crítico o alto, UNA ficha por IP: quien lo cierra toca una
    regla del cortafuegos, no treinta nombres.

    Los que se vieron abiertos otro día y hoy no se han podido mirar también cuentan, como
    en el inventario. Si en la IP no hay otra cosa, la ficha lleva `historica`: el
    seguimiento no la toma por algo visto hoy."""
    inv = disc.get("inventario") or {}
    por_ip: Dict[str, Dict] = {}
    for a in inv.get("activos") or []:
        if not isinstance(a, dict):
            continue
        de_hoy = list(a.get("puertos_abiertos") or [])
        mirados = {int(p["puerto"]) for p in de_hoy}
        for p in de_hoy + [p for p in a.get("puertos_historicos") or [] if int(p["puerto"]) not in mirados]:
            ip = p.get("ip") or ((a.get("ips") or ["?"])[0])
            num = int(p["puerto"])
            conf = _confirmacion(ip, num)
            base = str(conf.get("criticidad") or "").strip().lower().replace("í", "i") or str(p.get("riesgo_base") or "")
            nivel = _nivel_en_su_entorno(a, num, base)
            if nivel not in _ORDEN_PUERTO:
                continue
            g = por_ip.setdefault(ip, {"puertos": {}, "hosts": [], "ajeno": True, "entornos": set(), "donde": set(),
                                       "otra_ip": True})
            g["otra_ip"] = g["otra_ip"] and bool(p.get("otra_ip"))
            confirmado = bool(conf) or str(p.get("identificacion") or "") == "confirmado"
            # `primera_vez` es del nombre, que pudo tener otra IP: solo el histórico dice que era esta.
            de_la_ip = ((historico or {}).get(ip) or {}).get(num)
            desde = {"desde": de_la_ip or str(p.get("primera_vez") or ""),
                     **({} if de_la_ip or not p.get("primera_vez") else {"desde_en": str(a.get("host") or "")})}
            q = g["puertos"].get(str(num))
            motivo = str(conf.get("motivo") or p.get("motivo") or "")
            if nivel != base:
                motivo = " · ".join(x for x in (motivo, "sube un escalón porque no es de producción") if x)
            este = {
                "servicio": str(conf.get("producto") or conf.get("servicio") or p.get("servicio") or "desconocido"),
                "riesgo": nivel, "motivo": motivo,
                "identificacion": "confirmado con una sonda" if confirmado else "supuesto por el número de puerto",
                **_mas_antiguo(desde, q),
                "nuevo": bool(p.get("es_nuevo")) and (q or {"nuevo": True})["nuevo"],
                **({"visto_el": str(p["visto_el"])} if p.get("visto_el") else {})}
            g["puertos"][str(num)] = _peor_puerto(q, este)
            g["hosts"].append(a.get("host", ""))
            g["ajeno"] = g["ajeno"] and bool(a.get("es_tercero") or a.get("tras_cdn"))
            if (a.get("entorno_info") or {}).get("entorno"):
                g["entornos"].add(a["entorno_info"]["entorno"])
            g["donde"].add(" ".join(x for x in (a.get("proveedor"), a.get("region")) if x)
                           + (f", {a['infra_conocida']}" if a.get("infra_conocida") else ", sin declarar en la infraestructura conocida"))
    recs = []
    for ip, g in por_ip.items():
        critico = any(p["riesgo"] == "critico" for p in g["puertos"].values())
        if g["ajeno"] and not critico:
            continue        # 8443 y similares en un CDN o un SaaS: es su servicio, no una puerta nuestra
        sin_mirar = {n: p for n, p in g["puertos"].items() if p.get("visto_el")}
        historica = len(sin_mirar) == len(g["puertos"])
        notas = []
        if not historica:
            # Lo de hoy es lo que se sigue; lo que no se pudo mirar se cuenta, sin darlo por visto.
            g["puertos"] = {n: p for n, p in g["puertos"].items() if n not in sin_mirar}
            notas = [f"Además, el {n}/tcp ({p['servicio']}, riesgo {p['riesgo'].replace('critico', 'crítico')}) se vio abierto el "
                     f"{_bonita_fecha(p['visto_el'])} y no se ha comprobado hoy." for n, p in sorted(sin_mirar.items())]
        r = _rec("puerto_expuesto", f"puerto:{ip}", "",
                 ["La máquina es de un tercero (SaaS o CDN): preguntar al proveedor, no se puede cerrar desde aquí."
                  if g["ajeno"] else ""] + notas
                 + [t for n, t in sorted(_servicios_shodan(threat or {}, ip).items()) if str(n) in g["puertos"]], dominio,
                 plazo="ESTE MES" if g["ajeno"] else "HOY" if critico else "ESTA SEMANA",
                 origen={"fuente": "puertos", "ip": ip, "puertos": sorted(int(x) for x in g["puertos"])},
                 no_nueva="el puerto se vio abierto en un barrido anterior y hoy no se ha mirado" if historica else "")
        if g["ajeno"]:
            r.update(PUERTO_AJENO)
        r["hosts"], r["puertos"] = sorted(set(g["hosts"])), g["puertos"]
        r["lugares"], r["entornos"] = sorted(g["donde"]), sorted(g["entornos"])
        r["plantilla_puertos"] = ((f"La IP {ip} tiene abiertos a Internet" if not historica
                                   else f"Nombres que hoy van a la IP {ip} tenían abiertos a Internet en otra dirección, sin comprobar hoy en esta"
                                   if g["otra_ip"] else f"La IP {ip} tenía abiertos a Internet, sin comprobar hoy")
                                  + ": {puertos}. En esa IP hay {n} nombre(s).")
        if historica:
            r["historica"], r["visto"] = True, max(p["visto_el"] for p in g["puertos"].values())
        _recomponer(r)
        recs.append(r)
    return recs


def _de_paneles(disc: Dict, dominio: str, cubiertos: set) -> List[Dict]:
    """Paneles de administración accesibles y cualquier activo CRÍTICO que ninguna otra
    ficha haya recogido: lo que el inventario llama crítico no puede faltar aquí."""
    por_ip: Dict[Tuple[str, str], List[Tuple[str, List[str], bool]]] = {}
    for a in (disc.get("inventario") or {}).get("activos") or []:
        if not isinstance(a, dict):
            continue
        donde = " ".join(sorted(a.get("ips") or [])) or a.get("host", "?")
        # Un fichero publicado va en su propia ficha: solo se vuelve a mirar cuando se pide
        # (INVENTARIO_FICHEROS_EXPUESTOS), y que la web conteste no dice que lo hayan quitado.
        ficheros = [f"fichero sensible descargable: {f.get('que', '')} en {f.get('url', '')}"
                    for f in a.get("ficheros_expuestos") or []]
        if ficheros:
            por_ip.setdefault(("ficheros", donde), []).append((a.get("host", ""), ficheros, True))
        riesgo = a.get("riesgo") or {}
        motivos = [str(m) for m in riesgo.get("motivos") or []]
        paneles = [m for m in motivos if m.startswith("panel ")]
        critico = riesgo.get("nivel") == "CRÍTICO" and not ficheros
        if paneles or (critico and a.get("host") not in cubiertos):
            por_ip.setdefault(("panel", donde), []).append((a.get("host", ""), paneles or motivos, critico))
    return [_panel(f"{que}:{donde}", donde, filas, "web" if que == "panel" else "ficheros", dominio,
                   "fichero_expuesto" if que == "ficheros" else "panel_expuesto" if any(m.startswith("panel ") for _, ms, _ in filas for m in ms)
                   else "activo_en_riesgo")
            for (que, donde), filas in por_ip.items()]


def _panel(clave: str, donde: str, filas: List[Tuple[str, List[str], bool]], fuente: str, dominio: str,
           tipo: str = "panel_expuesto") -> Dict:
    """Ficha de lo expuesto en una máquina. `filas`: [(nombre, motivos, ¿es crítico?)]."""
    hosts = [h for h, _, _ in filas]
    r = _rec(tipo, clave, "", _lista([f"{h}: {'; '.join(ms)}" for h, ms, _ in filas], 15), dominio,
             plazo="HOY" if any(c for _, _, c in filas) else None,
             origen={"fuente": fuente, "dominio": dominio, "hosts": hosts},
             elementos=[m for _, ms, _ in filas for m in ms], marcas=[f"afecta a {h}" for h in hosts])
    r["hosts"] = hosts
    r["plantilla"] = f"{filas[0][1][0]} ({donde}, {{n}} nombre(s))."
    _recomponer(r)
    return r


def con_su_clave(recs: List[Dict], est: Dict) -> List[Dict]:
    """Los paneles y los ficheros expuestos de hoy, con la clave que ya tenían en el seguimiento (`est`).

    La clave lleva la IP, y detrás de un balanceador la IP cambia cada día: el mismo panel salía
    resuelto y nuevo a diario, y nunca vencía. Si su clave no está abierta y sí lo está la de otra
    ficha del mismo tipo que comparte nombre, es esa. No se cambia la forma de la clave: lo ya
    guardado, aceptado o asignado se perdería."""
    from . import hallazgos as hz
    con_ip = ("panel:", "ficheros:")
    paneles = [r for r in recs if r["clave"].startswith(con_ip)]
    if not paneles:
        return recs
    est = copy.deepcopy(est)
    hz.sanear(est)
    # Lo aceptado que un día no se vio está resuelto, pero su aceptación sigue valiendo si vuelve.
    abiertas = {c: h for c, h in est["hallazgos"].items() if c.startswith(con_ip)
                and (h["estado"] != hz.RESUELTO or h.get("estado_antes") == hz.ACEPTADO)}
    grupos: Dict[str, List[Dict]] = {}
    for r in paneles:
        suyas = [c for c, h in abiertas.items() if h.get("tipo") == r["tipo"] and set(h.get("hosts") or []) & set(r["hosts"])]
        clave = r["clave"] if r["clave"] in suyas or not suyas else \
            min(suyas, key=lambda c: (abiertas[c]["estado"] == hz.RESUELTO, str(abiertas[c].get("alta") or ""), c))
        grupos.setdefault(clave, []).append(r)
    cambiadas = {id(r): c for c, rs in grupos.items() for r in rs if r["clave"] != c}
    if not cambiadas:
        return recs
    out = []
    for r in recs:
        clave = cambiadas.get(id(r), r["clave"])
        juntas = grupos.get(clave) or [r]
        r = copy.deepcopy(r)
        if len(juntas) > 1:         # el resumen dice todas las direcciones de hoy, no solo las de la primera
            ips = " ".join(sorted({ip for x in juntas for ip in x["clave"].partition(":")[2].split()}))
            for p in (r, *(r.get("partes") or [])):
                p["plantilla"] = p["plantilla"].replace(f"({r['clave'].partition(':')[2]}, ", f"({ips}, ")
        r["clave"] = clave
        out.append(r)
    return fusionar([out])


# Fichas que explican por qué un activo tiene riesgo alto o crítico.
_EXPLICAN_RIESGO = ("puerto_expuesto", "panel_expuesto", "fichero_expuesto", "activo_en_riesgo", "servicio_abandonado", "dns_borrar", "cert_caducado")


def _sin_ficha(disc: Dict, dominio: str, recs: List[Dict]) -> List[Dict]:
    """Activos que el inventario da por ALTO o CRÍTICO y que ninguna ficha ha recogido."""
    cubiertos = {h for r in recs if r["tipo"] in _EXPLICAN_RIESGO
                 for h in [*(r.get("hosts") or []), *r["elementos"], *(h for o in r["origen"] for h in o.get("hosts") or [])]}
    out: List[Dict] = []
    por_ip: Dict[str, List[Tuple[str, List[str], bool]]] = {}
    for a in (disc.get("inventario") or {}).get("activos") or []:
        riesgo = (a.get("riesgo") or {}) if isinstance(a, dict) else {}
        if riesgo.get("nivel") not in ("ALTO", "CRÍTICO") or a.get("host") in cubiertos:
            continue
        host, motivos = a.get("host", "?"), [str(m) for m in riesgo.get("motivos") or []] or ["sin motivo anotado"]
        if riesgo["nivel"] == "ALTO" and (a.get("es_tercero") or a.get("tras_cdn")) and all(
                m.startswith(("puerto ", "entorno no productivo")) for m in motivos):
            continue        # el mismo criterio que en _de_puertos: es el servicio de otro, no una puerta nuestra
        cname = next((m for m in motivos if m.startswith("CNAME ")), "")
        if cname:
            out.append(_rec("servicio_abandonado", f"abandonado:{host}", f"{host}: {cname}.",
                            [f"CNAME: {host} → {c}" for c in (a.get("cnames") or [])[-1:]], dominio, plazo="ESTA SEMANA",
                            origen={"fuente": "cname", "dominio": dominio, "hosts": [host]}, elementos=(a.get("cnames") or [])[-1:]))
        else:
            donde = " ".join(sorted(a.get("ips") or [])) or host
            por_ip.setdefault(donde, []).append((host, motivos, riesgo["nivel"] == "CRÍTICO"))
    return out + [_panel(f"panel:{donde}", donde, filas, "web", dominio, "activo_en_riesgo") for donde, filas in por_ip.items()]


# ------------------------------------------------------------
# Servicios abandonados, correo, certificados y dominios parecidos
# ------------------------------------------------------------
def _de_abandonados(disc: Dict, dominio: str) -> List[Dict]:
    """Nombres cuyo CNAME lleva a un recurso borrado de un proveedor. La prueba son dos
    cosas a la vez: el destino y la página de error de ese mismo proveedor."""
    inv = disc.get("inventario") or {}
    recs = []
    for c in inv.get("cnames_reclamables") or []:
        if not (isinstance(c, dict) and c.get("host")):
            continue
        quiza = c.get("reclamable") == "posible"
        recs.append(_rec("servicio_abandonado", f"abandonado:{c['host']}",
                         f"{c['host']} apunta a un recurso borrado de {c.get('servicio', '?')}: otra persona "
                         + ("quizá pueda" if quiza else "puede") + " crearlo y publicar con nuestro nombre.",
                         [f"CNAME: {c['host']} → {c.get('cname', '?')}",
                          f"{c.get('servicio', '?')} contesta que ese recurso no existe",
                          f"Se puede reclamar: {c['nota']}" if c.get("nota") else ""], dominio,
                         origen={"fuente": "cname", "dominio": dominio, "hosts": [c["host"]]}, elementos=[c.get("cname")]))
    muertos = [a for a in inv.get("activos") or [] if isinstance(a, dict)
               and (a.get("servicio_abandonado") or {}).get("reclamable") == "no"]
    if muertos:
        recs.append(_rec("servicio_abandonado", f"abandonado_muerto:{dominio}",
                         f"{len(muertos)} nombre(s) de {dominio} apunta(n) a un recurso borrado que nadie más puede reclamar.",
                         _lista(f"{a['host']} → {a['servicio_abandonado'].get('cname', '?')} "
                                f"({a['servicio_abandonado'].get('servicio', '?')})" for a in muertos), dominio,
                         plazo="CUANDO SE PUEDA",
                         origen={"fuente": "cname", "dominio": dominio, "hosts": [a["host"] for a in muertos]},
                         elementos=[a["host"] for a in muertos]))
        recs[-1]["titulo"] = "Nombres que apuntan a un servicio externo retirado"
        recs[-1]["por_que"] = ("El registro DNS lleva a un recurso de un proveedor que se borró. Ese proveedor exige demostrar que el dominio es "
                               "nuestro, así que nadie más puede quedárselo: no es un riesgo, es un registro que sobra.")
        recs[-1]["corto"] = ("Borrar nombres de servicios externos retirados", "Borrar el registro: ya no lleva a ningún sitio. No corre prisa.")
        recs[-1]["pasos"] = {"contener": ["Nada: nadie más puede reclamar ese recurso."],
                             "corregir": ["Confirmar con el dueño del servicio que ya no se usa y borrar el registro DNS."]}
    return recs


_PLAZO_PRIORIDAD = {"Crítica": "HOY", "Alta": "ESTA SEMANA", "Media": "ESTE MES", "Baja": "CUANDO SE PUEDA"}


def _control(nombre: str) -> str:
    """«MTA-STS» → «mta_sts», como se llama en `controles` de correo_dns."""
    return str(nombre).lower().replace("-", "_")


def _pasos_correo(problemas: List[Dict], dmarc: Dict, spf: Dict = None) -> List[str]:
    """Los pasos de ESTE dominio. Con los generales, uno que ya rechaza los correos falsos leía «p=none»."""
    pasos = list(dict.fromkeys(f"{p['control']}: {p['accion']}" for p in problemas if p.get("accion")))
    # Con un SPF que acepta a cualquiera, DMARC se supera igual: su política no protege de nada.
    if dmarc.get("estado") == "ok" and dmarc.get("politica_efectiva") in ("quarantine", "reject") and (spf or {}).get("estado") != "abierto":
        pasos.append(f"No bajar la política DMARC mientras tanto: ya está en p={dmarc.get('politica') or dmarc['politica_efectiva']}, y eso es lo que protege al dominio.")
    return pasos


def _de_correo(data: Dict, dominio: str) -> List[Dict]:
    """Problemas de la protección del correo que se han LEÍDO en el DNS. Un control que
    no contestó no da ninguno."""
    from unicodedata import normalize
    correo = _bloque(data, "correo_dns")
    controles = correo.get("controles") or {}
    vale: List[Tuple[Dict, str, str]] = []
    for p in correo.get("problemas") or []:
        c = controles.get(_control(p.get("control"))) or {}
        # Anunciado en el DNS pero con la web de la política sin contestar hoy: no es una
        # mala configuración demostrada, puede ser un corte. Un 404 sí lo es.
        if c.get("estado") == "error" and not estado.comprobado(c) and "HTTP 4" not in str(c.get("detalle")):
            continue
        if _PLAZO_PRIORIDAD.get(p.get("prioridad")):
            vale.append((p, _PLAZO_PRIORIDAD[p["prioridad"]], str(c.get("registro") or "")[:200]))
    if not vale:
        return []
    # Una ficha por dominio: es un solo trabajo, sobre la misma zona DNS. Lo que obliga va
    # delante; lo que solo mejora, detrás y con su plazo.
    vale.sort(key=lambda x: _ORDEN_PLAZO[x[1]])
    serios = [x for x in vale if x[0]["prioridad"] != "Baja"]
    menores = len(vale) - len(serios)
    ev = [correo.get("veredicto", "")]
    marcas, niveles = [], {}
    for p, plazo, registro in vale:
        ev.append(("" if p["texto"].startswith(f"{p['control']}:") else f"{p['control']}: ") + f"{p['texto']} Qué hacer ({plazo.lower()}): {p.get('accion', '')}"
                  + (f" Registro publicado: `{registro}`" if registro and p["prioridad"] != "Baja" else ""))
        niveles[p["control"]] = max(niveles.get(p["control"], 0), 3 - list(_PLAZO_PRIORIDAD).index(p["prioridad"]))
        if p["prioridad"] != "Baja":
            # Sin cifras: «50 %» y «60 %» son el mismo problema.
            limpio = normalize("NFKD", p["texto"]).encode("ascii", "ignore").decode().lower()
            marcas.append(f"{p['control']}: {' '.join(re.findall(r'[a-z]+', limpio)[:6])}")
    resumen = " ".join([f"{dominio}:", *(x[0]["texto"] for x in serios[:3]),
                        f"Además, {menores} mejora(s) menor(es)." if menores else ""]).strip() if serios \
        else f"{menores} mejora(s) menor(es) en la protección del correo de {dominio}."
    ficha = _rec("correo_dns", f"correo_dns:{dominio}", resumen, ev, dominio, plazo=vale[0][1],
                 origen={"fuente": "correo_dns", "dominio": dominio, "controles": sorted(niveles)},
                 elementos=list(niveles), niveles=niveles, marcas=marcas)
    if not serios and correo.get("suplantable") in ("no", "en_parte"):
        # Con el correo ya protegido, el título general contradiría a la primera evidencia.
        ficha["titulo"] = "Mejoras menores en la protección del correo"
        ficha["por_que"] = ("El dominio ya está protegido contra la suplantación. " if correo["suplantable"] == "no" else
                            "Los correos que suplanten al dominio ya van a no deseados. ") + \
            "Lo que falta refuerza esa protección, cifra mejor el correo que llega o avisa cuando algo falla: suma, pero no corre prisa."
    ficha["pasos"] = {"corregir": _pasos_correo([p for p, _, _ in vale], controles.get("dmarc") or {}, controles.get("spf") or {})}
    if not any(p["control"] in ("SPF", "DKIM", "DMARC") for p, _, _ in vale):
        # Nada de esto puede parar un correo nuestro: no hace falta listar quién envía.
        ficha["pasos"]["verificar"] = ["Volver a leer en el DNS los registros que cita la evidencia y comprobar que siguen igual."]
    return [ficha]


def _de_emisores(data: Dict, dominio: str) -> List[Dict]:
    ct = _bloque(data, "certificados_ct")
    if not ct.get("comparado"):
        return []            # sin una pasada anterior, todos los emisores serían «nuevos»
    por: Dict[str, List[Dict]] = {}
    for c in ct.get("nuevos") or []:
        if c.get("emisor_nuevo"):
            por.setdefault(str(c.get("emisor") or "desconocido"), []).append(c)
    return [_rec("certificado_emisor_nuevo", f"emisor_nuevo:{dominio}:{emisor}",
                 f"{len(cs)} certificado(s) de {dominio} emitido(s) por «{emisor}», que no se había usado antes: "
                 "confirmar que lo(s) pidió alguien de la casa.",
                 _lista([f"Emitido el {str(c.get('desde'))[:10]} para {', '.join(_lista(c.get('nombres') or [], 6))}"
                         for c in cs]), dominio, origen={"fuente": "puntual"}, elementos=[c.get("id", "") for c in cs])
            for emisor, cs in sorted(por.items())]


def _de_parecidos(data: Dict, dominio: str) -> List[Dict]:
    """Dominios parecidos que pueden enviar correo Y tienen algo más: recién registrados,
    correo recién puesto o puntuación alta. El parecido solo no es una tarea."""
    res = _bloque(data, "dominios_parecidos")
    recientes = set(res.get("nuevos") or []) | set(res.get("con_correo_nuevo") or [])
    fs = [f for f in res.get("registrados") or []
          if f.get("mx") and not (f.get("revisado") or f.get("ip_propia") or f.get("aparcado"))
          and (f.get("prioridad") == "alta" or f.get("dominio") in recientes)]
    if not fs:
        return []
    ev = [f"{f['dominio']}" + (f" (se ve «{f['unicode']}»)" if f.get("unicode") not in (None, "", f["dominio"]) else "")
          + f" · prioridad {f.get('prioridad', '?')}" + (" · RECIENTE" if f["dominio"] in recientes else "")
          + f" · {'; '.join(f.get('motivos') or [])}" for f in fs]
    return [_rec("dominio_parecido", f"parecidos:{dominio}",
                 f"{len(fs)} dominio(s) parecido(s) a {dominio} con servidor de correo, sin revisar.", _lista(ev, 25), dominio,
                 origen={"fuente": "parecidos", "dominio": dominio, "nombres": sorted(f["dominio"] for f in fs)},
                 elementos=[f["dominio"] for f in fs])]


def _solo_certificado(f: Dict) -> bool:
    """¿Lo único que lo relaciona con la empresa es un certificado guardado en el código?
    Se guardan también los de proveedores (para hablar con sus equipos): no prueba nada."""
    motivos = [str(m) for m in f.get("motivos") or []]
    return bool(motivos) and all("certificado" in m and "comparte" not in m for m in motivos) and not f.get("ejemplos")


def _de_sin_vigilar(data: Dict) -> List[Dict]:
    todos = [f for f in sin_vigilar(data) or [] if isinstance(f, dict) and f.get("confianza") in ("alta", "media")]
    fs = [f for f in todos if not _solo_certificado(f)]
    if not fs:
        return []
    r = _rec("dominio_sin_vigilar", "dominios_sin_vigilar", "", [], "", origen={"fuente": "sin_vigilar"},
             elementos=[f["dominio"] for f in fs])
    r["lineas"] = {f["dominio"]: f"{f['dominio']} · confianza {f['confianza']} · {'; '.join(f.get('motivos') or [])}"
                   + (f" · p. ej. {', '.join(f['ejemplos'][:3])}" if f.get("ejemplos") else "")
                   + (f" · en {', '.join(f['donde'][:2])}" if f.get("donde") else "") for f in fs}
    r["aparte"] = [f"No se cuenta {f['dominio']}: solo consta por un certificado guardado en el código"
                   + (f" ({', '.join(f['donde'][:2])})" if f.get("donde") else "")
                   + ", y puede ser de un proveedor o de un cliente." for f in todos if f not in fs]
    r["plantilla"] = "{n} dominio(s) que parece(n) de la empresa no está(n) en la lista de escaneo."
    _recomponer(r)
    return [r]


# ------------------------------------------------------------
# CVE
# ------------------------------------------------------------
_ORDEN_SEV = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
_RE_MODULO = re.compile(r"\b(ngx_[a-z0-9_]+_module|mod_[a-z0-9_]+)\b")


def _epss(c: Dict) -> Optional[float]:
    """Probabilidad de explotación (EPSS, de 0 a 1) si la fuente la trae."""
    v = c.get("epss")
    if isinstance(v, dict):
        v = next((v[k] for k in ("epss", "probabilidad", "score") if v.get(k) is not None), None)
    try:
        return float(v) if v is not None else None
    except (TypeError, ValueError):
        return None


def _linea_cve(c: Dict) -> str:
    e = _epss(c)
    cond = str(c.get("condicion") or "")
    if not cond:
        m = _RE_MODULO.search(str(c.get("description") or ""))
        cond = f"solo si se usa {m.group(1)}" if m else ""
    return (f"{c['id']} · {c.get('severity')} {c.get('score') or ''}"
            + (f" · probabilidad de explotación en 30 días (EPSS) {e * 100:.1f} %" if e is not None else "")
            + (f" · {cond}" if cond else "") + f" · {str(c.get('description') or '')[:130]}")


def _version_exacta(t: Dict) -> bool:
    """¿Se conoce la versión completa del software, y no solo la rama?"""
    from .cve_exploit import producto_cpe, version_incompleta
    return not t.get("nota_version") and not version_incompleta(producto_cpe(t.get("technology", "")), str(t.get("version") or ""))


# Por debajo de esta probabilidad (EPSS) y sin explotación conocida, la gravedad teórica
# no basta para pedir algo esta semana.
EPSS_BAJA = 0.01


def _plazo_software(cves: List[Dict], posibles: List[Dict], exacta: bool, fuentes: Dict) -> Tuple[str, str]:
    """(plazo, por qué). Manda lo que se sabe de su explotación; la gravedad sola decide
    únicamente si KEV, Exploit-DB o EPSS no han contestado: su silencio no es un «no»."""
    kev = [c for c in cves if c.get("explotada_activamente")]
    if any(c.get("severity") == "CRITICAL" for c in kev):
        return "HOY", "se está explotando un fallo crítico"
    if kev or any(c.get("explotada_activamente") for c in posibles):
        return "ESTA SEMANA", "se está explotando" + ("" if kev else " uno de los que dependen de la versión exacta: mirarla ya")
    if any(c.get("exploit_available") for c in cves):
        return "ESTA SEMANA", "hay un exploit público"
    peor = min((_ORDEN_SEV.get(c.get("severity"), 4) for c in cves), default=4)
    sin = [n for k, n in (("kev", "CISA KEV"), ("exploitdb", "Exploit-DB"), ("epss", "EPSS"))
           if (fuentes.get(k) or {}).get("estado") != estado.OK]
    if sin:
        return ("ESTA SEMANA" if peor <= 1 else "ESTE MES"), f"por gravedad: no consta si se explota ({', '.join(sin)} sin comprobar)"
    epss = max((_epss(c) or 0 for c in cves), default=0)
    dato = f"no se conoce explotación ni exploit público y la probabilidad de que la haya en 30 días (EPSS) es del {epss * 100:.1f} % como mucho"
    if posibles:
        # Lo que depende de la versión exacta no cambia el plazo, pero no se puede negar que exista.
        dato = (dato + " en los que sí la alcanzan" if cves else "ninguno la alcanza con seguridad")
        con, peor_epss = sum(1 for c in posibles if c.get("exploit_available")), max(_epss(c) or 0 for c in posibles)
        dato += (f"; de los {len(posibles)} que dependen de la versión exacta, "
                 + (f"{con} con exploit público y " if con else "") + f"EPSS del {peor_epss * 100:.1f} % como mucho: mirarla primero")
    if not exacta:
        return "ESTE MES", f"{dato}, y la versión exacta está sin confirmar"
    return ("ESTA SEMANA" if peor == 0 or (peor == 1 and epss >= EPSS_BAJA) else "ESTE MES"), dato


def _de_software(threat: Dict, disc: Dict, dominio: str, codigo: Dict = None) -> List[Dict]:
    recs = []
    vuln = threat.get("vulnerabilities") or {}
    activos = {a.get("host"): a for a in (disc.get("inventario") or {}).get("activos") or [] if isinstance(a, dict)}

    def _orden(c: Dict) -> Tuple:
        # Primero lo que se está explotando; luego, lo más probable; luego, lo más grave.
        return (not c.get("explotada_activamente"), not c.get("exploit_available"), -(_epss(c) or 0),
                _ORDEN_SEV.get(c.get("severity"), 4), -float(c.get("score") or 0))

    for t in vuln.get("results") or []:
        cves, posibles = sorted(t.get("cves") or [], key=_orden), sorted(t.get("cves_posibles") or [], key=_orden)
        # Lo que depende de la versión exacta tiene ficha si es serio: callarlo sería darlo por descartado.
        serios = [c for c in posibles if c.get("explotada_activamente") or c.get("exploit_available")
                  or c.get("severity") == "CRITICAL" or (_epss(c) or 0) >= EPSS_BAJA]
        if not cves and not serios:
            continue
        nombre, exacta = f"{t.get('technology')} {t.get('version')}", _version_exacta(t)
        kev = [c["id"] for c in cves if c.get("explotada_activamente")]
        exp = [c["id"] for c in cves if c.get("exploit_available")]
        plazo, porque = _plazo_software(cves, posibles, exacta, vuln.get("fuentes") or {})
        hosts = t.get("hosts") or []
        ev = []
        if kev:
            ev.append(f"EXPLOTACIÓN ACTIVA conocida (catálogo CISA KEV): {', '.join(kev)}")
        if exp:
            ev.append(f"Con exploit público: {', '.join(exp)}")
        ev.append(f"Plazo de {nombre}: {porque}.")
        if not exacta:
            ev.append(f"Versión de {nombre} sin confirmar: {t.get('nota_version') or 'solo se conoce la rama'}.")
        for ip in (h for h in hosts if _es_ip(h)):
            ev += [x for x in _servicios_shodan(threat, ip).values() if str(t.get("technology")).lower() in x.lower()]
        ev += [_linea_cve(c) for c in cves[:8]]
        total = max(int(t.get("total_cves_tecnologia") or 0), len(cves))
        if total > 8:
            ev.append(f"… {total} CVE(s) en total para esta versión")
        otra_rama = [c for c in cves if "de otra rama" in str(c.get("rango"))]
        if otra_rama:
            ev.append(f"En {len(otra_rama)} de ellos {otra_rama[0]['rango']}: {', '.join(c['id'] for c in otra_rama[:8])}")
        if posibles:
            ev.append(("Otro CVE depende" if len(posibles) == 1 else f"Otros {len(posibles)} CVE dependen")
                      + f" de la versión exacta de {nombre}. Lo primero que hay que descartar: "
                      + "; ".join(f"{c['id']} ({c.get('severity')}"
                                  + (", SE ESTÁ EXPLOTANDO" if c.get("explotada_activamente") else "")
                                  + (", con exploit" if c.get("exploit_available") else "")
                                  + (f", EPSS {_epss(c) * 100:.1f} %" if _epss(c) is not None else "") + ")" for c in posibles[:4]))
        servidor = bool({"cabecera HTTP", "Shodan"} & set(t.get("origen") or []))
        fijado = []
        if codigo:
            from .codigo_org import donde_se_fija
            fijado = donde_se_fija(codigo, t.get("technology", ""), t.get("version", ""))
            if fijado:
                ev.insert(0, ("La versión está FIJADA en el código (ahí es donde hay que cambiarla): " if exacta else
                              "El código usa esa misma rama en (confirmar que es lo que corre en esa máquina): ")
                             + ", ".join(_lista(fijado, 10)))
        cuentan = cves or serios
        r = _rec("software_vulnerable", f"software:{nombre}", "",
                 ev, dominio, plazo=plazo,
                 equipo="Desarrollo" if fijado else ("Sistemas" if servidor else "Desarrollo"),
                 origen={"fuente": "software", "dominio": dominio, "hosts": list(hosts)}, elementos=[c["id"] for c in cuentan],
                 niveles={c["id"]: 3 - _ORDEN_SEV[c["severity"]] for c in cuentan if c.get("severity") in _ORDEN_SEV},
                 marcas=[f"{i} se está explotando" for i in kev] + [f"{i} tiene exploit público" for i in exp]
                 + [f"{c['id']} (si la versión es la afectada) se está explotando" for c in posibles if c.get("explotada_activamente")]
                 + [f"afecta a {h}" for h in hosts])
        if r["equipo"] == r["apoyo"]:
            r["apoyo"] = "Sistemas"
        r["hosts"] = list(hosts)
        # Los nombres comparten máquina: se actualiza una vez por IP, no por nombre.
        maquinas = {ip: list(hs) for ip, hs in (t.get("hosts_por_ip") or {}).items()}
        for h in hosts:
            for ip in [h] if _es_ip(h) else ((activos.get(h) or {}).get("ips") or [])[:1]:
                if not any(h in hs for hs in maquinas.values()):
                    maquinas.setdefault(ip, []).append(h)
        r["maquinas"] = maquinas
        peor = min((c.get("severity") or "UNKNOWN" for c in cuentan), key=lambda s: _ORDEN_SEV.get(s, 4))
        r["plantilla"] = f"{nombre} en {{n}} host(s): " + (f"{total} CVE(s), el peor {peor}" if cves else
                                                           f"{len(serios)} CVE(s) serio(s) que depende(n) de la versión exacta") \
            + ("" if exacta else "; versión exacta sin confirmar") \
            + ("; sin explotación conocida ni exploit público" if porque.startswith("no se conoce")
               and not any(c.get("exploit_available") for c in posibles) else "") + "."
        _recomponer(r)
        recs.append(r)
    return recs


# Fuentes del descubrimiento que prueban nombres, en vez de leerlos en algún sitio.
_ADIVINADO = {"dns_bruteforce", "permutaciones", "plantillas", "cruce_dominios", "segundo_nivel"}


def desde_informe(data: Dict, codigo: Dict = None, historico_puertos: Dict = None) -> List[Dict]:
    """Recomendaciones que dispara UN informe de dominio. `codigo` es el resumen
    de la lectura completa del código de la organización, si se hizo;
    `historico_puertos`, lo que devuelve `intel_store.primera_vez_puertos`."""
    from . import cambios_amenazas as ca
    from .diffing import nombres_nuevos
    dominio = data.get("dominio_analizado", "")
    threat = data.get("threat_intel") or {}
    disc = data.get("discovery") or {}
    hoy = str(data.get("timestamp") or "")[:10] or _dt.date.today().isoformat()
    inv = disc.get("inventario") or {}
    activos = {a.get("host"): a for a in inv.get("activos") or [] if isinstance(a, dict)}
    techs = _tecnologias(threat)
    alarmas = [leer_alarma(i) for i in ((threat.get("socradar") or {}).get("incidents") or {}).get("incidents") or []
               if isinstance(i, dict) and str(i.get("status") or "").upper() not in _ALARMA_CERRADA]
    recs: List[Dict] = []

    # 1. IPs propias denunciadas
    for at in (threat.get("abuseipdb") or {}).get("atacantes") or []:
        ip = str(at.get("ip") or "")
        denuncias = at.get("reports") or []
        grupos = ca.sucesos(denuncias)
        ev = [f"Nombres en esa IP: {', '.join(at.get('hosts') or []) or 'sin nombre'}",
              f"{at.get('total_reports')} denuncia(s) de {at.get('distinct_reporters', '?')} fuente(s) · "
              f"nota {at.get('abuse_score')} % · última {at.get('last_reported', '')} UTC"]
        resumen = f"La IP {ip} tiene denuncias como origen de ataques."
        if grupos:
            hace = _dias_entre(grupos[0]["cuando"], hoy)
            ev.append(f"Sucesos distintos en las {len(denuncias)} últimas denuncias: {len(grupos)}. El más reciente ocurrió "
                      f"el {grupos[0]['cuando'][:16]}" + (f" (hace {hace} días)" if hace else "") + ".")
            resumen = (f"La IP {ip} tiene denuncias como origen de ataques: {at.get('total_reports')} denuncia(s), "
                       f"{len(grupos)} suceso(s) distinto(s), el último del {grupos[0]['cuando'][:10]}.")
        ev += [ca.texto_suceso(g) for g in grupos]
        ev.append(f"Comprobable en https://www.abuseipdb.com/check/{ip}")
        # Lo que la herramienta ya sabe de esa máquina por otro lado: por dónde pudieron entrar.
        en_ip = {h for h, a in activos.items() if ip in (a.get("ips") or [])} | set(at.get("hosts") or [])
        for a in alarmas:
            if en_ip & set(a["nombres"]):
                ev.append("Posible vía de entrada, alarma sobre un nombre de esta máquina: "
                          + _linea_alarma(a, activos, techs, hoy)[0])
        for t in (threat.get("vulnerabilities") or {}).get("results") or []:
            comunes = sorted((en_ip | {ip}) & set(t.get("hosts") or []))
            if comunes and t.get("cves"):
                ev.append(f"Software con fallos conocidos en esta máquina: {t.get('technology')} {t.get('version')} "
                          + ("(versión exacta sin confirmar) " if not _version_exacta(t) else "") +
                          f"({', '.join(c['id'] for c in t['cves'][:4])}) en {', '.join(comunes[:4])}")
        # Dónde está escrita esa IP en el código de la organización: dice qué es la
        # máquina (DNS) y, sobre todo, si otros sistemas confían en ella (WAF, listas blancas).
        en_codigo = ((codigo or {}).get("ips") or {}).get(ip) or []
        if en_codigo:
            ev.append("La IP está escrita en el código (revisar si ahí se le da confianza: lista blanca, "
                      "excepción del cortafuegos o del WAF): " + ", ".join(_lista(en_codigo, 8)))
        recs.append(_rec("ip_atacante", f"ip_atacante:{ip}", resumen, ev, dominio,
                         origen={"fuente": "abuseipdb", "ip": ip},
                         elementos=[g["huella"] for g in grupos]))

    # 2-3. Alarmas de la plataforma externa. Las críticas van aparte: mezcladas con
    # las demás, una ejecución remota acaba en la mitad de la lista.
    otras: Dict[str, Dict[str, str]] = {"criticas": {}, "abiertas": {}}
    vivas: Dict[str, str] = {}
    for a in sorted(alarmas, key=lambda a: (_ORDEN_RIESGO.get(a["riesgo"], 4), a["fecha"])):
        if "credential" in a["texto"].lower() and a["correos"]:
            m = re.search(r"Date: (\S+)", a["texto"])
            f = re.search(r"Source: (\S+)", a["texto"])
            for c in a["correos"]:
                recs.append(_rec("credencial_empleado", f"credencial:{c}",
                                 f"Credenciales de {c} en una lista publicada.",
                                 [f"Alarma {a['id']} ({a['riesgo']}), notificada el {a['fecha']}",
                                  f"Fecha de la filtración: {m.group(1) if m else 'no consta'}",
                                  f"Tipo de fuente: {_tipo_fuente(f.group(1) if f else '')} "
                                  f"(el detalle está en la alarma de la plataforma)"], dominio,
                                 origen={"fuente": "socradar"}, elementos=[f"alarma {a['id']}"]))
            continue
        linea, viva = _linea_alarma(a, activos, techs, hoy)
        grupo = "criticas" if a["riesgo"] == "CRITICAL" else "abiertas"
        otras[grupo][a["id"]] = linea
        vivas[a["id"]] = viva
    for grupo, lineas in otras.items():
        if not lineas:
            continue
        critica = grupo == "criticas"
        r = _rec("incidente_externo", "incidentes_criticos" if critica else "incidentes_abiertos", "", [], dominio,
                 origen={"fuente": "socradar"}, elementos=[f"alarma {i}" for i in lineas])
        r["vivas"] = {i: vivas[i] for i in lineas}
        r["lineas"] = lineas
        r["plantilla"] = "{n} alarma(s) " + ("crítica(s) " if critica else "") + "abierta(s) sin revisar."
        _recomponer(r)
        recs.append(r)

    # 4. Correos en brechas (fuente por correo)
    for r in ((threat.get("darkweb") or {}).get("breaches") or {}).get("results") or []:
        if isinstance(r, dict) and r.get("found"):
            recs.append(_rec("credencial_empleado", f"credencial:{r.get('email')}",
                             f"{r.get('email')} aparece en brechas de terceros.",
                             [f"Brechas: {', '.join(r.get('breaches') or [])}"], dominio, plazo="ESTA SEMANA",
                             origen={"fuente": "brechas", "dominio": dominio, "correo": r.get("email")},
                             elementos=r.get("breaches") or []))
            recs[-1].update(BRECHA_AJENA)

    # 5-6. Infostealers
    info = (((threat.get("darkweb") or {}).get("dark_sources") or {}).get("infostealer")) or {}
    if info.get("status") == "success":
        urls = [f"{u.get('url')}: {u.get('ocurrencias')} cuenta(s)" for u in info.get("urls") or []]
        origen = {"fuente": "infostealer", "dominio": dominio}
        # Un elemento por cuenta: si después de aceptarlo hay más, se nota; si hay menos, no.
        if info.get("employees"):
            recs.append(_rec("infostealer_empleados", f"infostealer_empleados:{dominio}",
                             f"{info['employees']} equipo(s) de empleados infectado(s) ({dominio}).", urls, dominio, origen=origen,
                             elementos=[f"equipo {i + 1}" for i in range(min(int(info["employees"]), 500))]))
        if info.get("users"):
            recs.append(_rec("infostealer_clientes", f"infostealer_clientes:{dominio}",
                             f"{info['users']} cuenta(s) de clientes robada(s) en {dominio}.", urls, dominio, origen=origen,
                             elementos=[f"cuenta {i + 1}" for i in range(min(int(info["users"]), 500))]))

    # 7. Puertos, paneles y software vulnerable
    puertos = _de_puertos(disc, dominio, historico_puertos, threat)
    recs += puertos
    recs += _de_paneles(disc, dominio, {h for r in puertos for h in r["hosts"]})
    recs += _de_software(threat, disc, dominio, codigo)

    recs += _de_abandonados(disc, dominio)

    # 8. Certificados, caducidad del dominio y suplantación
    recs += _de_certificados(disc, dominio, hoy)
    recs += _de_emisores(data, dominio)
    recs += _de_correo(data, dominio)
    recs += _de_parecidos(data, dominio)
    recs += _de_sin_vigilar(data)

    # 9. Higiene DNS
    acciones = (disc.get("higiene_dns") or {}).get("acciones") or {}
    higiene = {"fuente": "higiene", "dominio": dominio}
    lista_dns = _fichero(dominio, "higiene_dns_*.txt")
    borrar = acciones.get("borrar") or []
    if borrar:
        colg = [b for b in borrar if "colgante" in str(b.get("motivo", "")).lower()]
        recs.append(_rec("dns_borrar", f"dns_borrar:{dominio}",
                         f"{len(borrar)} registro(s) de {dominio} sin nada detrás, para borrar"
                         + (f"; {len(colg)} con el destino colgante." if colg else "."),
                         _lista((f"{b.get('host')} — {_corto(b.get('motivo'), 220)}" for b in borrar), donde=lista_dns), dominio,
                         plazo="ESTA SEMANA" if any("secuestr" in str(b.get("motivo", "")).lower()
                                                    and "sin riesgo" not in str(b.get("motivo", "")).lower()
                                                    for b in borrar) else None,
                         origen=higiene, elementos=[b.get("host") for b in borrar]))
    con_www = [a for a in acciones.get("arreglar") or [] if a.get("www_de")]
    if con_www:
        recs.append(_rec("www_sin_destino", f"www_sin_destino:{dominio}",
                         f"{len(con_www)} nombre(s) de {dominio} con www que da(n) error, y sin www funciona(n).",
                         _lista((f"{a['host']}: {_corto(a.get('motivo'), 260)}" for a in con_www), donde=lista_dns), dominio,
                         origen=higiene, elementos=[a["host"] for a in con_www]))
    privadas = [f"{a.get('host')} → {a.get('ip')}" for k in ("arreglar", "revisar") for a in acciones.get(k) or []
                if re.search(r"privada|red interna", str(a.get("motivo", "")), re.I)]
    if privadas:
        recs.append(_rec("ip_privada_dns", f"ip_privada:{dominio}",
                         f"{len(privadas)} nombre(s) público(s) de {dominio} apunta(n) a la red interna.", _lista(privadas, donde=lista_dns), dominio,
                         origen=higiene, elementos=privadas))
    declarar = acciones.get("inventariar") or []
    if declarar:
        # Una sola ficha para todos los dominios: la misma máquina sirve a varios y se declara una vez.
        cambian = {c.get("host") for c in ((disc.get("inventario_cambios") or {}).get("informativos") or {}).get(
            "cambios_ip_rutinarios") or [] if isinstance(c, dict)}
        r = _rec("ip_sin_declarar", "ip_sin_declarar", "", [], dominio, origen=higiene,
                 elementos=[d.get("ip") for d in declarar])
        r["maquinas"] = {str(d.get("ip")): list(d.get("hosts") or []) for d in declarar}
        r["aparte"] = [f"{d.get('ip')} ha cambiado desde el escaneo anterior ({', '.join(d['hosts'][:2])}): parece la dirección "
                       "de un balanceador, que rota; declarar el balanceador, no la IP."
                       for d in declarar if d.get("hosts") and set(d["hosts"]) <= cambian]
        r["plantilla"] = "{n} IP(s) propia(s) sin declarar."
        _recomponer(r)
        recs.append(r)

    recs += _sin_ficha(disc, dominio, recs)

    # 10. Servicios caídos
    caidos = inv.get("servicios_caidos") or []
    if caidos:
        recs.append(_rec("servicio_caido", f"caidos:{dominio}", f"{len(caidos)} servicio(s) de {dominio} responde(n) con error.",
                         _lista((f"{h} — {_corto((activos.get(h) or {}).get('estado_web_detalle'), 90)}" for h in caidos),
                                donde=_fichero(dominio, "inventario_activos_*.csv")), dominio,
                         origen={"fuente": "web", "dominio": dominio, "hosts": list(caidos)}, elementos=caidos))
        recs[-1]["plantilla"] = f"{{n}} servicio(s) de {dominio} responde(n) con error."

    # 11. Leak sites
    for h in (((threat.get("darkweb") or {}).get("dark_sources") or {}).get("leaksites_hits")) or []:
        if isinstance(h, dict):
            recs.append(_rec("leaksite", f"leaksite:{h.get('grupo')}", f"Mención en el sitio del grupo «{h.get('grupo')}».",
                             [f"Contexto: {str(h.get('contexto', ''))[:200]}"], dominio,
                             origen={"fuente": "leaksites", "dominio": dominio}, elementos=[h.get("grupo")]))

    # 12. Nombres nuevos: solo los que existen y no se conocían antes del último
    # escaneo completo de otro día.
    nuevos = nombres_nuevos(data)
    if nuevos:
        # Lo que sale de probar nombres pudo existir siempre: que hoy se acierte no dice cuándo se creó.
        probados = [n for n in nuevos if set((activos.get(n) or {}).get("fuentes") or ["?"]) <= _ADIVINADO]
        recs.append(_rec("subdominio_nuevo", f"nuevos:{dominio}", f"{len(nuevos)} nombre(s) nuevo(s) en {dominio}"
                         + (f"; {len(probados)} encontrado(s) probando nombres, que puede(n) existir desde hace tiempo."
                            if probados else "."),
                         _lista(f"{n} → {', '.join((activos.get(n) or {}).get('ips') or []) or 'sin IP conocida'}"
                                + (f" ({activos[n]['proveedor']})" if (activos.get(n) or {}).get("proveedor") else "")
                                + (f" · apunta a {activos[n]['cnames'][-1]}, que no lleva a ninguna IP"
                                   if (activos.get(n) or {}).get("estado_dns") == "cname_sin_ip" and activos[n].get("cnames") else "")
                                + (" · encontrado probando nombres" if n in probados else "") for n in nuevos), dominio,
                         origen={"fuente": "puntual"}, elementos=nuevos,
                         no_nueva="se han encontrado probando nombres: no se sabe cuándo se crearon" if probados == nuevos else ""))

    # 13. Fuentes de la herramienta: claves que renovar y todo lo que hoy no se ha mirado
    diag = data.get("diagnostics") or threat.get("diagnostics") or {}
    # Hay informes antiguos que daban por clave caducada lo que es un límite del plan.
    rotas = [a for a in diag.get("keys_to_fix") or [] if isinstance(a, dict) and not _limite(a.get("message"))]
    mal = {str(a.get("name")): str(a.get("label")) for a in rotas}
    vistas = {x for a in rotas for x in (a.get("key"), a.get("name"))}
    for c in cobertura(data):
        # Un trozo de informe sin estado ninguno no es una fuente caída.
        if c.get("motivo") != _SIN_ESTADO and c["estado"] in (estado.NO_COMPROBADO, estado.PARCIAL) \
                and not {c["clave"], c["fuente"]} & vistas:
            mal[c["fuente"]] = estado.texto({"consulta": c})
    con_arreglo = [f for f, t in mal.items() if not _limite(t)]
    if mal:
        r = _rec("claves_herramienta", "claves_herramienta", "", [], "",
                 plazo=None if any(str(a.get("name")) in con_arreglo for a in rotas) else "CUANDO SE PUEDA",
                 origen={"fuente": "diagnostico"}, elementos=con_arreglo)
        r["fuentes_mal"] = {f: {t: [dominio]} for f, t in mal.items()}
        r["plantilla"] = "{n} fuente(s) sin datos o con datos a medias"
        _recomponer(r)
        recs.append(r)
    recs += desde_codigo(codigo or {}, inv, dominio, hoy)
    recs += desde_vigilancia(threat.get("vigilancia") or {})
    # De cuándo son los datos de cada ficha: el día junta escaneos de horas distintas.
    for r in recs:
        r["visto"] = r.get("visto") or _momento_de(data.get("timestamp"))
    return recs


_RE_LIMITE = re.compile(r"plan (?:gratuito|de pago|contratado)|\bplan no\b|l[ií]mite del servicio|cuota|\btope de\b|"
                        r"se van rotando|primeros registros|"
                        r"HTTP (?:402|429)|sin créditos", re.IGNORECASE)


def _limite(motivo) -> bool:
    """¿La fuente se paró por su cuota o su plan? No hay clave que renovar ni nada que
    arreglar. Con varios motivos juntos («a: HTTP 402; b: HTTP 500») tienen que serlo todos."""
    trozos = [t for t in str(motivo or "").split(";") if t.strip()]
    return bool(trozos) and all(_RE_LIMITE.search(t) for t in trozos)


# Nombres de fichero que llevan contraseñas: los de un infostealer y las listas
# «dirección:usuario:contraseña» (ULP). Un historial o unas cookies no cuentan.
_RE_FICHERO_CLAVES = re.compile(r"(?i)(pass(?:word)?s?\s*\.(?:txt|tsv|csv)|all\s+passwords|\bulp\b|url[_:\s-]?pw|"
                                r"url[_:\s-]?log(?:in)?[_:\s-]?pass|logpass|combo)")


_RE_PISTA_VACIA = re.compile(r"sin contexto|por NOMBRE del canal", re.IGNORECASE)


def _es_volcado(h: Dict) -> bool:
    """¿La pista viene de un archivo de volcados? No depende solo de cómo se llame la
    fuente: IntelX dice también en qué colección está («leaks.logs»…)."""
    return ("volcado" in str(h.get("fuente", "")).lower()
            or (h.get("capa") == "intelx" and bool(re.search(r"\bleaks?\.", str(h.get("extracto", "")), re.I))))


def _pista_util(h: Dict) -> bool:
    """¿Merece que alguien abra una coincidencia sin verificar? Solo si señala algo
    nuestro y concreto (un dominio, un correo) o sale de un volcado, y no se había
    visto ya. La palabra suelta en un canal o un repositorio no lo merece."""
    if h.get("tipo") in ("ip", "ja3") or h.get("nueva") is False:
        return False
    if h.get("clase") == "mencion" or _RE_PISTA_VACIA.search(str(h.get("nota", ""))):
        return False
    return h.get("tipo") in ("dominio", "correo") or _es_volcado(h) or h.get("capa") in ("intelx", "infostealers")


def _clase_volcado(h: Dict) -> str:
    nombre = str(h.get("extracto") or "")
    return "contraseñas" if _RE_FICHERO_CLAVES.search(nombre) else "cookies" if re.search("cookie", nombre, re.I) \
        else "historial u otros"


def _de_volcados(dominio: str, hs: List[Dict], origen: Dict) -> Dict:
    """Ficha de un dominio propio que sale en datos robados que no se pueden leer.

    Reciente es solo lo que la fuente fecha DESPUÉS de la búsqueda anterior. El resto de lo
    que se ve hoy por primera vez ya estaba allí: la herramienta ahora lee más resultados."""
    fechas = sorted(h["fecha"] for h in hs if h.get("fecha"))
    clases = {c: [h for h in hs if _clase_volcado(h) == c] for c in ("contraseñas", "cookies", "historial u otros")}
    conocidos = [h for h in hs if h.get("nueva") is False]
    # La última búsqueda es, como poco, la del último fichero que se dio de alta otro día.
    anterior = max((str(h.get("primera_vez") or "")[:10] for h in conocidos), default="")
    recientes = [h for h in hs if h.get("nueva") and anterior and str(h.get("fecha") or "")[:10] > anterior]
    antiguos = [h for h in hs if h.get("nueva") and h not in recientes]
    desglose = ", ".join(f"{len(x)} de {c}" for c, x in clases.items() if x)
    ev = [f"Ficheros: {desglose}. Es lo que enseña la fuente: puede haber más."]
    if anterior:
        ev.append(f"Aparecidos desde la búsqueda anterior ({_bonita_fecha(anterior)}): {len(recientes)}"
                  + (f" ({', '.join(f'{len(x)} de {c}' for c, x in ((c, [h for h in x if h in recientes]) for c, x in clases.items()) if x)})"
                     if recientes else "") + ".")
    if antiguos:
        ev.append(f"{len(antiguos)} se ven hoy por primera vez pero " + ("son anteriores a esa fecha o no la dicen: la herramienta lee ahora más "
                  "resultados, no son robos nuevos." if anterior else "no hay una búsqueda anterior con la que comparar."))
    orden = {c: i for i, c in enumerate(clases)}
    filas = sorted(sorted(hs, key=lambda h: h.get("fecha") or "", reverse=True),
                   key=lambda h: (h not in recientes, orden[_clase_volcado(h)]))
    ev += _lista([("RECIENTE · " if h in recientes else "") + f"{h.get('fecha') or 'sin fecha'} · {h['fuente']} · "
                  f"{h.get('extracto', '')[:150]}" + (f" · {h['nota']}" if h.get("previa") and h.get("nota") else "")
                  for h in filas], 20, "la sección «Vigilancia e incidentes» del informe")
    r = _rec("dominio_en_volcados", f"volcados:{dominio.lower()}",
                f"«{dominio}» figura en al menos {len(hs)} fichero(s) de datos robados que no se pueden leer ({desglose})"
                + (f", del {fechas[0]} al {fechas[-1]}" if fechas else "")
                + (f"; {len(recientes) or 'ninguno'} aparecido desde la búsqueda anterior." if anterior else "."), ev, "",
                plazo=None if clases["contraseñas"] or clases["cookies"] else "ESTE MES", origen=origen,
                elementos=[h.get("id", "") for h in hs],
                no_nueva=f"ya se conocían {len(conocidos)} fichero(s) de este dominio" if conocidos else "")
    r["ultimo_fichero"] = str(fechas[-1])[:10] if fechas else ""
    return r


def desde_vigilancia(v: Dict) -> List[Dict]:
    """Recomendaciones de la lista de vigilancia. No llevan dominio: la lista es
    de la organización, y la misma coincidencia en dos informes es una acción."""
    if not isinstance(v, dict) or v.get("status") != "ok":
        return []
    from .vigilancia import donde, texto_denuncias

    def _origen(termino: str, hs: List[Dict]) -> Dict:
        return {"fuente": "vigilancia", "termino": termino, "capas": sorted({h.get("capa", "") for h in hs})}

    recs: List[Dict] = []
    por_termino: Dict[str, List[Dict]] = {}
    de_actores: Dict[str, List[Dict]] = {}
    for h in v.get("coincidencias") or []:
        if not h.get("verificado"):
            continue
        if h.get("tipo") in ("ip", "ja3"):
            # Que una IP de un actor salga en una lista de bloqueo es contexto sobre
            # el actor, no una fuga nuestra: va a su ficha, no a una acción para hoy.
            de_actores.setdefault(h["termino"], []).append(h)
        else:
            por_termino.setdefault(h["termino"], []).append(h)
    for termino, hs in por_termino.items():
        fechas = sorted(h["fecha"] for h in hs if h.get("fecha"))
        # Lo nuevo, lo primero: es lo que hay que abrir.
        hs = sorted(hs, key=lambda h: not h.get("nueva"))
        ev = [f"{'NUEVA · ' if h.get('nueva') else ''}{h['fuente']} · {h.get('fecha') or 'sin fecha'} · grado {h.get('grado', '?')} · "
              f"incluye contraseña: {'sí' if h.get('incluye_contrasena') else 'no'} · {donde(h)} — «{h.get('extracto', '')[:160]}»"
              for h in hs]
        recs.append(_rec("vigilancia_hallazgo", f"vigilancia:{termino.lower()}",
                         f"«{termino}» aparece en {len(hs)} sitio(s)"
                         + (f"; lo más antiguo es del {fechas[0]}." if fechas else "."), _lista(ev, 15), "",
                         origen=_origen(termino, hs), elementos=[h.get("id", "") for h in hs]))
    sin_verificar = [h for h in v.get("coincidencias") or [] if not h.get("verificado") and h.get("tipo") not in ("ip", "ja3")]
    # Un dominio propio dentro de datos robados no se puede leer (pista), pero no es una
    # mención cualquiera: tiene su propia acción, una por dominio y con TODOS los ficheros.
    volcados: Dict[str, List[Dict]] = {}
    for h in sin_verificar:
        if h.get("tipo") == "dominio" and _es_volcado(h):
            volcados.setdefault(h["termino"], []).append(h)
    recs += [_de_volcados(dominio, hs, _origen(dominio, hs)) for dominio, hs in volcados.items()]
    en_volcados = {id(h) for hs in volcados.values() for h in hs}
    pistas = [h for h in sin_verificar if id(h) not in en_volcados and _pista_util(h)]
    if pistas:
        recs.append(_rec("vigilancia_hallazgo", "vigilancia:pistas",
                         f"{len(pistas)} pista(s) de la lista de vigilancia sin verificar: revisarlas a mano.",
                         _lista([f"{h['termino']} · {h['fuente']} · {h.get('fecha') or 'sin fecha'} · {donde(h)}"
                                 + (f" · {h['nota']}" if h.get("nota") else "") for h in pistas], 15), "",
                         plazo="ESTA SEMANA", origen={"fuente": "puntual"}, elementos=[h.get("id", "") for h in pistas]))
    fichas = (v.get("ips") or {}).get("fichas") or {}
    if fichas or de_actores:
        ev = []
        for ip, f in fichas.items():
            r = f.get("resumen") or {}
            ev.append(f"{ip} — {r.get('pais', '?')} · {r.get('operador', '?')} · {r.get('tipo', '')} · "
                      f"denuncias en AbuseIPDB: {texto_denuncias(f)}"
                      + (f" · campañas: {'; '.join(r['campanas'][:3])}" if r.get("campanas") else ""))
        ev += [f"Misma red: {g['red']} → {', '.join(g['ips'])}" for g in (v.get("ips") or {}).get("redes_comunes") or []]
        # Una línea por elemento y solo los enlaces nuevos: la lista entera de citas en
        # listas de bloqueo no le dice nada a nadie.
        citas = 0
        for termino, hs in sorted(de_actores.items()):
            citas += len(hs)
            sin_marca = not any("nueva" in h for h in hs)
            enlaces = list(dict.fromkeys(donde(h) for h in hs if h.get("nueva") or sin_marca))
            ev.append(f"{termino} citada en {len(hs)} sitio(s) ({', '.join(sorted({h['fuente'] for h in hs}))})"
                      + (f"; vistos ahora por primera vez: {', '.join(_lista(enlaces, 3))}" if enlaces else "; ninguno nuevo")
                      + (". Una huella JA3 la comparten todos los programas hechos con la misma biblioteca: por sí "
                         "sola no identifica a nadie" if hs[0].get("tipo") == "ja3" else ""))
        recs.append(_rec("ip_actores", "ip_actores", f"{len(fichas)} IP de actores enriquecida(s)"
                         + (f"; {citas} cita(s) de sus IP o huellas en fuentes abiertas." if citas else "."),
                         ev, "", plazo=None if fichas else "CUANDO SE PUEDA",
                         origen={"fuente": "vigilancia", "termino": "", "capas": []}, elementos=list(fichas)))
    return recs


def desde_comprobacion(res: Dict) -> List[Dict]:
    """Recomendación de una comprobación de correos (`--emails-file`)."""
    if not isinstance(res, dict) or res.get("status") != "ok":
        return []
    mal = [f for f in res.get("filas") or [] if f.get("comprometido")]
    if not mal:
        return []
    from .comprobar_correos import NOMBRE_TIPO
    ev = [f"{f['correo']} — {NOMBRE_TIPO.get(f['tipo'], f['tipo'])}"
          + (f" · antes del corte: {f['antes_del_corte']}" if f.get("antes_del_corte") else "")
          + (f" · lo más antiguo: {f['fecha_mas_antigua']}" if f.get("fecha_mas_antigua") else "")
          + f" · fuentes: {', '.join(f.get('fuentes') or [])}" for f in mal]
    corte = f" (fecha de corte {res['corte']}: {res.get('antes_del_corte', 0)} ya lo estaban antes)" if res.get("corte") else ""
    return [_rec("cuentas_clientes_comprobadas", "cuentas_comprobadas",
                 f"{len(mal)} de {res.get('total', len(mal))} cuentas comprobadas aparecen comprometidas{corte}.",
                 _lista(ev, 40), "", origen={"fuente": "lista_de_correos"}, elementos=[f["correo"] for f in mal])]


def _recomponer(r: Dict) -> None:
    """Recalcula resumen y evidencia de una recomendación que lleva sus piezas aparte
    (la misma máquina, versión o alarma sale en varios dominios: se suman).

    hosts → línea «Hosts (n)»; puertos → una línea por puerto; lineas → una línea por
    elemento; certificado → dónde se sirve y a quién no cubre; fuentes_mal → una línea por
    fuente y motivo, con sus dominios. `plantilla` es el resumen, con {n} para el recuento.
    """
    n, coletilla = None, ""
    if "lineas" in r:
        r["evidencia"] = _lista(r["lineas"].values(), 40)
        n = len(r["lineas"])
    if "vivas" in r:
        # El plazo es el de lo que hoy sigue siendo un riesgo; lo corregido o dado de baja solo hay que cerrarlo.
        quedan = [i for i in r.get("lineas") or {} if r["vivas"].get(i, "?") != "no"]
        if re.search("crítica", r.get("plantilla", ""), re.I):
            r["plazo"] = "HOY" if quedan else "ESTA SEMANA"
        else:
            r["plazo"] = "ESTA SEMANA" if any(r["lineas"][i].startswith("HIGH") for i in quedan) else "ESTE MES"
        resto = len(r.get("lineas") or {}) - len(quedan)
        if resto:
            coletilla = f" {resto} ya no parece(n) un riesgo: confirmarlo y cerrarla(s)."
    if "fuentes_mal" in r:
        n = len(r["fuentes_mal"])
        r["evidencia"] = [f"{f}: {t} [{', '.join(doms)}]" + (" · límite de la cuota o del plan: no hay nada que arreglar"
                                                             if _limite(t) else "")
                          for f, ts in r["fuentes_mal"].items() for t, doms in ts.items()]
        coletilla = f"; {len(r['elementos'])} con algo que arreglar."
    if "certificado" in r:
        cert = r["certificado"]
        ajenos, vacios = (sorted(h for h, d in cert.items() if not d.get(k)) for k in ("cubre", "vivo"))
        por_ip: Dict[str, int] = {}
        for d in cert.values():
            por_ip[d.get("ip") or "?"] = por_ip.get(d.get("ip") or "?", 0) + 1
        lineas = ["Se sirve en: " + ", ".join(f"{ip} ({k} nombre(s))" for ip, k in sorted(por_ip.items()))]
        if ajenos:
            lineas.append(f"NO CUBIERTOS por ese certificado, ni aunque se renueve ({len(ajenos)}): {', '.join(ajenos)}. "
                          f"Necesitan uno que incluya su nombre, o borrar el nombre si no se usa.")
            coletilla += (" 1 no queda cubierto por él: renovarlo no le sirve." if len(ajenos) == 1
                          else f" {len(ajenos)} no quedan cubiertos por él: renovarlo no les sirve.")
        if vacios:
            lineas.append(f"Sin servicio detrás ({len(vacios)}), valorar borrarlos del DNS: {', '.join(vacios)}")
            coletilla += f" {len(vacios)} no tiene(n) servicio detrás."
        r["evidencia"] = lineas + [e for e in r["evidencia"]
                                   if not e.startswith(("Se sirve en: ", "NO CUBIERTOS por ", "Sin servicio detrás ("))]
    if "puertos" in r:
        ps = sorted(r["puertos"].items(), key=lambda kv: (_ORDEN_PUERTO.get(kv[1]["riesgo"], 2), int(kv[0])))
        fijas = []
        for num, p in ps:
            fijas.append(f"Puerto {num}/tcp · {p['riesgo'].upper().replace('CRITICO', 'CRÍTICO')} · {p['servicio']} · "
                         f"{p['identificacion']}" + (f" · {p['motivo']}" if p.get("motivo") else "")
                         + (f" · abierto {'en ' + p['desde_en'] + ' ' if p.get('desde_en') else ''}desde al menos el {p['desde'][:10]}"
                            if p.get("desde") else "")
                         + (" · NUEVO: estaba cerrado en el barrido anterior" if p.get("nuevo") else "")
                         + (f" · visto abierto el {_bonita_fecha(p['visto_el'])}, no comprobado hoy" if p.get("visto_el") else ""))
        if r.get("lugares"):
            fijas.append(f"Dónde está: {'; '.join(r['lugares'])}"
                         + (f" · entorno: {', '.join(r['entornos'])}" if r.get("entornos") else ""))
        r["evidencia"] = fijas + [e for e in r["evidencia"] if not e.startswith(("Puerto ", "Dónde está: "))]
        r["plantilla"] = r["plantilla_puertos"].replace("{puertos}", ", ".join(
            f"{num} ({p['servicio']}, {'confirmado' if p['identificacion'].startswith('confirmado') else 'sin confirmar'})"
            for num, p in ps))
        r["elementos"] = sorted(r["puertos"], key=int)
        r["niveles"] = {num: 3 if p["riesgo"] == "critico" else 2 for num, p in ps}
        r["marcas"] = [f"{num} confirmado como {p['servicio']}" for num, p in ps if p["identificacion"].startswith("confirmado")]
        desdes = [p["desde"] for _, p in ps if p.get("desde")]
        r["conocido_desde"] = min(desdes) if desdes else ""
    if "maquinas" in r and "hosts" not in r:
        n = len(r["maquinas"])
        r["evidencia"] = _lista((f"{ip} — {len(hs)} nombre(s)" + (f", p. ej. {', '.join(hs[:2])}" if hs else "") for ip, hs in
                                 sorted(r["maquinas"].items(), key=lambda kv: -len(kv[1]))), 20)
    if r.get("aparte"):
        r["evidencia"] = [e for e in r["evidencia"] if e not in r["aparte"]] + list(r["aparte"])
    if "hosts" in r:
        # La IP a secas es la misma máquina que los nombres que apuntan a ella: no suma.
        maquinas = {ip: sorted(set(hs) - {ip}) for ip, hs in (r.get("maquinas") or {}).items()}
        hosts = sorted({h for h in r["hosts"] if not maquinas.get(h)})
        if any(maquinas.values()):
            r["evidencia"] = [f"Son {len(maquinas)} máquina(s): " + ", ".join(_lista(
                (f"{ip} ({len(hs)} nombre(s))" if hs else ip for ip, hs in sorted(maquinas.items(), key=lambda kv: -len(kv[1]))), 8))] \
                + [e for e in r["evidencia"] if not re.match(r"Son \d+ máquina\(s\): ", e)]
        n = len(hosts)
        linea = f"Hosts ({n}): {', '.join(hosts[:40])}" + (f"… y {n - 40} más" if n > 40 else "")
        r["evidencia"] = [linea] + [e for e in r["evidencia"] if not e.startswith("Hosts (")]
    if r.get("plantilla"):
        r["resumen"] = r["plantilla"].replace("{n}", str(len(r["elementos"]) if n is None else n)) + coletilla


def ordenar(recs: List[Dict]) -> List[Dict]:
    """Por plazo y, dentro, primero lo que puede ser una intrusión. Numera."""
    recs = sorted(recs, key=lambda r: (_ORDEN_PLAZO[r["plazo"]], _PESO.index(r["tipo"]), r["resumen"]))
    for n, r in enumerate(recs, 1):
        r["n"] = n
    return recs


def _sumar_origen(origenes: List[Dict], nuevo: Dict) -> None:
    """Añade un origen; si ya está el mismo, junta sus listas."""
    for o in origenes:
        if _identidad({"origen": [o]}) == _identidad({"origen": [nuevo]}):
            for k, v in nuevo.items():
                if isinstance(v, list):
                    o[k] = list(o.get(k) or []) + [x for x in v if x not in (o.get(k) or [])]
            return
    origenes.append(copy.deepcopy(nuevo))


def _unir(ya: Optional[Dict], r: Dict) -> Dict:
    """Suma `r` a `ya` (que se modifica); sin `ya`, una copia de `r`."""
    if ya is None:
        return copy.deepcopy(r)
    if bool(ya.get("historica")) != bool(r.get("historica")):
        # Uno de los dos informes sí ha mirado hoy la IP: sus puertos mandan sobre el recuerdo del otro.
        de_hoy, vieja = (copy.deepcopy(r), ya) if ya.get("historica") else (ya, r)
        for campo in ("dominios", "hosts", "lugares", "entornos"):
            de_hoy[campo] += [x for x in vieja[campo] if x not in de_hoy[campo]]
        _recomponer(de_hoy)
        return de_hoy
    for e in r["evidencia"]:
        if e not in ya["evidencia"]:
            ya["evidencia"].append(e)
    ya.setdefault("origen", [])
    for o in r.get("origen") or []:
        _sumar_origen(ya["origen"], o)
    for campo in ("dominios", "lugares", "entornos"):
        if campo not in r and campo not in ya:
            continue
        ya[campo] = list(ya.get(campo) or []) + [x for x in r.get(campo) or [] if x not in (ya.get(campo) or [])]
    for campo in ("elementos", "marcas"):
        ya[campo] = sorted(set(ya.get(campo) or []) | set(r.get(campo) or []))
    ya["niveles"] = {k: max(ya.get("niveles", {}).get(k, 0), r.get("niveles", {}).get(k, 0))
                     for k in {**(ya.get("niveles") or {}), **(r.get("niveles") or {})}}
    ya["visto"] = max(str(ya.get("visto") or ""), str(r.get("visto") or ""))
    if ya.get("titulo") == BRECHA_AJENA["titulo"] != r["titulo"]:
        # El mismo correo con una contraseña publicada de verdad: manda eso.
        ya["titulo"] = r["titulo"]
        ya.pop("por_que", None), ya.pop("pasos", None)
    if _ORDEN_PLAZO.get(r["plazo"], 9) < _ORDEN_PLAZO.get(ya["plazo"], 9):
        ya["plazo"] = r["plazo"]
    if "hosts" in ya and "hosts" in r:
        ya["hosts"] = list(ya["hosts"]) + [h for h in r["hosts"] if h not in ya["hosts"]]
    if "maquinas" in ya and "maquinas" in r:
        ya["maquinas"] = {ip: list(dict.fromkeys(list(ya["maquinas"].get(ip) or []) + list(r["maquinas"].get(ip) or [])))
                          for ip in [*ya["maquinas"], *r["maquinas"]]}
    if r.get("aparte"):
        ya["aparte"] = list(dict.fromkeys([*(ya.get("aparte") or []), *r["aparte"]]))
    if not r.get("no_nueva"):
        ya.pop("no_nueva", None)
    if "certificado" in ya and "certificado" in r:
        ya["certificado"] = {**r["certificado"], **ya["certificado"]}
    if "puertos" in ya and "puertos" in r:
        juntos = dict(ya["puertos"])
        for num, p in r["puertos"].items():
            q = juntos.get(num)
            juntos[num] = _peor_puerto(q, {**p, **_mas_antiguo(p, q),
                                           "nuevo": bool(p.get("nuevo") and (q or p).get("nuevo"))})
        ya["puertos"] = juntos
    if "lineas" in ya and "lineas" in r:
        # Del mismo elemento, la línea más completa: la del informe del dominio
        # al que pertenece sabe más que la de los otros.
        ya["lineas"] = {k: max(ya["lineas"].get(k, ""), r["lineas"].get(k, ""), key=len)
                        for k in list(ya["lineas"]) + [k for k in r["lineas"] if k not in ya["lineas"]]}
    if "vivas" in ya and "vivas" in r:
        # El informe que conoce el nombre manda sobre el que no.
        ya["vivas"] = {i: next(v for v in ("si", "no", "?") if v in (ya["vivas"].get(i, "?"), r["vivas"].get(i, "?")))
                       for i in {**ya["vivas"], **r["vivas"]}}
    if "fuentes_mal" in ya and "fuentes_mal" in r:
        # Una fuente puede fallar por algo distinto en cada dominio: se dicen todos.
        for fuente, textos in r["fuentes_mal"].items():
            for texto, doms in textos.items():
                lista = ya["fuentes_mal"].setdefault(fuente, {}).setdefault(texto, [])
                lista += [d for d in doms if d not in lista]
    _recomponer(ya)
    return ya


def componer(ficha: Dict, piezas: List[Dict]) -> Dict:
    """Una recomendación a partir de sus piezas. `ficha`: clave, tipo y título."""
    r = None
    for p in piezas:
        r = _unir(r, {**ficha, **p})
    if any(k in r for k in ("hosts", "maquinas", "puertos", "lineas", "plantilla")):
        _recomponer(r)
    if len(piezas) > 1:
        r["partes"] = piezas
    return r


def _no_instalar_el_expuesto(por_clave: Dict[str, Dict]) -> None:
    """El certificado renovado no vale para sustituir a otro si su clave está en el código:
    la ficha del caducado no puede pedir que se instale el que otra ficha manda revocar."""
    expuestos = [c.split(":", 1)[1].rsplit(":", 1) for c in por_clave if c.startswith("clave_cert:")]
    for r in por_clave.values():
        if r["tipo"] not in ("cert_caducado", "cert_por_caducar"):
            continue
        for cn, caduca in expuestos:
            inicio = f"Ya hay uno renovado de «{cn}» (caduca el {caduca})"
            r["evidencia"] = [f"No instalar el renovado de «{cn}» (caduca el {caduca}): su clave privada está en el código. "
                              f"Emitir uno con otra clave e instalar ese." if e.startswith(inicio) else e for e in r["evidencia"]]


def fusionar(listas: List[List[Dict]]) -> List[Dict]:
    """Une las recomendaciones de varios dominios: la misma (por clave) es UNA,
    con la evidencia y los dominios de todos. Ordena por plazo."""
    por_clave: Dict[str, Dict] = {}
    piezas: Dict[str, Dict[Tuple, Dict]] = {}
    for r in (r for recs in listas for r in recs):
        suyas = piezas.setdefault(r["clave"], {})
        for ident, p in partes(r).items():
            suyas[ident] = _unir(suyas.get(ident), p)
        por_clave[r["clave"]] = _unir(por_clave.get(r["clave"]), r)
    # Si lo único que falla es la cuota o el plan, no hay tarea: ya lo dice la portada.
    if por_clave.get("claves_herramienta", {}).get("fuentes_mal") and not por_clave["claves_herramienta"]["elementos"]:
        del por_clave["claves_herramienta"], piezas["claves_herramienta"]
    for clave, suyas in piezas.items():
        por_clave[clave].pop("partes", None)
        if len(suyas) > 1:
            por_clave[clave]["partes"] = list(suyas.values())
    _no_instalar_el_expuesto(por_clave)
    return ordenar(list(por_clave.values()))


