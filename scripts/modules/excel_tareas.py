"""El Excel para repartir el trabajo entre Sistemas y Desarrollo.

Una hoja por equipo con una fila por tarea; la limpieza de DNS y dónde está alojado cada nombre; en «Detalle», una fila por cada máquina, nombre o
fichero que hay que tocar; y en «Paso a paso», cómo se hace cada tipo de tarea. Se escribe con
los mismos datos que el informe único: no decide prioridades ni estados.
"""
import datetime as dt
import re
from typing import Any, Dict, List, Tuple

from . import cambios_amenazas, mapa_dns, versiones
from .enlaces import fechas, limpio

EQUIPOS = ("Sistemas", "Desarrollo")
PRIORIDAD = {"HOY": "Crítica", "ESTA SEMANA": "Alta", "ESTE MES": "Media", "CUANDO SE PUEDA": "Baja"}
COLOR = {"Crítica": "FF7C80", "Alta": "F8CBAD", "Media": "FFE699", "Baja": "E7E6E6"}
ESTADOS = {"abierto": "Pendiente", "en curso": "En curso"}
COLOR_DNS = {"Borrar": "FF7C80", "Pasar al DNS interno": "F8CBAD", "Redirigir o borrar": "FFD966", "Preguntar antes de borrar": "FFF2CC",
             **dict.fromkeys(mapa_dns.ETIQUETAS_CERT, "FFD966"), "Hay que cambiarlo": "FF7C80",
             **{v[1]: v[2] for v in mapa_dns.ESTADOS.values() if v[1] != "Borrar"}, "CADUCADO": "FF7C80", "Caduca pronto": "FFD966", "Válido": "C6E0B4"}
LISTA_ESTADOS = ("Pendiente", "En curso", "Hecho", "No aplica")

# Nombre corto y qué hay que hacer, en una frase, para quien no conoce la herramienta.
TAREA = {
    "ip_atacante": ("Investigar una máquina denunciada por atacar", "Copiar el disco antes de tocar nada, buscar qué programa lanza los ataques y, al terminar, pedir que retiren las denuncias."),
    "software_vulnerable": ("Actualizar un programa con fallos conocidos", "Cambiar la versión donde está fijada, volver a desplegar y comprobar que las máquinas ya no enseñan la vieja."),
    "puerto_expuesto": ("Cerrar puertos abiertos a Internet", "Cerrarlos en el cortafuegos, o dejarlos solo para la VPN o las IP que de verdad los usan."),
    "panel_expuesto": ("Quitar de Internet un panel de administración", "Dejarlo accesible solo desde la VPN o desde las IP que lo usan."),
    "fichero_expuesto": ("Quitar de Internet un fichero con datos sensibles", "Retirarlo ahora, cambiar todas las claves que lleve dentro y mirar quién lo ha descargado."),
    "activo_en_riesgo": ("Revisar una máquina con riesgo alto", "Comprobar el motivo que sale en el detalle y corregirlo, o anotar por qué es normal."),
    "cert_por_caducar": ("Renovar un certificado antes de que caduque", "Renovarlo e instalarlo en todos los sitios del detalle."),
    "cert_caducado": ("Cambiar un certificado caducado", "Instalar uno en vigor en los sitios del detalle, o borrar el nombre si ya no se usa."),
    "cert_cadena": ("Corregir certificados mal instalados", "No es por la fecha: a unos les falta el intermedio y otros sirven el certificado de otro nombre. En la lista está qué toca en cada uno."),
    "dominio_por_caducar": ("Renovar un dominio", "Renovarlo en el registrador y dejar puesta la renovación automática."),
    "dns_borrar": ("Borrar nombres muertos del DNS", "Confirmar que nadie los usa y borrar el registro."),
    "www_sin_destino": ("Hacer que el nombre con www lleve a la web", "Redirigirlo a la dirección buena con un certificado que lo incluya, o borrarlo si no se usa."),
    "ip_privada_dns": ("Quitar direcciones internas del DNS público", "Pasar el registro a la zona interna, o borrarlo de la pública."),
    "servicio_caido": ("Arreglar o retirar un servicio que da error", "Mirar los registros de la aplicación y arreglarlo. Si ya no se usa, apagarlo y borrar su nombre."),
    "subdominio_nuevo": ("Confirmar nombres nuevos", "Confirmar que cada nombre es nuestro y que debe estar publicado."),
    "ip_sin_declarar": ("Identificar máquinas sin inventariar", "Decir de quién es y para qué sirve cada una, o darla de baja si sobra."),
    "clave_privada_en_codigo": ("Cambiar un certificado con la clave en el código", "Emitir uno con una clave nueva, instalarlo, revocar el viejo y sacar la clave del repositorio."),
    "secretos_en_codigo": ("Sacar contraseñas y claves del código", "Mirar si cada una sigue valiendo. Si vale, cambiarla primero y sacarla después del repositorio."),
    "secretos_en_historial": ("Cambiar claves que siguen en el historial de git", "Cambiar cada clave: borrarla del código no basta, porque sigue en los cambios antiguos."),
    "infostealer_clientes": ("Proteger las cuentas de clientes con la contraseña robada", "Avisar cuando se entra desde un dispositivo nuevo, limitar los intentos y buscar entradas raras en los registros."),
    "relleno_credenciales": ("Frenar las pruebas masivas de contraseñas", "Limitar los intentos por cuenta y por IP, y pedir una comprobación extra cuando haya muchos fallos seguidos."),
    "cuentas_clientes_comprobadas": ("Cambiar la contraseña de clientes afectados", "Obligar a esas cuentas a cambiar la contraseña y cerrar sus sesiones."),
    "servicio_abandonado": ("Borrar un nombre que apunta a algo que ya no existe", "Borrar el registro: cualquiera podría quedarse con el recurso y usar nuestro nombre."),
    "correo_dns": ("Mejorar la protección del correo", "Cambiar en el DNS los registros del detalle, por orden de prioridad."),
    "certificado_emisor_nuevo": ("Confirmar un certificado de una autoridad nueva", "Confirmar quién lo pidió. Si nadie lo reconoce, revocarlo."),
}
HOJA_LIMPIEZA = "Limpieza de DNS"
_SIN_ELEMENTOS = 25             # líneas de evidencia que se pasan al detalle cuando no hay elementos sueltos


_LLANO = ((r"\bCRITICAL\b", "crítica"), (r"\bHIGH\b", "alta"), (r"\bMEDIUM\b", "media"), (r"\bLOW\b", "baja"), (r"\bhosts\b", "sitios"),
          (r"\bhost\b", "sitio"), (r"\b1 CVE, el peor (\w+)", r"1 fallo conocido, de gravedad \1"),
          (r"(\d+) CVE, el peor (\w+)", r"\1 fallos conocidos, el peor de gravedad \2"), (r"`", ""),
          (r"(\d{4})-(\d{2})-(\d{2})T(\d{2}:\d{2}):\d{2}(?: UTC)?", r"\3/\2/\1 \4 UTC"), (r" nombre\(s\)", " nombres"),
          (r"(?<![\w/-])(\d{2})-(\d{2})-(\d{4})(?![\w/-])", r"\1/\2/\3"))


def _llano(texto: Any) -> str:
    """Para leer sin conocer la herramienta: sin inglés suelto, sin signos raros y con las fechas de aquí."""
    t = limpio(texto)
    for a, b in _LLANO:
        t = re.sub(a, b, t)
    return fechas(t)


DATO = "Es un dato para investigar"


def _corta(tipo: str, titulo: str, r: Dict = None) -> Tuple[str, str]:
    """Nombre corto y qué hacer. Una tarea que no es el caso normal de su tipo trae los suyos en `corto`."""
    if (r or {}).get("corto"):
        return tuple(r["corto"])
    return TAREA.get(tipo) or (titulo, "Seguir los pasos de la hoja Paso a paso.")


def _hosts(informes: Dict[str, Dict]) -> Dict[str, Dict]:
    out: Dict[str, Dict] = {}
    for d in informes.values():
        for a in ((d.get("discovery") or {}).get("inventario") or {}).get("activos") or []:
            if isinstance(a, dict) and a.get("host"):
                out[a["host"]] = a
    return out


def _sitio(a: Dict) -> str:
    """Dónde está una máquina, con palabras: «AWS EC2, eu-west-3»."""
    que = " ".join(dict.fromkeys(x for x in (a.get("proveedor"), a.get("servicio_cloud")) if x))
    return ", ".join(x for x in (que, a.get("region")) if x)


def _varios(nombres: List[str], tope: int = 400) -> str:
    texto = ", ".join(nombres)
    if len(texto) <= tope:
        return texto
    corte = texto[:tope].rpartition(", ")[0]
    return f"{corte} y {len(nombres) - corte.count(', ') - 1} más"


def _por_sitio(nombres: List[str], hosts: Dict[str, Dict]) -> List[Tuple[str, str, List[str]]]:
    """(dirección, dónde está, nombres). Las muchas direcciones de una CDN son un solo sitio."""
    grupos: Dict[str, Dict] = {}
    for h in nombres:
        a = hosts.get(h) or {}
        ips = a.get("ips") or ["sin dirección" if h in hosts else "no comprobado hoy"]
        for ip in ([f"CDN {_sitio(a)}".strip()] if a.get("tras_cdn") or a.get("servicio_cloud") == "CloudFront" else ips):
            g = grupos.setdefault(ip, {"sitio": _sitio(a), "nombres": set()})
            g["nombres"].add(h)
    return [(ip, g["sitio"], sorted(g["nombres"])) for ip, g in sorted(grupos.items(), key=lambda x: (-len(x[1]["nombres"]), x[0]))]


def _de_entonces(r: Dict) -> Dict[str, Dict]:
    """Dónde estaba cada nombre de la tarea cuando se vio, para los que hoy no salen en el inventario."""
    out = {h: {"ips": [c["ip"]]} for h, c in (r.get("certificado") or {}).items() if c.get("ip")}
    for ip, hs in (r.get("maquinas") or {}).items():
        for h in hs:
            out.setdefault(h, {"ips": []})["ips"].append(ip)
    if r["tipo"] == "cert_por_caducar":
        # Cada nombre, con las de su dominio: las de uno no son las máquinas del otro.
        for e in r.get("evidencia") or []:
            if m := re.match(r"Está en \d+ IP\(s\) de ([^:]+): (.+)", str(e)):
                out = {**{h: {"ips": [m.group(2)]} for h in r.get("hosts") or [] if f".{h}".endswith(f".{m.group(1)}")}, **out}
    return out


def _sin_comprobar(seg: Dict) -> Tuple[str, str]:
    """(aviso para la tarea, aviso para cada fila) de lo que hoy no se ha podido volver a mirar."""
    if seg.get("sin_comprobar_desde"):
        t = f"Visto el {fechas(seg['sin_comprobar_desde'][:10])}; hoy no se ha vuelto a comprobar."
        return t, t
    parte = seg.get("en_parte_sin_comprobar_desde")
    return (f"Una parte no se comprueba desde el {fechas(parte[:10])}." if parte else ""), ""


def _plural(n: int, uno: str, muchos: str) -> str:
    return f"{n} {uno if n == 1 else muchos}"


# ------------------------------------------------------------
# Detalle: [elemento, qué le pasa, dónde está, qué hacer con él]
# ------------------------------------------------------------
def _de_puerto(a: Dict, r: Dict, hosts: Dict, _c: Dict) -> List[List[str]]:
    filas = []
    sitio = next((s for ip, s, _ in _por_sitio(r.get("hosts") or [], hosts) if ip == a["objeto"]), "")
    usan = _varios(sorted(r.get("hosts") or []), 200)
    ajeno = (r.get("corto") or ("", ""))[1]
    for e in a["evidencia"]:
        m = re.match(r"Puerto (\d+)/(\w+), (\S+), (.+)", e, re.S)
        if m:
            seguro = "confirmado" in m.group(4)
            filas.append([f"{a['objeto']} puerto {m.group(1)}/{m.group(2)}", m.group(4), f"{sitio}. Nombres: {usan}" if usan else sitio,
                          ajeno or "Cerrarlo, o dejarlo solo para la VPN." if seguro or ajeno else "Averiguar qué programa escucha ahí y cerrarlo si no hace falta."])
    return filas


def _de_certificado(a: Dict, r: Dict, hosts: Dict, _c: Dict) -> List[List[str]]:
    ev = "\n".join(a["evidencia"])
    caducado = a["tipo"] == "cert_caducado"
    m = re.search(r"NO CUBIERTOS por ese certificado[^:]*: ([^\n]*?)\. Necesitan", ev)
    fuera = set(m.group(1).split(", ")) if m else set()
    listo = re.search(r"Ya hay uno renovado de [^\n(]*\(caduca el ([\d-]+)\)", ev)
    expuesto = "No instalar el renovado de " in ev
    hacer = "Instalar aquí uno emitido con otra clave: la del renovado que ya hay está en el código." if expuesto else \
        f"Instalar aquí el que ya está renovado (caduca el {fechas(listo.group(1))})." if listo else \
        "Cambiarlo aquí por uno en vigor." if caducado else "Instalar aquí el renovado."
    que = f"{'Sirve' if caducado else 'Usa'} el certificado {a['objeto']}, que {'está caducado' if caducado else 'va a caducar'}"
    filas = [[ip, f"{que}, en {_plural(len(ns), 'nombre', 'nombres')}: {_varios(ns)}", sitio, hacer]
             for ip, sitio, ns in _por_sitio([h for h in r.get("hosts") or [] if h not in fuera], hosts)]
    return filas + [[h, f"Sirve el certificado {a['objeto']}, que no incluye este nombre: renovarlo no lo arregla",
                     _donde(h, hosts), "Instalar uno que incluya este nombre, o borrar el nombre si no se usa."] for h in sorted(fuera)]


def _donde(h: str, hosts: Dict) -> str:
    a = hosts.get(h) or {}
    return ", ".join(x for x in (" y ".join((a.get("ips") or [])[:3]), _sitio(a)) if x)


def _de_cadena(a: Dict, r: Dict, hosts: Dict, _c: Dict) -> List[List[str]]:
    filas = []
    for h in r.get("elementos") or []:
        c = mapa_dns.certificado({"resuelve": True, **(hosts.get(h) or {})})
        c = mapa_dns.completar_cert(c, {}, a.get("expuestos") or {})
        filas.append([h, mapa_dns._frase_cert(c) if c["tipo"] else "Certificado mal instalado.", _donde(h, hosts), mapa_dns._accion_cert(c)])
    return filas


def _de_clave(a: Dict, r: Dict, hosts: Dict, _c: Dict) -> List[List[str]]:
    filas = [[ip, f"Sirve el certificado {a['objeto']} en {_plural(len(ns), 'nombre', 'nombres')}: {_varios(ns)}", sitio,
              "1. Instalar aquí el certificado nuevo, emitido con otra clave."] for ip, sitio, ns in _por_sitio(r.get("hosts") or [], hosts)]
    return filas + [[e, "La clave privada está en este fichero", f"Repositorio {e.partition(':')[0]}",
                     "2. Quitar el fichero, después de cambiar el certificado."] for e in r.get("elementos") or []]


def _de_software(a: Dict, r: Dict, hosts: Dict, _c: Dict) -> List[List[str]]:
    filas, version = [], a.get("version_objetivo") or ""
    for e in a["evidencia"]:
        m = re.match(r"(La versión está FIJADA en el código|El código usa esa misma rama en)[^:]*: (.+)", e)
        if m:
            fijo = m.group(1).startswith("La")
            filas += [[x, f"Aquí se fija {a['objeto']}" if fijo else f"Usa la misma rama de {a['objeto']}; falta confirmar que es lo que corre en la máquina",
                       f"Repositorio {x.partition(':')[0]}", f"Cambiar la versión{' a la ' + version if version else ''} y volver a desplegar."]
                      for x in m.group(2).split(", ") if ":" in x]
    nombres = [h for h in r.get("hosts") or [] if h in hosts]
    sueltas = [h for h in r.get("hosts") or [] if h not in hosts]
    vistas = _por_sitio(nombres, hosts)
    filas += [[ip, f"Enseña {a['objeto']} en {_plural(len(ns), 'nombre', 'nombres')}: {_varios(ns)}", sitio,
               "Comprobar después del despliegue que ya no enseña la versión vieja."] for ip, sitio, ns in vistas]
    return filas + [[ip, f"Enseña {a['objeto']}", next((_sitio(x) for x in hosts.values() if ip in (x.get("ips") or [])), ""),
                     "Comprobar después del despliegue que ya no enseña la versión vieja."] for ip in sueltas if ip not in {v[0] for v in vistas}]


def _de_secretos(_a: Dict, r: Dict, _h: Dict, codigo: Dict) -> List[List[str]]:
    suyos, vistos, filas = set(r.get("elementos") or []), set(), []
    orden = {"alta": 0, "media": 1}
    for s in sorted((s for s in codigo.get("secretos") or [] if s.get("gravedad") in orden and s.get("donde") in suyos),
                    key=lambda s: (orden[s["gravedad"]], s["donde"], s.get("linea") or 0)):
        sitio = s["donde"] + (f":{s['linea']}" if s.get("linea") else "")
        if (sitio, s.get("tipo")) in vistos:
            continue
        vistos.add((sitio, s.get("tipo")))
        filas.append([sitio, f"{s.get('tipo') or 'dato sensible'}, gravedad {s['gravedad']}", f"Repositorio {s['donde'].partition(':')[0]}",
                      "Mirar si sigue valiendo. Si vale, cambiarla y sacarla del código."])
    return filas


def _de_interna(_a: Dict, r: Dict, _h: Dict, _c: Dict) -> List[List[str]]:
    return [[h.strip(), f"El DNS público dice que está en {ip.strip()}, una dirección interna", "DNS público",
             "Pasarlo a la zona interna o borrarlo de la pública."] for h, _, ip in (str(e).partition("→") for e in r.get("elementos") or [])]


def _generico(a: Dict, r: Dict, hosts: Dict, _c: Dict) -> List[List[str]]:
    """Las líneas de la evidencia. Si empiezan por el elemento («nombre: motivo»), se separa."""
    suyos = {limpio(e) for e in r.get("elementos") or []}
    filas, sueltas = [], []
    for e in a["evidencia"]:
        if e.startswith(("Comprobable en ", "No se marca como nueva")):
            continue
        m = re.match(r"(https?://[^\s]+?|[^\s:]+): (.+)", e, re.S)
        if m and (m.group(1) in suyos or m.group(1) in hosts or m.group(1).startswith("http") or re.fullmatch(r"[\d.]+", m.group(1))):
            que, _, hacer = m.group(2).partition(" Qué hacer (")
            cuando, _, hacer = hacer.partition("): ")
            filas.append([m.group(1), que, _donde(m.group(1), hosts), (hacer + (f" ({cuando})" if cuando else "")) if hacer else ""])
        else:
            sueltas.append([a["objeto"], e, "", DATO])
    return filas or sueltas[:_SIN_ELEMENTOS]


_DETALLE = {"puerto_expuesto": _de_puerto, "cert_por_caducar": _de_certificado, "cert_caducado": _de_certificado,
            "cert_cadena": _de_cadena, "clave_privada_en_codigo": _de_clave, "software_vulnerable": _de_software,
            "secretos_en_codigo": _de_secretos, "ip_privada_dns": _de_interna}


def detalle(a: Dict, r: Dict, hosts: Dict[str, Dict], codigo: Dict) -> List[List[str]]:
    filas = _DETALLE.get(a["tipo"], _generico)(a, r, hosts, codigo) or _generico(a, r, hosts, codigo)
    defecto = _corta(a["tipo"], a["titulo"], r)[1]
    return [[limpio(f[0]), *map(_llano, (f[1], f[2], f[3] or defecto))] for f in filas]


def _dominio_de(elemento: str, a: Dict, todos: List[str]) -> str:
    return next((d for d in sorted(todos, key=len, reverse=True) if re.search(r"(^|[./])" + re.escape(d) + r"\b", elemento)),
                ", ".join(a["dominios"]))


def _objetivo(a: Dict, cache: Dict) -> str:
    programa, _, version = a["objeto"].rpartition(" ")
    return versiones.objetivo(programa, version, cache) if a["tipo"] == "software_vulnerable" else ""


def nombres_dns(informes: Dict[str, Dict], expuestos: Dict = None) -> List[Dict]:
    """Todos los nombres de todos los dominios, con lo que hay que hacer y dónde están alojados."""
    filas: List[Dict] = []
    for dominio, d in informes.items():
        disc = d.get("discovery") or {}
        if disc.get("inventario") and (disc.get("higiene_dns") or {}).get("acciones"):
            filas += mapa_dns.construir(disc["inventario"], disc["higiene_dns"], dominio, expuestos)
    for f in filas:
        donde = "" if f["donde"] in ("—", "-") else f["donde"].replace(" · ", ", ")
        f["alojado"] = ", ".join(x for x in (donde, f["region"] if f["region"] not in ("", "global") else "") if x)
    return filas


def alojamientos(filas: List[Dict]) -> List[Dict]:
    """Los nombres que existen, juntos por la dirección a la que apuntan (las de una CDN, por su servicio)."""
    out: Dict[str, Dict] = {}
    for f in filas:
        if f["codigo"] == "NO_EXISTE":
            continue
        ips = f["ip"].split() or ["Sin dirección"]
        for ip in ([f["alojado"]] if "cdn" in f["alojado"].lower() or f["tercero"] and f["alojado"] else ips):
            g = out.setdefault(ip, {"ip": ip, "alojado": f["alojado"], "nombres": [], "entornos": set(), "quitar": 0})
            g["nombres"].append(f["host"])
            g["entornos"].update({f["entorno"]} - {"—", "-", ""})
            g["quitar"] += bool(f["limpieza"])
    return sorted(out.values(), key=lambda g: (-len(g["nombres"]), g["ip"]))


def construir(mod: Dict, recs: List[Dict], informes: Dict[str, Dict], codigo: Dict = None, cache_versiones: Dict = None,
              apartados: Dict[str, str] = None) -> Dict:
    """Las tareas de los dos equipos, cada una con su detalle. `mod`: lo de informe_unico.construir.
    `apartados`: los nombres del DNS que alguien ya decidió no tocar, con su motivo."""
    hosts, por_clave = _hosts(informes), {r["clave"]: r for r in recs}
    # Certificados en vigor con la clave en el código: no hay que volver a instalarlos en ningún sitio.
    expuestos = {}
    for a in mod["acciones"]:
        if a["tipo"] == "clave_privada_en_codigo" and a["id"].startswith("clave_cert:"):
            cn, _, caduca = a["id"][len("clave_cert:"):].rpartition(":")
            expuestos[cn, mapa_dns._fecha(caduca)] = f"tarea {a['n']}"
    tareas = []
    for a in mod["acciones"]:
        if a["equipo"] not in EQUIPOS:
            continue
        a = {**a, "expuestos": expuestos}
        r = por_clave[a["id"]]
        version = _objetivo(a, cache_versiones or {})
        a = {**a, "version_objetivo": version}
        corta, hacer = _corta(a["tipo"], a["titulo"], r)
        if version:
            hacer = f"Subir {a['objeto']} a la {version}. {hacer}"
        elif a["tipo"] == "software_vulnerable":
            hacer = f"Subir {a['objeto']} a una versión con soporte. {hacer}"
        filas = detalle(a, r, {**_de_entonces(r), **hosts}, codigo or {})
        seg = r.get("seguimiento") or {}
        aviso, en_fila = _sin_comprobar(seg)
        a["que_pasa"] = f"{a['que_pasa']} {aviso}".strip()
        tareas.append({**a, "corta": corta, "hacer": hacer, "prioridad": PRIORIDAD[a["plazo"]], "limite": seg.get("limite") or "", "sin_comprobar": en_fila,
                       "detalle": [[_dominio_de(f[0], a, mod["dominios"]), *f] for f in filas]})
    return {"fecha": mod["fecha"], "dominios": mod["dominios"], "tareas": tareas,
            "de_otros": sum(a["equipo"] not in EQUIPOS for a in mod["acciones"]),
            "vulnerabilidades": mod.get("vulnerabilidades") or [], "sin_comprobar": mod.get("sin_comprobar") or [],
            "dns": [{**f, "apartado": (apartados or {}).get(f["host"], "")} for f in nombres_dns(informes, expuestos)],
            "codigo_leido": str((codigo or {}).get("fecha") or "")[:10]}


# ------------------------------------------------------------
# El libro
# ------------------------------------------------------------
def _clave_pasos(t: Dict) -> str:
    return f"{t['tipo']} {t['pasos']}"


def _cuantos(t: Dict) -> str:
    datos = all(f[-1] == DATO for f in t["detalle"])
    return _plural(len(t["detalle"]), "dato" if datos else "sitio", "datos" if datos else "sitios")


def _dia(texto: str) -> Any:
    """AAAA-MM-DD o DD-MM-AAAA."""
    texto = re.sub(r"^(\d{2})-(\d{2})-(\d{4})$", r"\3-\2-\1", str(texto or ""))
    try:
        return dt.date.fromisoformat(texto[:10])
    except ValueError:
        return ""


def _poner(ws, fila: int, col: int, valor: Any, **estilo):
    """Escribe una celda. Un texto que empiece por «=» se queda en texto, no en fórmula."""
    from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
    if isinstance(valor, str):
        valor = ILLEGAL_CHARACTERS_RE.sub("", valor)[:32000]
    c = ws.cell(row=fila, column=col, value=valor)
    if isinstance(valor, str) and valor.startswith("="):
        c.data_type = "s"
    if isinstance(valor, dt.date):
        c.number_format = "dd/mm/yyyy"       # en mayúsculas, el visor del Mac lee «DD» como día del año
    for k, v in estilo.items():
        setattr(c, k, v)
    return c


def _enlazar(celda, hoja: str, fila: int, e: Dict) -> None:
    from openpyxl.worksheet.hyperlink import Hyperlink
    celda.hyperlink = Hyperlink(ref=celda.coordinate, location=f"'{hoja}'!A{fila}", display=str(celda.value))
    celda.font = e["enlace"]


def _alto(textos: List[Tuple[Any, int]], minimo: int = 1) -> float:
    """Alto de una fila para que se lea entera: Excel no lo calcula solo al abrir el fichero."""
    lineas = max([sum(-(-max(len(p), 1) // max(int(ancho * 1.05), 1)) for p in str(t).split("\n")) for t, ancho in textos] + [minimo])
    return min(13.5 * lineas + 5, 400)


def _hoja(wb, nombre: str, titulo: str, nota: str, columnas: List[Tuple[str, int]], filas: List[List[Any]], e: Dict,
          estado_en: int = 0, prioridad_en: int = 0, fijas: int = 0):
    """Hoja con título, nota, tabla con filtro, cabecera fija y lista de estados. Devuelve (hoja, primera fila)."""
    from openpyxl.formatting.rule import FormulaRule
    from openpyxl.utils import get_column_letter as letra
    from openpyxl.worksheet.datavalidation import DataValidation
    ws, r0 = wb.create_sheet(nombre), 4
    _poner(ws, 1, 1, titulo, font=e["h1"])
    _poner(ws, 2, 1, nota, font=e["nota"], alignment=e["wrap"])
    ws.merge_cells(start_row=2, start_column=1, end_row=2, end_column=min(len(columnas), 7))
    ws.row_dimensions[2].height = _alto([(nota, sum(a for _, a in columnas[:7]))])
    for j, (cab, ancho) in enumerate(columnas, 1):
        _poner(ws, r0, j, cab, font=e["cab"], fill=e["cab_fill"], alignment=e["centro"], border=e["borde"])
        ws.column_dimensions[letra(j)].width = ancho
    ws.row_dimensions[r0].height = 32
    for i, fila in enumerate(filas, r0 + 1):
        for j, v in enumerate(fila, 1):
            corto = isinstance(v, (int, dt.date)) or j in (estado_en, prioridad_en)
            c = _poner(ws, i, j, v, font=e["txt"], alignment=e["centro"] if corto else e["wrap"], border=e["borde"])
            if j == prioridad_en and (color := COLOR.get(v) or COLOR_DNS.get(v)):
                c.fill, c.font = e["fill"](color), e["negrita"]
        ws.row_dimensions[i].height = _alto([(v, columnas[j][1]) for j, v in enumerate(fila) if isinstance(v, str)])
    ws.freeze_panes = ws.cell(row=r0 + 1, column=(fijas or (3 if estado_en else 0)) + 1)
    fin = r0 + len(filas)
    if filas:
        ws.auto_filter.ref = f"A{r0}:{letra(len(columnas))}{fin}"
    if estado_en and filas:
        col = letra(estado_en)
        dv = DataValidation(type="list", formula1='"' + ",".join(LISTA_ESTADOS) + '"', allow_blank=False)
        ws.add_data_validation(dv)
        dv.add(f"{col}{r0 + 1}:{col}{fin}")
        for valor, color in (("Hecho", "C6E0B4"), ("En curso", "BDD7EE"), ("No aplica", "D9D9D9")):
            ws.conditional_formatting.add(f"{col}{r0 + 1}:{col}{fin}", FormulaRule(formula=[f'${col}{r0 + 1}="{valor}"'], fill=e["fill"](color)))
    ws.page_setup.orientation, ws.page_setup.fitToWidth, ws.page_setup.fitToHeight = "landscape", 1, 0
    ws.sheet_properties.pageSetUpPr.fitToPage = True
    ws.print_title_rows = f"{r0}:{r0}"
    return ws, r0 + 1


def _estilos() -> Dict:
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    f, raya = "Arial", Side(style="thin", color="BFBFBF")
    return {"h1": Font(name=f, bold=True, size=14, color="1F3864"), "h2": Font(name=f, bold=True, size=12, color="1F3864"),
            "cab": Font(name=f, bold=True, color="FFFFFF", size=10), "cab_fill": PatternFill("solid", fgColor="1F3864"),
            "txt": Font(name=f, size=10), "negrita": Font(name=f, size=10, bold=True), "nota": Font(name=f, size=10, color="595959"),
            "enlace": Font(name=f, size=10, color="0563C1", underline="single"), "rojo": Font(name=f, size=10, bold=True, color="C00000"),
            "wrap": Alignment(wrap_text=True, vertical="top"), "centro": Alignment(horizontal="center", vertical="top", wrap_text=True),
            "borde": Border(left=raya, right=raya, top=raya, bottom=raya), "fill": lambda c: PatternFill("solid", fgColor=c)}


def libro(d: Dict):
    from openpyxl import Workbook
    from openpyxl.formatting.rule import FormulaRule
    from openpyxl.styles import Font
    from openpyxl.worksheet.properties import PageSetupProperties
    e, wb = _estilos(), Workbook()
    res = wb.active
    res.title = "Resumen"
    res.sheet_properties.pageSetUpPr = PageSetupProperties(fitToPage=True)
    tareas = d["tareas"]

    # ---------- Una hoja por equipo ----------
    sitio: Dict[int, Tuple[str, int]] = {}
    hojas = {}
    columnas = [("Nº", 6), ("Prioridad", 11), ("Tarea", 30), ("Qué pasa", 46), ("Qué hay que hacer", 50), ("Dónde", 24), ("Se da por hecho cuando", 40),
                ("Dominio", 14), ("Fecha límite", 13), ("Estado", 12), ("Responsable", 18), ("Tique", 13), ("Comentario", 34),
                ("Con ayuda de", 13), ("Cómo se hace", 14)]
    for equipo in EQUIPOS:
        suyas = [t for t in tareas if t["equipo"] == equipo]
        filas = [[t["n"], t["prioridad"], t["corta"], _llano(t["que_pasa"]), t["hacer"], _cuantos(t) + ", ver lista",
                  _llano("\n".join(t["cerrado_cuando"])), "\n".join(t["dominios"]) or "Todos", _dia(t["limite"]) or "Sin fecha",
                  ESTADOS.get(t["estado"], "Pendiente"), t["responsable"], t["tique"], t["nota"], t["apoyo"], "Ver pasos"] for t in suyas]
        ws, r1 = _hoja(wb, equipo, f"Tareas de {equipo} ({len(suyas)})",
                       "Una fila por tarea, lo más urgente arriba. La lista completa de máquinas, nombres o ficheros de cada una está en la hoja "
                       "Detalle: se llega pulsando en la columna Dónde. La fecha límite sale en rojo si ya ha pasado.",
                       columnas, filas, e, estado_en=10, prioridad_en=2)
        hojas[equipo] = (ws, r1, suyas)
        if suyas:
            fin = r1 + len(suyas) - 1
            ws.conditional_formatting.add(f"I{r1}:I{fin}", FormulaRule(
                formula=[f'AND(ISNUMBER($I{r1}),$I{r1}<TODAY(),$J{r1}<>"Hecho",$J{r1}<>"No aplica")'], font=Font(bold=True, color="C00000")))
        for i, t in enumerate(suyas):
            sitio[t["n"]] = (equipo, r1 + i)
            ws.cell(row=r1 + i, column=3).font = e["negrita"]

    if d["dns"]:
        _hojas_dns(wb, d["dns"], e)

    # ---------- Detalle ----------
    filas, primera = [], {}
    for t in tareas:
        primera[t["n"]] = len(filas)
        filas += [[t["n"], t["prioridad"], t["equipo"], t["corta"], dom or "Todos", *f, "" if f[-1] == DATO else "Pendiente", t["sin_comprobar"]] for dom, *f in t["detalle"]]
    _, r1 = _hoja(wb, "Detalle", f"Detalle: todo lo que hay que tocar ({len(filas)} filas)",
                  "Una fila por máquina, nombre o fichero. El número es el de la tarea. Con el filtro de Tarea o de Dominio se saca la lista "
                  "de una sola cosa para pegarla en un tique.",
                  [("Nº", 6), ("Prioridad", 11), ("Equipo", 13), ("Tarea", 30), ("Dominio", 14), ("Máquina, nombre o fichero", 44), ("Qué le pasa", 60),
                   ("Dónde está", 40), ("Qué hacer con él", 46), ("Estado", 12), ("Comentario", 30)], filas, e, estado_en=10, prioridad_en=2)
    for equipo, (ws, f0, suyas) in hojas.items():
        for i, t in enumerate(suyas):
            c = ws.cell(row=f0 + i, column=6)
            if t["tipo"] == "dns_borrar" and d["dns"]:
                c.value = f"Ver la hoja {HOJA_LIMPIEZA}"
                _enlazar(c, HOJA_LIMPIEZA, 1, e)
            else:
                _enlazar(c, "Detalle", r1 + primera[t["n"]], e)

    # ---------- Vulnerabilidades ----------
    programas = {t["objeto"]: t for t in tareas if t["tipo"] == "software_vulnerable"}
    vulns = [v for v in d["vulnerabilidades"] if v["programa"] in programas]
    if vulns:
        ws, r1 = _hoja(wb, "Vulnerabilidades", f"Fallos conocidos de los programas que hay que actualizar ({len({v['cve'] for v in vulns})})",
                       "Todos los fallos de un programa se arreglan subiendo su versión: no hay que ir uno a uno. La probabilidad es la de que "
                       "alguien lo use para atacar en los próximos 30 días (EPSS).",
                       [("Nº", 6), ("Programa", 20), ("Subir a", 14), ("Fallo", 19), ("Gravedad", 12), ("¿Se está usando en ataques?", 16),
                        ("¿Hay programa para explotarlo?", 17), ("Probabilidad", 13), ("Solo afecta si", 46)],
                       [[programas[v["programa"]]["n"], v["programa"], programas[v["programa"]]["version_objetivo"] or "Última con soporte", v["cve"],
                         v["gravedad"], "Sí" if v["atacandose"] else "No consta", "Sí" if v["exploit"] else "No consta", v["epss"] if v["epss"] is not None else "Sin dato",
                         re.sub(r"^solo si |^solo ", "", v["condicion"])] for v in vulns], e)
        for i, v in enumerate(vulns, r1):
            c = ws.cell(row=i, column=4)
            c.hyperlink, c.font = v["url_es"] or v["url"], e["enlace"]
            for j in (5, 6, 7, 8):
                ws.cell(row=i, column=j).alignment = e["centro"]
            ws.cell(row=i, column=8).number_format = "0.0%"
            if v["atacandose"]:
                ws.cell(row=i, column=6).font = e["rojo"]

    # ---------- Paso a paso ----------
    filas, donde = [], {}
    for t in tareas:
        # Los pasos pueden ser propios del caso (el correo de cada dominio): entonces van aparte.
        clave_pasos = _clave_pasos(t)
        if clave_pasos in donde:
            continue
        donde[clave_pasos] = len(filas)
        corta = t["corta"] + (f" ({', '.join(t['dominios'])})" if t["tipo"] == "correo_dns" else "")
        for momento, clave in (("1. Comprobar", "verificar"), ("2. Cortar el problema", "contener"), ("3. Arreglar", "corregir")):
            filas += [[corta, momento, p.replace("`", "")] for p in t["pasos"].get(clave) or []]
        filas += [[corta, "4. Hecho cuando", p.replace("`", "")] for p in t["cerrado_cuando"]]
    _, r1 = _hoja(wb, "Paso a paso", "Cómo se hace cada tipo de tarea", "Los pasos valen para todas las tareas del mismo tipo.",
                  [("Tarea", 40), ("Momento", 22), ("Paso", 130)], filas, e)
    for equipo, (ws, f0, suyas) in hojas.items():
        for i, t in enumerate(suyas):
            _enlazar(ws.cell(row=f0 + i, column=15), "Paso a paso", r1 + donde[_clave_pasos(t)], e)

    _resumen(res, d, sitio, e)
    wb.calculation.fullCalcOnLoad = True
    return wb


def _hacer_cert(g: Dict) -> str:
    if g["expuesto"]:
        return f"Emitir otro con una clave nueva: la de este está en el código ({g['expuesto']}). No es por la fecha."
    if g["estado"] == "CADUCADO":
        if g["nuevo_expuesto"]:
            return f"Cambiarlo donde siga puesto por el que salga de la {g['nuevo_expuesto']}, no por el nuevo que ya hay."
        return _llano(f"Cambiarlo donde siga puesto: ya hay uno nuevo, hasta el {g['nuevo']}.") if g["nuevo"] else "Cambiarlo donde siga puesto, o quitar el nombre."
    if g["dias"] is not None and cambios_amenazas.tramo_cert(g["dias"], g["emisor"]):      # el mismo plazo que la tarea de renovarlo
        return _llano(f"Renovarlo antes del {g['caduca']}.")
    return "Nada."


def _hojas_dns(wb, filas: List[Dict], e: Dict) -> None:
    quitar = sorted((f for f in filas if f["limpieza"]),
                    key=lambda f: (mapa_dns.LIMPIEZA.index(f["limpieza"]), f["dominio"], f["host"]))
    _hoja(wb, HOJA_LIMPIEZA, f"Limpieza de DNS: nombres para quitar o revisar ({len(quitar)})",
          "Empezar por arriba. Borrar: no hay nada detrás. Preguntar antes: desde fuera no se ve nada, pero podría estar en uso; no borrar "
          "sin hacer lo que dice Antes de tocarlo. Al borrar uno, mirar también si está en el código, porque un despliegue podría volver a crearlo. Los que redirigen al "
          "dominio nuevo no están aquí: se quitan al acabar la migración (hoja Mapa DNS).",
          [("Qué hacer", 20), ("Nombre", 38), ("Dominio", 13), ("Por qué", 56), ("Antes de tocarlo", 44), ("Apunta a", 26), ("Dónde está alojado", 30), ("Entorno", 16),
           ("Cómo responde hoy", 30), ("¿Está en el código?", 44), ("Estado", 12), ("Quién lo hace", 18), ("Comentario", 34)],
          [[f["limpieza"], f["host"], f["dominio"], _llano(f["frase"]), _llano(f["antes"]), f["cname"] or "\n".join(f["ip"].split()) or "Sin dirección", f["alojado"] or "Sin identificar",
            f["entorno"], f["web"], _llano(f["declarado"]), "No aplica" if f.get("apartado") else "Pendiente", "", _llano(f.get("apartado") or "")] for f in quitar], e, estado_en=11, prioridad_en=1)

    sitios = alojamientos(filas)
    _hoja(wb, "Alojamiento", f"Dónde está alojado cada nombre ({len(sitios)} sitios)",
          "Una fila por máquina, balanceador o servicio, con todos los nombres que apuntan a él.",
          [("Dirección o servicio", 30), ("Dónde está", 34), ("Entorno", 24), ("Nombres", 10), ("Para limpiar", 11), ("Cuáles son", 150)],
          [[g["ip"], g["alojado"] or "Sin identificar", ", ".join(sorted(g["entornos"])), len(g["nombres"]), g["quitar"], _varios(sorted(g["nombres"]), 3000)]
           for g in sitios], e, fijas=1)

    _hoja(wb, "Mapa DNS", f"Mapa DNS: todos los nombres ({len(filas)})",
          "Para buscar un nombre o filtrar: por Qué hacer, por Dónde está alojado o por Entorno.",
          [("Nombre", 38), ("Dominio", 13), ("Qué hacer", 22), ("Qué le pasa", 56), ("Cómo se arregla", 52), ("Dónde está alojado", 30), ("Apunta a", 26), ("Entorno", 16),
           ("Cómo responde hoy", 30), ("Certificado", 34), ("El certificado caduca", 13), ("¿Está en el código?", 44), ("Visto por primera vez", 13)],
          [[f["host"], f["dominio"], f["limpieza"] or f["que_hacer"], _llano(f["frase"]), _llano(f["antes"] or (f["accion"] if f["codigo"] in mapa_dns.ACCIONABLES else "")), f["alojado"], f["cname"] or "\n".join(f["ip"].split()), f["entorno"], f["web"],
            _llano(f["cert_texto"]), _dia(f["cert"].get("caduca")), _llano(f["declarado"]), _dia(f["primera_vez"])] for f in filas],
          e, prioridad_en=3, fijas=1)

    certs = mapa_dns.inventario_certificados(filas)
    if certs:
        _hoja(wb, "Certificados", f"Certificados instalados ({len(certs)})", "Del que antes caduca al que más dura.",
              [("Estado", 18), ("Qué hacer", 44), ("Certificado", 28), ("Caduca el", 13), ("Días que quedan", 11), ("Nombres que lo usan", 12), ("Emitido por", 20),
               ("Dónde está instalado", 36), ("Dominio", 16), ("No vale para estos", 50), ("Cuáles son", 110)],
              [["Hay que cambiarlo" if g["expuesto"] else g["estado"], _hacer_cert(g), g["cn"], _dia(g["caduca"]), g["dias"], len(g["hosts"]) + len(g["no_vale"]), g["emisor"], _llano(g["donde"]), g["dominios"],
                _varios(g["no_vale"], 1500), _varios(g["hosts"], 1500)] for g in certs], e, prioridad_en=1, fijas=3)


def _resumen(ws, d: Dict, sitio: Dict[int, Tuple[str, int]], e: Dict) -> None:
    tareas = d["tareas"]
    for col, ancho in zip("ABCDEFG", (22, 13, 13, 13, 13, 13, 62)):
        ws.column_dimensions[col].width = ancho
    ws.sheet_view.showGridLines = False
    _poner(ws, 1, 1, "Tareas de seguridad para Sistemas y Desarrollo", font=e["h1"])
    _poner(ws, 2, 1, f"{' y '.join(d['dominios'])}. Escaneo del {d['fecha'].replace('-', '/')}.", font=e["nota"])
    fila = 4
    for j, h in enumerate(["Equipo", *COLOR, "Total"], 1):
        c = _poner(ws, fila, j, h, font=e["cab"], fill=e["cab_fill"], alignment=e["centro"], border=e["borde"])
        if h in COLOR:
            c.fill, c.font = e["fill"](COLOR[h]), e["negrita"]
    for equipo in EQUIPOS:
        fila += 1
        _enlazar(_poner(ws, fila, 1, equipo, border=e["borde"]), equipo, 1, e)
        cuantas = [sum(t["equipo"] == equipo and t["prioridad"] == p for t in tareas) for p in COLOR]
        for j, n in enumerate([*cuantas, sum(cuantas)], 2):
            _poner(ws, fila, j, n, font=e["negrita"], alignment=e["centro"], border=e["borde"])
    fila += 2
    primero = [t for t in tareas if t["prioridad"] == "Crítica"] or tareas[:3]
    _poner(ws, fila, 1, "Por dónde empezar", font=e["h2"])
    for t in primero:
        fila += 1
        _poner(ws, fila, 1, t["equipo"], font=e["negrita"], fill=e["fill"](COLOR[t["prioridad"]]), alignment=e["wrap"], border=e["borde"])
        _enlazar(_poner(ws, fila, 2, t["corta"], alignment=e["wrap"], border=e["borde"]), *sitio[t["n"]], e)
        ws.merge_cells(start_row=fila, start_column=2, end_row=fila, end_column=4)
        _poner(ws, fila, 5, _llano(t["que_pasa"]), font=e["txt"], alignment=e["wrap"], border=e["borde"])
        ws.merge_cells(start_row=fila, start_column=5, end_row=fila, end_column=7)
        ws.row_dimensions[fila].height = _alto([(t["corta"], 39), (t["que_pasa"], 88)])
    if d["dns"]:
        fila += 2
        _enlazar(_poner(ws, fila, 1, HOJA_LIMPIEZA), HOJA_LIMPIEZA, 1, e)
        doms = d["dominios"][:4]
        for j, h in enumerate([*doms, "Total"], 2):
            _poner(ws, fila, j, h, font=e["cab"], fill=e["cab_fill"], alignment=e["centro"], border=e["borde"])
        for que in mapa_dns.LIMPIEZA:
            suyos = [f for f in d["dns"] if f["limpieza"] == que]
            fila += 1
            _poner(ws, fila, 1, que, font=e["negrita"], fill=e["fill"](COLOR_DNS[que]), alignment=e["wrap"], border=e["borde"])
            for j, n in enumerate([*(sum(f["dominio"] == x for f in suyos) for x in doms), len(suyos)], 2):
                _poner(ws, fila, j, n, font=e["negrita"], alignment=e["centro"], border=e["borde"])
            ws.row_dimensions[fila].height = _alto([(que, 20)])
        migrados = sum(f["codigo"] == "MIGRADO" for f in d["dns"])
        if migrados:
            fila += 1
            _poner(ws, fila, 1, ("Otro nombre ya redirige" if migrados == 1 else f"Otros {migrados} nombres ya redirigen")
                   + f" al dominio nuevo: se podrá{'' if migrados == 1 else 'n'} borrar al acabar la migración.", font=e["nota"])
    leido = fechas(d["codigo_leido"])
    notas = [("Sistemas y Desarrollo", "La lista de trabajo de cada equipo. Se puede cambiar el estado, el responsable y el comentario."),
             ("Detalle", "Cada máquina, nombre o fichero que hay que tocar, uno por fila."),
             *([(HOJA_LIMPIEZA, "Los nombres para quitar o revisar, para pasárselos a quien lleva el DNS."),
                ("Alojamiento", "Cada máquina, balanceador o servicio y los nombres que tiene."),
                ("Mapa DNS", "Todos los nombres, con dónde está cada uno, cómo responde y su certificado."),
                ("Certificados", "Qué certificados hay, cuándo caducan y dónde están.")] if d["dns"] else []),
             *([("Vulnerabilidades", "Los fallos de los programas que hay que actualizar y a qué versión subir.")]
               if "Vulnerabilidades" in ws.parent.sheetnames else []),
             ("Paso a paso", "Cómo comprobar, arreglar y dar por hecha cada tarea."),
             ("Prioridad", "Crítica: hoy. Alta: esta semana. Media: este mes. Baja: cuando se pueda."),
             ("Lo que se escribe aquí", "Se queda en este fichero. El siguiente escaneo crea un Excel nuevo con lo que siga sin arreglar.")]
    if leido:
        notas.append(("Código", f"Los repositorios se leyeron el {leido}: lo que se haya corregido después puede seguir saliendo."))
    if d["de_otros"]:
        notas.append(("No está aquí", f"{_plural(d['de_otros'], 'tarea', 'tareas')} de Seguridad y de la propia herramienta."))
    fila += 2
    _poner(ws, fila, 1, "Qué hay en cada sitio", font=e["h2"])
    for t, texto in notas:
        fila += 1
        _poner(ws, fila, 1, t, font=e["negrita"], alignment=e["wrap"])
        _poner(ws, fila, 2, texto, font=e["txt"], alignment=e["wrap"])
        ws.merge_cells(start_row=fila, start_column=2, end_row=fila, end_column=7)
        ws.row_dimensions[fila].height = _alto([(t, 22), (texto, 127)])
    ws.page_setup.orientation, ws.page_setup.fitToWidth, ws.page_setup.fitToHeight = "landscape", 1, 0


def nombre(fecha: str) -> str:
    return f"TAREAS_SISTEMAS_Y_DESARROLLO_{fecha}.xlsx"


def escribir(ruta: str, d: Dict) -> str:
    from .mapa_dns import guardar_excel
    guardar_excel(libro(d), ruta)
    return ruta
