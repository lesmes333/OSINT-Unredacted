"""Nivel de riesgo de cada activo y por qué."""
import re
from typing import Dict, List


# ============================================================
# Riesgo
# ============================================================
_RIESGO_ORDEN = {"critico": 3, "alto": 2, "medio": 1, "bajo": 0, "": 0}
_RIESGO_NOMBRE = {3: "CRÍTICO", 2: "ALTO", 1: "MEDIO", 0: "BAJO"}
# Nivel de un activo propio cuyos puertos no se han mirado y sin histórico: no es
# «BAJO», es que no se sabe.
SIN_EVALUAR = "SIN EVALUAR"

# Paneles que no deberían verse desde Internet, por el título de la página. Como
# palabra entera: buscados como trozo, «consul» casaba con «Consulta tu factura» y
# «argo» con «Cargo», y una web normal salía con riesgo ALTO.
_PANELES = ("grafana", "kibana", "jenkins", "portainer", "rabbitmq", "argo cd", "argocd", "argo",
            "nexus", "harbor", "phpmyadmin", "adminer", "traefik", "consul", "minio", "prometheus",
            "swagger", "index of /", "plesk", "cpanel", "webmin", "proxmox")
_RE_PANEL = re.compile(r"(?<![a-záéíóúñ])(" + "|".join(re.escape(p) for p in _PANELES) + r")(?![a-záéíóúñ])")


def _fecha_corta(ts: str) -> str:
    """2026-01-02 09:00:00 → 02-01-2026."""
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})", ts or "")
    return f"{m.group(3)}-{m.group(2)}-{m.group(1)}" if m else (ts or "fecha desconocida")


def marcar_maquinas_de_produccion(activos: List[Dict]) -> None:
    """Un puerto es de la máquina, no del nombre: si en todas las IP de un nombre de pruebas
    la mayoría de los nombres son de producción, sus puertos se valoran como los de producción."""
    cuenta: Dict[str, List[int]] = {}
    for a in activos:
        for ip in a.get("ips") or []:
            cuenta.setdefault(ip, [0, 0])[bool(a["entorno_info"].get("no_productivo"))] += 1
    for a in activos:
        ips = a.get("ips") or []
        if a["entorno_info"].get("no_productivo") and ips and all(cuenta[ip][0] > cuenta[ip][1] for ip in ips):
            a["entorno_info"]["maquina_de_produccion"] = True


def evaluar_riesgo(activo: Dict) -> Dict:
    """Asigna nivel de riesgo a un activo y explica POR QUÉ, en lenguaje llano.

    La lógica que importa: el riesgo de un puerto no es absoluto, depende del
    entorno. Un 6443 es crítico siempre; un 8080 es medio en producción pero
    alto en un `devel` porque ahí suele no haber ni autenticación ni WAF.
    """
    motivos: List[str] = []
    nivel = 0
    entorno = activo.get("entorno_info", {})
    no_prod = entorno.get("no_productivo", False)
    puertos_no_prod = no_prod and not entorno.get("maquina_de_produccion")
    puertos = list(activo.get("puertos_abiertos", []) or [])
    # Los puertos que hoy no se han podido mirar valen por lo último que se supo de
    # ellos, también si otros sí se miraron: no haber mirado no convierte un puerto
    # crítico en riesgo bajo.
    hoy = {p["puerto"] for p in puertos}
    historicos = [p for p in activo.get("puertos_historicos") or [] if p["puerto"] not in hoy]
    puertos += historicos

    for p in puertos:
        base = _RIESGO_ORDEN.get(p.get("riesgo_base", ""), 0)
        # Un servicio no-web abierto en un entorno no productivo sube un escalón:
        # ahí no suele haber ni autenticación ni WAF delante.
        if puertos_no_prod and p["puerto"] not in (80, 443) and base < 3:
            base += 1
        if base > nivel:
            nivel = base
        if base >= 2:
            if p.get("visto_el"):
                motivos.append(f"puerto {p['puerto']} visto abierto el {_fecha_corta(p['visto_el'])}, "
                               f"no comprobado hoy ({p['servicio']})"
                               + (" · la IP ha cambiado desde entonces" if p.get("otra_ip") else ""))
            else:
                motivos.append(f"puerto {p['puerto']} abierto ({p['servicio']})")

    if no_prod and puertos:
        etiqueta = activo["entorno_info"].get("etiqueta_detectada", "")
        solo_web = all(p["puerto"] in (80, 443) for p in puertos)
        if solo_web:
            # Un entorno de desarrollo publicado por web es habitual y no es en
            # sí mismo un fallo: se deja constancia y se mantiene en MEDIO para
            # que no ahogue a los hallazgos que sí requieren acción. Si el sondeo
            # HTTP encuentra un panel detrás, las reglas de abajo lo suben solas.
            motivos.append(f"entorno no productivo publicado en web (‘{etiqueta}’)")
            nivel = max(nivel, 1)
        elif not puertos_no_prod:
            motivos.append(f"entorno no productivo (‘{etiqueta}’) en una máquina que es sobre todo de producción")
            nivel = max(nivel, 1)
        else:
            motivos.append(
                f"entorno no productivo con servicios NO web accesibles desde Internet (‘{etiqueta}’)"
                + (", según el último barrido" if all(p.get("visto_el") for p in puertos
                                                      if p["puerto"] not in (80, 443)) else ""))
            nivel = max(nivel, 2)
    if activo.get("entorno_info", {}).get("es_infra") and no_prod:
        motivos.append("infraestructura interna (k8s/CI/registry) en entorno no productivo")
        nivel = max(nivel, 1)
    if entorno.get("nombre_interno"):
        # Deja constancia sin subir el riesgo: el nombre solo da pistas.
        motivos.append("nombre de red interna a la vista de cualquiera"
                       + (" en los registros públicos de certificados"
                          if {"certspotter", "crt.sh", "crtsh"} & set(activo.get("fuentes") or []) else ""))
    if activo.get("cname_colgante"):
        motivos.append("CNAME apunta a un destino inexistente (riesgo de secuestro de subdominio)")
        nivel = max(nivel, 2)

    if activo.get("cname_reclamable"):
        rec = activo["cname_reclamable"]
        motivos.append(f"CNAME a un recurso borrado de {rec.get('servicio', '?')} ({rec.get('cname', '?')}): "
                       + ("otra persona puede crearlo y publicar con nuestro nombre" if rec.get("reclamable") != "posible"
                          else f"otra persona podría crearlo con nuestro nombre ({rec.get('nota') or 'según el proveedor'})"))
        nivel = max(nivel, 2)
    elif activo.get("servicio_abandonado"):
        rec = activo["servicio_abandonado"]
        motivos.append(f"CNAME a un recurso borrado de {rec.get('servicio', '?')} ({rec.get('cname', '?')}): "
                       f"registro muerto, nadie más puede reclamarlo ({rec.get('nota', '')})")
        nivel = max(nivel, 1)
    for f in activo.get("ficheros_expuestos") or []:
        motivos.append(f"fichero sensible publicado en {f.get('url', '?')} ({f.get('que', '')})")
        nivel = 3
    # Puertos que ven otros (Shodan, Netlas, un nmap anterior) y nuestro barrido no
    # ha confirmado: se dicen, pero no pasan de MEDIO porque pueden estar cerrados ya.
    ajenos = sorted({p["puerto"] for p in activo.get("puertos_externos") or []
                     if not p.get("confirmado") and p["puerto"] not in (80, 443)}
                    - {p["puerto"] for p in puertos})
    if ajenos:
        motivos.append("puertos vistos desde fuera y sin confirmar por nuestro barrido: "
                       + ", ".join(str(x) for x in ajenos[:10]))
        nivel = max(nivel, 1)

    # Certificado: lo que ve el navegador del cliente.
    tls = activo.get("tls") or {}
    if tls.get("comprobado") and tls.get("problema"):
        p = tls["problema"]
        if p.startswith("CADUCADO"):
            motivos.append(f"certificado TLS {p}")
            nivel = max(nivel, 2)
        elif p.startswith("caduca en"):
            motivos.append(f"certificado TLS {p}")
            nivel = max(nivel, 1)
        elif p.startswith(("no cubre", "autofirmado", "cadena", "autoridad no reconocida")):
            motivos.append(f"certificado TLS {p}")
            nivel = max(nivel, 1)

    # Nombre de un entorno en el balanceador del otro: o el nombre engaña o el
    # despliegue está donde no toca. En ambos casos hay que mirarlo.
    incoh = activo.get("entorno_info", {}).get("incoherencia", "")
    if incoh:
        motivos.append(incoh)
        nivel = max(nivel, 1)
    for h in activo.get("http", []) or []:
        if h.get("status") in (401, 403) and h["url"].split(":")[-1].rstrip("/") not in ("80", "443"):
            motivos.append(f"servicio con autenticación en {h['url']}")
        if h.get("status") == 200 and h.get("titulo"):
            m = _RE_PANEL.search(h["titulo"].lower())
            if m:
                motivos.append(f"panel ‘{h['titulo']}’ accesible en {h['url']}")
                nivel = max(nivel, 3 if m.group(1) in ("phpmyadmin", "adminer", "webmin",
                                                       "proxmox", "index of /") else 2)

    # Activo propio con IP cuyos puertos no se han mirado y del que tampoco hay
    # histórico: decir «BAJO» sería inventárselo.
    sin_mirar = (activo.get("puertos_comprobados") is False and activo.get("resuelve")
                 and not historicos and not activo.get("barrido_no_procede"))
    if sin_mirar:
        motivos.append(f"puertos sin comprobar ({activo.get('barrido_motivo') or 'no se barrieron'})"
                       " y sin histórico")
        if nivel == 0:
            return {"nivel": SIN_EVALUAR, "nivel_num": 0, "motivos": list(dict.fromkeys(motivos))}
    if activo.get("estado_dns") == "sin_respuesta" and nivel == 0:
        motivos.append("el DNS no contestó: no se sabe si existe")
        return {"nivel": SIN_EVALUAR, "nivel_num": 0, "motivos": list(dict.fromkeys(motivos))}

    return {
        "nivel": _RIESGO_NOMBRE.get(nivel, "BAJO"),
        "nivel_num": nivel,
        "motivos": list(dict.fromkeys(motivos)),
    }
