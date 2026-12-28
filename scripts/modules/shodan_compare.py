#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Comparación de dos claves de Shodan sobre los mismos dominios.

Objetivo: ver, lado a lado, cuánta MÁS información devuelve una clave respecto a
otra (típicamente: clave gratuita `oss` vs clave de pago `dev`/`member`…). Ejecuta
la inteligencia Shodan por dominio con cada clave, mide el consumo real de
créditos y genera un informe (consola + JSON + Markdown).

Uso desde main.py:  --shodan-compare
"""

import json
import os
import time
from typing import Dict, List

from . import estado, ui
from .shodan_intel import SHODAN_UA, ShodanIntel, mask_key, next_credit_reset
from .utils import escribir_atomico, get_logger, make_session

log = get_logger()


# ============================================================
# Cabecera de créditos (SIEMPRE al principio, según lo pedido)
# ============================================================
def credits_banner(old_info: Dict, new_info: Dict) -> None:
    """Muestra el saldo de créditos y el próximo reseteo antes de empezar."""
    reset = next_credit_reset()
    if ui.enabled():
        from rich.table import Table
        from rich.panel import Panel
        t = Table(show_header=True, header_style="bold cyan", expand=False)
        t.add_column("Clave")
        t.add_column("Plan")
        t.add_column("Query credits", justify="right")
        t.add_column("Scan credits", justify="right")
        t.add_column("Monitored IPs", justify="right")
        t.add_column("Search API")
        for lbl, info in (("antigua", old_info), ("nueva", new_info)):
            ul = info.get("usage_limits", {}) or {}
            t.add_row(
                lbl,
                str(info.get("plan", "?")),
                f"{info.get('query_credits', 0)} / {ul.get('query_credits', '?')}",
                f"{info.get('scan_credits', 0)} / {ul.get('scan_credits', '?')}",
                f"{info.get('monitored_ips', 0)} / {ul.get('monitored_ips', '?')}",
                "[green]✓ desbloqueada[/]" if info.get("unlocked") else "[red]✗ bloqueada[/]",
            )
        ui.console.print(Panel(
            t,
            title="💳 SALDO DE CRÉDITOS SHODAN",
            subtitle=f"Reseteo mensual: [bold]{reset['fecha']}[/] "
                     f"(en {reset['dias_restantes']} días) · recarga el día 1 de cada mes (UTC)",
        ))
    else:
        print("\n=== SALDO DE CRÉDITOS SHODAN ===")
        for lbl, info in (("antigua", old_info), ("nueva", new_info)):
            ul = info.get("usage_limits", {}) or {}
            print(f"  · Clave {lbl}: plan={info.get('plan')} "
                  f"query={info.get('query_credits', 0)}/{ul.get('query_credits', '?')} "
                  f"scan={info.get('scan_credits', 0)}/{ul.get('scan_credits', '?')} "
                  f"unlocked={info.get('unlocked')}")
        print(f"  Reseteo: {reset['fecha']} (en {reset['dias_restantes']} días, día 1 de cada mes UTC)\n")


# ============================================================
# Comparación de un dominio
# ============================================================
def _diff_domain(old: Dict, new: Dict) -> Dict:
    """Calcula qué aporta la clave nueva frente a la antigua para un dominio."""
    ro, rn = old.get("resumen", {}), new.get("resumen", {})

    def _extra(key):
        so, sn = set(ro.get(key, [])), set(rn.get(key, []))
        return {
            "antigua": len(so),
            "nueva": len(sn),
            "solo_nueva": sorted(sn - so),
            "solo_antigua": sorted(so - sn),
        }

    return {
        "domain": old.get("domain"),
        "ips": {
            "antigua": ro.get("ips_inspeccionadas", 0),
            "nueva": rn.get("ips_inspeccionadas", 0),
            "descubiertas_search_nueva": rn.get("ips_descubiertas_por_search", 0),
            "descubiertas_search_antigua": ro.get("ips_descubiertas_por_search", 0),
        },
        "puertos": _extra("puertos"),
        "productos": _extra("productos"),
        "vulnerabilidades": _extra("vulnerabilidades"),
        "hostnames": _extra("hostnames"),
    }


def _render_domain(old: Dict, new: Dict, diff: Dict) -> None:
    dom = diff["domain"]
    if not ui.enabled():
        print(f"\n--- {dom} ---")
        print(f"  IPs inspeccionadas:  antigua={diff['ips']['antigua']}  nueva={diff['ips']['nueva']}"
              f"  (search descubrió {diff['ips']['descubiertas_search_nueva']} con la nueva)")
        for k in ("puertos", "productos", "vulnerabilidades", "hostnames"):
            d = diff[k]
            print(f"  {k:16}: antigua={d['antigua']}  nueva={d['nueva']}  "
                  f"solo-nueva={len(d['solo_nueva'])}")
            if d["solo_nueva"]:
                print(f"       + solo con la nueva: {', '.join(map(str, d['solo_nueva'][:12]))}")
        return

    from rich.table import Table
    t = Table(title=f"🔎 {dom}", show_header=True, header_style="bold magenta", expand=True)
    t.add_column("Métrica")
    t.add_column("Antigua", justify="right")
    t.add_column("Nueva", justify="right")
    t.add_column("Solo con la NUEVA", overflow="fold")

    t.add_row(
        "IPs inspeccionadas",
        str(diff["ips"]["antigua"]), str(diff["ips"]["nueva"]),
        f"search descubrió {diff['ips']['descubiertas_search_nueva']} IPs",
    )
    for k, nice in (("puertos", "Puertos"), ("productos", "Productos/versiones"),
                    ("vulnerabilidades", "Vulnerabilidades (CVE)"), ("hostnames", "Hostnames")):
        d = diff[k]
        extra = ", ".join(map(str, d["solo_nueva"][:15]))
        if len(d["solo_nueva"]) > 15:
            extra += f" … (+{len(d['solo_nueva']) - 15})"
        t.add_row(nice, str(d["antigua"]), str(d["nueva"]), extra or "—")
    ui.console.print(t)

    # Facetas de búsqueda (qué encontró la Search API con cada clave)
    st = Table(show_header=True, header_style="bold cyan", expand=True)
    st.add_column("Búsqueda (faceta)")
    st.add_column("Total en Shodan", justify="right")
    st.add_column("Antigua")
    st.add_column("Nueva")
    old_f = old.get("search", {}).get("facetas", {})
    new_f = new.get("search", {}).get("facetas", {})
    for q in new_f:
        of, nf = old_f.get(q, {}), new_f.get(q, {})
        def _fmt(f):
            e = f.get("estado")
            if e == "ok":
                return f"[green]{len(f.get('encontrados', []))} hosts[/]"
            if e == "locked":
                return "[red]bloqueada[/]"
            return f"[yellow]{e or '—'}[/]"
        st.add_row(q, str(nf.get("total_disponible", "?")), _fmt(of), _fmt(nf))
    ui.console.print(st)


# ============================================================
# Informe Markdown
# ============================================================
def _to_markdown(comparisons: List[Dict], old_info: Dict, new_info: Dict) -> str:
    reset = next_credit_reset()
    L = []
    L.append("# Comparación de claves Shodan\n")
    L.append(f"_Generado: {time.strftime('%Y-%m-%d %H:%M:%S')}_\n")
    L.append("## Saldo de créditos\n")
    L.append("| Clave | Plan | Query credits | Scan credits | Monitored IPs | Search API |")
    L.append("|---|---|---|---|---|---|")
    for lbl, info in (("antigua", old_info), ("nueva", new_info)):
        ul = info.get("usage_limits", {}) or {}
        L.append(f"| {lbl} | {info.get('plan','?')} | "
                 f"{info.get('query_credits',0)} / {ul.get('query_credits','?')} | "
                 f"{info.get('scan_credits',0)} / {ul.get('scan_credits','?')} | "
                 f"{info.get('monitored_ips',0)} / {ul.get('monitored_ips','?')} | "
                 f"{'✓ desbloqueada' if info.get('unlocked') else '✗ bloqueada'} |")
    L.append(f"\n> Reseteo mensual de créditos: **{reset['fecha']}** "
             f"(en {reset['dias_restantes']} días). Recarga el día 1 de cada mes (UTC).\n")

    for c in comparisons:
        d = c["diff"]
        L.append(f"## {d['domain']}\n")
        L.append(f"- IPs inspeccionadas — antigua: **{d['ips']['antigua']}**, "
                 f"nueva: **{d['ips']['nueva']}** "
                 f"(la Search API descubrió {d['ips']['descubiertas_search_nueva']} IPs con la clave nueva).")
        for lbl, res in (("antigua", c["old"]), ("nueva", c["new"])):
            if not estado.comprobado(res):
                L.append(f"- Clave {lbl}: **{estado.texto(res)}**")
        L.append(f"- Créditos consumidos — antigua: {c['old']['credits']['consumidos']}, "
                 f"nueva: {c['new']['credits']['consumidos']}.\n")
        L.append("| Métrica | Antigua | Nueva | Solo con la nueva |")
        L.append("|---|---:|---:|---|")
        for k, nice in (("puertos", "Puertos"), ("productos", "Productos/versiones"),
                        ("vulnerabilidades", "Vulnerabilidades (CVE)"), ("hostnames", "Hostnames")):
            x = d[k]
            extra = ", ".join(map(str, x["solo_nueva"][:20])) or "—"
            L.append(f"| {nice} | {x['antigua']} | {x['nueva']} | {extra} |")
        L.append("")
    return "\n".join(L)


# ============================================================
# Orquestación
# ============================================================
def run(domains: List[str], old_key: str, new_key: str,
        budget: int, out_dir: str) -> int:
    """Ejecuta la comparación completa y escribe los informes. Devuelve exit code."""
    if not old_key:
        ui.error("No hay clave antigua (SHODAN_API_KEY vacía en .env).")
        return 1
    if not new_key:
        ui.error("No hay clave nueva: pon SHODAN_COMPARE_KEY en .env.")
        return 1

    # UA de cliente de API (no navegador): evita el reto de Cloudflare en /search.
    session = make_session(user_agent=SHODAN_UA)
    ui.rule("🛰️  COMPARACIÓN DE CLAVES SHODAN")
    ui.info(f"[dim]Clave antigua:[/] {mask_key(old_key)}   "
            f"[dim]Clave nueva:[/] {mask_key(new_key)}   "
            f"[dim]Dominios:[/] {', '.join(domains)}   "
            f"[dim]Tope créditos/clave·dominio:[/] {budget}"
            if ui.enabled()
            else f"[*] antigua={mask_key(old_key)} nueva={mask_key(new_key)} "
                 f"dominios={domains} tope={budget}")

    # api-info de cada clave (gratis) → banner de créditos al principio
    old_client = ShodanIntel(old_key, label="antigua", credit_budget=budget, session=session)
    new_client = ShodanIntel(new_key, label="nueva", credit_budget=budget, session=session)
    old_info = old_client.api_info()
    new_info = new_client.api_info()
    credits_banner(old_info, new_info)

    if old_info.get("status") != "ok":
        ui.warn(f"Clave antigua: {old_info.get('message', old_info.get('status'))}")
    if new_info.get("status") != "ok":
        ui.warn(f"Clave nueva: {new_info.get('message', new_info.get('status'))}")
    if old_info.get("status") != "ok" and new_info.get("status") != "ok":
        ui.error("Ninguna de las dos claves respondió: no hay nada que comparar.")
        return 1

    comparisons = []
    for dom in domains:
        ui.info(f"\n[bold]▶ Analizando {dom} con ambas claves…[/]"
                if ui.enabled() else f"\n[*] Analizando {dom}…")
        # Cada cliente mantiene su propio presupuesto; se reinicia por dominio.
        old_client._spent_estimate = 0
        new_client._spent_estimate = 0
        old_res = old_client.run_domain(dom)
        new_res = new_client.run_domain(dom)
        diff = _diff_domain(old_res, new_res)
        _render_domain(old_res, new_res, diff)
        # Una consulta fallida no es «la clave no aporta nada».
        for lbl, res in (("antigua", old_res), ("nueva", new_res)):
            if not estado.comprobado(res):
                ui.warn(f"{dom}, clave {lbl}: {estado.texto(res)}")
        comparisons.append({"old": old_res, "new": new_res, "diff": diff})

    # --- Persistencia ---
    stamp = time.strftime("%d-%m-%Y_%Hh%M")
    dest = os.path.join(out_dir, f"shodan_compare_{stamp}")
    os.makedirs(dest, exist_ok=True)
    payload = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "clave_antigua": {"masked": mask_key(old_key), "api_info": old_info},
        "clave_nueva": {"masked": mask_key(new_key), "api_info": new_info},
        "dominios": domains,
        "comparaciones": comparisons,
    }
    json_path = os.path.join(dest, "comparacion_shodan.json")
    md_path = os.path.join(dest, "comparacion_shodan.md")
    escribir_atomico(json_path, json.dumps(payload, ensure_ascii=False, indent=2))
    escribir_atomico(md_path, _to_markdown(comparisons, old_info, new_info))

    # Consumo total real por clave
    tot_old = sum(c["old"]["credits"]["consumidos"] for c in comparisons)
    tot_new = sum(c["new"]["credits"]["consumidos"] for c in comparisons)
    ui.success(f"Comparación completada. Créditos consumidos — antigua: {tot_old}, nueva: {tot_new}.")
    ui.info(f"[dim]Informes:[/] {json_path}  ·  {md_path}"
            if ui.enabled() else f"[*] Informes: {json_path} | {md_path}")
    return 0
