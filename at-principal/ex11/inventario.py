#!/usr/bin/env python3
"""Inventario de portas e servicos: visao EXTERNA (python-nmap) x visao INTERNA (ss).

Escopo restrito e validado: apenas enderecos do proprio host (loopback e IPs das
interfaces locais). Qualquer outro alvo e recusado.
Uso: sudo python3 inventario.py --portas 1-10000 [--json inventario.json]
"""
import argparse
import ipaddress
import json
import re
import socket
import subprocess

import nmap


def ips_locais():
    saida = subprocess.run(["ip", "-4", "-o", "addr"], capture_output=True, text=True).stdout
    return [m.group(1) for m in re.finditer(r"inet (\d+\.\d+\.\d+\.\d+)/", saida)]


def visao_interna():
    """ss -Htlnp -> {porta: [(endereco_bind, processo, pid)]}"""
    saida = subprocess.run(["ss", "-Htlnp"], capture_output=True, text=True).stdout
    mapa = {}
    for l in saida.splitlines():
        c = l.split()
        end, porta = c[3].rsplit(":", 1)
        m = re.search(r'\(\("([^"]+)",pid=(\d+)', l)
        mapa.setdefault(int(porta), []).append((end, m.group(1) if m else "?(fora do namespace)",
                                                 int(m.group(2)) if m else None))
    return mapa


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--alvos", nargs="*", default=None)
    ap.add_argument("--portas", default="1-10000")
    ap.add_argument("--json", default="inventario.json")
    a = ap.parse_args()
    permitidos = set(ips_locais())
    alvos = a.alvos or sorted(permitidos)
    for alvo in alvos:                       # limitacao de escopo
        if alvo not in permitidos:
            raise SystemExit(f"RECUSADO: {alvo} fora do escopo autorizado {sorted(permitidos)}")
    if not re.fullmatch(r"\d+(-\d+)?(,\d+(-\d+)?)*", a.portas):
        raise SystemExit("faixa de portas invalida")

    nm = nmap.PortScanner()
    interna = visao_interna()
    inventario = {}
    for alvo in alvos:
        args = "-sS -sV --version-light -T4 --open -Pn"
        print(f"\n### nmap {args} -p {a.portas} {alvo}")
        nm.scan(alvo, a.portas, arguments=args)
        print(f"    comando: {nm.command_line()}  | tempo: {nm.scanstats()['elapsed']}s")
        res = []
        if alvo in nm.all_hosts():
            for porta in sorted(nm[alvo].all_tcp()):
                info = nm[alvo]["tcp"][porta]
                servico = " ".join(x for x in (info["name"], info["product"], info["version"]) if x)
                dono = interna.get(porta, [("?", "?", None)])
                res.append({"porta": porta, "estado": info["state"], "servico": servico,
                            "motivo": info["reason"], "bind_interno": [d[0] for d in dono],
                            "processo": [f"{d[1]}/{d[2]}" for d in dono]})
                print(f"    {porta:>5}/tcp  {info['state']:<6} {servico:<38} "
                      f"bind={','.join(d[0] for d in dono):<16} proc={','.join(f'{d[1]}/{d[2]}' for d in dono)}")
        inventario[alvo] = res

    print("\n### Classificacao de exposicao (porta vista no IP da interface = acessivel pela rede)")
    lo = {r["porta"] for r in inventario.get("127.0.0.1", [])}
    for alvo, res in inventario.items():
        if alvo.startswith("127."):
            continue
        for r in res:
            print(f"    {r['porta']:>5}  EXPOSTA NA REDE ({alvo})  servico='{r['servico']}' processo={r['processo']}")
    for p in sorted(lo - {r['porta'] for al, rs in inventario.items() if not al.startswith('127.') for r in rs}):
        print(f"    {p:>5}  somente loopback (nao exposta)")
    json.dump(inventario, open(a.json, "w"), indent=2)
    print(f"\ninventario salvo em {a.json}")


if __name__ == "__main__":
    main()
