#!/usr/bin/env python3
"""Captura controlada de pacotes com scapy + analise no mesmo programa.

Controles da captura (requisitos):
  - filtro BPF definido (--filtro), aplicado no kernel: so entra o que interessa;
  - tempo limitado (--tempo) E limite de pacotes (--max), o que ocorrer primeiro;
  - resumo objetivo gravado em resumo_captura.json + pcap para auditoria.
Analise:
  a) pares relevantes  : conversas (origem -> destino:porta/proto) por pacotes e bytes;
  b) padroes repetitivos: consultas DNS repetidas e conexoes TCP repetidas ao mesmo destino;
  c) anomalia (criterio objetivo): uma origem envia SYN para >= 10 portas DISTINTAS de um
     mesmo destino em <= 5 s e >= 50% delas sao respondidas com RST => varredura de portas.
Uso: sudo python3 captura_controlada.py --iface lo eth0 --tempo 20 --max 5000
"""
import argparse
import json
from collections import Counter, defaultdict
from datetime import datetime

from scapy.all import DNS, DNSQR, IP, TCP, UDP, sniff, wrpcap

FILTRO_PADRAO = ("(tcp or udp) and not port 22 "
                 "and not port 38205 and not port 28471 and not port 36531")  # exclui o proprio agente/proxy do ambiente
SCAN_PORTAS, SCAN_JANELA, SCAN_RST = 10, 5.0, 0.5


def assinatura(p):
    t = p[TCP] if TCP in p else p[UDP]
    return (p[IP].src, p[IP].dst, t.sport, t.dport, getattr(t, "seq", 0), len(p), bytes(t.payload)[:8])


def analisar(pkts):
    vistos, unicos = set(), []
    for p in pkts:                      # loopback entrega 2 copias: deduplica
        if IP in p and (TCP in p or UDP in p):
            a = assinatura(p)
            if a not in vistos:
                vistos.add(a); unicos.append(p)
    proto = Counter("TCP" if TCP in p else "UDP" for p in unicos)
    ini = min(float(p.time) for p in unicos); fim = max(float(p.time) for p in unicos)
    resumo = {"pacotes_brutos": len(pkts), "pacotes_unicos": len(unicos),
              "bytes": sum(len(p) for p in unicos), "duracao_s": round(fim - ini, 2),
              "protocolos": dict(proto),
              "flags_tcp": dict(Counter(str(p[TCP].flags) for p in unicos if TCP in p).most_common(6))}

    # a) pares relevantes: agrupa pelo lado "servidor" (menor porta) para unir ida e volta
    pares = defaultdict(lambda: [0, 0])
    for p in unicos:
        l4 = p[TCP] if TCP in p else p[UDP]
        pr = "tcp" if TCP in p else "udp"
        if l4.dport <= l4.sport:
            k = f"{p[IP].src} -> {p[IP].dst}:{l4.dport}/{pr}"
        else:
            k = f"{p[IP].dst} -> {p[IP].src}:{l4.sport}/{pr}"
        pares[k][0] += 1; pares[k][1] += len(p)
    top = sorted(pares.items(), key=lambda kv: -kv[1][0])[:8]

    # b) padroes repetitivos
    dns_q = Counter(p[DNSQR].qname.decode().rstrip(".") + f" ({ {1: 'A', 28: 'AAAA'}.get(p[DNSQR].qtype, p[DNSQR].qtype)})"
                    for p in unicos if p.haslayer(DNSQR) and p[DNS].qr == 0)
    syn = [p for p in unicos if TCP in p and p[TCP].flags == "S"]
    conexoes = Counter(f"{p[IP].dst}:{p[TCP].dport}" for p in syn)
    repetitivos = {"consultas_dns_repetidas": {k: v for k, v in dns_q.items() if v >= 2},
                   "conexoes_tcp_repetidas": {k: v for k, v in conexoes.items() if v >= 3}}

    # c) anomalia: varredura de portas
    rst_de = defaultdict(set)   # (alvo, origem) -> portas do alvo que responderam RST
    for p in unicos:
        if TCP in p and "R" in str(p[TCP].flags):
            rst_de[(p[IP].src, p[IP].dst)].add(p[TCP].sport)
    alertas = []
    por_par = defaultdict(list)
    for p in syn:
        por_par[(p[IP].src, p[IP].dst)].append((float(p.time), p[TCP].dport))
    for (src, dst), evs in por_par.items():
        evs.sort()
        for i in range(len(evs)):
            jan = [e for e in evs[i:] if e[0] - evs[i][0] <= SCAN_JANELA]
            portas = {e[1] for e in jan}
            if len(portas) >= SCAN_PORTAS:
                rst = len(portas & rst_de[(dst, src)]) / len(portas)
                if rst >= SCAN_RST:
                    alertas.append({"origem": src, "alvo": dst, "portas_distintas": len(portas),
                                    "intervalo_s": round(jan[-1][0] - jan[0][0], 3),
                                    "taxa_rst": round(rst, 2),
                                    "faixa": f"{min(portas)}-{max(portas)}"})
                break
    return resumo, top, repetitivos, alertas


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", nargs="+", default=["lo", "eth0"])
    ap.add_argument("--filtro", default=FILTRO_PADRAO)
    ap.add_argument("--tempo", type=int, default=20)
    ap.add_argument("--max", type=int, default=5000)
    ap.add_argument("--pcap", default="ex10.pcap")
    a = ap.parse_args()
    if not (1 <= a.tempo <= 120):
        ap.error("tempo deve estar entre 1 e 120 s (captura limitada)")
    print(f"[CAPTURA] inicio={datetime.now().isoformat(timespec='seconds')} iface={a.iface}")
    print(f"[CAPTURA] filtro BPF='{a.filtro}' tempo={a.tempo}s max={a.max} pacotes")
    pkts = sniff(iface=a.iface, filter=a.filtro, timeout=a.tempo, count=a.max)
    wrpcap(a.pcap, pkts)
    print(f"[CAPTURA] fim: {len(pkts)} pacotes -> {a.pcap}\n")
    resumo, top, rep, alertas = analisar(pkts)
    print("=== RESUMO OBJETIVO ==="); [print(f"  {k:<15}: {v}") for k, v in resumo.items()]
    print("\n=== (a) PARES RELEVANTES (top 8 por pacotes) ===")
    for k, (n, b) in top:
        print(f"  {n:>5} pkts {b:>8} B  {k}")
    print("\n=== (b) PADROES REPETITIVOS ===")
    for k, v in rep.items():
        print(f"  {k}:"); [print(f"     {n:>3}x {d}") for d, n in sorted(v.items(), key=lambda x: -x[1])]
    print(f"\n=== (c) ANOMALIA: >= {SCAN_PORTAS} portas distintas em <= {SCAN_JANELA}s com >= {int(SCAN_RST*100)}% RST ===")
    print("  " + ("\n  ".join(f"ALERTA VARREDURA: {x}" for x in alertas) if alertas else "nenhuma"))
    json.dump({"parametros": vars(a), "resumo": resumo, "pares": top, "repetitivos": rep,
               "alertas": alertas}, open("resumo_captura.json", "w"), indent=2)


if __name__ == "__main__":
    main()
