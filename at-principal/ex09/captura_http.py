#!/usr/bin/env python3
"""Captura com scapy do trafego HTTP do servidor e extracao das transacoes.
Uso: python3 captura_http.py --porta 8088 --tempo 20 --pcap ex9.pcap
Gera trafego_http.json: lista de {porta_cliente, metodo, alvo, status}.
"""
import argparse
import json
from collections import defaultdict

from scapy.all import IP, TCP, Raw, sniff, wrpcap


def extrair(pkts, porta):
    fluxos = defaultdict(dict)
    for p in pkts:
        if TCP in p and Raw in p:
            t = p[TCP]
            chave = (t.sport, "req") if t.dport == porta else (t.dport, "resp")
            fluxos[chave][t.seq] = bytes(p[Raw].load)       # dedup do loopback
    trans = defaultdict(dict)
    for (cport, tipo), segs in fluxos.items():
        dados = b"".join(segs[s] for s in sorted(segs))
        primeira = dados.split(b"\r\n", 1)[0].decode("latin-1")
        if tipo == "req":
            partes = primeira.split(" ")
            trans[cport].update(metodo=partes[0], alvo=partes[1] if len(partes) > 1 else "-",
                                linha=primeira[:80])
        else:
            trans[cport]["status"] = int(primeira.split(" ")[1])
    return [{"porta_cliente": k, **v} for k, v in sorted(trans.items())]


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--porta", type=int, default=8088)
    ap.add_argument("--tempo", type=int, default=20)
    ap.add_argument("--pcap", default="ex9.pcap")
    a = ap.parse_args()
    print(f"[CAPTURA] iface=lo filtro='tcp port {a.porta}' tempo={a.tempo}s")
    pkts = sniff(iface="lo", filter=f"tcp port {a.porta}", timeout=a.tempo)
    wrpcap(a.pcap, pkts)
    trans = extrair(pkts, a.porta)
    json.dump(trans, open("trafego_http.json", "w"), indent=1)
    print(f"[CAPTURA] {len(pkts)} pacotes (com duplicacao do loopback) -> {len(trans)} transacoes HTTP")
    for t in trans:
        print(f"  :{t['porta_cliente']:<6} {t.get('linha', '(sem requisicao)'):<55} -> {t.get('status')}")
