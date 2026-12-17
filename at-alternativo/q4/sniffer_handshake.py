#!/usr/bin/env python3
"""Sniffer (Scapy) do three-way handshake TCP e do MSS.

Uso: sudo python3 sniffer_handshake.py --iface lo --porta 6000 --tempo 10 [--pcap hs.pcap]

Para cada conexao nova na porta:
  1) SYN      (cliente -> servidor): ISN do cliente, opcoes (MSS, SACK, timestamps, window scale)
  2) SYN-ACK  (servidor -> cliente): ISN do servidor, ack = ISN_cliente + 1, opcoes
  3) ACK      (cliente -> servidor): seq = ISN_cliente + 1, ack = ISN_servidor + 1
Valida a aritmetica de seq/ack (modulo 2^32), mostra o MSS anunciado por cada lado,
o MSS efetivo (o MENOR dos dois), o MTU da interface e o maior payload de dados
observado depois do handshake.
"""
import argparse
from pathlib import Path

from scapy.all import IP, TCP, sniff, wrpcap

MOD = 2 ** 32
conexoes = {}          # porta_cliente -> estado
vistos = set()         # no loopback cada pacote e entregue 2x ao sniffer (saida e entrada)


def opcoes(tcp) -> dict:
    out = {}
    for nome, valor in tcp.options:
        if nome == "MSS":
            out["MSS"] = valor
        elif nome == "WScale":
            out["WScale"] = f"{valor} (x{2 ** valor})"
        elif nome == "SAckOK":
            out["SACK"] = "permitido"
        elif nome == "Timestamp":
            out["Timestamps"] = "sim (+12 B por segmento)"
    return out


def tratar(pkt, porta, mtu):
    if IP not in pkt or TCP not in pkt:
        return
    ip, t = pkt[IP], pkt[TCP]
    assinatura = (t.sport, t.dport, t.seq, t.ack, int(t.flags), len(t.payload))
    if assinatura in vistos:
        return
    vistos.add(assinatura)
    fl = str(t.flags)
    if fl == "S" and t.dport == porta:
        conexoes[t.sport] = {"isn_c": t.seq, "etapa": 1, "mss_c": dict(t.options).get("MSS"), "max_payload": 0}
        print(f"\n[1/3] SYN      {ip.src}:{t.sport} -> {ip.dst}:{t.dport}  seq={t.seq} ack=0  "
              f"janela={t.window}  opcoes={opcoes(t)}")
        return
    cport = t.dport if t.sport == porta else t.sport
    c = conexoes.get(cport)
    if not c:
        return
    if fl == "SA" and c["etapa"] == 1:
        ok = t.ack == (c["isn_c"] + 1) % MOD
        c.update(isn_s=t.seq, etapa=2, mss_s=dict(t.options).get("MSS"))
        print(f"[2/3] SYN-ACK  {ip.src}:{t.sport} -> {ip.dst}:{t.dport}  seq={t.seq} ack={t.ack} "
              f"({'= ISN_cliente+1 OK' if ok else 'INESPERADO'})  janela={t.window}  opcoes={opcoes(t)}")
    elif fl == "A" and c["etapa"] == 2 and t.dport == porta and len(t.payload) == 0:
        ok = t.seq == (c["isn_c"] + 1) % MOD and t.ack == (c["isn_s"] + 1) % MOD
        c["etapa"] = 3
        print(f"[3/3] ACK      {ip.src}:{t.sport} -> {ip.dst}:{t.dport}  seq={t.seq} ack={t.ack} "
              f"({'seq/ack conferem' if ok else 'INESPERADO'})  -> CONEXAO ESTABELECIDA")
        efetivo = min(x for x in (c["mss_c"], c["mss_s"]) if x)
        print(f"      MSS cliente={c['mss_c']} | MSS servidor={c['mss_s']} | MSS efetivo (menor) = {efetivo} B"
              f" | MTU da interface = {mtu} -> MTU-20(IP)-20(TCP) = {mtu - 40}")
    elif c["etapa"] == 3 and len(t.payload) > c["max_payload"]:
        c["max_payload"] = len(t.payload)
    if "F" in fl and c["etapa"] == 3 and t.dport == porta:
        print(f"      dados: maior payload observado num segmento = {c['max_payload']} B "
              f"(FIN do cliente, conexao encerrando)")
        c["etapa"] = 4


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", default="lo")
    ap.add_argument("--porta", type=int, default=6000)
    ap.add_argument("--tempo", type=int, default=10)
    ap.add_argument("--pcap")
    a = ap.parse_args()
    mtu = int(Path(f"/sys/class/net/{a.iface}/mtu").read_text())
    print(f"[sniffer] iface={a.iface} (MTU {mtu}) filtro='tcp port {a.porta}' tempo={a.tempo}s")
    pk = sniff(iface=a.iface, filter=f"tcp port {a.porta}", timeout=a.tempo,
               prn=lambda p: tratar(p, a.porta, mtu), store=True)
    if a.pcap:
        wrpcap(a.pcap, pk)
        print(f"\n[sniffer] {len(pk)} pacotes gravados em {a.pcap}")
