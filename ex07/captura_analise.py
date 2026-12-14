#!/usr/bin/env python3
"""Captura (scapy) + analisador do protocolo DR4-FRAME.

Modo captura : python3 captura_analise.py captura --iface lo --porta 9009 --tempo 25 --pcap ex7.pcap
Modo analise : python3 captura_analise.py analise --pcap ex7.pcap --porta 9009

O analisador remonta o fluxo TCP de cada conexao (ordenando segmentos por
numero de sequencia e descartando retransmissoes), depois percorre os bytes
aplicando as mesmas regras do protocolo e relata, por frame:
  tamanho declarado (campo LEN), tamanho efetivamente presente no fluxo e
  inconsistencias (truncado, excedente/dessincronizado, CRC, acima do maximo).
"""
import argparse
import json
import struct
import zlib
from collections import defaultdict

from scapy.all import IP, TCP, Raw, rdpcap, sniff, wrpcap

HDR = struct.Struct("!2sBII")
MAX_PAYLOAD = 64 * 1024


def capturar(iface, porta, tempo, pcap):
    filtro = f"tcp port {porta}"
    print(f"[CAPTURA] iface={iface} filtro='{filtro}' tempo={tempo}s")
    pkts = sniff(iface=iface, filter=filtro, timeout=tempo)
    wrpcap(pcap, pkts)
    print(f"[CAPTURA] {len(pkts)} pacotes gravados em {pcap}")


def remontar(pkts, porta):
    """Retorna {(cliente_porta, direcao): bytes} com o fluxo remontado por seq."""
    segs = defaultdict(dict)
    flags = defaultdict(list)
    vistos = set()   # no loopback cada pacote aparece 2x (saida + entrada): deduplica
    for p in pkts:
        if IP not in p or TCP not in p:
            continue
        t = p[TCP]
        assinatura = (t.sport, t.dport, t.seq, t.ack, int(t.flags), len(t.payload))
        if assinatura in vistos:
            continue
        vistos.add(assinatura)
        if t.dport == porta:
            chave, direcao = t.sport, "C->S"
        elif t.sport == porta:
            chave, direcao = t.dport, "S->C"
        else:
            continue
        flags[chave].append(f"{direcao}:{t.flags}")
        if Raw in p:
            segs[(chave, direcao)][t.seq] = bytes(p[Raw].load)   # dict deduplica retransmissao
    fluxos = {}
    for k, d in segs.items():
        base = min(d)
        buf = bytearray()
        for seq in sorted(d):
            off = (seq - base) % 2**32
            if off >= len(buf):
                buf += d[seq]
            else:  # sobreposicao parcial
                buf[off:off + len(d[seq])] = d[seq]
        fluxos[k] = bytes(buf)
    return fluxos, flags


def analisar_fluxo(dados):
    """Aplica as regras do protocolo sobre os bytes trafegados."""
    frames, i = [], 0
    while i < len(dados):
        resto = len(dados) - i
        if resto < HDR.size:
            frames.append({"offset": i, "erro": "CABECALHO_INCOMPLETO", "bytes": resto}); break
        magic, ver, n, crc = HDR.unpack_from(dados, i)
        if magic != b"DR" or ver != 1:
            frames.append({"offset": i, "erro": "FLUXO_DESSINCRONIZADO",
                           "bytes_restantes": resto, "inicio_hex": dados[i:i + 11].hex()}); break
        disponivel = resto - HDR.size
        f = {"offset": i, "declarado": n}
        if n > MAX_PAYLOAD:
            f.update(recebido=disponivel, erro="TAMANHO_EXCEDE_MAXIMO"); frames.append(f); break
        payload = dados[i + HDR.size:i + HDR.size + n]
        f["recebido"] = len(payload)
        if len(payload) < n:
            f["erro"] = "TRUNCADO (declarado > recebido)"
        elif zlib.crc32(payload) != crc:
            # tenta descobrir o tamanho real: maior prefixo cujo CRC bate
            real = next((k for k in range(disponivel, n, -1)
                         if zlib.crc32(dados[i + HDR.size:i + HDR.size + k]) == crc), None)
            f["erro"] = "CRC_INVALIDO"
            if real:
                f["tamanho_real_inferido"] = real
                f["erro"] += f" (declarado < real: {real - n} bytes excedentes)"
        else:
            f["erro"] = None
            f["amostra"] = payload[:40].decode("utf-8", "replace")
        frames.append(f)
        i += HDR.size + len(payload)
    return frames


def analisar(pcap, porta):
    pkts = rdpcap(pcap)
    fluxos, flags = remontar(pkts, porta)
    print(f"[ANALISE] {len(pkts)} pacotes, {len(flags)} conexoes TCP na porta {porta}\n")
    relatorio = []
    for cport in sorted(flags):
        cs = fluxos.get((cport, "C->S"), b"")
        sc = fluxos.get((cport, "S->C"), b"")
        fl = flags[cport]
        print(f"=== Conexao 127.0.0.1:{cport} -> :{porta} | {len(fl)} segmentos | "
              f"SYN={sum('S' in x and 'A' not in x.split(':')[1] for x in fl)} "
              f"FIN={sum('F' in x for x in fl)} RST={sum('R' in x for x in fl)} | "
              f"bytes C->S={len(cs)} S->C={len(sc)}")
        frames_c = analisar_fluxo(cs)
        for n, f in enumerate(frames_c, 1):
            est = "OK" if not f.get("erro") else f"INCONSISTENTE: {f['erro']}"
            print(f"  C->S frame {n}: declarado={f.get('declarado', '-')} recebido={f.get('recebido', f.get('bytes_restantes', '-'))} -> {est}")
        for n, f in enumerate(analisar_fluxo(sc), 1):
            try:
                resp = json.loads(sc[f["offset"] + HDR.size:f["offset"] + HDR.size + f["declarado"]])
            except Exception:
                resp = f
            print(f"  S->C resposta {n}: {json.dumps(resp, ensure_ascii=False)[:120]}")
        relatorio.append({"cliente_porta": cport, "frames_cliente": frames_c})
        print()
    tot = sum(len(r["frames_cliente"]) for r in relatorio)
    inc = sum(1 for r in relatorio for f in r["frames_cliente"] if f.get("erro"))
    print(f"[RESUMO] frames do cliente: {tot} | consistentes: {tot - inc} | inconsistentes: {inc}")
    with open("analise_trafego.json", "w") as fh:
        json.dump(relatorio, fh, indent=2, ensure_ascii=False)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("modo", choices=["captura", "analise"])
    ap.add_argument("--iface", default="lo")
    ap.add_argument("--porta", type=int, default=9009)
    ap.add_argument("--tempo", type=int, default=25)
    ap.add_argument("--pcap", default="ex7.pcap")
    a = ap.parse_args()
    capturar(a.iface, a.porta, a.tempo, a.pcap) if a.modo == "captura" else analisar(a.pcap, a.porta)
