#!/usr/bin/env python3
"""Sniffer (Scapy) para comparar trafego HTTP e HTTPS na interface de loopback.

  sudo python3 sniffer.py captura --porta 8080 --tempo 8 --pcap http.pcap
  sudo python3 sniffer.py analise --porta 8080 --pcap http.pcap

Analise:
  - lista os segmentos TCP (flags, tamanho do payload);
  - remonta cada sentido da conexao (cliente->servidor e servidor->cliente);
  - em texto claro: mostra a requisicao/resposta HTTP como foi transmitida;
  - em TLS: decodifica os cabecalhos dos registros TLS (tipo, versao, tamanho),
    identifica ClientHello/ServerHello e o SNI, e mostra que o conteudo e ilegivel;
  - procura segredos conhecidos ("senha", "Infnet", "token_sessao") nos bytes capturados;
  - calcula a entropia de Shannon do payload (texto ~4-5 bits/byte; cifrado ~8).
"""
import argparse
import math
import struct
from collections import Counter, defaultdict

from scapy.all import IP, TCP, Raw, rdpcap, sniff, wrpcap

TIPOS_TLS = {20: "ChangeCipherSpec", 21: "Alert", 22: "Handshake", 23: "ApplicationData"}
HANDSHAKE = {1: "ClientHello", 2: "ServerHello", 4: "NewSessionTicket", 11: "Certificate"}
VERSOES = {0x0301: "TLS1.0", 0x0302: "TLS1.1", 0x0303: "TLS1.2", 0x0304: "TLS1.3"}
SEGREDOS = [b"senha", b"Infnet", b"token_sessao", b"saldo", b"usuario"]


def entropia(dados: bytes) -> float:
    if not dados:
        return 0.0
    n = len(dados)
    return -sum(c / n * math.log2(c / n) for c in Counter(dados).values())


def sni(registro: bytes):
    """Extrai o Server Name Indication de um ClientHello (enviado em claro)."""
    try:
        i = 5 + 4 + 2 + 32                       # rec hdr, hs hdr, versao, random
        i += 1 + registro[i]                     # session id
        i += 2 + struct.unpack("!H", registro[i:i + 2])[0]   # cipher suites
        i += 1 + registro[i]                     # compression
        fim = i + 2 + struct.unpack("!H", registro[i:i + 2])[0]; i += 2
        while i < fim:
            tipo, tam = struct.unpack("!HH", registro[i:i + 4])
            if tipo == 0:                        # server_name
                return registro[i + 9:i + 4 + tam].decode()
            i += 4 + tam
    except Exception:
        return None


GRUPOS = {0x001D: "X25519", 0x0017: "secp256r1", 0x0018: "secp384r1",
          0x11EC: "X25519MLKEM768 (hibrido pos-quantico)"}


def extensoes(registro: bytes, server_hello: bool) -> dict:
    """Le as extensoes de um ClientHello/ServerHello (vao em claro no TLS 1.3)."""
    try:
        i = 5 + 4 + 2 + 32
        i += 1 + registro[i]                               # session id
        if server_hello:
            i += 2 + 1                                     # cipher suite + compressao
        else:
            i += 2 + struct.unpack("!H", registro[i:i + 2])[0]
            i += 1 + registro[i]
        fim = i + 2 + struct.unpack("!H", registro[i:i + 2])[0]; i += 2
        ext = {}
        while i < fim:
            tipo, tam = struct.unpack("!HH", registro[i:i + 4])
            ext[tipo] = registro[i + 4:i + 4 + tam]
            i += 4 + tam
        return ext
    except Exception:
        return {}


def registros_tls(fluxo: bytes):
    i = 0
    while i + 5 <= len(fluxo):
        tipo, ver, tam = struct.unpack("!BHH", fluxo[i:i + 5])
        if tipo not in TIPOS_TLS:
            break
        corpo = fluxo[i + 5:i + 5 + tam]
        extra = ""
        if tipo == 22 and corpo:
            extra = HANDSHAKE.get(corpo[0], f"hs-{corpo[0]}")
            if corpo[0] == 1:
                extra += f" (SNI em claro: {sni(fluxo[i:i + 5 + tam])})"
            elif corpo[0] == 2:
                ext = extensoes(fluxo[i:i + 5 + tam], server_hello=True)
                if 51 in ext:                              # key_share escolhido pelo servidor
                    g = struct.unpack("!H", ext[51][:2])[0]
                    extra += f" (troca de chaves: {GRUPOS.get(g, hex(g))}, {len(ext[51]) - 4} B de chave)"
                if 43 in ext:
                    extra += f" (versao real: {VERSOES.get(struct.unpack('!H', ext[43][:2])[0])})"
        yield tipo, ver, tam, extra
        i += 5 + tam


def analisar(pcap: str, porta: int):
    pkts = [p for p in rdpcap(pcap) if TCP in p]
    vistos, unicos = set(), []
    for p in pkts:                               # loopback entrega 2 copias de cada pacote
        k = (p[TCP].sport, p[TCP].dport, p[TCP].seq, p[TCP].ack, int(p[TCP].flags), len(p[TCP].payload))
        if k not in vistos:
            vistos.add(k); unicos.append(p)
    fluxos = defaultdict(dict)
    print(f"Arquivo {pcap}: {len(unicos)} segmentos TCP unicos\n")
    print(f"{'#':>3} {'origem':>7} -> {'destino':<7} {'flags':<6} {'payload':>7}")
    for n, p in enumerate(unicos, 1):
        t = p[TCP]
        print(f"{n:>3} {t.sport:>7} -> {t.dport:<7} {str(t.flags):<6} {len(t.payload):>7}")
        if Raw in p:
            sentido = "C->S" if t.dport == porta else "S->C"
            fluxos[(t.sport if t.dport == porta else t.dport, sentido)][t.seq] = bytes(p[Raw].load)
    todos = b""
    for (cport, sentido), segs in sorted(fluxos.items()):
        dados = b"".join(segs[s] for s in sorted(segs))
        todos += dados
        print(f"\n--- conexao cliente:{cport} {sentido}: {len(dados)} bytes | entropia {entropia(dados):.2f} bits/byte ---")
        if dados[:1] in (b"\x16", b"\x17", b"\x14", b"\x15"):
            for tipo, ver, tam, extra in registros_tls(dados):
                print(f"   registro TLS: {TIPOS_TLS[tipo]:<16} {VERSOES.get(ver, hex(ver)):<7} {tam:>5} B {extra}")
            print(f"   amostra (hex): {dados[-48:].hex(' ')[:95]} ...")
        else:
            print("   " + dados.decode("utf-8", "replace").replace("\r\n", "\n   "))
    print("\n=== Busca por dados sensiveis nos bytes capturados ===")
    for s in SEGREDOS:
        print(f"   {s.decode():<13}: {'ENCONTRADO' if s in todos else 'nao encontrado'}")
    print(f"Entropia de todo o payload: {entropia(todos):.2f} bits/byte ({len(todos)} bytes)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("modo", choices=["captura", "analise"])
    ap.add_argument("--porta", type=int, required=True)
    ap.add_argument("--tempo", type=int, default=8)
    ap.add_argument("--pcap", required=True)
    a = ap.parse_args()
    if a.modo == "captura":
        pk = sniff(iface="lo", filter=f"tcp port {a.porta}", timeout=a.tempo)
        wrpcap(a.pcap, pk)
        print(f"[sniffer] {len(pk)} pacotes capturados em lo (filtro 'tcp port {a.porta}') -> {a.pcap}")
    else:
        analisar(a.pcap, a.porta)
