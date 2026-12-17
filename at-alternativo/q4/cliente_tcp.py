#!/usr/bin/env python3
"""Cliente TCP: conecta, envia N bytes e fecha. Opcionalmente limita o MSS anunciado.
Uso: python3 cliente_tcp.py <host> [porta=6000] [bytes=20000] [--mss 536]"""
import socket
import sys

args = [a for a in sys.argv[1:] if not a.startswith("--")]
HOST = args[0]
PORTA = int(args[1]) if len(args) > 1 else 6000
TAMANHO = int(args[2]) if len(args) > 2 else 20000
MSS = int(sys.argv[sys.argv.index("--mss") + 1]) if "--mss" in sys.argv else None

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
if MSS:  # precisa ser ANTES do connect: o MSS vai na opcao do SYN
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, MSS)
s.connect((HOST, PORTA))                  # connect() dispara SYN -> SYN-ACK -> ACK
efetivo = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG)
print(f"[cliente] {s.getsockname()[0]}:{s.getsockname()[1]} -> {HOST}:{PORTA} | "
      f"MSS pedido={MSS or 'padrao'} | MSS efetivo no cliente = {efetivo} B")
s.sendall(b"D" * TAMANHO)
s.close()
print(f"[cliente] {TAMANHO} bytes enviados")
