#!/usr/bin/env python3
"""Servidor TCP simples para gerar o three-way handshake observado pelo sniffer.
Responde com o numero de bytes recebidos e informa o MSS efetivo do socket (TCP_MAXSEG).
Uso: python3 servidor_tcp.py [host=0.0.0.0] [porta=6000]"""
import socket
import sys

HOST = sys.argv[1] if len(sys.argv) > 1 else "0.0.0.0"
PORTA = int(sys.argv[2]) if len(sys.argv) > 2 else 6000

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORTA))
    srv.listen()
    print(f"[servidor] ouvindo em {HOST}:{PORTA}", flush=True)
    while True:
        conn, end = srv.accept()          # accept() so retorna DEPOIS do handshake completo
        with conn:
            mss = conn.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG)
            total = 0
            while dados := conn.recv(65536):
                total += len(dados)
            print(f"[servidor] conexao de {end[0]}:{end[1]} | MSS efetivo no servidor = {mss} B | "
                  f"recebidos {total} B", flush=True)
