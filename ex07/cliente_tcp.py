#!/usr/bin/env python3
"""Cliente TCP DR4-FRAME com cenarios de teste.
Uso: python3 cliente_tcp.py <cenario> [porta]
Cenarios:
  normal          3 mensagens validas na MESMA conexao (envio em rajada num unico sendall,
                  provando que o servidor separa as mensagens pelo prefixo, nao pelo recv)
  declara_maior   declara 100 bytes e envia 40 (servidor espera ate o timeout)
  declara_menor   declara 10 bytes e envia 30 (CRC falha e/ou fluxo dessincroniza)
  excede_maximo   declara 10 MB (rejeitado antes de ler o payload)
"""
import json
import socket
import sys
import time

from protocolo import ler_frame, montar_frame

PORTA = int(sys.argv[2]) if len(sys.argv) > 2 else 9009


def conectar():
    s = socket.create_connection(("127.0.0.1", PORTA), timeout=10)
    print(f"[CLIENTE] conectado {s.getsockname()[0]}:{s.getsockname()[1]} -> 127.0.0.1:{PORTA}")
    return s


def respostas(s, n):
    for _ in range(n):
        r = ler_frame(s)
        if r is None:
            print("[CLIENTE] servidor fechou a conexao"); return
        print("[CLIENTE] resposta:", json.loads(r[0]))


def normal():
    with conectar() as s:
        msgs = ["ola servidor", "segunda mensagem na mesma conexao", "x" * 300]
        rajada = b"".join(montar_frame(m.encode()) for m in msgs)
        print(f"[CLIENTE] enviando {len(msgs)} frames num unico sendall ({len(rajada)} bytes)")
        s.sendall(rajada)
        respostas(s, len(msgs))


def declara_maior():
    with conectar() as s:
        payload = b"A" * 40
        print("[CLIENTE] frame com LEN=100, enviando apenas 40 bytes de payload")
        s.sendall(montar_frame(payload, len_declarado=100))
        respostas(s, 1)


def declara_menor():
    with conectar() as s:
        payload = b"B" * 30
        print("[CLIENTE] frame com LEN=10 (CRC dos 30 bytes), enviando 30 bytes de payload")
        s.sendall(montar_frame(payload, len_declarado=10))
        respostas(s, 1)


def excede_maximo():
    with conectar() as s:
        print("[CLIENTE] frame com LEN=10485760 (10 MB), payload de 5 bytes")
        s.sendall(montar_frame(b"hello", len_declarado=10 * 1024 * 1024))
        respostas(s, 1)


if __name__ == "__main__":
    {"normal": normal, "declara_maior": declara_maior, "declara_menor": declara_menor,
     "excede_maximo": excede_maximo}[sys.argv[1]]()
