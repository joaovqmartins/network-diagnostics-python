#!/usr/bin/env python3
"""Demonstra por que o protocolo usa prefixo de tamanho: pede a opcao 4 (processos)
e tenta ler a resposta com UM unico recv(1024), como um cliente ingenuo faria."""
import json, socket, struct
from protocolo import enviar, receber
with socket.create_connection(("127.0.0.1", 5000)) as s:
    enviar(s, {"opcao": "4"})
    bruto = s.recv(1024)
    (declarado,) = struct.unpack("!I", bruto[:4])
    print(f"recv(1024) unico: {len(bruto) - 4} bytes de corpo recebidos; o servidor declarou {declarado} bytes")
    try:
        json.loads(bruto[4:])
    except json.JSONDecodeError as e:
        print(f"json.loads falha -> {e.msg} (JSON truncado)")
with socket.create_connection(("127.0.0.1", 5000)) as s:
    enviar(s, {"opcao": "4"})
    r = receber(s)
    print(f"com recv_exato (prefixo de tamanho): JSON completo, {r['dados']['exibindo']} processos de {r['dados']['total_processos']}")
