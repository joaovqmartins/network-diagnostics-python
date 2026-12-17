#!/usr/bin/env python3
"""Servidor TCP de informacoes do sistema (psutil) com mensagens JSON.

Requisicao : {"opcao": "1".."7"}
Resposta   : {"status": "ok", "opcao": "1", "titulo": "...", "dados": {...}, "tempo_ms": 12.3}
             {"status": "erro", "mensagem": "..."}
Uso: python3 servidor.py [--host 127.0.0.1] [--porta 5000]
"""
import argparse
import socket
import threading
import time

import informacoes_sistema as info
from protocolo import enviar, receber

# Despacho por dicionario: cada opcao aponta para UMA funcao (sem cadeia de if/elif).
OPCOES = {
    "1": ("CPUs", info.cpus),
    "2": ("Memoria RAM e virtual", info.memoria),
    "3": ("Discos", info.discos),
    "4": ("Processos", info.processos),
    "5": ("Processos - Top 5 CPU", info.top5_cpu),
    "6": ("Redes", info.redes),
    "7": ("Sistema (opcao livre)", info.sistema),
}


def log(msg: str):
    print(f"{time.strftime('%H:%M:%S')} [servidor] {msg}", flush=True)


def processar(requisicao) -> dict:
    if not isinstance(requisicao, dict) or "opcao" not in requisicao:
        return {"status": "erro", "mensagem": "requisicao deve ser {\"opcao\": \"N\"}"}
    opcao = str(requisicao["opcao"])
    if opcao not in OPCOES:
        return {"status": "erro", "mensagem": f"opcao invalida: {opcao!r}"}
    titulo, funcao = OPCOES[opcao]
    inicio = time.perf_counter()
    try:
        dados = funcao()
    except Exception as e:                      # falha de coleta nao derruba o servidor
        return {"status": "erro", "mensagem": f"falha ao coletar {titulo}: {e}"}
    return {"status": "ok", "opcao": opcao, "titulo": titulo, "dados": dados,
            "tempo_ms": round((time.perf_counter() - inicio) * 1000, 1)}


def atender(conn: socket.socket, end):
    cliente = f"{end[0]}:{end[1]}"
    log(f"cliente conectado {cliente}")
    with conn:
        while True:
            try:
                req = receber(conn)
            except (ValueError, ConnectionError) as e:
                log(f"{cliente} mensagem invalida: {e}")
                enviar(conn, {"status": "erro", "mensagem": str(e)})
                break
            if req is None or req.get("opcao") == "8":
                break
            resp = processar(req)
            n = enviar(conn, resp)
            log(f"{cliente} opcao={req.get('opcao')} status={resp['status']} resposta={n} bytes")
    log(f"cliente desconectado {cliente}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--porta", type=int, default=5000)
    a = ap.parse_args()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((a.host, a.porta))
        srv.listen()
        log(f"ouvindo em {a.host}:{a.porta}")
        try:
            while True:
                conn, end = srv.accept()
                threading.Thread(target=atender, args=(conn, end), daemon=True).start()
        except KeyboardInterrupt:
            log("encerrado")


if __name__ == "__main__":
    main()
