#!/usr/bin/env python3
"""Servidor UDP com ACK explicito.
- cada datagrama DATA traz um id; o servidor responde ACK com o mesmo id;
- duplicatas (retransmissoes cujo original ja foi processado) sao detectadas,
  NAO reprocessadas, mas o ACK e reenviado (o ACK anterior pode ter se perdido);
- injecao de falhas para demonstracao: --perder IDs (descarta a 1a chegada,
  simulando perda na rede) e --atrasar ID:SEG (atrasa o ACK alem do timeout).
Uso: python3 servidor_udp.py --porta 9100 --perder 2 --atrasar 4:1.5
"""
import argparse
import json
import socket
import threading
import time
from datetime import datetime


def log(msg):
    print(f"{datetime.now().strftime('%H:%M:%S.%f')[:-3]} [SERVIDOR] {msg}", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--porta", type=int, default=9100)
    ap.add_argument("--perder", default="", help="ids cuja 1a chegada e descartada, ex: 2,5")
    ap.add_argument("--atrasar", default="", help="id:segundos de atraso do 1o ACK, ex: 4:1.5")
    a = ap.parse_args()
    perder = {int(x) for x in a.perder.split(",") if x}
    atrasos = dict((int(k), float(v)) for k, v in (x.split(":") for x in a.atrasar.split(",") if x))

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", a.porta))
    log(f"escutando udp/127.0.0.1:{a.porta} perder={sorted(perder)} atrasar={atrasos}")
    processados = {}          # (cliente, id) -> payload  (deduplicacao)
    timers = []
    while True:
        dados, cli = s.recvfrom(65535)
        try:
            msg = json.loads(dados)
            mid = int(msg["id"])
            assert msg["tipo"] == "DATA"
        except Exception as e:
            log(f"datagrama invalido de {cli}: {e!r}")
            s.sendto(json.dumps({"tipo": "NACK", "erro": "formato"}).encode(), cli)
            continue
        if msg.get("payload") == "__FIM__":
            s.sendto(json.dumps({"tipo": "ACK", "id": mid}).encode(), cli)
            log("fim solicitado pelo cliente"); break
        if mid in perder:
            perder.discard(mid)
            log(f"RECEBIDO id={mid} tentativa={msg['tentativa']} -> DESCARTADO (perda simulada)")
            continue
        chave = (cli, mid)
        if chave in processados:
            log(f"RECEBIDO id={mid} tentativa={msg['tentativa']} -> DUPLICATA (ja processado; so reenvia ACK)")
        else:
            processados[chave] = msg["payload"]
            log(f"RECEBIDO id={mid} tentativa={msg['tentativa']} payload='{msg['payload']}' -> PROCESSADO")
        ack = json.dumps({"tipo": "ACK", "id": mid}).encode()
        atraso = atrasos.pop(mid, 0)
        if atraso:
            log(f"ACK id={mid} sera enviado com atraso de {atraso}s (simula ACK lento)")
            t = threading.Timer(atraso, lambda a=ack, c=cli, m=mid: (s.sendto(a, c), log(f"ACK id={m} (atrasado) enviado")))
            t.start(); timers.append(t)
        else:
            s.sendto(ack, cli)
            log(f"ACK id={mid} enviado")
    log(f"total processado (sem duplicatas): {len(processados)} mensagens")
    for t in timers:
        t.join()          # nao fecha o socket com ACK atrasado pendente
    s.close()


if __name__ == "__main__":
    main()
