#!/usr/bin/env python3
"""Cliente UDP confiavel (stop-and-wait).
- identificacao: cada mensagem tem id sequencial e numero da tentativa;
- ACK explicito: so considera entregue ao receber ACK com o MESMO id;
- timeout configuravel (--timeout) por tentativa;
- retransmissao limitada (--max-tentativas); ao esgotar, reporta falha.
ACKs atrasados de tentativas anteriores (id diferente) sao ignorados.
Uso: python3 cliente_udp.py --porta 9100 --timeout 1.0 --max-tentativas 4 --n 5
"""
import argparse
import json
import socket
import time
from datetime import datetime


def log(msg):
    print(f"{datetime.now().strftime('%H:%M:%S.%f')[:-3]} [CLIENTE ] {msg}", flush=True)


def enviar_confiavel(s, destino, mid, payload, timeout, max_tent):
    for tentativa in range(1, max_tent + 1):
        pacote = json.dumps({"tipo": "DATA", "id": mid, "tentativa": tentativa,
                             "payload": payload}).encode()
        t0 = time.monotonic()
        s.sendto(pacote, destino)
        log(f"{'ENVIO ORIGINAL' if tentativa == 1 else 'RETRANSMISSAO '} id={mid} tentativa={tentativa}/{max_tent}")
        prazo = t0 + timeout
        while True:
            restante = prazo - time.monotonic()
            if restante <= 0:
                log(f"TIMEOUT id={mid} tentativa={tentativa} ({timeout}s sem ACK)")
                break
            s.settimeout(restante)
            try:
                dados, _ = s.recvfrom(2048)
            except socket.timeout:
                continue
            except ConnectionRefusedError:
                log(f"ICMP port unreachable para id={mid} (servidor fora do ar)")
                time.sleep(restante); continue
            resp = json.loads(dados)
            if resp.get("tipo") == "ACK" and resp.get("id") == mid:
                rtt = (time.monotonic() - t0) * 1000
                log(f"ACK RECEBIDO id={mid} (tentativa {tentativa}, rtt={rtt:.1f} ms)")
                return tentativa
            log(f"ignorado (ACK fora de ordem/atrasado): {resp}")
    log(f"FALHA DEFINITIVA id={mid}: {max_tent} tentativas esgotadas")
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--porta", type=int, default=9100)
    ap.add_argument("--timeout", type=float, default=1.0)
    ap.add_argument("--max-tentativas", type=int, default=4)
    ap.add_argument("--n", type=int, default=5)
    ap.add_argument("--intervalo", type=float, default=0.0, help="pausa entre mensagens (s)")
    ap.add_argument("--sem-fim", action="store_true")
    a = ap.parse_args()
    if a.timeout <= 0 or a.max_tentativas < 1:
        ap.error("timeout deve ser > 0 e max-tentativas >= 1")
    destino = ("127.0.0.1", a.porta)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(destino)   # connect em UDP: filtra origem e recebe erros ICMP
    log(f"destino={destino} timeout={a.timeout}s max_tentativas={a.max_tentativas}")
    est = {"entregues": 0, "retransmissoes": 0, "falhas": 0}
    for mid in range(1, a.n + 1):
        r = enviar_confiavel(s, destino, mid, f"leitura-sensor-{mid}", a.timeout, a.max_tentativas)
        if r is None:
            est["falhas"] += 1
        else:
            est["entregues"] += 1; est["retransmissoes"] += r - 1
        time.sleep(a.intervalo)
    if not a.sem_fim:
        enviar_confiavel(s, destino, 0, "__FIM__", a.timeout, a.max_tentativas)
    log(f"RESUMO {est}")
    s.close()


if __name__ == "__main__":
    main()
