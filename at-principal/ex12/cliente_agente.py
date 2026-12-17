#!/usr/bin/env python3
"""Cliente do agente de diagnostico: consulta remotamente e grava o relatorio em arquivo.
Uso: python3 cliente_agente.py --host 127.0.0.1 --porta 9500 --token X [--dominio pypi.org]
       [--portas 1-1024] [--captura 3] [--modulos a,b,...] [--bruto '<json>'] [--saida arq.json]
"""
import argparse
import json
import socket
import sys
from datetime import datetime


def consultar(host, porta, mensagem: bytes, timeout):
    """Envia uma linha e le a resposta ate EOF; o socket e sempre fechado (with)."""
    with socket.create_connection((host, porta), timeout=timeout) as s:
        s.sendall(mensagem)
        s.shutdown(socket.SHUT_WR)            # sinaliza fim do envio
        buf = b""
        while True:
            parte = s.recv(65536)
            if not parte:
                break
            buf += parte
    return json.loads(buf)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--porta", type=int, default=9500)
    ap.add_argument("--token", default="")
    ap.add_argument("--acao", default="diagnostico")
    ap.add_argument("--dominio", default="pypi.org")
    ap.add_argument("--portas", default="1-1024")
    ap.add_argument("--captura", type=float, default=3)
    ap.add_argument("--modulos", default=None)
    ap.add_argument("--extra", default=None, help="JSON com campos extras (testes)")
    ap.add_argument("--bruto", default=None, help="envia este texto literal (testes de entrada invalida)")
    ap.add_argument("--timeout", type=float, default=30)
    ap.add_argument("--saida", default=None)
    a = ap.parse_args()
    if a.bruto is not None:
        msg = a.bruto.encode() + b"\n"
    else:
        req = {"acao": a.acao, "token": a.token, "dominio": a.dominio, "portas": a.portas,
               "captura_s": a.captura}
        if a.modulos:
            req["modulos"] = a.modulos.split(",")
        if a.extra:
            req.update(json.loads(a.extra))
        msg = json.dumps(req).encode() + b"\n"
    try:
        resp = consultar(a.host, a.porta, msg, a.timeout)
    except ConnectionRefusedError:
        print(f"[CLIENTE] FALHA: agente indisponivel em {a.host}:{a.porta} (conexao recusada)"); sys.exit(2)
    except socket.timeout:
        print(f"[CLIENTE] FALHA: sem resposta em {a.timeout}s"); sys.exit(3)
    except json.JSONDecodeError:
        print("[CLIENTE] FALHA: resposta nao e JSON valido"); sys.exit(4)
    saida = a.saida or f"relatorio_{datetime.now():%Y%m%d_%H%M%S}.json"
    with open(saida, "w") as f:
        json.dump(resp, f, indent=2, ensure_ascii=False)
    print(f"[CLIENTE] status={resp.get('status')} codigo={resp.get('codigo', '-')} -> gravado em {saida}")
    if resp.get("status") == "erro":
        print(f"[CLIENTE] detalhe: {resp.get('detalhe')}")


if __name__ == "__main__":
    main()
