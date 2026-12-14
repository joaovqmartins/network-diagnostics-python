#!/usr/bin/env python3
"""Servidor TCP DR4-FRAME.
- aceita multiplas mensagens na mesma conexao (loop ate EOF);
- valida tamanho declarado x recebido, maximo, magic/versao e CRC;
- responde SEMPRE com um frame JSON estruturado (ok ou erro);
- registra eventos em JSON lines (servidor_eventos.jsonl).
Uso: python3 servidor_tcp.py [porta] [timeout_leitura_s]
"""
import json
import socket
import sys
import threading
import time
from datetime import datetime, timezone

from protocolo import ErroFraming, enviar_json, ler_frame

HOST = "127.0.0.1"
PORTA = int(sys.argv[1]) if len(sys.argv) > 1 else 9009
TIMEOUT = float(sys.argv[2]) if len(sys.argv) > 2 else 3.0
LOG = open("servidor_eventos.jsonl", "a", buffering=1)
trava = threading.Lock()


def log(**ev):
    ev = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), **ev}
    with trava:
        LOG.write(json.dumps(ev, ensure_ascii=False) + "\n")
        print("[SERVIDOR]", json.dumps(ev, ensure_ascii=False), flush=True)


def atender(conn: socket.socket, end):
    cliente = f"{end[0]}:{end[1]}"
    conn.settimeout(TIMEOUT)
    seq = 0
    log(evento="conexao_aberta", cliente=cliente)
    try:
        while True:
            try:
                r = ler_frame(conn)
            except ErroFraming as e:
                seq += 1
                log(evento="erro_framing", cliente=cliente, seq=seq, codigo=e.codigo, **e.detalhes)
                enviar_json(conn, {"status": "erro", "seq": seq, "codigo": e.codigo, **e.detalhes})
                # Apos erro de framing o fluxo nao e confiavel: encerra a conexao.
                break
            if r is None:
                break
            payload, info = r
            seq += 1
            texto = payload.decode("utf-8", errors="replace")
            log(evento="mensagem_ok", cliente=cliente, seq=seq, **info, conteudo=texto[:60])
            enviar_json(conn, {"status": "ok", "seq": seq, **info, "eco": texto[:60]})
    except (ConnectionResetError, BrokenPipeError) as e:
        log(evento="conexao_perdida", cliente=cliente, erro=type(e).__name__)
    finally:
        conn.close()
        log(evento="conexao_fechada", cliente=cliente, mensagens=seq)


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORTA))
    srv.listen(16)
    log(evento="servidor_iniciado", endereco=f"{HOST}:{PORTA}", timeout_leitura=TIMEOUT)
    try:
        while True:
            conn, end = srv.accept()
            threading.Thread(target=atender, args=(conn, end), daemon=True).start()
    except KeyboardInterrupt:
        pass
    finally:
        srv.close()


if __name__ == "__main__":
    main()
