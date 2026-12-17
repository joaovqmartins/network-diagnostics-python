#!/usr/bin/env python3
"""Servidor HTTP em socket puro, com ou sem TLS.

  python3 servidor.py            -> HTTP  em 127.0.0.1:8080 (texto claro)
  python3 servidor.py --tls      -> HTTPS em 127.0.0.1:8443 (TLS 1.2+ com certificado autoassinado)

A logica HTTP e a MESMA nos dois modos; o TLS so "embrulha" o socket TCP
(ssl.SSLContext.wrap_socket). Assim a captura mostra a diferenca causada apenas pelo TLS.
"""
import json
import socket
import ssl
import sys
from datetime import datetime
from pathlib import Path

CERTS = Path(__file__).parent / "certificados"
TLS = "--tls" in sys.argv
PORTA = 8443 if TLS else 8080


def contexto_tls() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2          # recusa SSLv3/TLS1.0/1.1
    ctx.load_cert_chain(CERTS / "certificado.pem", CERTS / "chave.pem")
    return ctx


def ler_requisicao(conn) -> tuple[str, dict, str]:
    """Le cabecalhos ate a linha em branco e o corpo pelo Content-Length."""
    dados = b""
    while b"\r\n\r\n" not in dados:
        parte = conn.recv(4096)
        if not parte:
            break
        dados += parte
    cab, _, corpo = dados.partition(b"\r\n\r\n")
    linhas = cab.decode("iso-8859-1").split("\r\n")
    headers = dict(l.split(": ", 1) for l in linhas[1:] if ": " in l)
    tamanho = int(headers.get("Content-Length", 0))
    while len(corpo) < tamanho:
        corpo += conn.recv(4096)
    return linhas[0], headers, corpo.decode()


def responder(linha: str, corpo: str) -> bytes:
    metodo, caminho, _ = linha.split(" ", 2)
    if metodo == "POST" and caminho == "/login":
        campos = dict(p.split("=", 1) for p in corpo.split("&") if "=" in p)
        payload = {"status": "autenticado", "usuario": campos.get("usuario"),
                   "token_sessao": "f3a9c2e17b8d4e05", "saldo": "R$ 12.345,67"}
        status = "200 OK"
    elif metodo == "GET" and caminho == "/":
        payload = {"mensagem": "Ola do servidor DR4", "hora": datetime.now().isoformat(timespec="seconds")}
        status = "200 OK"
    else:
        payload, status = {"erro": "rota nao encontrada"}, "404 Not Found"
    body = json.dumps(payload, ensure_ascii=False).encode()
    cab = (f"HTTP/1.1 {status}\r\nServer: DR4-socket\r\nContent-Type: application/json; charset=utf-8\r\n"
           f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n")
    return cab.encode() + body


def main():
    ctx = contexto_tls() if TLS else None
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", PORTA))
        srv.listen(5)
        print(f"[servidor] {'HTTPS' if TLS else 'HTTP'} ouvindo em 127.0.0.1:{PORTA}", flush=True)
        while True:
            conn, end = srv.accept()
            try:
                if ctx:   # handshake TLS acontece aqui, depois do handshake TCP
                    conn = ctx.wrap_socket(conn, server_side=True)
                    print(f"[servidor] TLS negociado com {end}: {conn.version()} / {conn.cipher()[0]}", flush=True)
                linha, headers, corpo = ler_requisicao(conn)
                print(f"[servidor] {end[0]}:{end[1]} -> {linha}  corpo={corpo!r}", flush=True)
                conn.sendall(responder(linha, corpo))
            except (ssl.SSLError, OSError) as e:
                print(f"[servidor] erro com {end}: {e}", flush=True)
            finally:
                conn.close()


if __name__ == "__main__":
    main()
