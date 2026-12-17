#!/usr/bin/env python3
"""Cliente HTTP em socket puro, com ou sem TLS. Faz um GET / e um POST /login
(com usuario e senha de teste, para mostrar o que um sniffer consegue ler).

  python3 cliente.py           -> http://127.0.0.1:8080
  python3 cliente.py --tls     -> https://localhost:8443 (valida o certificado)
"""
import socket
import ssl
import sys
from pathlib import Path

TLS = "--tls" in sys.argv
HOST, PORTA = ("localhost", 8443) if TLS else ("127.0.0.1", 8080)
CA = Path(__file__).parent / "certificados" / "certificado.pem"


def contexto_tls() -> ssl.SSLContext:
    # Confia SOMENTE no nosso certificado autoassinado; verifica cadeia e nome (SAN).
    ctx = ssl.create_default_context(cafile=str(CA))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def requisitar(metodo: str, caminho: str, corpo: str = "") -> str:
    sock = socket.create_connection((HOST, PORTA), timeout=5)
    if TLS:
        sock = contexto_tls().wrap_socket(sock, server_hostname=HOST)   # SNI + verificacao do nome
        print(f"[cliente] TLS: {sock.version()} | cifra {sock.cipher()[0]} | "
              f"certificado emitido para {dict(x[0] for x in sock.getpeercert()['subject'])['commonName']}")
    req = (f"{metodo} {caminho} HTTP/1.1\r\nHost: {HOST}:{PORTA}\r\nUser-Agent: cliente-DR4\r\n"
           f"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(corpo)}\r\n"
           f"Connection: close\r\n\r\n{corpo}")
    with sock:
        sock.sendall(req.encode())
        resp = b""
        while parte := sock.recv(4096):
            resp += parte
    return resp.decode()


if __name__ == "__main__":
    print("[cliente] GET /\n" + requisitar("GET", "/") + "\n")
    print("[cliente] POST /login\n" + requisitar("POST", "/login", "usuario=joao.victor&senha=Infnet%402026"))
