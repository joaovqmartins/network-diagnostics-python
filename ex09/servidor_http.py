#!/usr/bin/env python3
"""Servidor HTTP/1.1 em socket puro com logs estruturados (JSON lines).

Endpoints:
  GET    /              pagina HTML
  GET    /saude         status do servico (JSON)
  GET    /hora          hora do servidor (JSON)
  GET    /itens         lista itens (JSON)
  POST   /itens         cria item  (exige Content-Type: application/json e corpo {"nome": str})
  DELETE /itens/<id>    remove item
  POST   /eco           devolve o corpo recebido
Validacoes -> status: linha de requisicao malformada 400 | versao != HTTP/1.0|1.1 505 |
  HTTP/1.1 sem Host 400 | metodo desconhecido 501 | metodo nao permitido no endpoint 405 (+Allow) |
  rota inexistente 404 | POST sem Content-Length 411 | corpo > 8 KiB 413 |
  Content-Type errado 415 | JSON invalido/campo ausente 400 | cliente lento 408.
Uso: python3 servidor_http.py [porta]
"""
import json
import re
import socket
import sys
import threading
import time
from datetime import datetime, timezone

PORTA = int(sys.argv[1]) if len(sys.argv) > 1 else 8088
METODOS_CONHECIDOS = {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"}
MAX_CORPO = 8 * 1024
MOTIVOS = {200: "OK", 201: "Created", 204: "No Content", 400: "Bad Request", 404: "Not Found",
           405: "Method Not Allowed", 408: "Request Timeout", 411: "Length Required",
           413: "Payload Too Large", 415: "Unsupported Media Type", 500: "Internal Server Error",
           501: "Not Implemented", 505: "HTTP Version Not Supported"}
LOG = open("acessos.jsonl", "a", buffering=1)
trava = threading.Lock()
ITENS = {1: {"id": 1, "nome": "switch"}, 2: {"id": 2, "nome": "roteador"}}
prox_id = [3]


class ErroHTTP(Exception):
    def __init__(self, status, msg, extra=None):
        self.status, self.msg, self.extra = status, msg, extra or {}


def resposta(status, corpo, tipo="application/json", extra=None):
    if not isinstance(corpo, (bytes, str)):
        corpo = json.dumps(corpo, ensure_ascii=False)
    if isinstance(corpo, str):
        corpo = corpo.encode()
    h = [f"HTTP/1.1 {status} {MOTIVOS.get(status, '')}",
         f"Date: {datetime.now(timezone.utc).strftime('%a, %d %b %Y %H:%M:%S GMT')}",
         "Server: DR4-SocketHTTP/1.0", f"Content-Type: {tipo}; charset=utf-8",
         f"Content-Length: {len(corpo)}", "Connection: close"]
    h += [f"{k}: {v}" for k, v in (extra or {}).items()]
    return ("\r\n".join(h) + "\r\n\r\n").encode() + corpo, len(corpo)


def ler_requisicao(conn):
    buf = b""
    while b"\r\n\r\n" not in buf:
        parte = conn.recv(4096)
        if not parte:
            raise ErroHTTP(400, "conexao encerrada antes do fim dos cabecalhos")
        buf += parte
        if len(buf) > 16384:
            raise ErroHTTP(400, "cabecalhos excedem 16 KiB")
    cab, _, corpo = buf.partition(b"\r\n\r\n")
    linhas = cab.decode("iso-8859-1").split("\r\n")
    m = re.fullmatch(r"([A-Za-z]+) (\S+) (HTTP/\d\.\d)", linhas[0])
    if not m:
        raise ErroHTTP(400, f"linha de requisicao malformada: {linhas[0][:60]!r}")
    metodo, alvo, versao = m.groups()
    req = {"metodo": metodo, "alvo": alvo, "versao": versao, "headers": {}, "corpo": b""}
    for l in linhas[1:]:
        if ":" not in l:
            raise ErroHTTP(400, f"cabecalho malformado: {l[:60]!r}", {"_req": req})
        k, v = l.split(":", 1)
        req["headers"][k.strip().lower()] = v.strip()
    if versao not in ("HTTP/1.0", "HTTP/1.1"):
        raise ErroHTTP(505, f"versao {versao} nao suportada", {"_req": req})
    if versao == "HTTP/1.1" and "host" not in req["headers"]:
        raise ErroHTTP(400, "HTTP/1.1 exige cabecalho Host", {"_req": req})
    if metodo in ("POST", "PUT", "PATCH"):
        if "content-length" not in req["headers"]:
            raise ErroHTTP(411, "Content-Length obrigatorio", {"_req": req})
        n = int(req["headers"]["content-length"])
        if n > MAX_CORPO:
            raise ErroHTTP(413, f"corpo de {n} bytes excede {MAX_CORPO}", {"_req": req})
        while len(corpo) < n:
            parte = conn.recv(4096)
            if not parte:
                break
            corpo += parte
        req["corpo"] = corpo[:n]
    return req


def corpo_json(req, campos=()):
    if "application/json" not in req["headers"].get("content-type", ""):
        raise ErroHTTP(415, "Content-Type deve ser application/json")
    try:
        obj = json.loads(req["corpo"] or b"null")
    except json.JSONDecodeError as e:
        raise ErroHTTP(400, f"JSON invalido: {e.msg}")
    for c in campos:
        if not isinstance(obj, dict) or not isinstance(obj.get(c), str) or not obj[c].strip():
            raise ErroHTTP(400, f"campo obrigatorio '{c}' ausente ou vazio")
    return obj


def rotear(req):
    metodo, caminho = req["metodo"], req["alvo"].split("?")[0]
    if metodo not in METODOS_CONHECIDOS:
        raise ErroHTTP(501, f"metodo {metodo} nao implementado")
    rotas = [(r"/", {"GET"}), (r"/saude", {"GET"}), (r"/hora", {"GET"}),
             (r"/itens", {"GET", "POST"}), (r"/itens/(\d+)", {"DELETE", "GET"}), (r"/eco", {"POST"})]
    for padrao, permitidos in rotas:
        m = re.fullmatch(padrao, caminho)
        if not m:
            continue
        if metodo not in permitidos:
            raise ErroHTTP(405, f"{metodo} nao permitido em {caminho}",
                           {"Allow": ", ".join(sorted(permitidos))})
        if padrao == "/":
            return 200, "<h1>DR4 Socket HTTP</h1><p>/saude /hora /itens /eco</p>", "text/html"
        if padrao == "/saude":
            return 200, {"status": "ok", "itens": len(ITENS), "threads": threading.active_count()}, None
        if padrao == "/hora":
            return 200, {"utc": datetime.now(timezone.utc).isoformat()}, None
        if padrao == "/itens" and metodo == "GET":
            return 200, list(ITENS.values()), None
        if padrao == "/itens":
            obj = corpo_json(req, ("nome",))
            with trava:
                i = prox_id[0]; prox_id[0] += 1
                ITENS[i] = {"id": i, "nome": obj["nome"].strip()[:50]}
            return 201, ITENS[i], None
        if padrao == r"/itens/(\d+)":
            i = int(m.group(1))
            if i not in ITENS:
                raise ErroHTTP(404, f"item {i} inexistente")
            if metodo == "GET":
                return 200, ITENS[i], None
            with trava:
                ITENS.pop(i)
            return 204, b"", None
        if padrao == "/eco":
            return 200, {"recebido": corpo_json(req)}, None
    raise ErroHTTP(404, f"rota {caminho} nao encontrada")


def atender(conn, end):
    t0 = time.perf_counter()
    conn.settimeout(5)
    req, status, n = {}, 500, 0
    try:
        req = ler_requisicao(conn)
        status, corpo, tipo = rotear(req)
        dados, n = resposta(status, corpo, tipo or "application/json")
    except ErroHTTP as e:
        req = req or e.extra.pop("_req", {})
        status = e.status
        dados, n = resposta(status, {"erro": MOTIVOS[status], "detalhe": e.msg}, extra=e.extra)
    except socket.timeout:
        status = 408
        dados, n = resposta(408, {"erro": "Request Timeout"})
    except Exception as e:  # nunca derruba o servidor
        status = 500
        dados, n = resposta(500, {"erro": "Internal Server Error", "detalhe": type(e).__name__})
    try:
        conn.sendall(dados)
    except OSError:
        pass
    finally:
        conn.close()
    registro = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                "ip": end[0], "porta_cliente": end[1], "metodo": req.get("metodo", "-"),
                "endpoint": req.get("alvo", "-"), "versao": req.get("versao", "-"),
                "status": status, "bytes": n,
                "duracao_ms": round((time.perf_counter() - t0) * 1000, 2),
                "user_agent": req.get("headers", {}).get("user-agent", "-")}
    with trava:
        LOG.write(json.dumps(registro, ensure_ascii=False) + "\n")
    print(json.dumps(registro, ensure_ascii=False), flush=True)


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", PORTA))
    s.listen(64)
    print(f"servidor HTTP em http://127.0.0.1:{PORTA}", flush=True)
    try:
        while True:
            c, e = s.accept()
            threading.Thread(target=atender, args=(c, e), daemon=True).start()
    except KeyboardInterrupt:
        pass
    finally:
        s.close()


if __name__ == "__main__":
    main()
