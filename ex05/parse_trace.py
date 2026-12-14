#!/usr/bin/env python3
"""Parser de traces gerados por `curl --trace-ascii`.

Extrai, por requisicao HTTP do trace: metodo, host, status code, headers
principais e IP remoto da conexao TCP usada. Suporta HTTP/1.1 e HTTP/2 e
traces com redirecionamentos (varias requisicoes no mesmo arquivo).

Uso: python3 parse_trace.py trace1.txt [trace2.txt ...] [--json saida.json]
"""
import json
import re
import sys

RE_BLOCK = re.compile(r"^(==|=>|<=) (Info|Send header|Recv header|Send data|Recv data|"
                      r"Send SSL data|Recv SSL data)")
RE_HEXLINE = re.compile(r"^[0-9a-f]{4}: ?(.*)$")
RE_CONNECTED = re.compile(r"Connected to (\S+) \(([^)]+)\) port (\d+)")
RE_TLS = re.compile(r"SSL connection using (.+)$")
HEADERS_PRINCIPAIS = ("content-type", "content-length", "location", "server",
                      "cache-control", "strict-transport-security", "x-served-by",
                      "x-cache", "via", "date")


def ler_blocos(caminho):
    """Agrupa o trace em blocos (tipo, [linhas de conteudo])."""
    blocos, atual = [], None
    with open(caminho, encoding="utf-8", errors="replace") as f:
        for linha in f:
            linha = linha.rstrip("\n")
            m = RE_BLOCK.match(linha)
            if m:
                tipo = m.group(2)
                if tipo == "Info":
                    blocos.append(("Info", [linha[len("== Info: "):]]))
                    atual = None
                else:
                    atual = (tipo, [])
                    blocos.append(atual)
                continue
            if atual is not None:
                h = RE_HEXLINE.match(linha)
                if h:
                    atual[1].append(h.group(1))
    return blocos


def analisar(caminho):
    transacoes, conexao, tls = [], None, None
    for tipo, linhas in ler_blocos(caminho):
        if tipo == "Info":
            texto = linhas[0]
            m = RE_CONNECTED.search(texto)
            if m:
                conexao = {"host": m.group(1), "ip": m.group(2), "porta": int(m.group(3))}
                tls = None
            m = RE_TLS.search(texto)
            if m:
                tls = m.group(1)
        elif tipo == "Send header":
            reqline = linhas[0].split()
            hdrs = dict(_kv(l) for l in linhas[1:] if ":" in l)
            transacoes.append({
                "metodo": reqline[0], "path": reqline[1], "versao": reqline[2],
                "host": hdrs.get("host", conexao["host"] if conexao else None),
                "ip_remoto": conexao["ip"] if conexao else None,
                "porta": conexao["porta"] if conexao else None,
                "tls": tls, "status": None, "headers_resposta": {},
            })
        elif tipo == "Recv header" and transacoes:
            t = transacoes[-1]
            for l in linhas:
                if l.startswith("HTTP/"):
                    partes = l.split(None, 2)
                    t["status"] = int(partes[1])
                    t["reason"] = partes[2] if len(partes) > 2 else ""
                elif ":" in l:
                    k, v = _kv(l)
                    if k in HEADERS_PRINCIPAIS:
                        t["headers_resposta"][k] = v
    return transacoes


def _kv(l):
    k, _, v = l.partition(":")
    return k.strip().lower(), v.strip()


def main(argv):
    saida_json = None
    if "--json" in argv:
        i = argv.index("--json"); saida_json = argv[i + 1]; argv = argv[:i] + argv[i + 2:]
    resultado = {}
    for caminho in argv:
        trans = analisar(caminho)
        resultado[caminho] = trans
        print(f"\n=== {caminho}: {len(trans)} requisicao(oes) ===")
        for n, t in enumerate(trans, 1):
            print(f" [{n}] {t['metodo']} {t['host']}{t['path']}  ({t['versao']})")
            print(f"     IP remoto : {t['ip_remoto']}:{t['porta']}" + (f"  TLS: {t['tls']}" if t['tls'] else "  (texto claro)"))
            print(f"     Status    : {t['status']} {t.get('reason', '')}")
            for k, v in t["headers_resposta"].items():
                print(f"     {k:<26}: {v[:70]}")
    if saida_json:
        with open(saida_json, "w") as f:
            json.dump(resultado, f, indent=2, ensure_ascii=False)
        print(f"\nJSON gravado em {saida_json}")
    return resultado


if __name__ == "__main__":
    main(sys.argv[1:])
