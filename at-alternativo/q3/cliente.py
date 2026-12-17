#!/usr/bin/env python3
"""Cliente de console: mostra o menu, envia a opcao em JSON e exibe a resposta.
Uso: python3 cliente.py [--host 127.0.0.1] [--porta 5000]"""
import argparse
import socket

from protocolo import enviar, receber

MENU = """
========= Monitor do servidor (psutil) =========
 1. CPUs                    5. Processos Top 5 CPU
 2. Memoria RAM e virtual   6. Redes
 3. Discos                  7. Sistema (opcao livre)
 4. Processos               8. Sair
================================================"""


def mostrar(titulo: str, dados, nivel: int = 0):
    """Exibe dict/list aninhados de forma legivel (sem despejar o JSON cru)."""
    pad = "  " * nivel
    if titulo:
        print(f"{pad}{titulo}")
    if isinstance(dados, dict):
        for k, v in dados.items():
            if isinstance(v, (dict, list)) and v and not _simples(v):
                mostrar(f"{k}:", v, nivel + 1)
            else:
                print(f"{pad}  {k}: {v}")
    elif isinstance(dados, list):
        for item in dados:
            if isinstance(item, dict):
                print(f"{pad}  - " + " | ".join(f"{k}={v}" for k, v in item.items() if not isinstance(v, list)))
                for k, v in item.items():
                    if isinstance(v, list):
                        for e in v:
                            print(f"{pad}      {k}: " + " ".join(f"{x}={y}" for x, y in e.items()))
            else:
                print(f"{pad}  - {item}")


def _simples(v):
    return isinstance(v, list) and all(not isinstance(x, (dict, list)) for x in v)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--porta", type=int, default=5000)
    a = ap.parse_args()
    with socket.create_connection((a.host, a.porta), timeout=15) as sock:
        print(f"Conectado a {a.host}:{a.porta}")
        while True:
            print(MENU)
            try:
                opcao = input("Escolha uma opcao: ").strip()
            except EOFError:
                opcao = "8"
            print(f"> {opcao}")
            if opcao == "8":
                enviar(sock, {"opcao": "8"})
                print("Encerrando a conexao. Ate logo!")
                break
            enviar(sock, {"opcao": opcao})
            resp = receber(sock)
            if resp is None:
                print("Servidor encerrou a conexao."); break
            if resp["status"] != "ok":
                print(f"[ERRO] {resp['mensagem']}")
                continue
            mostrar(f"\n>>> {resp['titulo']} (coletado em {resp['tempo_ms']} ms)", resp["dados"])


if __name__ == "__main__":
    main()
