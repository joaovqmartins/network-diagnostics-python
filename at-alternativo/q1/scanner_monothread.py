#!/usr/bin/env python3
"""Versao 1 - monothread: um endereco de cada vez, em sequencia.
Uso: python3 scanner_monothread.py [rede]"""
import time
from scanner import argumentos, escanear_host, exibir, gerar_hosts

if __name__ == "__main__":
    rede, _ = argumentos()
    inicio = time.perf_counter()
    resultados = [escanear_host(ip) for ip in gerar_hosts(rede)]
    exibir(resultados, inicio, "Monothread", 1)
