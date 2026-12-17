#!/usr/bin/env python3
"""Versao 2 - multithread: pool de threads; enquanto uma thread espera a rede
(ping/connect bloqueiam e LIBERAM o GIL), outras avancam.
Uso: python3 scanner_multithread.py [rede] [threads=64]"""
import time
from concurrent.futures import ThreadPoolExecutor
from scanner import argumentos, escanear_host, exibir, gerar_hosts

if __name__ == "__main__":
    rede, workers = argumentos(padrao_workers=64)
    inicio = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        resultados = list(pool.map(escanear_host, gerar_hosts(rede)))
    exibir(resultados, inicio, "Multithread", workers)
