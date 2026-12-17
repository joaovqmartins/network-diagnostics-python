#!/usr/bin/env python3
"""Versao 3 - multiprocessos: pool de processos, cada um com seu interpretador
(e seu proprio GIL). Padrao: um processo por CPU.
Uso: python3 scanner_multiprocessos.py [rede] [processos=os.cpu_count()]"""
import os
import time
from concurrent.futures import ProcessPoolExecutor
from scanner import argumentos, escanear_host, exibir, gerar_hosts

if __name__ == "__main__":      # obrigatorio: os processos filhos reimportam o modulo
    rede, workers = argumentos(padrao_workers=os.cpu_count())
    inicio = time.perf_counter()
    with ProcessPoolExecutor(max_workers=workers) as pool:
        resultados = list(pool.map(escanear_host, gerar_hosts(rede), chunksize=4))
    exibir(resultados, inicio, "Multiprocessos", workers)
