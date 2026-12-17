#!/usr/bin/env python3
"""Processo Python com 2 threads em laco de CPU: o GIL deixa so UMA executar bytecode
por vez, entao o processo fica em ~100% (1 nucleo) mesmo com 2 threads e 2 nucleos livres."""
import threading, time
def gira():
    x = 0
    while True:
        x += 1
for _ in range(2):
    threading.Thread(target=gira, daemon=True).start()
time.sleep(30)
