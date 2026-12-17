#!/usr/bin/env python3
"""Servico TCP minimo de laboratorio: aceita conexoes e envia um banner do protocolo.
Uso: python3 servico_banner.py <porta> "<banner>" """
import socket, sys, threading
porta, banner = int(sys.argv[1]), sys.argv[2].encode() + b"\r\n"
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", porta)); s.listen(16)
def atender(c):
    try: c.sendall(banner)
    finally: c.close()
while True:
    c, _ = s.accept(); threading.Thread(target=atender, args=(c,), daemon=True).start()
