#!/usr/bin/env bash
# trafego legitimo: consultas DNS periodicas + requisicoes HTTPS ao PyPI
for i in 1 2 3; do dig +short pypi.org A >/dev/null; dig +short files.pythonhosted.org A >/dev/null; curl -s -o /dev/null https://pypi.org/simple/scapy/; sleep 1.5; done &
# servico local legitimo e um cliente que o consulta repetidamente
python3 -m http.server 8090 --bind 127.0.0.1 >/dev/null 2>&1 & S=$!; sleep 0.5
for i in 1 2 3 4; do curl -s -o /dev/null http://127.0.0.1:8090/; sleep 0.8; done
# comportamento anomalo: varredura TCP connect de 30 portas locais
python3 - <<'PY'
import socket
for p in range(9200, 9230):
    s = socket.socket(); s.settimeout(0.2); s.connect_ex(("127.0.0.1", p)); s.close()
PY
wait %1 2>/dev/null; kill $S
