#!/usr/bin/env bash
cd "$(dirname "$0")"
python3 captura_analise.py captura --iface lo --porta 9009 --tempo 14 --pcap ex7.pcap > log_captura.txt 2>&1 &
CAP=$!; sleep 2
python3 servidor_tcp.py 9009 3 > log_servidor.txt 2>&1 & SRV=$!; sleep 1
for c in normal declara_maior declara_menor excede_maximo; do echo "----- cenario: $c -----"; python3 cliente_tcp.py $c; sleep 0.5; done
wait $CAP; kill $SRV
