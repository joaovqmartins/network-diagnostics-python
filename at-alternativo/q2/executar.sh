#!/usr/bin/env bash
# Executa servidor + sniffer + cliente, primeiro sem TLS (8080) e depois com TLS (8443).
cd "$(dirname "$0")"
for modo in http https; do
  if [ $modo = http ]; then P=8080; F=""; else P=8443; F="--tls"; fi
  python3 sniffer.py captura --porta $P --tempo 6 --pcap captura_$modo.pcap > log_sniffer_$modo.txt 2>&1 & SN=$!
  sleep 1.5
  python3 servidor.py $F > log_servidor_$modo.txt 2>&1 & SV=$!
  sleep 1
  python3 cliente.py $F > log_cliente_$modo.txt 2>&1
  wait $SN; kill $SV
  python3 sniffer.py analise --porta $P --pcap captura_$modo.pcap > analise_$modo.txt 2>&1
done
