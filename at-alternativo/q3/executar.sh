#!/usr/bin/env bash
# Sobe o servidor e simula um usuario escolhendo todas as opcoes do menu (1-7), uma invalida (9) e Sair (8).
cd "$(dirname "$0")"
python3 servidor.py > log_servidor.txt 2>&1 & S=$!; sleep 1
printf '1\n2\n3\n4\n5\n6\n7\n9\n8\n' | python3 cliente.py > log_cliente.txt 2>&1
sleep 0.5; kill $S
