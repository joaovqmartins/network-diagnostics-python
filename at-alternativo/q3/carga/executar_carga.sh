#!/usr/bin/env bash
# Mede cada carga SOZINHA (para nao disputarem os 2 nucleos) consultando a opcao 5 do menu:
#   fase 1: processo em C com 2 threads (sem GIL)
#   fase 2: processo Python com 2 threads (com GIL)
cd "$(dirname "$0")/.."
python3 servidor.py > /tmp/srv_carga.log 2>&1 & S=$!; sleep 1
fase(){ local nome=$1; shift; "$@" & local P=$!; sleep 3
  echo "===== $nome (pid=$P, nucleos=$(nproc)) ====="
  printf '5\n8\n' | python3 cliente.py | sed -n '/top5:/,/^$/p' | head -4
  echo "ps: $(ps -o nlwp=,pcpu= -p $P | awk '{print $1" threads do SO, %CPU="$2}')"; kill $P; sleep 1; echo; }
fase "Carga em C, 2 threads" ./carga/carga_c_2threads
fase "Carga em Python, 2 threads" python3 carga/carga_py_2threads.py
kill $S
