#!/usr/bin/env bash
cd "$(dirname "$0")"
python3 -m http.server 8080 --bind 127.0.0.1 --directory www > servidor_http.log 2>&1 & SRV=$!
sleep 1
echo "### Servico autorizado em escuta (antes da sessao)"; ss -tlnp 'sport = :8080'
echo; echo "### Sessao telnet (stdout do telnet; dados enviados apos 3s)"
( sleep 3; printf 'GET /index.html HTTP/1.1\nHost: localhost:8080\nUser-Agent: telnet-manual-DR4\n\n'; sleep 2 ) | telnet 127.0.0.1 8080 > telnet_saida.txt 2>&1 & TEL=$!
sleep 1.5
echo "### [t=1.5s] Conexao estabelecida, ainda sem dados - ss -tnpo"; ss -tnpo '( sport = :8080 or dport = :8080 )'
echo; echo "### [t=1.5s] netstat -tnp"; netstat -tnp 2>/dev/null | grep -E 'Proto|:8080'
echo; echo "### [t=1.5s] lsof -nP -iTCP:8080"; lsof -nP -iTCP:8080
wait $TEL
echo; echo "### Transcricao do telnet"; cat telnet_saida.txt
echo; echo "### [apos fim] estado residual - ss -tan"; ss -tan '( sport = :8080 or dport = :8080 )'
echo; echo "### Log do servidor (lado servidor da mesma sessao)"; cat servidor_http.log
kill $SRV
