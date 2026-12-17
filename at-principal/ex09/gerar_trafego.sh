#!/usr/bin/env bash
B=http://127.0.0.1:8088
c(){ printf '%-58s -> ' "curl $*"; curl -s -o /tmp/corpo -w '%{http_code}' "$@"; printf '  %s\n' "$(head -c 90 /tmp/corpo | tr -d '\n')"; }
for i in 1 2 3; do c $B/saude; done
c $B/ ; c $B/hora; c $B/itens; c $B/itens; c $B/itens/1
c -X POST -H 'Content-Type: application/json' -d '{"nome":"firewall"}' $B/itens
c -X POST -H 'Content-Type: application/json' -d '{"nome":' $B/itens
c -X POST -H 'Content-Type: text/plain' -d 'x' $B/itens
c -X POST -H 'Content-Type: application/json' -d '{"ping":1}' $B/eco
c -X DELETE $B/itens/2; c -X DELETE $B/itens/99
c -X DELETE $B/saude
c -X PUT $B/hora
c -X FOO $B/itens
c -X BREW $B/
c -X POST -H 'Content-Type: application/json' --data-binary @<(head -c 9000 /dev/zero | tr '\0' a) $B/eco
printf '%-58s -> %s\n' "raw: GET / HTTP/1.1 (sem Host)" "$(printf 'GET / HTTP/1.1\r\n\r\n' | timeout 3 nc -q2 127.0.0.1 8088 | head -1)"
printf '%-58s -> %s\n' "raw: lixo binario" "$(printf 'XYZ\x01\x02\r\n\r\n' | timeout 3 nc -q2 127.0.0.1 8088 | head -1)"
printf '%-58s -> %s\n' "raw: GET / HTTP/2.0" "$(printf 'GET / HTTP/2.0\r\nHost: x\r\n\r\n' | timeout 3 nc -q2 127.0.0.1 8088 | head -1)"
echo "--- simulacao de varredura (scanner) ---"
for p in /admin /.env /wp-login.php /phpmyadmin /config.json /.git/HEAD /backup.zip; do c -A 'scanner/0.1' $B$p; done
