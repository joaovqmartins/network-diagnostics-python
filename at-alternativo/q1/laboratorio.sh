#!/usr/bin/env bash
# Sub-rede de laboratorio 10.2.12.0/24: bridge no host (10.2.12.1) + 7 hosts em network namespaces.
# Uso: sudo ./laboratorio.sh up | down | status
set -u
REDE=10.2.12; BR=br-lab; DIR=$(cd "$(dirname "$0")" && pwd)
HOSTS="10:web 20:ssh 30:mail 40:legado 50:dns 60:semicmp 70:estacao"
down(){ for h in $HOSTS; do n=h${h%%:*}; ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null; ip netns del $n 2>/dev/null; done; ip link del $BR 2>/dev/null; true; }
up(){
  down
  [ -f "$DIR/lab.key" ] || openssl req -x509 -newkey rsa:2048 -nodes -keyout "$DIR/lab.key" -out "$DIR/lab.crt" -days 30 -subj "/CN=web.lab" 2>/dev/null ip link add $BR type bridge; ip addr add $REDE.1/24 dev $BR; ip link set $BR up
  for h in $HOSTS; do id=${h%%:*}; n=h$id
    ip netns add $n; ip link add v$n type veth peer name eth0 netns $n
    ip link set v$n master $BR up
    ip netns exec $n ip addr add $REDE.$id/24 dev eth0
    ip netns exec $n ip link set eth0 up; ip netns exec $n ip link set lo up
    ip netns exec $n ip route add default via $REDE.1
  done
  X(){ ip netns exec "$@" >/dev/null 2>&1 & }
  B="python3 $DIR/servico_banner.py"
  # .10 web: HTTP 80 e HTTPS 443 reais
  X h10 python3 -m http.server 80 --directory /tmp
  X h10 openssl s_server -accept 443 -cert $DIR/lab.crt -key $DIR/lab.key -www -quiet
  # .20 ssh: sshd real
  mkdir -p /run/sshd; X h20 /usr/sbin/sshd -D -o PidFile=/run/sshd_h20.pid
  # .30 mail: SMTP 25 e POP3 110
  X h30 $B 25 "220 mail.lab ESMTP"; X h30 $B 110 "+OK POP3 pronto"
  # .40 legado: FTP 20/21 e Telnet 23
  X h40 $B 21 "220 FTP legado"; X h40 $B 20 "ftp-data"; X h40 $B 23 "login:"
  # .50 dns: dnsmasq respondendo DNS (UDP e TCP 53)
  X h50 dnsmasq -k --no-resolv --listen-address=$REDE.50 --bind-interfaces --address=/lab/$REDE.10 --pid-file=/run/dnsmasq_h50.pid
  # .60 HTTP aberto, mas ignora ICMP echo (simula firewall que bloqueia ping)
  ip netns exec h60 sysctl -qw net.ipv4.icmp_echo_ignore_all=1; X h60 python3 -m http.server 80 --directory /tmp
  # .70 estacao: responde ping, nenhuma porta aberta
  sleep 1.5
}
status(){ ip -br addr show $BR; for h in $HOSTS; do n=h${h%%:*}; printf '%-4s %-8s %s\n' $n ${h#*:} "$(ip netns exec $n ss -Htln | awk '{print $4}' | tr '\n' ' ')"; done; }
case "${1:-status}" in up) up; status;; down) down; echo "laboratorio removido";; *) status;; esac
