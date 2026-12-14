#!/usr/bin/env bash
echo "### 1. Arquivos de lease dos clientes DHCP conhecidos"
for f in /var/lib/dhcp/*.leases /var/lib/dhclient/*.lease* /run/systemd/netif/leases/* /var/lib/NetworkManager/*.lease /run/dhcpcd/*.lease; do [ -e "$f" ] && { echo "== $f"; cat "$f"; } ; done
ls -la /var/lib/dhcp/ 2>&1; ls /run/systemd/netif/leases 2>&1
echo; echo "### 2. Processos cliente DHCP em execucao"; ps -eo pid,comm,args | grep -Ei 'dhclient|dhcpcd|networkd|NetworkManager|udhcpc' | grep -v grep || echo "(nenhum cliente DHCP em execucao)"
echo; echo "### 3. Origem do endereco (proto da rota / flags do endereco)"; ip -d addr show eth0 | sed -n '1,6p'; ip route show proto dhcp; echo "(rotas com 'proto dhcp': $(ip route show proto dhcp | wc -l))"
echo; echo "### 4. Configuracao em tempo de boot (kernel cmdline / IP-Config)"; tr ' ' '\n' < /proc/cmdline | grep -E '^ip=|^nameserver' || echo "(sem ip= na cmdline)"; cat /proc/net/pnp 2>/dev/null || echo "(/proc/net/pnp ausente)"
echo; echo "### 5. Logs"; journalctl -u systemd-networkd --no-pager 2>/dev/null | tail -5 || true; grep -ihs dhcp /var/log/syslog /var/log/messages | tail -5; dmesg 2>/dev/null | grep -iE 'dhcp|ip-config' | tail -5; echo "(fim dos logs)"
echo; echo "### 6. Parametros efetivamente em uso (equivalentes as opcoes DHCP)"
echo "opt 1  subnet-mask  : $(ip -4 -br addr show eth0 | awk '{print $3}')"
echo "opt 3  router       : $(ip route show default | awk '{print $3}')"
echo "opt 6  dns-servers  : $(awk '/^nameserver/{printf $2" "}' /etc/resolv.conf)"
echo "opt 15 domain-name  : $(awk '/^(search|domain)/{print $2}' /etc/resolv.conf)"
echo "opt 26 MTU          : $(cat /sys/class/net/eth0/mtu)"
echo
echo "### 7. Simulacao do impacto: DNS ausente (resolv.conf vazio, restaurado em seguida)"
cp -p /etc/resolv.conf /tmp/resolv.bak; : > /etc/resolv.conf
echo "+ getent hosts pypi.org (sem DNS)  -> '$(timeout 5 getent hosts pypi.org)' rc=$?"
echo "+ curl por IP 151.101.0.223:443   -> $(timeout 5 bash -c '</dev/tcp/151.101.0.223/443' && echo 'TCP OK (rede funciona, so nomes falham)')"
cp -p /tmp/resolv.bak /etc/resolv.conf; echo "+ restaurado: $(getent hosts pypi.org | head -1)"
echo
echo "### 8. Simulacao do impacto: gateway ausente (rota default removida, restaurada em seguida)"
GW=$(ip route show default | awk '{print $3}'); ip route del default
echo "+ ip route get 1.1.1.1 -> $(ip route get 1.1.1.1 2>&1)"
echo "+ ping rede local gw   -> $(ip route get $GW 2>&1 | head -1)"
ip route add default via $GW dev eth0; echo "+ restaurado: $(ip route show default)"
