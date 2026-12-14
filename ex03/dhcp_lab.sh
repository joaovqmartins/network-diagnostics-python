#!/usr/bin/env bash
# Laboratorio DHCP isolado: servidor dnsmasq no host <-> veth <-> cliente dhclient em netns
set -u
cleanup(){ kill $(cat /tmp/dnsmasq.pid 2>/dev/null) 2>/dev/null; ip netns del clientns 2>/dev/null; ip link del veth-srv 2>/dev/null; }
trap cleanup EXIT; cleanup
ip netns add clientns
ip link add veth-srv type veth peer name veth-cli
ip link set veth-cli netns clientns
ip addr add 10.77.0.1/24 dev veth-srv; ip link set veth-srv up
ip netns exec clientns ip link set lo up; ip netns exec clientns ip link set veth-cli up
dnsmasq --port=0 --interface=veth-srv --bind-interfaces --dhcp-range=10.77.0.100,10.77.0.150,255.255.255.0,10m \
  --dhcp-option=option:router,10.77.0.1 --dhcp-option=option:dns-server,10.77.0.1,1.1.1.1 \
  --dhcp-option=option:domain-name,dr4.lab --dhcp-option=option:ntp-server,10.77.0.1 --dhcp-option=26,1400 \
  --pid-file=/tmp/dnsmasq.pid --log-dhcp --log-facility=/tmp/dnsmasq.log --dhcp-leasefile=/tmp/dnsmasq.leases
sleep 1
echo "### Cliente: estado ANTES (sem IP, sem rota)"; ip netns exec clientns ip -br addr; ip netns exec clientns ip route; echo "(rotas: nenhuma)"
echo; echo "### dhclient -v (DORA)"
ip netns exec clientns dhclient -v -1 -lf /tmp/cli.leases -pf /tmp/dhcli.pid -sf /bin/true veth-cli 2>&1 | grep -E 'DHCP|bound'
echo; echo "### Arquivo de lease do CLIENTE (/tmp/cli.leases)"; cat /tmp/cli.leases
echo; echo "### Log do SERVIDOR (dnsmasq --log-dhcp)"; grep -E 'DHCP|tags|sent|requested' /tmp/dnsmasq.log | sed 's/^.*dnsmasq-dhcp\[[0-9]*\]: //' | head -30
echo; echo "### Lease no SERVIDOR"; cat /tmp/dnsmasq.leases
ip netns exec clientns dhclient -r -lf /tmp/cli.leases -pf /tmp/dhcli.pid -sf /bin/true veth-cli 2>/dev/null
