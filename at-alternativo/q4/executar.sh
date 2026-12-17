#!/usr/bin/env bash
# Tres cenarios do three-way handshake:
#  A) loopback (lo, MTU 65536)               cliente e servidor no mesmo host
#  B) rede do laboratorio (br-lab, MTU 1500) cliente no host h70 (10.2.12.70) -> servidor 10.2.12.1
#  C) igual ao B, mas o cliente limita o MSS em 536 com TCP_MAXSEG
cd "$(dirname "$0")"
python3 servidor_tcp.py 0.0.0.0 6000 > log_servidor.txt 2>&1 & SV=$!; sleep 1
cenario(){ # nome iface comando_cliente...
  local nome=$1 iface=$2; shift 2
  echo "################ Cenario $nome ################"
  python3 sniffer_handshake.py --iface $iface --porta 6000 --tempo 5 --pcap hs_$nome.pcap & SN=$!; sleep 1.5
  "$@"; wait $SN; echo
}
cenario A_loopback lo python3 cliente_tcp.py 127.0.0.1 6000 20000
cenario B_ethernet br-lab ip netns exec h70 python3 cliente_tcp.py 10.2.12.1 6000 20000
# Desliga GSO/TSO nas duas pontas da rede do laboratorio: assim o sniffer ve os segmentos
# do tamanho real que iriam para o fio (com offload ligado ele ve "super-segmentos").
ethtool -K vh70 tso off gso off; ip netns exec h70 ethtool -K eth0 tso off gso off
cenario B2_ethernet_sem_offload br-lab ip netns exec h70 python3 cliente_tcp.py 10.2.12.1 6000 20000
cenario C_mss536 br-lab ip netns exec h70 python3 cliente_tcp.py 10.2.12.1 6000 20000 --mss 536
ethtool -K vh70 tso on gso on; ip netns exec h70 ethtool -K eth0 tso on gso on
sleep 0.5; kill $SV; echo "######## log do servidor"; cat log_servidor.txt
