"""Logica comum do port scanner (usada pelas tres versoes).

Etapas para cada endereco da sub-rede:
  1. descoberta do host: ICMP echo (ping) com timeout curto;
  2. se ativo, tentativa de conexao TCP (connect_ex) em cada porta principal;
  3. retorna (ip, [(porta, servico), ...]) ou None se o host nao respondeu.
"""
import ipaddress
import socket
import subprocess
import sys
import time

# Portas principais do enunciado. O enunciado lista "56 (DNS)", mas a porta padrao
# do DNS e 53: as duas sao verificadas para nao perder nenhuma.
PORTAS = {20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
          53: "DNS", 56: "(enunciado)", 80: "HTTP", 110: "POP3", 443: "HTTPS"}
TIMEOUT_PING_S = 1      # ping -W (segundos)
TIMEOUT_TCP_S = 0.5     # connect_ex


def gerar_hosts(rede: str):
    """Todos os enderecos utilizaveis da rede (sem endereco de rede e broadcast)."""
    return [str(ip) for ip in ipaddress.ip_network(rede, strict=False).hosts()]


def host_ativo(ip: str) -> bool:
    r = subprocess.run(["ping", "-c", "1", "-W", str(TIMEOUT_PING_S), ip],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return r.returncode == 0


def porta_aberta(ip: str, porta: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(TIMEOUT_TCP_S)
        return s.connect_ex((ip, porta)) == 0      # 0 = handshake TCP concluido


def escanear_host(ip: str):
    if not host_ativo(ip):
        return None
    return ip, [(p, nome) for p, nome in PORTAS.items() if porta_aberta(ip, p)]


def exibir(resultados, inicio: float, versao: str, workers: int):
    """Mostra apenas hosts ativos, portas abertas e o tempo total."""
    ativos = sorted((r for r in resultados if r),
                    key=lambda r: ipaddress.ip_address(r[0]))
    print(f"=== {versao} (workers={workers}) ===")
    for ip, portas in ativos:
        txt = ", ".join(f"{p}/{nome}" for p, nome in portas) or "nenhuma porta principal aberta"
        print(f"  {ip:<15} {txt}")
    total = time.perf_counter() - inicio
    print(f"Hosts ativos: {len(ativos)} | Tempo total: {total:.2f} s")
    return total, ativos


def argumentos(padrao_workers=1):
    rede = sys.argv[1] if len(sys.argv) > 1 else "10.2.12.0/24"
    workers = int(sys.argv[2]) if len(sys.argv) > 2 else padrao_workers
    return rede, workers
