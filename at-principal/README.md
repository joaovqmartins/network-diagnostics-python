# AT principal — Diagnóstico de redes com Linux e Python (DR4)

Assessment principal (DR4). Diagnóstico de redes em Linux com Python: runbook de conectividade, protocolos sobre TCP/UDP em `socket` puro, servidor HTTP instrumentado, captura e análise de pacotes com **scapy**, inventário de serviços com **python-nmap** e um **agente de diagnóstico** remoto e seguro.

> Assessment (AT) da disciplina **Programação Distribuída com Redes usando Linux e Python [26E4_4]** — Instituto Infnet (DR4).
> Autor: **João Victor Martins Pinheiro**

Cada diretório traz o código, os scripts que o executam e as **evidências reais** da execução (saídas, logs JSON, capturas `.pcap`). O relatório em PDF entregue no AT mostra os trechos essenciais e as análises; aqui está o código completo.

## Exercícios

| Dir | Tema | Destaques |
|---|---|---|
| [`ex01`](ex01) | Runbook de conectividade | `runbook.md` (objetivo, comando, evidência, critério Passou/Falhou) + `runbook.sh` que executa as 15 etapas |
| [`ex02`](ex02) | Alteração controlada de rotas | rota `/32` em TEST-NET, `trap` de rollback e `diff` antes/depois |
| [`ex03`](ex03) | Identidade do host | hostname temporário, override em `/etc/hosts`, laboratório DHCP (netns + dnsmasq + dhclient) |
| [`ex04`](ex04) | Inspeção manual com telnet | sessão HTTP manual correlacionada com `ss`, `netstat` e `lsof` |
| [`ex05`](ex05) | Trace HTTP + DNS | `curl --trace-ascii` com/sem redirect, parser próprio, comparação com **dnspython** (A/AAAA) |
| [`ex06`](ex06) | SSH validado por evidência | backup → `PasswordAuthentication no` → `sshd -t` → efeito → rollback |
| [`ex07`](ex07) | Protocolo TCP com framing | cabeçalho `MAGIC\|VER\|LEN\|CRC32`, 4 cenários de inconsistência, remontagem de fluxo com scapy |
| [`ex08`](ex08) | UDP com confirmação | ID + ACK explícito, timeout configurável, retransmissão limitada, deduplicação |
| [`ex09`](ex09) | Servidor HTTP em socket puro | rotas, 400/404/405/411/413/415/501/505, logs JSONL, detecção de varredura, coerência log × pcap |
| [`ex10`](ex10) | Captura controlada | filtro BPF, tempo/volume limitados, pares, padrões repetitivos, alerta de port scan |
| [`ex11`](ex11) | Inventário de portas | python-nmap (escopo validado) × `ss`/`lsof`, exposição excessiva e mitigação |
| [`ex12`](ex12) | Agente de diagnóstico | serviço TCP JSON com token, validação, escopo, timeouts, captura integrada e cliente que grava o relatório |

## Requisitos

- Linux com `iproute2`, `dnsutils`, `telnet`, `openssh-server`, `nmap`, `lsof`, `net-tools`, `dnsmasq-base`, `isc-dhcp-client`
- Python 3.10+ e as dependências:

```bash
pip install -r requirements.txt
```

Captura de pacotes, alteração de rotas/hostname, nmap `-sS` e o laboratório DHCP exigem **root** (`sudo`). Rode apenas em máquina própria ou ambiente autorizado.

## Como executar (exemplos)

```bash
sudo ./ex01/runbook.sh pypi.org | tee ex01/evidencia_runbook.txt
sudo ./ex07/executar.sh                         # servidor + cliente + captura
python3 ex07/captura_analise.py analise --pcap ex07/ex7.pcap --porta 9009

# Ex. 8 - UDP com perda simulada do id=2 e ACK lento do id=4
python3 ex08/servidor_udp.py --porta 9100 --perder 2 --atrasar 4:1.5 &
python3 ex08/cliente_udp.py --porta 9100 --timeout 1.0 --max-tentativas 4 --n 7

# Ex. 12 - agente + cliente
export AGENTE_TOKEN='troque-este-token'
sudo -E python3 ex12/agente.py --porta 9500 &
python3 ex12/cliente_agente.py --token "$AGENTE_TOKEN" --dominio pypi.org --portas 1-1024 --captura 3
```

O Ex. 11 espera um servidor de desenvolvimento propositalmente exposto (`cd ex11/projeto_dev && python3 -m http.server 8000 --bind 0.0.0.0`) para demonstrar a exposição e a mitigação (`--bind 127.0.0.1`).

## Relatório

`relatorio.md` + `build.py` + `estilo.css` geram o PDF (pandoc + WeasyPrint), incluindo automaticamente trechos de código e evidências:

```bash
pip install weasyprint pypdf && python3 build.py
```

## Observações sobre o ambiente das evidências

As evidências foram geradas numa VM Linux (Ubuntu 24.04, kernel sem pilha IPv6, IP estático `192.0.2.2/24`). Endereços `192.0.2.0/24`, `198.51.100.0/24` e `203.0.113.0/24` são faixas de documentação (RFC 5737). A senha `Dr4-Lab!2026` do Ex. 6 pertence a um usuário de laboratório descartável.
