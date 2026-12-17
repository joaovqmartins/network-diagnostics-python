# network-diagnostics-python

Trabalhos da disciplina **Programação Distribuída com Redes usando Linux e Python** (Instituto Infnet, Prof. Luiz Paulo Maia), escritos em Python e executados em Linux. Cada pasta é independente e tem seu próprio README, código e evidências reais das execuções.

> Autor: **João Victor Martins Pinheiro**

| Pasta | Trabalho | Conteúdo |
|---|---|---|
| [`at-principal/`](at-principal) | **AT principal (DR4)** — 12 exercícios | Runbook de conectividade, rotas, DHCP, telnet, `curl` + dnspython, SSH, protocolo TCP com *framing*, UDP com ACK, servidor HTTP instrumentado, captura com Scapy, inventário com python-nmap e um agente de diagnóstico |
| [`at-alternativo/`](at-alternativo) | **AT Alternativo (26T4)** — 4 questões práticas | Port scanner monothread/multithread/multiprocessos, HTTP × HTTPS sob um sniffer, monitor de sistema com psutil + JSON, *three-way handshake* e MSS |

## Requisitos gerais

Linux, Python 3.10+ e permissão de root para captura de pacotes e criação de redes de laboratório. As dependências Python de cada trabalho estão no `requirements.txt` da sua pasta:

```bash
pip install -r at-principal/requirements.txt
pip install -r at-alternativo/requirements.txt
```

Rode os scanners e capturas apenas em máquinas e redes próprias ou com autorização.
