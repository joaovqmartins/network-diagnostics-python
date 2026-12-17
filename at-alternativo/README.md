# AT Alternativo — Linux com Redes e Python (26T4)

Port scanner concorrente, HTTP com e sem TLS sob um sniffer, monitor de sistema cliente-servidor com JSON e psutil, e captura do *three-way handshake* com análise do MSS.

> Instituto Infnet — Prof. LP Maia · Autor: **João Victor Martins Pinheiro**

Todas as saídas nas pastas (`evidencia_*`, `log_*`, `analise_*`, `.pcap`) são **execuções reais** em Linux (Ubuntu 24.04, 2 vCPUs, Python 3.13).

## Resultados em destaque

| Questão | Resultado |
|---|---|
| **Q1** Port scanner em `10.2.12.0/24` | Monothread **247,7 s** · 64 threads **4,09 s (60,6×)** · 2 processos **124,4 s** · comparação justa: 2 threads = 2 processos, 64 processos ≈ 64 threads |
| **Q2** HTTP × HTTPS | Sem TLS a senha e o token aparecem no sniffer; com **TLS 1.3 / AES-256-GCM** nada legível (entropia 7,95 bits/byte); troca de chaves **X25519MLKEM768** |
| **Q3** Monitor psutil | 7 opções + sair, JSON com prefixo de tamanho; CPU: processo C com 2 threads **198%**, Python com 2 threads **99,8%** (GIL) |
| **Q4** Handshake e MSS | Ethernet: MSS **1460** (1500 − 40), segmentos de **1448** (timestamps); MSS forçado em 536 → **524**; loopback **65495** |

## Estrutura

| Pasta | Conteúdo |
|---|---|
| [`q1/`](q1) | `scanner.py` (lógica comum) + versões `monothread`, `multithread`, `multiprocessos`; `laboratorio.sh` cria a sub-rede com *network namespaces*; `experimentos.py` mede e grava `resultados.csv` |
| [`q2/`](q2) | `servidor.py` / `cliente.py` (HTTP em socket puro, `--tls` para HTTPS), `sniffer.py` (Scapy: remonta fluxo, lê registros TLS, SNI, grupo de chaves), `gerar_certificado.sh` |
| [`q3/`](q3) | `protocolo.py` (JSON com prefixo de 4 bytes), `informacoes_sistema.py` (uma função por opção), `servidor.py`, `cliente.py`; `carga/` demonstra CPU > 100% e o GIL |
| [`q4/`](q4) | `sniffer_handshake.py` (SYN → SYN-ACK → ACK, valida seq/ack, lê MSS/SACK/WScale/Timestamps), `servidor_tcp.py`, `cliente_tcp.py` (`--mss` via `TCP_MAXSEG`) |

## Como executar

Requer Linux, root (captura e *namespaces*), `iproute2`, `iputils-ping`, `openssl`, `dnsmasq`, `ethtool` e:

```bash
pip install scapy psutil
```

```bash
# Q1 - sub-rede de laboratorio + as tres versoes
sudo ./q1/laboratorio.sh up
python3 q1/scanner_monothread.py 10.2.12.0/24
python3 q1/scanner_multithread.py 10.2.12.0/24 64
python3 q1/scanner_multiprocessos.py 10.2.12.0/24
python3 q1/experimentos.py 3          # benchmark completo (~25 min)

# Q2 - HTTP e HTTPS sob o sniffer
./q2/gerar_certificado.sh && sudo ./q2/executar.sh

# Q3 - servidor + menu interativo
python3 q3/servidor.py &
python3 q3/cliente.py

# Q4 - handshake e MSS (usa a sub-rede da Q1)
sudo ./q4/executar.sh

sudo ./q1/laboratorio.sh down         # remove a rede de laboratorio
```

As chaves privadas (`lab.key`, `chave.pem`) não são versionadas: os scripts as geram na primeira execução.
