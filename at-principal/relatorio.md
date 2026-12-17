---
pagetitle: "Programação Distribuída com Redes usando Linux e Python - AT DR4"
---

# Ambiente de execução

Todas as evidências deste documento são saídas **reais** dos scripts executados (nenhuma foi editada à mão). Ambiente usado:

<<out:ambiente.txt>>

Particularidades do ambiente que aparecem nas evidências e são tratadas nas análises: (1) o kernel **não possui pilha IPv6** (`/proc/sys/net/ipv6` inexistente); (2) o endereçamento é **estático** (não há cliente DHCP); (3) a porta `2024/tcp` pertence à infraestrutura da VM e o processo dono não é visível neste namespace; (4) as portas `28471`, `36531` e `38205` em loopback são do agente/proxy de saída do ambiente e foram excluídas dos filtros de captura.

**Código-fonte completo:** <https://github.com/joaovqmartins/network-diagnostics-python/tree/main/at-principal>

Neste documento aparecem os **trechos essenciais** de cada implementação (as funções que resolvem cada requisito), as evidências das execuções e as análises. O código completo, os scripts de execução, as capturas `.pcap` e todos os logs estão no repositório, organizados em um diretório por exercício (`ex01` … `ex12`) — cada trecho indica o arquivo e as linhas correspondentes.

\newpage

# Exercício 1 — Runbook de conectividade do host

## 1.1 Runbook (Markdown)

<<md:ex01/runbook.md>>

## 1.2 Executor do runbook (`runbook.sh`)

<<trecho:bash:ex01/runbook.sh:1-20,52-56>>

## 1.3 Evidências reais da execução

<<out:ex01/evidencia_runbook.txt>>

## 1.4 Interpretação técnica

- **Enlace e IPv4 OK (etapas 1, 2, 4, 6, 7):** `eth0` está `UP/LOWER_UP` com `192.0.2.2/24`, existe `default via 192.0.2.1` e o gateway tem MAC resolvido (`REACHABLE`). O `ip route get 1.1.1.1` confirma que o kernel encaminha tráfego externo pelo gateway usando `src 192.0.2.2`. Logo, a camada 3 IPv4 está íntegra.
- **IPv6 FALHOU (etapas 3, 5 e 10) — causa raiz única:** o diretório `/proc/sys/net/ipv6` não existe, ou seja, o kernel foi compilado sem IPv6. Por isso não há endereço, nem rota default IPv6, e o resolvedor local não entrega registros AAAA. As três falhas não são três problemas, e sim **uma** causa na camada mais baixa — exatamente a regra do runbook de “não avançar sem explicar a camada inferior”. Impacto: serviços acessíveis apenas por IPv6 seriam inalcançáveis; para os demais não há efeito.
- **DNS OK (8, 9, 11):** dois `nameserver` configurados; `dig` e `getent` (via NSS) retornam os 4 IPs A de `pypi.org`, mostrando que tanto a consulta direta quanto a visão das aplicações funcionam.
- **Hostname OK (12):** `vm` resolve para `127.0.0.1` via `/etc/hosts`.
- **Portas (13, 14):** só `22` (após o Ex. 6) e `2024` escutam em `0.0.0.0`; o restante está restrito ao loopback. A `2024` sem processo visível é da infraestrutura da VM.
- **Fim-a-fim OK (15):** handshake TCP com `pypi.org:443` concluído — prova que roteamento, NAT/gateway e DNS funcionam juntos.

**Conclusão:** host plenamente funcional em IPv4 (12/15 etapas aprovadas); as 3 reprovações são explicadas por ausência de IPv6 no kernel, não por erro de configuração.

\newpage

# Exercício 2 — Alteração controlada de rotas

## 2.1 Script (`rota_controlada.sh`)

<<code:bash:ex02/rota_controlada.sh>>

## 2.2 Evidências

<<out:ex02/evidencia_rotas.txt>>

## 2.3 Análise e justificativa

**Tabela original (via `ip route`):** rota default `default via 192.0.2.1 dev eth0`; interface utilizada `eth0`; rota específica `192.0.2.0/24 dev eth0 proto kernel scope link` (rede diretamente conectada, criada pelo kernel ao atribuir o IP).

**Alteração:** foi adicionada `198.51.100.10/32 dev eth0 scope link metric 50`. O efeito é visível em dois pontos: (1) a nova linha aparece na tabela (`diff` mostra exatamente uma linha a mais); (2) a **decisão do kernel muda** — antes, `ip route get 198.51.100.10` retornava `via 192.0.2.1` (casava com a default /0); depois retorna `dev eth0` sem `via`, pois o prefixo /32 é o mais específico (*longest prefix match*) e foi declarado como diretamente conectado.

**Por que restrita:**

- prefixo **/32** → afeta um único endereço, nunca a rota default nem a rede local;
- destino em **TEST-NET-2 (RFC 5737)**, faixa reservada para documentação e não roteável na Internet → nenhum tráfego real é desviado;
- comando `ip route` (não persistente) → um reboot também desfaria a mudança.

**Como o rollback foi planejado:** (1) *snapshot* da tabela antes da mudança (`/tmp/rotas_antes.txt`); (2) `trap ... EXIT` que remove a rota mesmo que o script falhe no meio; (3) remoção explícita com o comando inverso (`ip route del` do mesmo prefixo); (4) **verificação objetiva** do retorno: `diff` entre antes e depois vazio → “ROLLBACK OK”.

\newpage

# Exercício 3 — Identidade operacional do host

## 3.1 Hostname temporário e override em `/etc/hosts`

<<link:ex03/identidade.sh>>

<<out:ex03/evidencia_identidade.txt>>

**Análise.** `hostname jvm-dr4-at` alterou apenas o nome no kernel (UTS: `/proc/sys/kernel/hostname` e `uname -n` mudaram), enquanto `/etc/hostname` continuou `vm` — a alteração é **temporária** por construção. Logo após a mudança o novo nome **não resolvia** (`getent` vazio), o que quebraria `sudo`, logs e serviços que resolvem o próprio nome; isso foi corrigido pelo override `127.0.1.1 jvm-dr4-at`.

O override funciona porque `nsswitch.conf` tem `hosts: files dns` (arquivo antes do DNS). A entrada `198.51.100.20 pypi.org` **sequestrou** a resolução para todas as aplicações que usam a libc (`getent` e o `curl`, cujo `remote_ip` passou a ser `198.51.100.20`), enquanto o `dig` continuou mostrando o IP real porque consulta o DNS diretamente e ignora `/etc/hosts` — uma diferença importante ao diagnosticar “o DNS responde certo mas a aplicação conecta no lugar errado”. (O `301` recebido vem do proxy de saída transparente do ambiente, que encaminha pelo cabeçalho `Host`.) Reversão: restauração do backup, hash SHA-256 idêntico ao inicial e resoluções de volta ao estado original.

## 3.2 Evidências de DHCP

### Estado do host

<<link:ex03/dhcp_evidencias.sh>>

<<out:ex03/evidencia_dhcp.txt>>

O host **não usa DHCP**: não há arquivo de lease, nenhum cliente DHCP rodando, nenhuma rota `proto dhcp` e `/proc/net/pnp` informa `#MANUAL` (configuração estática injetada pela plataforma de virtualização). Para coletar evidência real do protocolo, montei um laboratório isolado.

### Laboratório DHCP isolado (netns + veth + dnsmasq + dhclient)

<<trecho:bash:ex03/dhcp_lab.sh:6-14>>

<<out:ex03/evidencia_dhcp_lab.txt>>

**Parâmetros entregues além do IP** (confirmados no lease do cliente e no log do servidor): máscara `255.255.255.0` (opt 1), broadcast (28), **gateway `10.77.0.1`** (3), **DNS `10.77.0.1, 1.1.1.1`** (6), domínio `dr4.lab` (15), MTU `1400` (26), NTP (42), identificador do servidor (54) e os temporizadores do lease — 600 s de concessão, renovação T1 = 300 s e rebind T2 = 525 s. O log mostra o ciclo **DORA** completo (Discover → Offer → Request → Ack); o primeiro Discover foi repetido porque o servidor ainda estava inicializando, mostrando a retransmissão do próprio cliente.

**Impacto da ausência de gateway ou DNS** (demonstrado nas seções 7 e 8 da evidência do host):

- **Sem DNS (opt 6):** a rede funciona — TCP para `151.101.0.223:443` por IP conecta —, mas todo acesso por nome falha (`getent` vazio). Sintoma típico: “ping no IP funciona, no nome não”. APIs, repositórios de pacotes e autenticação por URL param.
- **Sem gateway (opt 3):** `ip route get 1.1.1.1` → `Network is unreachable`; somente a sub-rede local (`192.0.2.0/24`) continua alcançável. O host fica isolado de qualquer serviço fora do segmento.

\newpage

# Exercício 4 — Inspeção manual de serviço TCP

## 4.1 Script de execução

<<code:bash:ex04/sessao_telnet.sh>>

## 4.2 Evidências

<<out:ex04/evidencia_telnet.txt>>

## 4.3 Análise

**Sessão telnet.** (a) *Conexão estabelecida*: `Connected to 127.0.0.1.`; (b) *dados enviados*: `GET /index.html HTTP/1.1`, `Host` e `User-Agent` digitados “à mão”; (c) *resposta recebida*: `HTTP/1.0 200 OK`, cabeçalhos (`Server`, `Content-Length: 35`) e o corpo HTML, seguidos de `Connection closed by foreign host` — o servidor HTTP/1.0 encerra após responder.

**Estado no host** (capturado a t = 1,5 s, com a sessão aberta e ainda sem dados):

| Ferramenta | Estado do socket | Porta | Processo |
|---|---|---|---|
| `ss -tnp` | `ESTAB` nos dois sentidos | cliente `44414` → servidor `8080` | `telnet` pid 1772 / `python3` pid 1768 |
| `netstat -tnp` | `ESTABLISHED` | idem | `1772/telnet`, `1768/python3` |
| `lsof -iTCP:8080` | `LISTEN` (fd 3) + `ESTABLISHED` (fd 4) | idem | python3 tem 2 sockets: o de escuta e o da conexão aceita |

**Correlação.** A mesma porta efêmera (`44414`) aparece no `ss` do cliente, no `ss` do servidor e na linha `Connected to` do telnet; o log do servidor registra o `GET /index.html ... 200` no mesmo instante da resposta. Após o fim, o `ss -tan` mostra `TIME-WAIT` do lado do **servidor** — coerente com a mensagem “closed by foreign host”: quem fecha primeiro (fechamento ativo) fica em TIME-WAIT. O `netstat` ainda mostra `TIME_WAIT` da porta `59642`, resíduo da 1ª tentativa (abaixo), pois o TIME-WAIT dura 2×MSL (~60 s no Linux).

**Achado durante a execução** (`ex04/evidencia_telnet_tentativa1_CR_NUL.txt`): na primeira tentativa enviei `\r\n` explícito e o servidor respondeu `400 Bad request version ('\x00')`. O telnet não é um “socket cru”: pelo protocolo NVT (RFC 854) ele transforma um `CR` isolado em `CR NUL`. A correção foi enviar só `\n`, que o telnet converte para `CR LF`. Isso mostra por que o telnet é útil para inspeção, mas não é transparente byte a byte.

\newpage

# Exercício 5 — Trace HTTP e resolução DNS em Python

## 5.1 Geração dos traces (condição controlada: seguir ou não redirecionamentos)

```bash
U=http://pypi.org/project/dnspython/
curl -s    --trace-ascii trace_sem_redirect.txt -o /dev/null $U   # nao segue o 301
curl -s -L --trace-ascii trace_com_redirect.txt -o /dev/null $U   # segue o 301 para HTTPS
```

Trecho bruto de um dos traces (`trace_sem_redirect.txt`):

<<out:ex05/trace_sem_redirect.txt:1-16>>

## 5.2 Parser dos traces (`parse_trace.py`)

<<trecho:python:ex05/parse_trace.py:analisar>>

<<out:ex05/evidencia_parser.txt>>

## 5.3 Resolução com dnspython e comparação (`dns_compare.py`)

<<trecho:python:ex05/dns_compare.py:main>>

<<out:ex05/evidencia_dns.txt>>

## 5.4 Conclusões técnicas

- **Efeito da condição controlada:** sem `-L` há 1 transação (`GET` → `301`, `location: https://...`, na porta 80 em texto claro). Com `-L` há 2: o mesmo `301` e depois `GET` em **HTTP/2 sobre TLS 1.3** na porta 443, com status `200` e `strict-transport-security` (HSTS). O redirecionamento é o mecanismo que força HTTPS.
- **DNS × conexão real:** o dnspython retornou 4 registros A (TTL 30 s, balanceamento da CDN Fastly). O IP efetivamente usado (`151.101.64.223`) **pertence** ao conjunto resolvido, nas duas portas e nos dois traces. O curl usa o primeiro endereço que conecta; os outros 3 ficam como *fallback* (*Happy Eyeballs*/tentativa sequencial).
- **AAAA = NoAnswer:** o resolvedor do ambiente não devolveu IPv6, e o próprio curl registrou `IPv6: (none)` — o que é coerente com a ausência de pilha IPv6 vista no Ex. 1. Sem AAAA, toda a comunicação foi IPv4.
- **Reaproveitamento da resolução:** com `-L`, os dois saltos usaram o mesmo IP, pois a resolução fica em cache dentro do processo do curl (TTL curto não interfere em uma execução de milissegundos).

\newpage

# Exercício 6 — Serviço SSH validado por evidência

## 6.1 Procedimento (trecho do script)

<<trecho:bash:ex06/ssh_validacao.sh:16-31>>

## 6.2 Evidências

<<out:ex06/evidencia_ssh.txt>>

## 6.3 Análise

**Validação do serviço:** (a) `service ssh status` → *sshd is running*; (b) `ss` mostra `LISTEN 0.0.0.0:22`; (c) `lsof`/`ps` identificam o processo `sshd` pid 1833 (`[listener]`, filho do PID 1, dono do socket fd 3). **Conexão controlada:** autenticação por chave ed25519 com usuário sem privilégio (`aluno`); o comando remoto retornou `whoami=aluno` e `SSH_CONNECTION=127.0.0.1 55646 127.0.0.1 22`. Durante a sessão, o `ss` mostra a porta efêmera `55646` nos dois lados e os processos `ssh` (cliente) e `sshd` (processo privilegiado + filho por usuário, *privilege separation*).

**Alteração mínima e reversível — `PasswordAuthentication no`:**

| Item | Evidência |
|---|---|
| a) Backup | `sshd_config.bak.<timestamp>` com `cp -p` (preserva permissões/datas); SHA-256 igual ao original |
| b) Alteração | `diff -u` mostra **uma única linha** alterada; `sshd -t` valida a sintaxe **antes** do reload; `sshd -T` confirma o valor efetivo |
| c) Efeito | antes: servidor anunciava `(publickey,password)` e o login por senha funcionava; depois: anuncia só `(publickey)`, senha recusada, chave continua funcionando |
| d) Rollback | restaurar backup → `sshd -t` → `reload` → `diff` vazio → login por senha volta a funcionar |

Por que essa alteração: ela reduz a superfície de ataque (força bruta de senhas) sem risco de perder o acesso, pois a sessão por chave foi validada antes. Foi usado `reload` (SIGHUP), e não `restart`, para não derrubar sessões já abertas.

\newpage

# Exercício 7 — Protocolo TCP com framing e análise de tráfego

## 7.1 Protocolo (`protocolo.py`)

<<trecho:python:ex07/protocolo.py:21-24,ler_frame>>

## 7.2 Servidor (`servidor_tcp.py`)

<<trecho:python:ex07/servidor_tcp.py:atender>>

## 7.3 Cliente com cenários (`cliente_tcp.py`)

<<trecho:python:ex07/cliente_tcp.py:normal,declara_menor>>

## 7.4 Captura e analisador com scapy (`captura_analise.py`)

<<trecho:python:ex07/captura_analise.py:analisar_fluxo>>

## 7.5 Evidências

**Cliente:**

<<out:ex07/log_cliente.txt>>

**Eventos registrados pelo servidor:**

<<out:ex07/log_servidor.txt>>

**Captura e análise do tráfego (scapy):**

<<out:ex07/log_captura.txt>>

<<out:ex07/log_analise.txt>>

## 7.6 Relação entre eventos do servidor e tráfego capturado

| Conexão (porta cliente) | Servidor registrou | Tráfego capturado mostrou | Coerência |
|---|---|---|---|
| 42576 — normal | 3× `mensagem_ok` (12, 33, 300 B) | **378 B em C→S** = 3 × 11 B de cabeçalho + 345 B; 3 frames OK | Os 3 frames foram enviados num único `sendall`; o servidor os separou pelo prefixo de tamanho, e não pelas chamadas `recv` |
| 42592 — declara maior | `TAMANHO_INCONSISTENTE` 100/40 após **3 s** (timeout) | 51 B = 11 + 40; frame TRUNCADO | O timestamp do erro (+3,0 s após a abertura) corresponde ao timeout de leitura |
| 47384 — declara menor | `CRC_INVALIDO`, `recebido=10` | 41 B = 11 + 30; o analisador **inferiu o tamanho real (30)** pelo CRC e mostrou 20 B excedentes → `FLUXO_DESSINCRONIZADO` | O servidor só via 10 B; a captura revela os 20 B que virariam “cabeçalho” inválido. A conexão termina com **RST** porque o servidor fechou com bytes não lidos no buffer |
| 47386 — excede máximo | `TAMANHO_EXCEDE_MAXIMO` (10 MiB > 64 KiB) | 16 B = 11 + 5; rejeitado só pelo cabeçalho | Proteção contra alocação abusiva de memória; também encerrou com RST (5 B não lidos) |

**Conclusão:** TCP entregou um fluxo contínuo sem fronteiras (no cenário normal, 3 mensagens chegaram juntas). Somente o framing explícito (tamanho + magic + CRC) permitiu ao servidor delimitar, validar e responder de forma estruturada. A captura confirmou byte a byte cada evento do log. No loopback cada pacote é observado duas vezes (saída e entrada); o analisador deduplica por (portas, seq, ack, flags, tamanho).

\newpage

# Exercício 8 — Comunicação UDP com confirmação

## 8.1 Servidor (`servidor_udp.py`)

<<trecho:python:ex08/servidor_udp.py:46-67>>

## 8.2 Cliente (`cliente_udp.py`)

<<trecho:python:ex08/cliente_udp.py:enviar_confiavel>>

## 8.3 Evidências

<<out:ex08/evidencia_udp.txt>>

## 8.4 Análise

Requisitos atendidos: **identificação** (`id` + `tentativa` em cada datagrama), **ACK explícito** (só conta como entregue um ACK com o mesmo `id`), **timeout configurável** (`--timeout`, validado > 0) e **retransmissão limitada** (`--max-tentativas`).

Cenário real de retransmissão, id = 2 (perda do datagrama):

| Etapa | Cliente | Servidor |
|---|---|---|
| a) envio original | `26.508 ENVIO ORIGINAL id=2 tentativa=1/4` | `26.508 RECEBIDO id=2 ... DESCARTADO` |
| b) timeout | `27.509 TIMEOUT id=2 (1.0s sem ACK)` | — |
| c) retransmissão | `27.509 RETRANSMISSAO id=2 tentativa=2/4` | `27.510 RECEBIDO id=2 tentativa=2 ... PROCESSADO` |
| d) confirmação | `27.510 ACK RECEBIDO id=2 (tentativa 2)` | `27.510 ACK id=2 enviado` |

O id = 4 mostra o caso mais sutil, o de **ACK lento**: a mensagem foi processada, mas o ACK demorou 1,5 s (mais que o timeout de 1 s). O cliente retransmitiu; o servidor reconheceu como **DUPLICATA** e não reprocessou (idempotência), apenas reenviou o ACK. Quando o ACK atrasado original chegou (29.512), o cliente estava esperando o id = 6 e o **ignorou** por id divergente. Resultado: 7 entregues, 2 retransmissões e **7 processamentos sem duplicidade**. No cenário B, com o servidor fora do ar, o `connect()` em UDP faz o erro ICMP *port unreachable* chegar à aplicação; o cliente respeita o limite (3 tentativas) e declara FALHA DEFINITIVA em vez de tentar para sempre.

\newpage

# Exercício 9 — Servidor HTTP instrumentado

## 9.1 Servidor (`servidor_http.py`)

<<trecho:python:ex09/servidor_http.py:rotear,atender>>

## 9.2 Captura scapy (`captura_http.py`) e análise de logs (`analisar_logs.py`)

<<trecho:python:ex09/captura_http.py:extrair>>

<<trecho:python:ex09/analisar_logs.py:31-48,52-64>>

## 9.3 Evidências — requisições e respostas (lado cliente)

<<link:ex09/gerar_trafego.sh>>

<<out:ex09/evidencia_clientes.txt>>

## 9.4 Evidências — logs estruturados (amostra de `acessos.jsonl`)

<<out:ex09/acessos.jsonl:1-4>>

<<out:ex09/acessos.jsonl:15-22>>

## 9.5 Evidências — tráfego capturado e análise

<<out:ex09/log_captura.txt>>

<<out:ex09/evidencia_analise.txt>>

## 9.6 Coerência entre logs, respostas HTTP e tráfego

- **Endpoint mais acessado:** `/itens` (6 acessos: GET, POST, GET/DELETE em `/itens/<id>`).
- **Métodos inválidos:** `FOO` e `BREW` → **501** (método desconhecido pelo servidor); `DELETE /saude` → **405** com cabeçalho `Allow: GET` (método conhecido, mas não permitido naquele recurso). A diferença entre 405 e 501 segue a RFC 9110.
- **Padrão anômalo (critério objetivo):** ≥ 5 respostas 404 para caminhos **distintos**, vindas do mesmo IP, numa janela de 10 s. Disparou com 8 caminhos típicos de scanner (`/.env`, `/.git/HEAD`, `/wp-login.php` …), com `User-Agent: scanner/0.1` registrado no log.
- **Coerência:** **29/29** registros do log têm o mesmo método e status que o tráfego capturado. A chave de correlação é a **porta efêmera do cliente**, presente no log (`porta_cliente`) e nos pacotes. Até requisições sem método válido (linha `XYZ` binária → 400; `HTTP/2.0` → 505) aparecem nos dois lados.

\newpage

# Exercício 10 — Captura e análise controlada de pacotes

## 10.1 Programa (`captura_controlada.py`)

<<trecho:python:ex10/captura_controlada.py:analisar>>

## 10.2 Tráfego gerado durante a janela de captura

<<code:bash:ex10/gerar_trafego.sh>>

## 10.3 Evidências

<<out:ex10/evidencia_captura.txt>>

## 10.4 Análise

**Controles:** filtro BPF aplicado no kernel (`(tcp or udp)`, excluindo SSH e as portas do próprio agente/proxy do ambiente, para não capturar o próprio canal de controle); duração limitada a 12 s, com teto de 5000 pacotes (o programa recusa tempo fora de 1–120 s); resumo gravado em `resumo_captura.json` e pcap para auditoria. Dos 317 pacotes brutos, 194 eram únicos, já que o loopback duplica.

- **Pares relevantes:** o maior volume (62 KB) foi `192.0.2.2 → 151.101.192.223:443` (HTTPS ao PyPI). Depois vêm o serviço local `:8090` e o DNS `203.0.113.53:53/udp`. O par `→ 160.79.104.10:443` é tráfego de controle do ambiente que não passa pelo proxy local.
- **Padrões repetitivos:** `pypi.org (A)` consultado 6× (3 pelo `dig` e 3 pelo `curl`, que não compartilham cache — evidência de que não há resolvedor com cache local), `files.pythonhosted.org` 3×, 4 conexões periódicas ao `:8090` e 3 ao PyPI `:443`, que batem exatamente com os laços do gerador.
- **Anomalia (critério objetivo):** uma origem envia SYN para ≥ 10 portas distintas do mesmo destino em ≤ 5 s, e ≥ 50 % delas respondem RST. Disparou para `127.0.0.1`: 31 portas em 3,27 s com 97 % de RST (as 30 portas fechadas da varredura `9200–9229`; a única porta que não deu RST foi a `8090`, aberta, que caiu na mesma janela). O tráfego legítimo (poucas portas, muitas repetições) não atinge o limiar, enquanto a varredura (muitas portas, uma tentativa cada, maioria recusada) o ultrapassa com folga.

\newpage

# Exercício 11 — Inventário de portas e serviços

## 11.1 Programa (`inventario.py`, python-nmap)

<<trecho:python:ex11/inventario.py:visao_interna,42-48>>

## 11.2 Evidências — varredura (visão externa)

<<out:ex11/evidencia_nmap.txt>>

## 11.3 Evidências — correlação interna (ss/lsof), exposição e mitigação

<<out:ex11/evidencia_correlacao.txt>>

## 11.4 Análise

**Portas detectadas** (escopo validado: apenas `127.0.0.1` e o IP da própria interface; `8.8.8.8` foi **recusado**):

| Porta | Estado | Serviço (nmap -sV) | Bind (ss) | Processo (ss/lsof) | Classificação |
|---|---|---|---|---|---|
| 22 | open | OpenSSH 9.6p1 | 0.0.0.0 | sshd pid 1833 | Exposta, justificada (acesso remoto, só por chave — Ex. 6) |
| 2024 | open | tcpwrapped | 0.0.0.0 | não visível no namespace | Infraestrutura da VM; fora do controle do aluno |
| **8000** | open | **SimpleHTTPServer 0.6** | **0.0.0.0** | python3 pid 2500, cwd `projeto_dev` | **Exposição excessiva** |
| 8088 | open | `radan-http` (palpite do nmap pela porta; é o servidor HTTP do Ex. 9) | 127.0.0.1 | python3 pid 2501 | Somente loopback (adequado) |

**Correlação externa × interna:** a comparação da varredura em `127.0.0.1` com a da interface `192.0.2.2` mostra exatamente quais portas a rede enxerga — a `8088` (bind em loopback) some na segunda varredura, a `8000` (bind em `0.0.0.0`) aparece nas duas. O `ss`/`lsof` confirmam o bind e o PID, e `/proc/<pid>/cwd` mostra **qual diretório** o processo publica.

**Exposição inadequada:** um servidor de desenvolvimento (`python -m http.server`) em todas as interfaces, publicando o diretório do projeto. A prova é que `curl http://192.0.2.2:8000/.env` retornou o conteúdo do arquivo de segredos (fictício). Esse servidor não tem autenticação, TLS nem controle de listagem.

**Mitigação concreta e compatível com o ambiente:** reiniciar o servidor com `--bind 127.0.0.1`. A verificação mostra a interface de rede devolvendo `exit=7` (conexão recusada) e o nmap marcando `8000/tcp closed (reset)`, enquanto o uso local continua com `200`. Como defesa em profundidade, foi demonstrada (e removida) uma regra **nftables** que descarta a `8000/tcp` vinda de qualquer interface que não seja `lo`. Recomendações adicionais: nunca servir a raiz do projeto, manter `.env` fora de diretórios publicados e, para a `22`, manter `PasswordAuthentication no`.

\newpage

# Exercício 12 — Agente local de diagnóstico e observabilidade

## 12.1 Agente (`agente.py`)

<<trecho:python:ex12/agente.py:validar,_escuta,c_processos,diagnosticar,atender>>

## 12.2 Cliente (`cliente_agente.py`)

<<trecho:python:ex12/cliente_agente.py:consultar>>

## 12.3 Evidências — execução (requisição válida, entradas inválidas, falhas)

<<out:ex12/evidencia_agente.txt>>

## 12.4 Evidências — relatório JSON recebido e gravado pelo cliente (`relatorio_valido.json`)

<<out:ex12/relatorio_resumido.json>>

## 12.5 Evidências — log do agente

<<out:ex12/log_agente.txt>>

## 12.6 Análise

**Coleta dinâmica (itens a–h):** hostname/FQDN (`socket`); IPv4/IPv6 (`ip -j addr`, saída JSON — o agente detecta e reporta “pilha IPv6 ausente no kernel”); rota default (`ip -j route`); portas em escuta lidas **diretamente de `/proc/net/tcp`** (estado `0A` = LISTEN); associação porta↔processo pelo cruzamento do *inode* do socket com `/proc/<pid>/fd` (o mesmo método usado internamente pelo `ss -p`); testes TCP locais com `connect_ex` em cada porta em escuta; DNS A/AAAA com **dnspython**; varredura TCP **limitada** a 127.0.0.1 com `connect_ex` (1024 portas em 0,84 s, apenas a `22` aberta abaixo de 1024).

**Captura integrada (scapy):** roda em uma thread paralela à coleta e observa o próprio diagnóstico — 1003 SYN e 995 RST+ACK, ou seja, a assinatura da varredura que o agente acabou de fazer. A varredura de 1024 portas e as ~1000 respostas RST batem com os números do módulo `varredura`.

| Requisito | Como foi demonstrado |
|---|---|
| a) Validação de parâmetros | token (comparação em tempo constante), ação, módulos, domínio por regex (bloqueou `pypi.org;rm -rf /`), faixa de portas, duração da captura, JSON malformado |
| b) Limitação de escopo | varredura só em `127.0.0.1` (alvo `8.8.8.8` recusado), máximo de 1024 portas, captura só em `lo` por 1–5 s, bind padrão em loopback, até 4 diagnósticos simultâneos |
| c) Timeout | cliente lento recebeu `TIMEOUT` após 5,0 s; timeouts em DNS (3 s), `connect_ex` (0,3 s) e em cada módulo (10 s) |
| d) Tratamento de falhas | erro de módulo vira `erros{}` com `status: parcial`; exceções internas viram `FALHA_INTERNA` sem derrubar o agente; o cliente trata conexão recusada, timeout e resposta inválida |
| e) Encerramento de sockets | `shutdown(SHUT_RDWR)` + `close()` em `finally` no agente; `with` + `shutdown(SHUT_WR)` no cliente; ao final, **0 sockets em CLOSE-WAIT** e apenas `TIME-WAIT` (fechamento ativo correto) |

**Observação do log:** o primeiro registro (`JSON malformado: Expecting value`, cliente `:42572`) é o próprio módulo `testes_tcp` conectando na porta 9500 do agente sem enviar requisição — o agente tratou a conexão vazia como entrada inválida, sem afetar o diagnóstico que estava em andamento (`status ok` logo em seguida).

\newpage

# Conclusão geral {.final}

O AT percorreu a pilha de baixo para cima: validação do host como nó de rede (Ex. 1–3), observação manual de sessões e serviços (Ex. 4–6), implementação de protocolos sobre TCP e UDP que tratam explicitamente as garantias que cada transporte oferece ou não (Ex. 7–8), um servidor de aplicação instrumentado (Ex. 9) e, por fim, a observação do tráfego e do inventário de serviços, integrada num agente de diagnóstico seguro (Ex. 10–12). Em todos os exercícios, as conclusões foram **cruzadas entre fontes independentes** — log da aplicação × pacotes capturados × estado do kernel (`ss`/`lsof`/`/proc`) — e toda alteração de sistema seguiu o ciclo **backup → mudança mínima → validação → rollback verificado**.
