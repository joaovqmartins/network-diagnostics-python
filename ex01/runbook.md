# Runbook de Conectividade do Host Linux

**Escopo:** validar, em ordem de camadas (enlace → rede → roteamento → nomes → serviço), se o host é um nó funcional da rede.
**Pré-requisitos:** `iproute2`, `dnsutils` (dig), `bash`. Executar como root para ver processos em `ss -p`.
**Regra de ouro:** só avance para a etapa N+1 quando a etapa N passar; uma falha em camada baixa explica as falhas acima dela.

| # | Objetivo da verificação | Comando Linux | Evidência esperada | Critério Passou / Falhou |
|--|----------|-----------|-----------|--------------|
| 1 | Interface de rede ativa | `ip -br link` | interface não-loopback com estado `UP` e flag `LOWER_UP` | **Passou:** ≥1 interface ≠ lo em UP. **Falhou:** todas DOWN (cabo, driver, link) |
| 2 | Endereço IPv4 válido | `ip -4 -br addr show scope global` | `ethX UP a.b.c.d/nn` | **Passou:** existe `inet` global. **Falhou:** sem IPv4 (ou só 169.254.x.x → DHCP falhou) |
| 3 | Pilha e endereço IPv6 | `test -d /proc/sys/net/ipv6; ip -6 addr` | `inet6 ... scope global` (e `fe80::` link-local) | **Passou:** existe `inet6` global. **Falhou:** sem IPv6 global ou pilha ausente |
| 4 | Rota default IPv4 | `ip route show default` | `default via <gw> dev <if>` | **Passou:** linha default presente. **Falhou:** ausente → só a rede local é alcançável |
| 5 | Rota default IPv6 | `ip -6 route show default` | `default via fe80::... dev <if>` | **Passou:** linha presente. **Falhou:** ausente |
| 6 | Decisão de encaminhamento | `ip route get 1.1.1.1` | `1.1.1.1 via <gw> dev <if> src <ip>` | **Passou:** contém `via`. **Falhou:** `Network is unreachable` |
| 7 | Gateway alcançável em L2 | `ip neigh show` | `<gw> lladdr xx:xx.. REACHABLE/STALE` | **Passou:** gw com MAC resolvido. **Falhou:** `FAILED`/`INCOMPLETE` |
| 8 | DNS configurado | `cat /etc/resolv.conf` | ≥1 linha `nameserver` | **Passou:** existe nameserver. **Falhou:** arquivo vazio/sem nameserver |
| 9 | Resolução DNS A | `dig +short A <alvo>` | lista de IPv4 | **Passou:** ≥1 registro A. **Falhou:** vazio / `SERVFAIL` / timeout |
| 10 | Resolução DNS AAAA | `dig +short AAAA <alvo>` | lista de IPv6 | **Passou:** ≥1 registro AAAA. **Falhou:** vazio |
| 11 | Resolução via NSS | `getent ahostsv4 <alvo>` | IPs do alvo (mesma visão das aplicações) | **Passou:** retorna IPs. **Falhou:** sem saída (problema em nsswitch/hosts) |
| 12 | Hostname definido e resolvível | `hostname; getent hosts $(hostname)` | nome do host + IP associado | **Passou:** nome resolve. **Falhou:** sem resolução (quebra sudo, logs, clusters) |
| 13 | Portas TCP em escuta | `ss -tlnp` | sockets `LISTEN` com processo | **Passou:** lista coerente com os serviços esperados. **Falhou:** serviço esperado ausente |
| 14 | Exposição de portas | `ss -Htln` filtrando bind `0.0.0.0`, `[::]` ou `*` | portas em todas as interfaces | **Passou:** cada porta exposta é justificada. **Falhou:** porta exposta sem justificativa |
| 15 | Conectividade TCP fim-a-fim | `timeout 5 bash -c '</dev/tcp/<alvo>/443'` | retorno 0 (handshake concluído) | **Passou:** exit 0. **Falhou:** timeout / `Connection refused` |

**Automação:** `runbook.sh` executa as 15 etapas e imprime `>> RESULTADO: PASSOU/FALHOU` por etapa e um resumo final, gerando um artefato auditável (`evidencia_runbook.txt`).
