#!/usr/bin/env bash
# Runbook de conectividade do host - executor automatizado
# Uso: sudo ./runbook.sh | tee evidencia_runbook.txt
ALVO=${1:-pypi.org}
pass=0; fail=0
etapa(){ echo; echo "=================================================================="; echo "ETAPA $1 - $2"; echo "Comando: $3"; echo "------------------------------------------------------------------"; }
res(){ if [ "$1" = 0 ]; then echo ">> RESULTADO: PASSOU ($2)"; pass=$((pass+1)); else echo ">> RESULTADO: FALHOU ($2)"; fail=$((fail+1)); fi; }
echo "Execucao: $(date -Is)  Host: $(hostname)  Kernel: $(uname -r)"

etapa 1 "Interfaces fisicas/logicas em estado UP" "ip -br link"
ip -br link; ip -br link | grep -v '^lo' | grep -q ' UP '; res $? "existe interface nao-loopback UP"

etapa 2 "Endereco IPv4 global atribuido" "ip -4 -br addr show scope global"
ip -4 -br addr show scope global; ip -4 addr show scope global | grep -q 'inet '; res $? "existe inet com scope global"

etapa 3 "Pilha IPv6 e enderecamento IPv6" "test -d /proc/sys/net/ipv6 ; ip -6 addr"
ls -d /proc/sys/net/ipv6 2>&1; ip -6 addr 2>&1 | sed 's/^/  /'; echo "(linhas acima vazias = nenhum endereco IPv6)"
ip -6 addr show scope global 2>/dev/null | grep -q 'inet6 '; res $? "existe inet6 com scope global"

etapa 4 "Rota default IPv4 presente" "ip route show default"
ip route show default; ip route show default | grep -q '^default via'; res $? "linha 'default via <gw>' presente"

etapa 5 "Rota default IPv6 presente" "ip -6 route show default"
ip -6 route show default 2>&1; ip -6 route show default 2>/dev/null | grep -q '^default'; res $? "linha 'default' IPv6 presente"

etapa 6 "Decisao de encaminhamento para destino externo" "ip route get 1.1.1.1"
ip route get 1.1.1.1; ip route get 1.1.1.1 | grep -q ' via '; res $? "kernel encaminha via gateway"

etapa 7 "Gateway alcancavel na camada 2 (ARP/neighbor)" "ip neigh show"
GW=$(ip route show default | awk '{print $3}'); ip neigh show; ip neigh show "$GW" | grep -Eq 'REACHABLE|STALE|DELAY|PERMANENT'; res $? "gateway $GW com entrada ARP valida"

etapa 8 "Servidores DNS configurados" "cat /etc/resolv.conf"
grep -v '^#' /etc/resolv.conf; grep -q '^nameserver' /etc/resolv.conf; res $? "ao menos um nameserver"

etapa 9 "Resolucao DNS (A) do alvo $ALVO" "dig +short A $ALVO"
dig +time=3 +tries=1 +short A "$ALVO"; [ -n "$(dig +time=3 +tries=1 +short A $ALVO)" ]; res $? "ao menos 1 registro A"

etapa 10 "Resolucao DNS (AAAA) do alvo $ALVO" "dig +short AAAA $ALVO"
dig +time=3 +tries=1 +short AAAA "$ALVO"; [ -n "$(dig +time=3 +tries=1 +short AAAA $ALVO)" ]; res $? "ao menos 1 registro AAAA"

etapa 11 "Resolucao via NSS (como as aplicacoes resolvem)" "getent ahostsv4 $ALVO"
getent ahostsv4 "$ALVO" | head -4; getent ahostsv4 "$ALVO" >/dev/null; res $? "getent retorna enderecos"

etapa 12 "Hostname definido e resolvivel localmente" "hostname ; getent hosts \$(hostname)"
echo "hostname=$(hostname)"; getent hosts "$(hostname)"; getent hosts "$(hostname)" >/dev/null; res $? "hostname resolve via /etc/hosts ou DNS"

etapa 13 "Portas TCP em escuta e processos" "ss -tlnp"
ss -tlnp; [ "$(ss -Htln | wc -l)" -gt 0 ]; res $? "ha sockets em LISTEN"

etapa 14 "Exposicao: portas TCP em escuta em todas as interfaces" "ss -Htln | awk '\$4 ~ /^(0.0.0.0|\\[::\\]|\\*):/'"
EXP=$(ss -Htln | awk '$4 ~ /^(0\.0\.0\.0|\[::\]|\*):/'); echo "${EXP:-(nenhuma)}"; echo "(criterio: informativo - PASSOU se a lista foi auditada; qualquer item exige justificativa)"; res 0 "auditada"

etapa 15 "Conectividade TCP fim-a-fim ate $ALVO:443" "timeout 5 bash -c '</dev/tcp/$ALVO/443'"
timeout 5 bash -c "</dev/tcp/$ALVO/443" && echo "conexao TCP 443 aberta"; res $? "handshake TCP concluido"

echo; echo "RESUMO: PASSOU=$pass FALHOU=$fail"
