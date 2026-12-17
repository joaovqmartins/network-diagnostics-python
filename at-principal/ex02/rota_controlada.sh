#!/usr/bin/env bash
# Alteracao controlada de rota: snapshot -> add /32 -> validar -> rollback -> diff
set -u
DEST=198.51.100.10/32   # TEST-NET-2 (RFC 5737): nao roteavel na Internet, sem impacto
GW=$(ip route show default | awk '{print $3}'); DEV=$(ip route show default | awk '{print $5}')
echo "### [1] Estado ORIGINAL (ip route)"; ip route | tee /tmp/rotas_antes.txt
echo; echo "Rota default : $(ip route show default)"
echo "Interface    : $DEV"
echo "Rotas especificas (nao-default):"; ip route | grep -v '^default'
echo; echo "### [2] Decisao do kernel ANTES para 198.51.100.10"; ip route get 198.51.100.10
trap 'ip route del $DEST 2>/dev/null' EXIT   # rollback garantido mesmo em erro
echo; echo "### [3] Adicionando rota de escopo restrito"
echo "+ ip route add $DEST dev $DEV scope link metric 50"; ip route add $DEST dev $DEV scope link metric 50
echo; echo "### [4] Tabela APOS a alteracao"; ip route
echo; echo "### [5] Decisao do kernel APOS (longest prefix match)"; ip route get 198.51.100.10
echo "Diff antes/depois:"; diff /tmp/rotas_antes.txt <(ip route)
echo; echo "### [6] Rollback"; echo "+ ip route del $DEST"; ip route del $DEST; trap - EXIT
echo; echo "### [7] Tabela apos rollback"; ip route | tee /tmp/rotas_depois.txt
if diff -q /tmp/rotas_antes.txt /tmp/rotas_depois.txt >/dev/null; then echo ">> ROLLBACK OK: tabela identica ao estado original (diff vazio)"; else echo ">> ROLLBACK DIVERGENTE"; diff /tmp/rotas_antes.txt /tmp/rotas_depois.txt; fi
