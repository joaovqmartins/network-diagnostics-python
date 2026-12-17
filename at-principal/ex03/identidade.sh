#!/usr/bin/env bash
set -u
ORIG=$(hostname); NOVO=jvm-dr4-at
cp -p /etc/hosts /etc/hosts.bak.at
trap 'hostname "$ORIG"; cp -p /etc/hosts.bak.at /etc/hosts' EXIT
echo "### PARTE 1 - HOSTNAME TEMPORARIO"
echo "[antes] hostname=$(hostname) | /proc/sys/kernel/hostname=$(cat /proc/sys/kernel/hostname) | uname -n=$(uname -n)"
echo "[antes] /etc/hostname (persistente) = $(cat /etc/hostname 2>/dev/null || echo '(inexistente)')"
echo "+ hostname $NOVO   (altera so o kernel/UTS; nao toca /etc/hostname -> some no reboot)"; hostname $NOVO
echo "[depois] hostname=$(hostname) | /proc/sys/kernel/hostname=$(cat /proc/sys/kernel/hostname) | uname -n=$(uname -n)"
echo "[depois] /etc/hostname (persistente) = $(cat /etc/hostname 2>/dev/null || echo '(inexistente)')"
echo "[depois] getent hosts $NOVO -> '$(getent hosts $NOVO)' (vazio: nome novo ainda nao resolvivel)"
echo
echo "### PARTE 2 - OVERRIDE CONTROLADO EM /etc/hosts"
echo "[antes] sha256 /etc/hosts = $(sha256sum /etc/hosts | cut -c1-16)"
echo "[antes] getent hosts pypi.org      -> $(getent hosts pypi.org | head -1)"
echo "[antes] getent hosts api.dr4.local -> '$(getent hosts api.dr4.local)'"
echo "[nsswitch] $(grep '^hosts:' /etc/nsswitch.conf)   (files antes de dns => /etc/hosts tem prioridade)"
printf '\n# AT-DR4 override temporario\n127.0.1.1 %s\n127.0.0.1 api.dr4.local\n198.51.100.20 pypi.org\n' "$NOVO" >> /etc/hosts
echo "+ entradas adicionadas:"; tail -4 /etc/hosts
echo "[override] getent hosts $NOVO     -> $(getent hosts $NOVO)"
echo "[override] getent hosts api.dr4.local -> $(getent hosts api.dr4.local)"
echo "[override] getent hosts pypi.org      -> $(getent hosts pypi.org)   (sequestra o DNS)"
echo "[override] dig +short pypi.org        -> $(dig +short pypi.org | head -1)   (dig ignora /etc/hosts: consulta DNS direto)"
echo "[override] curl -m3 http://pypi.org   -> $(curl -s -m3 -o /dev/null -w '%{remote_ip} %{http_code}' http://pypi.org 2>&1 || true)"
echo
echo "### PARTE 3 - REVERSAO"
cp -p /etc/hosts.bak.at /etc/hosts; hostname "$ORIG"; trap - EXIT
echo "[revertido] hostname=$(hostname)"
echo "[revertido] sha256 /etc/hosts = $(sha256sum /etc/hosts | cut -c1-16)  (igual ao inicial)"
echo "[revertido] getent hosts pypi.org      -> $(getent hosts pypi.org | head -1)"
echo "[revertido] getent hosts api.dr4.local -> '$(getent hosts api.dr4.local)'"
