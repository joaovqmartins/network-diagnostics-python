#!/usr/bin/env bash
set -u
CFG=/etc/ssh/sshd_config; BAK=$CFG.bak.$(date +%Y%m%d%H%M%S)
SSHOPT="-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/tmp/kh_dr4 -o ConnectTimeout=5"
echo "########## PARTE 1 - VALIDACAO DO SERVICO ##########"
echo "### a) Estado do servico"; service ssh status; echo "pgrep: $(pgrep -a sshd | head -2 | tr '\n' ';')"
echo; echo "### b) Porta em escuta"; ss -tlnp 'sport = :22'
echo; echo "### c) Processo associado"; lsof -nP -iTCP:22 -sTCP:LISTEN; P=$(pgrep -o sshd); ps -o pid,ppid,user,etime,args -p $P
echo; echo "### Conexao remota controlada (chave ed25519, usuario sem privilegio 'aluno')"
ssh $SSHOPT -i /root/.ssh/id_dr4 aluno@127.0.0.1 'echo "[remoto] whoami=$(whoami) host=$(hostname) date=$(date -Is)"; echo "[remoto] SSH_CONNECTION=$SSH_CONNECTION"; uname -sr; sleep 2' &
sleep 1; echo "[local, durante a sessao] ss -tnp sport/dport 22:"; ss -tnp '( sport = :22 or dport = :22 )' | grep -v LISTEN; wait
echo; echo "########## PARTE 2 - ALTERACAO MINIMA E REVERSIVEL ##########"
echo "### Linha base: autenticacao por senha ACEITA?"
sshpass -p 'Dr4-Lab!2026' ssh $SSHOPT -o PreferredAuthentications=password -o PubkeyAuthentication=no aluno@127.0.0.1 'echo "[remoto] login por SENHA ok: $(whoami)"' 2>&1
echo "Metodos anunciados pelo servidor: $(ssh $SSHOPT -o PreferredAuthentications=none -o BatchMode=yes aluno@127.0.0.1 true 2>&1 | grep -o 'Permission denied (.*)')"
echo; echo "### a) Backup do arquivo"; cp -p $CFG $BAK; ls -l $CFG $BAK; sha256sum $CFG $BAK | cut -c1-16
echo; echo "### b) Alteracao: PasswordAuthentication no (drop-in de 1 linha no proprio arquivo)"
sed -i 's/^#\?PasswordAuthentication .*/PasswordAuthentication no/' $CFG; grep -q '^PasswordAuthentication no' $CFG || echo 'PasswordAuthentication no' >> $CFG
diff -u $BAK $CFG
echo "Validacao de sintaxe antes de aplicar: sshd -t -> $(sshd -t && echo OK)"
sshd -T 2>/dev/null | grep -i '^passwordauthentication'
service ssh reload
sleep 1
echo; echo "### c) Efeito observado"
sshpass -p 'Dr4-Lab!2026' ssh $SSHOPT -o PreferredAuthentications=password -o PubkeyAuthentication=no aluno@127.0.0.1 'echo nao deveria logar' 2>&1
echo "Metodos anunciados pelo servidor: $(ssh $SSHOPT -o PreferredAuthentications=none -o BatchMode=yes aluno@127.0.0.1 true 2>&1 | grep -o 'Permission denied (.*)')"
ssh $SSHOPT -i /root/.ssh/id_dr4 aluno@127.0.0.1 'echo "[remoto] login por CHAVE continua ok: $(whoami)"'
echo; echo "### d) Rollback planejado: restaurar backup -> sshd -t -> reload -> revalidar"
cp -p $BAK $CFG; echo "sshd -t -> $(sshd -t && echo OK)"; service ssh reload; sleep 1
echo "diff backup x atual: '$(diff $BAK $CFG)' (vazio = identico)"
sshpass -p 'Dr4-Lab!2026' ssh $SSHOPT -o PreferredAuthentications=password -o PubkeyAuthentication=no aluno@127.0.0.1 'echo "[remoto] apos rollback login por SENHA voltou: $(whoami)"' 2>&1
