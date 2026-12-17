#!/usr/bin/env python3
"""Analise dos logs estruturados do servidor HTTP + correlacao com o trafego capturado.
Uso: python3 analisar_logs.py acessos.jsonl [trafego_http.json]

Padrao anomalo definido (criterio objetivo):
  "VARREDURA": um mesmo IP gera >= 5 respostas 404 para caminhos DISTINTOS em uma
  janela deslizante de 10 segundos -> comportamento de enumeracao de rotas (scanner),
  e nao de usuario legitimo (que repete poucas rotas validas).
"""
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime

LIMIAR_404, JANELA_S = 5, 10

logs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
print(f"Total de requisicoes registradas: {len(logs)}")

print("\n[a] Endpoints mais acessados (caminho sem query):")
cont = Counter(r["endpoint"].split("?")[0] for r in logs)
for ep, n in cont.most_common(5):
    print(f"    {n:>3}x  {ep}")
print(f"    => MAIS ACESSADO: {cont.most_common(1)[0][0]} ({cont.most_common(1)[0][1]} acessos)")

print("\n[b] Metodos invalidos (501 = metodo desconhecido; 405 = metodo nao permitido no endpoint):")
for r in logs:
    if r["status"] in (405, 501):
        print(f"    {r['ts']}  {r['ip']}  {r['metodo']:<8} {r['endpoint']:<14} -> {r['status']}")

print(f"\n[c] Padrao anomalo 'VARREDURA' (>= {LIMIAR_404} x 404 distintos/IP em {JANELA_S}s):")
por_ip = defaultdict(list)
for r in logs:
    if r["status"] == 404:
        por_ip[r["ip"]].append((datetime.fromisoformat(r["ts"]), r["endpoint"]))
achou = False
for ip, evs in por_ip.items():
    evs.sort()
    for i in range(len(evs)):
        janela = [e for e in evs[i:] if (e[0] - evs[i][0]).total_seconds() <= JANELA_S]
        distintos = {e[1] for e in janela}
        if len(distintos) >= LIMIAR_404:
            achou = True
            print(f"    ALERTA: {ip} -> {len(distintos)} caminhos 404 distintos em "
                  f"{(janela[-1][0] - janela[0][0]).total_seconds():.2f}s: {sorted(distintos)}")
            break
if not achou:
    print("    nenhum IP atingiu o limiar")

print("\nDistribuicao de status:", dict(sorted(Counter(r["status"] for r in logs).items())))

if len(sys.argv) > 2:
    trafego = {t["porta_cliente"]: t for t in json.load(open(sys.argv[2]))}
    print("\n[coerencia] log do servidor x trafego capturado (chave = porta efemera do cliente):")
    ok = 0
    for r in logs:
        t = trafego.get(r["porta_cliente"])
        if not t:
            print(f"    :{r['porta_cliente']} ausente na captura"); continue
        coerente = t.get("status") == r["status"] and (r["metodo"] == "-" or t.get("metodo") == r["metodo"])
        ok += coerente
        if not coerente:
            print(f"    DIVERGENTE :{r['porta_cliente']} log={r['metodo']} {r['status']} rede={t}")
    print(f"    {ok}/{len(logs)} registros coerentes (mesmo metodo e status no log e no fio)")
