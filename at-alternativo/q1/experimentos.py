#!/usr/bin/env python3
"""Executa cada versao N vezes (processos separados, via subprocess) e grava resultados.csv.
Configuracoes: as 3 versoes pedidas (mono, 64 threads, 1 processo por CPU) e duas
comparacoes justas com o MESMO numero de workers (2 e 64) para isolar o efeito
thread x processo do efeito 'quantidade de workers'."""
import csv, re, subprocess, sys, statistics
REDE, N = "10.2.12.0/24", int(sys.argv[1]) if len(sys.argv) > 1 else 3
CONFIGS = [("Monothread", "scanner_monothread.py", 1), ("Multithread", "scanner_multithread.py", 64),
           ("Multiprocessos", "scanner_multiprocessos.py", 2), ("Multithread", "scanner_multithread.py", 2),
           ("Multiprocessos", "scanner_multiprocessos.py", 64)]
linhas = []
for versao, script, w in CONFIGS:
    for i in range(1, N + 1):
        out = subprocess.run(["python3", script, REDE, str(w)], capture_output=True, text=True).stdout
        t = float(re.search(r"Tempo total: ([\d.]+)", out).group(1)); h = int(re.search(r"Hosts ativos: (\d+)", out).group(1))
        linhas.append({"versao": versao, "workers": w, "execucao": i, "tempo_s": t, "hosts_ativos": h})
        print(f"{versao:<15} workers={w:<3} exec {i}: {t:8.2f} s  hosts={h}", flush=True)
with open("resultados.csv", "w", newline="") as f:
    wr = csv.DictWriter(f, fieldnames=linhas[0].keys()); wr.writeheader(); wr.writerows(linhas)
base = statistics.mean(l["tempo_s"] for l in linhas if l["versao"] == "Monothread")
print(f"\n{'Configuracao':<28}{'media (s)':>10}{'desvio':>9}{'speedup':>9}{'reducao':>9}")
for versao, _, w in CONFIGS:
    ts = [l["tempo_s"] for l in linhas if l["versao"] == versao and l["workers"] == w]
    m = statistics.mean(ts)
    print(f"{versao + f' ({w})':<28}{m:>10.2f}{statistics.stdev(ts):>9.2f}{base / m:>8.2f}x{(1 - m / base) * 100:>8.1f}%")
