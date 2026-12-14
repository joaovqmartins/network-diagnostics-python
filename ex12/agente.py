#!/usr/bin/env python3
"""Agente local de diagnostico e observabilidade (servico TCP, socket puro).

Protocolo: o cliente envia UMA linha JSON (<= 4 KiB, terminada em \\n); o agente
responde UMA linha JSON com o relatorio e fecha a conexao.

  {"acao": "diagnostico", "token": "<segredo>",
   "modulos": ["hostname","enderecos","rota","portas","processos","testes_tcp",
               "dns","varredura","captura"],          # opcional (padrao: todos)
   "dominio": "pypi.org", "portas": "1-1024", "captura_s": 3}
  {"acao": "ping", "token": "<segredo>"}

Seguranca/controle:
  - bind padrao em 127.0.0.1; token compartilhado (variavel AGENTE_TOKEN) comparado
    em tempo constante (hmac.compare_digest);
  - validacao de todos os parametros (acao, modulos, dominio por regex, faixa de
    portas <= 1024 portas, captura 1..5 s, tamanho da requisicao);
  - limitacao de escopo: varredura SOMENTE em 127.0.0.1; captura SOMENTE em lo, com
    filtro e tempo maximo;
  - timeouts: leitura da requisicao (5 s), DNS (3 s), connect_ex (0.3 s), modulo;
  - no maximo 4 diagnosticos simultaneos (semaforo);
  - falha de um modulo nao derruba o relatorio: vira {"erro": ...} e status "parcial";
  - sockets sempre encerrados (try/finally + shutdown).
Uso: AGENTE_TOKEN=segredo python3 agente.py [--bind 127.0.0.1] [--porta 9500]
"""
import argparse
import hmac
import ipaddress
import json
import os
import re
import socket
import subprocess
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import dns.exception
import dns.resolver
from scapy.all import IP, TCP, sniff

MAX_REQ = 4096
TIMEOUT_LEITURA = 5.0
MODULOS = ["hostname", "enderecos", "rota", "portas", "processos", "testes_tcp",
           "dns", "varredura", "captura"]
RE_DOMINIO = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")
TOKEN = os.environ.get("AGENTE_TOKEN", "")
vagas = threading.BoundedSemaphore(4)


def log(**ev):
    print(json.dumps({"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), **ev},
                     ensure_ascii=False), flush=True)


class ErroValidacao(Exception):
    pass


# ----------------------------------------------------------------- validacao
def validar(req):
    if not isinstance(req, dict):
        raise ErroValidacao("requisicao deve ser um objeto JSON")
    if not TOKEN or not hmac.compare_digest(str(req.get("token", "")), TOKEN):
        raise ErroValidacao("token ausente ou invalido")
    acao = req.get("acao")
    if acao not in ("diagnostico", "ping"):
        raise ErroValidacao(f"acao invalida: {acao!r} (use 'diagnostico' ou 'ping')")
    p = {"acao": acao}
    if acao == "ping":
        return p
    mods = req.get("modulos", MODULOS)
    if not isinstance(mods, list) or not mods or any(m not in MODULOS for m in mods):
        raise ErroValidacao(f"modulos invalidos: {mods!r}; permitidos: {MODULOS}")
    p["modulos"] = list(dict.fromkeys(mods))
    dominio = req.get("dominio", "pypi.org")
    if not isinstance(dominio, str) or not RE_DOMINIO.match(dominio):
        raise ErroValidacao(f"dominio invalido: {dominio!r}")
    p["dominio"] = dominio
    faixa = str(req.get("portas", "1-1024"))
    m = re.fullmatch(r"(\d{1,5})-(\d{1,5})", faixa)
    if not m:
        raise ErroValidacao(f"faixa de portas invalida: {faixa!r} (formato N-M)")
    ini, fim = int(m.group(1)), int(m.group(2))
    if not (1 <= ini <= fim <= 65535) or fim - ini + 1 > 1024:
        raise ErroValidacao(f"faixa {faixa} fora do limite (1..65535, no maximo 1024 portas)")
    p["portas"] = (ini, fim)
    if "alvo" in req and req["alvo"] != "127.0.0.1":
        raise ErroValidacao(f"alvo {req['alvo']!r} fora do escopo: varredura apenas em 127.0.0.1")
    cap = req.get("captura_s", 3)
    if not isinstance(cap, (int, float)) or not (1 <= cap <= 5):
        raise ErroValidacao(f"captura_s deve estar entre 1 e 5 (recebido {cap!r})")
    p["captura_s"] = cap
    return p


# ---------------------------------------------------------------- coletores
def c_hostname(_):
    return {"hostname": socket.gethostname(), "fqdn": socket.getfqdn()}


def c_enderecos(_):
    dados = json.loads(subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True,
                                      timeout=3).stdout)
    v4, v6 = [], []
    for itf in dados:
        for a in itf.get("addr_info", []):
            item = {"iface": itf["ifname"], "endereco": f"{a['local']}/{a['prefixlen']}",
                    "escopo": a.get("scope")}
            (v4 if a["family"] == "inet" else v6).append(item)
    obs = None if os.path.isdir("/proc/sys/net/ipv6") else "pilha IPv6 ausente no kernel"
    return {"ipv4": v4, "ipv6": v6, "obs_ipv6": obs}


def c_rota(_):
    r = json.loads(subprocess.run(["ip", "-j", "route", "show", "default"], capture_output=True,
                                  text=True, timeout=3).stdout)
    return {"default_ipv4": [{"gateway": x.get("gateway"), "dev": x.get("dev")} for x in r]}


def _inode_para_processo():
    mapa = {}
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            nome = open(f"/proc/{pid}/comm").read().strip()
            for fd in os.listdir(f"/proc/{pid}/fd"):
                alvo = os.readlink(f"/proc/{pid}/fd/{fd}")
                if alvo.startswith("socket:["):
                    mapa[alvo[8:-1]] = {"pid": int(pid), "processo": nome}
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
    return mapa


def _escuta():
    """Le /proc/net/tcp diretamente (estado 0A = LISTEN)."""
    res = []
    for arq in ("/proc/net/tcp", "/proc/net/tcp6"):
        if not os.path.exists(arq):
            continue
        for linha in open(arq).readlines()[1:]:
            c = linha.split()
            if c[3] != "0A":
                continue
            ip_hex, porta_hex = c[1].split(":")
            if len(ip_hex) == 8:
                ip = str(ipaddress.IPv4Address(bytes.fromhex(ip_hex)[::-1]))
            else:
                ip = str(ipaddress.IPv6Address(b"".join(bytes.fromhex(ip_hex[i:i + 8])[::-1]
                                                       for i in range(0, 32, 8))))
            res.append({"bind": ip, "porta": int(porta_hex, 16), "inode": c[9]})
    return sorted(res, key=lambda x: x["porta"])


def c_portas(_):
    return [{"bind": e["bind"], "porta": e["porta"],
             "exposta": e["bind"] not in ("127.0.0.1", "::1")} for e in _escuta()]


def c_processos(_):
    mapa = _inode_para_processo()
    return [{"porta": e["porta"], "bind": e["bind"],
             **mapa.get(e["inode"], {"pid": None, "processo": "(fora do namespace)"})}
            for e in _escuta()]


def c_testes_tcp(_):
    res = []
    for porta in sorted({e["porta"] for e in _escuta()}):
        s = socket.socket(); s.settimeout(0.5)
        t0 = time.perf_counter()
        try:
            rc = s.connect_ex(("127.0.0.1", porta))
        finally:
            s.close()
        res.append({"porta": porta, "resultado": "aceitou" if rc == 0 else os.strerror(rc),
                    "ms": round((time.perf_counter() - t0) * 1000, 2)})
    return res


def c_dns(p):
    r = dns.resolver.Resolver(); r.lifetime = 3.0
    out = {"dominio": p["dominio"], "servidores": r.nameservers}
    for tipo in ("A", "AAAA"):
        try:
            resp = r.resolve(p["dominio"], tipo)
            out[tipo] = {"ips": sorted(x.to_text() for x in resp), "ttl": resp.rrset.ttl}
        except dns.resolver.NoAnswer:
            out[tipo] = {"ips": [], "obs": "NoAnswer"}
        except dns.resolver.NXDOMAIN:
            out[tipo] = {"ips": [], "obs": "NXDOMAIN"}
        except dns.exception.Timeout:
            out[tipo] = {"ips": [], "obs": "timeout"}
    return out


def c_varredura(p):
    ini, fim = p["portas"]
    abertas = []
    t0 = time.perf_counter()
    for porta in range(ini, fim + 1):
        s = socket.socket(); s.settimeout(0.3)
        try:
            if s.connect_ex(("127.0.0.1", porta)) == 0:
                abertas.append(porta)
        finally:
            s.close()
    return {"alvo": "127.0.0.1", "faixa": f"{ini}-{fim}", "metodo": "connect_ex",
            "abertas": abertas, "testadas": fim - ini + 1,
            "duracao_s": round(time.perf_counter() - t0, 2)}


def c_captura(p, resultado):
    """Roda em paralelo aos demais modulos: observa o proprio trafego do diagnostico."""
    pkts = sniff(iface="lo", filter="tcp and not port 38205 and not port 28471 and not port 36531",
                 timeout=p["captura_s"])
    vistos, uni = set(), []
    for x in pkts:
        if IP in x and TCP in x:
            k = (x[IP].src, x[TCP].sport, x[TCP].dport, x[TCP].seq, int(x[TCP].flags))
            if k not in vistos:
                vistos.add(k); uni.append(x)
    flags = Counter(str(x[TCP].flags) for x in uni)
    destinos = Counter(x[TCP].dport for x in uni if x[TCP].flags == "S")
    resultado["captura"] = {"iface": "lo", "filtro": "tcp (exclui portas do ambiente)",
                            "duracao_s": p["captura_s"], "pacotes": len(uni), "flags": dict(flags),
                            "syn_portas_distintas": len(destinos),
                            "top_destinos_syn": destinos.most_common(5)}


COLETORES = {"hostname": c_hostname, "enderecos": c_enderecos, "rota": c_rota,
             "portas": c_portas, "processos": c_processos, "testes_tcp": c_testes_tcp,
             "dns": c_dns, "varredura": c_varredura}


def diagnosticar(p):
    t0 = time.perf_counter()
    rel = {"agente": "dr4-diag/1.0", "gerado_em": datetime.now(timezone.utc).isoformat(),
           "parametros": {**p, "portas": f"{p['portas'][0]}-{p['portas'][1]}"}, "dados": {},
           "erros": {}}
    cap = None
    if "captura" in p["modulos"]:
        cap = threading.Thread(target=lambda: _seguro(rel, "captura", c_captura, p, rel["dados"]))
        cap.start(); time.sleep(0.3)
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = {m: ex.submit(COLETORES[m], p) for m in p["modulos"] if m != "captura"}
        for m, f in futs.items():
            try:
                rel["dados"][m] = f.result(timeout=10)
            except Exception as e:
                rel["erros"][m] = f"{type(e).__name__}: {e}"
    if cap:
        cap.join(p["captura_s"] + 3)
    rel["status"] = "ok" if not rel["erros"] else "parcial"
    rel["duracao_s"] = round(time.perf_counter() - t0, 2)
    return rel


def _seguro(rel, nome, fn, *a):
    try:
        fn(*a)
    except Exception as e:
        rel["erros"][nome] = f"{type(e).__name__}: {e}"


# ------------------------------------------------------------------- servidor
def ler_linha(conn):
    buf = b""
    while b"\n" not in buf:
        parte = conn.recv(1024)
        if not parte:
            break
        buf += parte
        if len(buf) > MAX_REQ:
            raise ErroValidacao(f"requisicao excede {MAX_REQ} bytes")
    return buf.split(b"\n", 1)[0]


def atender(conn, end):
    cli = f"{end[0]}:{end[1]}"
    conn.settimeout(TIMEOUT_LEITURA)
    t0 = time.perf_counter()
    try:
        if not vagas.acquire(blocking=False):
            resp = {"status": "erro", "codigo": "OCUPADO", "detalhe": "limite de diagnosticos simultaneos"}
        else:
            try:
                bruto = ler_linha(conn)
                try:
                    req = json.loads(bruto)
                except json.JSONDecodeError as e:
                    raise ErroValidacao(f"JSON malformado: {e.msg}")
                p = validar(req)
                resp = {"status": "ok", "pong": True} if p["acao"] == "ping" else diagnosticar(p)
            finally:
                vagas.release()
    except ErroValidacao as e:
        resp = {"status": "erro", "codigo": "REQUISICAO_INVALIDA", "detalhe": str(e)}
    except socket.timeout:
        resp = {"status": "erro", "codigo": "TIMEOUT", "detalhe": f"nenhuma requisicao completa em {TIMEOUT_LEITURA}s"}
    except Exception as e:
        resp = {"status": "erro", "codigo": "FALHA_INTERNA", "detalhe": type(e).__name__}
    try:
        conn.sendall((json.dumps(resp, ensure_ascii=False) + "\n").encode())
        conn.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    finally:
        conn.close()
    log(evento="atendimento", cliente=cli, status=resp.get("status"), codigo=resp.get("codigo"),
        detalhe=resp.get("detalhe"), duracao_s=round(time.perf_counter() - t0, 2))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--porta", type=int, default=9500)
    a = ap.parse_args()
    if not TOKEN:
        raise SystemExit("defina AGENTE_TOKEN (o agente nao sobe sem autenticacao)")
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((a.bind, a.porta)); srv.listen(16)
    log(evento="agente_iniciado", endereco=f"{a.bind}:{a.porta}")
    try:
        while True:
            c, e = srv.accept()
            threading.Thread(target=atender, args=(c, e), daemon=True).start()
    except KeyboardInterrupt:
        log(evento="agente_encerrado")
    finally:
        srv.close()


if __name__ == "__main__":
    main()
