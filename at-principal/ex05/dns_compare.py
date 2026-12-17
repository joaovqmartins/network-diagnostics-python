#!/usr/bin/env python3
"""Resolucao DNS com dnspython (A e AAAA) e comparacao com os IPs
efetivamente usados pelo curl (extraidos dos traces por parse_trace.py).

Uso: python3 dns_compare.py <dominio> trace1.txt [trace2.txt ...]
"""
import sys
import time

import dns.resolver
import dns.exception

from parse_trace import analisar


def resolver(dominio, tipo, res):
    t0 = time.perf_counter()
    try:
        resp = res.resolve(dominio, tipo, lifetime=5)
        ms = (time.perf_counter() - t0) * 1000
        ips = sorted(r.to_text() for r in resp)
        cadeia = [str(rr.name) + " " + dns.rdatatype.to_text(rr.rdtype) for rr in resp.response.answer]
        return {"ips": ips, "ttl": resp.rrset.ttl, "ms": round(ms, 1),
                "servidor": resp.nameserver, "cadeia": cadeia, "erro": None}
    except dns.resolver.NoAnswer:
        return {"ips": [], "erro": "NoAnswer (dominio existe, sem registro deste tipo)"}
    except dns.resolver.NXDOMAIN:
        return {"ips": [], "erro": "NXDOMAIN"}
    except dns.exception.Timeout:
        return {"ips": [], "erro": "Timeout"}


def main():
    dominio, traces = sys.argv[1], sys.argv[2:]
    res = dns.resolver.Resolver()          # usa /etc/resolv.conf
    print(f"Resolver(es) configurado(s): {res.nameservers}")
    registros = {}
    for tipo in ("A", "AAAA"):
        r = resolver(dominio, tipo, res)
        registros[tipo] = r
        if r["erro"]:
            print(f"{tipo:<4} {dominio}: {r['erro']}")
        else:
            print(f"{tipo:<4} {dominio}: {r['ips']}  TTL={r['ttl']}s  "
                  f"tempo={r['ms']}ms  servidor={r['servidor']}")
            print(f"     cadeia de resposta: {r['cadeia']}")

    dns_ips = set(registros["A"]["ips"]) | set(registros["AAAA"]["ips"])
    print("\n=== Comparacao DNS x IP efetivamente conectado pelo curl ===")
    usados = set()
    for tr in traces:
        for t in analisar(tr):
            ip = t["ip_remoto"]; usados.add(ip)
            familia = "IPv6" if ":" in ip else "IPv4"
            ok = "PRESENTE no DNS" if ip in dns_ips else "AUSENTE no DNS (!)"
            print(f"{tr:<26} {t['metodo']} {t['path']:<24} porta {t['porta']:<4} -> {ip} ({familia}) : {ok}")

    print("\n=== Conclusoes ===")
    print(f"IPs do DNS (A)        : {len(registros['A']['ips'])} -> {registros['A']['ips']}")
    print(f"IPs do DNS (AAAA)     : {len(registros['AAAA']['ips'])} -> {registros['AAAA']['ips'] or registros['AAAA']['erro']}")
    print(f"IPs usados pelo curl  : {sorted(usados)}")
    print(f"Todos os IPs usados pertencem ao conjunto DNS? {usados <= dns_ips}")
    print(f"IPs do DNS nao usados : {sorted(set(registros['A']['ips']) - usados)} "
          "(curl usa o primeiro endereco que conecta; os demais ficam como fallback)")


if __name__ == "__main__":
    main()
