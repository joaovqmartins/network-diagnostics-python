"""Coleta de informacoes do sistema com psutil: uma funcao por opcao do menu.
Cada funcao devolve apenas dados serializaveis em JSON (dict/list/str/num)."""
import os
import platform
import socket
import time
from datetime import datetime

import psutil

GIB = 1024 ** 3


def _gib(x: float) -> float:
    return round(x / GIB, 2)


def cpus() -> dict:
    freq = psutil.cpu_freq()
    return {
        "modelo": platform.processor() or platform.machine(),
        "nucleos_fisicos": psutil.cpu_count(logical=False),
        "nucleos_logicos": psutil.cpu_count(logical=True),
        "frequencia_mhz": round(freq.current, 1) if freq else None,
        "uso_total_percent": psutil.cpu_percent(interval=1),
        "uso_por_nucleo_percent": psutil.cpu_percent(interval=None, percpu=True),
        "carga_media_1_5_15min": [round(x, 2) for x in os.getloadavg()],
    }


def memoria() -> dict:
    ram, swap = psutil.virtual_memory(), psutil.swap_memory()
    return {
        "ram": {"total_gib": _gib(ram.total), "disponivel_gib": _gib(ram.available),
                "usada_gib": _gib(ram.used), "uso_percent": ram.percent},
        "virtual_swap": {"total_gib": _gib(swap.total), "usada_gib": _gib(swap.used),
                         "uso_percent": swap.percent},
    }


def discos() -> list:
    saida = []
    for p in psutil.disk_partitions(all=False):
        try:
            u = psutil.disk_usage(p.mountpoint)
        except (PermissionError, OSError):
            continue
        saida.append({"dispositivo": p.device, "montagem": p.mountpoint, "sistema_arquivos": p.fstype,
                      "total_gib": _gib(u.total), "livre_gib": _gib(u.free), "uso_percent": u.percent})
    return saida


def processos(limite: int = 40) -> dict:
    lista = []
    for p in psutil.process_iter(["pid", "name", "username", "status", "memory_info"]):
        i = p.info
        mem = i["memory_info"].rss if i["memory_info"] else 0
        lista.append({"pid": i["pid"], "nome": i["name"], "usuario": i["username"],
                      "estado": i["status"], "memoria_mib": round(mem / 2**20, 1)})
    lista.sort(key=lambda x: x["memoria_mib"], reverse=True)
    return {"total_processos": len(lista), "exibindo": min(limite, len(lista)),
            "ordenado_por": "memoria (RSS)", "processos": lista[:limite]}


def top5_cpu(janela_s: float = 1.0) -> dict:
    """cpu_percent() de um processo compara dois instantes: a 1a chamada so 'zera o
    cronometro' (retorna 0.0). Por isso: amostra todos, espera a janela, amostra de novo.
    O valor e relativo a UM nucleo: um processo multithread pode passar de 100%
    (ate 100 x nucleos). Normalizamos tambem para % da maquina inteira."""
    procs = list(psutil.process_iter(["pid", "name"]))
    for p in procs:
        try:
            p.cpu_percent(None)
        except psutil.Error:
            pass
    time.sleep(janela_s)
    n = psutil.cpu_count()
    medidos = []
    for p in procs:
        try:
            uso = p.cpu_percent(None)
        except psutil.Error:            # processo terminou durante a janela
            continue
        medidos.append({"pid": p.info["pid"], "nome": p.info["name"],
                        "cpu_percent_1_nucleo": round(uso, 1),
                        "cpu_percent_maquina": round(uso / n, 1)})
    medidos.sort(key=lambda x: x["cpu_percent_1_nucleo"], reverse=True)
    return {"janela_s": janela_s, "nucleos_logicos": n, "top5": medidos[:5]}


def redes() -> list:
    stats, io = psutil.net_if_stats(), psutil.net_io_counters(pernic=True)
    familias = {socket.AF_INET: "IPv4", socket.AF_INET6: "IPv6", psutil.AF_LINK: "MAC"}
    saida = []
    for nome, enderecos in psutil.net_if_addrs().items():
        s, c = stats.get(nome), io.get(nome)
        saida.append({
            "interface": nome, "ativa": s.isup if s else None, "mtu": s.mtu if s else None,
            "enderecos": [{"familia": familias.get(e.family, str(e.family)), "endereco": e.address,
                           "mascara": e.netmask} for e in enderecos],
            "bytes_enviados": c.bytes_sent if c else 0, "bytes_recebidos": c.bytes_recv if c else 0,
        })
    return saida


def sistema() -> dict:
    """Opcao 7 (livre): identificacao do host, uptime, usuarios e conexoes TCP."""
    boot = psutil.boot_time()
    conexoes = psutil.net_connections(kind="tcp")
    return {
        "hostname": socket.gethostname(), "so": platform.system(), "kernel": platform.release(),
        "distribuicao": platform.freedesktop_os_release().get("PRETTY_NAME") if hasattr(platform, "freedesktop_os_release") else None,
        "arquitetura": platform.machine(), "python": platform.python_version(),
        "boot": datetime.fromtimestamp(boot).isoformat(timespec="seconds"),
        "uptime_h": round((time.time() - boot) / 3600, 2),
        "usuarios_logados": [u.name for u in psutil.users()],
        "tcp_em_escuta": sorted({c.laddr.port for c in conexoes if c.status == psutil.CONN_LISTEN}),
        "tcp_estabelecidas": sum(1 for c in conexoes if c.status == psutil.CONN_ESTABLISHED),
    }
