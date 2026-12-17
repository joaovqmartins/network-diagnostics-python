"""Protocolo de mensagens JSON sobre TCP com prefixo de tamanho.

Cada mensagem = 4 bytes (uint32 big-endian, tamanho do corpo) + corpo JSON em UTF-8.

Por que nao basta sock.recv(4096)? TCP e um FLUXO de bytes: nao preserva o limite
das mensagens. Uma resposta grande (ex.: lista de processos com dezenas de KB) chega
em varios recv(); um recv unico truncaria o JSON. Com o prefixo, o receptor sabe
exatamente quantos bytes ler e repete recv() ate completar (recv_exato).
"""
import json
import socket
import struct

CABECALHO = struct.Struct("!I")
MAX_MENSAGEM = 8 * 1024 * 1024          # protege contra tamanho absurdo/malicioso


def enviar(sock: socket.socket, obj) -> int:
    corpo = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    sock.sendall(CABECALHO.pack(len(corpo)) + corpo)
    return len(corpo)


def recv_exato(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        parte = sock.recv(min(65536, n - len(buf)))
        if not parte:
            raise ConnectionError("conexao encerrada no meio da mensagem")
        buf += parte
    return bytes(buf)


def receber(sock: socket.socket):
    cab = sock.recv(CABECALHO.size, socket.MSG_WAITALL)
    if not cab:
        return None                                  # par fechou a conexao
    (n,) = CABECALHO.unpack(cab)
    if n > MAX_MENSAGEM:
        raise ValueError(f"mensagem de {n} bytes excede o limite")
    return json.loads(recv_exato(sock, n))
