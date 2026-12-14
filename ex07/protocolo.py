"""Protocolo DR4-FRAME: framing por prefixo de tamanho sobre TCP.

Cabecalho fixo de 11 bytes (big-endian / network order):
    +-------+-----+-------------+-------------+
    | MAGIC | VER | LEN (uint32)| CRC32       |
    | 2 B   | 1 B | 4 B         | 4 B         |
    +-------+-----+-------------+-------------+
    MAGIC = b"DR", VER = 1, LEN = tamanho do payload, CRC32 = zlib.crc32(payload)

- MAGIC/VER permitem detectar dessincronizacao do fluxo (quando o tamanho
  declarado e MENOR que o enviado, os bytes excedentes viram um "cabecalho"
  invalido na proxima leitura).
- CRC32 detecta payload truncado/corrompido.
- LEN maior que MAX_PAYLOAD e rejeitado antes de alocar memoria.
"""
import json
import socket
import struct
import zlib

MAGIC = b"DR"
VERSAO = 1
HDR = struct.Struct("!2sBII")      # 2+1+4+4 = 11 bytes
MAX_PAYLOAD = 64 * 1024


class ErroFraming(Exception):
    def __init__(self, codigo, **detalhes):
        super().__init__(codigo)
        self.codigo = codigo
        self.detalhes = detalhes


def montar_frame(payload: bytes, len_declarado=None, crc=None) -> bytes:
    """Monta um frame. len_declarado/crc permitem forjar frames invalidos (testes)."""
    n = len(payload) if len_declarado is None else len_declarado
    c = zlib.crc32(payload) if crc is None else crc
    return HDR.pack(MAGIC, VERSAO, n, c) + payload


def recv_exato(sock: socket.socket, n: int) -> bytes:
    """Le exatamente n bytes (TCP nao preserva fronteiras: recv pode devolver menos).
    Retorna menos que n somente se o par fechar/timeout; o chamador valida."""
    buf = bytearray()
    while len(buf) < n:
        try:
            parte = sock.recv(n - len(buf))
        except socket.timeout:
            break
        if not parte:
            break
        buf += parte
    return bytes(buf)


def ler_frame(sock: socket.socket):
    """Le um frame completo. Retorna (payload, info) ou None em EOF limpo."""
    cab = recv_exato(sock, HDR.size)
    if not cab:
        return None
    if len(cab) < HDR.size:
        raise ErroFraming("CABECALHO_INCOMPLETO", recebido=len(cab), esperado=HDR.size)
    magic, ver, n, crc = HDR.unpack(cab)
    if magic != MAGIC or ver != VERSAO:
        raise ErroFraming("FLUXO_DESSINCRONIZADO", magic=magic.hex(), versao=ver,
                          bytes_lidos=cab.hex())
    if n > MAX_PAYLOAD:
        raise ErroFraming("TAMANHO_EXCEDE_MAXIMO", declarado=n, maximo=MAX_PAYLOAD)
    payload = recv_exato(sock, n)
    if len(payload) != n:
        raise ErroFraming("TAMANHO_INCONSISTENTE", declarado=n, recebido=len(payload))
    if zlib.crc32(payload) != crc:
        raise ErroFraming("CRC_INVALIDO", declarado=n, recebido=len(payload),
                          crc_declarado=crc, crc_calculado=zlib.crc32(payload))
    return payload, {"declarado": n, "recebido": len(payload)}


def enviar_json(sock, obj):
    sock.sendall(montar_frame(json.dumps(obj, ensure_ascii=False).encode()))
