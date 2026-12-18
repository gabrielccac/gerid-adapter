"""Registro local (sqlite) de cada caso: a tentativa fica gravada antes de qualquer POST.

Esquema e transições são o contrato com registros já gravados em clientes: não mude sem migração.
"""

import os
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path


class Registro:
    """A tentativa fica gravada antes de qualquer POST que altere o processo."""

    def __init__(self, pasta):
        self.pasta = pasta
        pasta.mkdir(mode=0o700, parents=True, exist_ok=True)
        arquivo = pasta / "registro.sqlite3"
        fd = os.open(arquivo, os.O_CREAT | os.O_WRONLY, 0o600)
        os.close(fd)
        self.db = sqlite3.connect(arquivo)
        self.db.row_factory = sqlite3.Row
        self.db.execute("""CREATE TABLE IF NOT EXISTS casos (
            caso TEXT PRIMARY KEY, entrada TEXT NOT NULL, confirmacao TEXT NOT NULL,
            estado TEXT NOT NULL, protocolo TEXT)""")

    def close(self):
        self.db.close()

    def ler(self, caso):
        return self.db.execute("SELECT * FROM casos WHERE caso = ?", (caso,)).fetchone()

    def salvar_preparo(self, caso, fingerprint, confirmacao):
        """Grava (ou troca) o preparo; recusa se o caso já saiu de `preparado`."""
        with self.db:
            return self.db.execute("""INSERT INTO casos VALUES (?, ?, ?, 'preparado', NULL)
                ON CONFLICT(caso) DO UPDATE SET entrada=excluded.entrada,
                confirmacao=excluded.confirmacao WHERE casos.estado='preparado'""",
                (caso, fingerprint, confirmacao)).rowcount == 1

    def mover(self, caso, confirmacao, anterior, novo, protocolo=None):
        """Transição atômica: só uma execução consegue sair de `anterior`."""
        with self.db:
            return self.db.execute("""UPDATE casos SET estado=?, protocolo=COALESCE(?, protocolo)
                WHERE caso=? AND confirmacao=? AND estado=?""",
                (novo, protocolo, caso, confirmacao, anterior)).rowcount == 1


_TRAVAS = {}  # arquivo da trava -> threading.Lock (threads do mesmo processo)
_TRAVAS_GUARDA = threading.Lock()


@contextmanager
def trava(pasta, caso):
    """Uma execução por caso, sem esperar: entre threads do MCP e entre processos (MCP x CLI).

    Devolve True a quem obteve a trava e False a quem chegou durante outra execução do mesmo
    caso; quem recebe False não deve tocar no portal. A trava cai sozinha se o processo morrer.
    """
    pasta_travas = Path(pasta) / "travas"
    pasta_travas.mkdir(mode=0o700, parents=True, exist_ok=True)
    arquivo = (pasta_travas / f"{caso}.lock").resolve()
    with _TRAVAS_GUARDA:
        local = _TRAVAS.setdefault(str(arquivo), threading.Lock())
    if not local.acquire(blocking=False):
        yield False
        return
    try:
        with open(arquivo, "a+b") as handle:
            if not _travar(handle):
                yield False
                return
            try:
                yield True
            finally:
                _destravar(handle)
    finally:
        local.release()


def _travar(handle):
    try:
        import fcntl
    except ImportError:
        import msvcrt

        handle.seek(0)
        try:
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            return False
        return True
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    return True


def _destravar(handle):
    try:
        import fcntl
    except ImportError:
        import msvcrt

        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        return
    fcntl.flock(handle, fcntl.LOCK_UN)
