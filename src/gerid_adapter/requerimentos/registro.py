"""Registro local (sqlite) de cada caso: a tentativa fica gravada antes de qualquer POST.

Esquema e transições são o contrato com registros já gravados em clientes: não mude sem migração.
"""

import os
import sqlite3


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
