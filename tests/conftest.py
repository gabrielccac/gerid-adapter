"""Configuração comum dos testes."""

import pytest


@pytest.fixture(autouse=True)
def _sem_espera_do_limitador(monkeypatch):
    """Os testes usam transportes falsos: o limitador de ritmo do portal não precisa esperar.

    Os testes do próprio limitador injetam intervalo, relógio e `dormir` explicitamente.
    """
    monkeypatch.setenv("GERID_API_MIN_INTERVAL", "0")
