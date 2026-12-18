"""Detecção do token A3 entre várias bibliotecas PKCS#11, sem hardware."""

import types

import pytest

from gerid_adapter import token


class FakeLib:
    def __init__(self, serials):
        self.serials = serials

    def getSlotList(self, tokenPresent=True):  # noqa: N802
        return list(range(len(self.serials)))

    def getTokenInfo(self, slot):  # noqa: N802
        return types.SimpleNamespace(serialNumber=self.serials[slot] + "  ")


@pytest.fixture
def libs(monkeypatch):
    available = {}

    def load(module):
        if module not in available:
            raise OSError("não instalada")
        return available[module]

    monkeypatch.setattr(token, "_load", load)
    monkeypatch.delenv("GERID_PKCS11_MODULE", raising=False)
    monkeypatch.setitem(token.CANDIDATE_MODULES, token.sys.platform, ["safesign", "safenet", "feitian"])
    return available


def test_usa_a_biblioteca_que_enxerga_o_token(libs):
    libs["safesign"] = FakeLib([])
    libs["feitian"] = FakeLib(["EP123"])
    module, lib, slot = token.detect()
    assert (module, lib, slot) == ("feitian", libs["feitian"], 0)


def test_mesmo_token_em_duas_bibliotecas_conta_uma_vez(libs):
    libs["safenet"] = FakeLib(["X1"])
    libs["feitian"] = FakeLib(["X1"])
    assert token.detect()[0] == "safenet"


def test_dois_tokens_diferentes_recusa(libs):
    libs["safesign"] = FakeLib(["A"])
    libs["feitian"] = FakeLib(["B"])
    with pytest.raises(RuntimeError, match="Mais de um token conectado \\(2\\)"):
        token.detect()


def test_nenhum_token_cita_as_bibliotecas_que_falharam(libs):
    libs["safesign"] = FakeLib([])
    with pytest.raises(RuntimeError, match="Nenhum token conectado.*safenet: não instalada"):
        token.detect()


def test_variavel_de_ambiente_aceita_lista(libs, monkeypatch):
    monkeypatch.setenv("GERID_PKCS11_MODULE", " outra ; feitian ")
    libs["feitian"] = FakeLib(["EP9"])
    libs["safesign"] = FakeLib(["IGNORADO"])
    assert token.configured_modules() == ["outra", "feitian"]
    assert token.detect()[0] == "feitian"


def test_modulo_explicito_tem_prioridade(libs):
    libs["safesign"] = FakeLib(["S1"])
    assert token.configured_modules("/caminho/lib.so") == ["/caminho/lib.so"]
