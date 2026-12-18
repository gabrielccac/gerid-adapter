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


def test_caminho_absoluto_inexistente_nem_e_carregado(libs, monkeypatch, tmp_path):
    present = tmp_path / "libpresente.so"
    present.write_bytes(b"")
    absent = str(tmp_path / "libausente.so")
    monkeypatch.setitem(token.CANDIDATE_MODULES, token.sys.platform, [absent, str(present)])
    loaded = []
    original = token._load

    def load(module):
        loaded.append(module)
        return original(module)

    monkeypatch.setattr(token, "_load", load)
    libs[str(present)] = FakeLib(["P1"])
    assert token.detect()[0] == str(present)
    assert loaded == [str(present)]


def test_caminho_inexistente_aparece_no_erro(libs, monkeypatch, tmp_path):
    absent = str(tmp_path / "libausente.so")
    monkeypatch.setitem(token.CANDIDATE_MODULES, token.sys.platform, [absent])
    with pytest.raises(RuntimeError, match="Não existem nesta máquina: .*libausente.so"):
        token.detect()


def test_opensc_e_o_ultimo_candidato_de_cada_plataforma():
    for platform in ("win32", "darwin", "linux"):
        modules = token.CANDIDATE_MODULES[platform]
        assert "opensc-pkcs11" in modules[-1]
        assert modules[0] == token.DEFAULT_MODULES[platform]
        assert len(modules) == len(set(modules))
