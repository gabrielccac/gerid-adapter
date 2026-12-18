"""Motor de requerimentos direto: transições, concorrência, reconciliação e comprovante. Sem rede."""

import json
import sqlite3
import typing
from contextlib import closing

import pytest

from gerid_adapter.requerimentos import motor
from gerid_adapter.requerimentos.portal import Pendencias, PortalCadastro
from gerid_adapter.requerimentos.registro import Registro
from gerid_adapter.requerimentos.servicos import SERVICOS
from gerid_adapter.requerimentos.servicos.formulario import SIGLAS
from gerid_adapter.requerimentos.servicos.formulario import Caso as CasoFormulario
from tests.test_caracterizacao_requerimentos import (
    CASO_ID, PROTOCOLO, TOKEN, PortalHttp, resposta,
)
from tests.test_caracterizacao_requerimentos import SERVICOS as CENARIOS

SIGLAS_TODAS = list(SERVICOS)


class Portal(PortalHttp):
    """Portal simulado com ganchos por rota, para observar o registro no meio do fluxo."""

    def __init__(self, sigla):
        super().__init__(sigla)
        self.antes = {}  # trecho final da rota -> função chamada antes de responder
        self.trocar = {}  # trecho final da rota de POST -> resposta no lugar da simulada

    def __call__(self, url, payload, headers=None):
        for trecho, gancho in self.antes.items():
            if url.split("?")[0].endswith(trecho):
                gancho(payload)
        for trecho, dados in self.trocar.items():
            if url.split("?")[0].endswith(trecho):
                self.registrar("POST", url, headers, payload)
                self.criado = self.criado or trecho == "/cadastro/requerimento"
                return resposta(dados)
        return super().__call__(url, payload, headers)

    def get(self, url, cookies=None, referer=None, headers=None):
        for trecho, gancho in self.antes.items():
            if url.split("?")[0].endswith(trecho):
                gancho(None)
        return super().get(url, cookies, referer, headers)

    def posts(self, trecho):
        return [c for c in self.chamadas if c["metodo"] == "POST" and c["url"].split("?")[0].endswith(trecho)]


class Fluxo:
    def __init__(self, sigla, tmp_path, **mudancas):
        self.definicao = SERVICOS[sigla]
        self.portal = Portal(sigla)
        self.api = PortalCadastro(TOKEN, transport=self.portal, poster=self.portal)
        pasta = tmp_path / "caso"
        pasta.mkdir()
        (pasta / "representacao.pdf").write_bytes(b"%PDF-1.4\nFicticio")
        dados = {"caso_id": CASO_ID, **json.loads(json.dumps(CENARIOS[sigla]["caso"])), "idLocal": 42,
                 "idOrgaoPagador": 801 if CENARIOS[sigla]["orgao_pagador"] else None, **mudancas}
        self.caso = self.definicao.modelo.model_validate({k: v for k, v in dados.items() if v is not None})
        self.registro = Registro(tmp_path / "registro")
        self.arquivos, _, self.fingerprint = motor.entrada(self.definicao, self.caso, pasta)
        self.chave = str(self.caso.caso_id)

    def preparar(self):
        preparo = motor.preparar(self.definicao, self.api, self.caso, self.arquivos, self.fingerprint)
        assert self.registro.salvar_preparo(self.chave, self.fingerprint, preparo.confirmacao)
        self.confirmacao = preparo.confirmacao
        return preparo

    def protocolar(self, reconciliacao=None, confirmacao=None):
        return motor.protocolar(self.definicao, self.api, self.registro, self.caso, self.arquivos,
                                self.fingerprint, confirmacao or self.confirmacao, reconciliacao)

    def estado(self):
        return self.registro.ler(self.chave)["estado"]


@pytest.fixture
def fluxo(tmp_path):
    criados = []

    def novo(sigla, **mudancas):
        criados.append(Fluxo(sigla, tmp_path, **mudancas))
        return criados[-1]
    yield novo
    for f in criados:
        f.registro.close()


def test_quatro_definicoes_no_mesmo_motor():
    assert {s: d.id_servico for s, d in SERVICOS.items()} == {"TSMU": 1675, "TBSBAPD": 1655, "TBAI": 1657, "TAA": 4852}
    assert typing.get_args(CasoFormulario.model_fields["servico"].annotation) == SIGLAS
    assert all(SERVICOS[s].modelo is CasoFormulario for s in SIGLAS)


def test_esquema_do_registro_nao_muda(tmp_path):
    with closing(Registro(tmp_path)):
        pass
    with closing(sqlite3.connect(tmp_path / "registro.sqlite3")) as db:
        colunas = [(c[1], c[2], c[3], c[5]) for c in db.execute("PRAGMA table_info(casos)")]
    assert colunas == [("caso", "TEXT", 0, 1), ("entrada", "TEXT", 1, 0), ("confirmacao", "TEXT", 1, 0),
                       ("estado", "TEXT", 1, 0), ("protocolo", "TEXT", 0, 0)]


@pytest.mark.parametrize("sigla", SIGLAS_TODAS)
def test_preparar_nunca_chama_a_criacao(fluxo, sigla):
    f = fluxo(sigla)
    preparo = f.preparar()
    assert not f.portal.posts("/cadastro/requerimento") and not f.portal.posts("/procurador")
    assert len(preparo.confirmacao) == 64 and f.estado() == "preparado"


@pytest.mark.parametrize("sigla", SIGLAS_TODAS)
def test_transicoes_ate_concluido(fluxo, sigla):
    f = fluxo(sigla)
    f.preparar()
    vistos = []
    f.portal.antes["/cadastro/requerimento"] = lambda _: vistos.append(("envio", f.estado()))
    f.portal.antes[f"/ec/tarefa/{PROTOCOLO}/procurador"] = lambda _: vistos.append(("procurador", f.estado()))
    f.portal.antes["/comprovante-interessado"] = lambda _: vistos.append(("comprovante", f.estado()))
    resultado = f.protocolar()
    # `enviando` gravado ANTES do POST; procurador incluído só depois de `incluindo_advogado`.
    assert vistos == [("envio", "enviando"), ("procurador", "incluindo_advogado"),
                      ("comprovante", "advogado_incluido")]
    assert resultado["estado"] == "concluido" and resultado["protocolo"] == PROTOCOLO
    assert f.registro.ler(f.chave)["protocolo"] == PROTOCOLO
    assert f.protocolar()["estado"] == "concluido"
    assert len(f.portal.posts("/cadastro/requerimento")) == len(f.portal.posts("/procurador")) == 1


@pytest.mark.parametrize("sigla", SIGLAS_TODAS)
def test_procurador_ja_na_tarefa_nao_e_incluido(fluxo, sigla):
    f = fluxo(sigla)
    f.preparar()
    f.portal.procurador = True
    assert f.protocolar()["estado"] == "concluido"
    assert not f.portal.posts("/procurador") and f.estado() == "advogado_incluido"


def test_protocolar_refaz_o_preparo_e_compara_o_codigo(fluxo):
    f = fluxo("TAA")
    f.preparar()
    with pytest.raises(Pendencias) as exc:
        f.protocolar(confirmacao="0" * 64)
    assert exc.value.resultado["pendencias"] == ["Prepare e confirme esta versão dos dados e dos anexos."]
    f.portal.aviso = "Outro aviso."
    with pytest.raises(Pendencias) as exc:
        f.protocolar()
    assert "mudaram" in exc.value.resultado["pendencias"][0]
    assert f.estado() == "preparado" and not f.portal.posts("/cadastro/requerimento")


@pytest.mark.parametrize("falha", ["transporte", "erro_gerid", "sem_protocolo"])
def test_envio_sem_resposta_nunca_reenvia(fluxo, falha):
    f = fluxo("TBSBAPD")
    f.preparar()
    if falha == "transporte":
        f.portal.timeout_protocolo = True
    else:
        f.portal.trocar["/cadastro/requerimento"] = (
            {"messages": {"errors": ["Erro fictício."]}} if falha == "erro_gerid"
            else {"answer": {"protocoloRequerimento": "não numérico"}})
    for _ in range(3):
        resultado = f.protocolar()
        assert resultado == {"estado": "protocolo_indeterminado", "protocolo_candidato": PROTOCOLO,
                             "acao": "Confira o pedido no GERID antes de qualquer novo envio."}
    assert f.estado() == "enviando" and len(f.portal.posts("/cadastro/requerimento")) == 1


def test_reconciliacao(fluxo):
    f = fluxo("TBAI")
    f.preparar()
    with pytest.raises(Pendencias) as exc:
        f.protocolar(reconciliacao=PROTOCOLO)  # só vale para envio indeterminado
    assert "somente a envios de resultado indeterminado" in exc.value.resultado["pendencias"][0]
    f.portal.timeout_protocolo = True
    f.protocolar()
    with pytest.raises(Pendencias):
        f.protocolar(reconciliacao="999")
    assert f.estado() == "enviando"
    f.portal.procurador = True
    assert f.protocolar(reconciliacao=PROTOCOLO)["estado"] == "concluido"
    assert f.estado() == "advogado_incluido" and len(f.portal.posts("/cadastro/requerimento")) == 1


def test_reconciliacao_sem_candidato_ou_tarefa_divergente(fluxo, monkeypatch):
    f = fluxo("TAA")
    f.preparar()
    f.portal.timeout_protocolo = True
    f.protocolar()
    monkeypatch.setattr(f.api, "tarefa", lambda p: {"protocolo": int(p), "idServico": 1655, "cpfRequerente": 1})
    with pytest.raises(Pendencias):
        f.protocolar(reconciliacao=PROTOCOLO)  # tarefa de outro serviço/CPF
    f.portal.criado = False
    assert f.protocolar()["protocolo_candidato"] is None
    assert f.estado() == "enviando"


def test_concorrencia_no_envio(fluxo, tmp_path):
    f = fluxo("TSMU")
    f.preparar()
    with closing(Registro(tmp_path / "registro")) as outra:
        # Outra execução sai de `preparado` enquanto esta refaz o preparo.
        f.portal.antes["/local/42/validacao"] = lambda _: outra.mover(f.chave, f.confirmacao, "preparado", "enviando")
        assert f.protocolar()["estado"] == "execucao_concorrente"
    assert not f.portal.posts("/cadastro/requerimento")


def test_concorrencia_na_reconciliacao(fluxo, tmp_path):
    f = fluxo("TAA")
    f.preparar()
    f.portal.timeout_protocolo = True
    f.protocolar()
    with closing(Registro(tmp_path / "registro")) as outra:
        f.portal.antes[f"/ec/tarefa/{PROTOCOLO}"] = lambda _: outra.mover(
            f.chave, f.confirmacao, "enviando", "protocolado", PROTOCOLO)
        assert f.protocolar(reconciliacao=PROTOCOLO) == {"estado": "execucao_concorrente"}


def test_concorrencia_no_procurador(fluxo, tmp_path):
    f = fluxo("TBSBAPD")
    f.preparar()
    with closing(Registro(tmp_path / "registro")) as outra:
        f.portal.antes[f"/ec/tarefa/{PROTOCOLO}"] = lambda _: outra.mover(
            f.chave, f.confirmacao, "protocolado", "incluindo_advogado")
        resultado = f.protocolar()
    assert resultado["pendencia_advogado"] == "Outra execução está processando o advogado."
    assert resultado["estado"] == "protocolado" and not f.portal.posts("/procurador")


def test_inclusao_incerta_nao_e_repetida(fluxo):
    f = fluxo("TSMU")
    f.preparar()
    f.portal.trocar[f"/ec/tarefa/{PROTOCOLO}/procurador"] = {"successes": []}
    resultado = f.protocolar()
    assert resultado["pendencia_advogado"] == "incluir_advogado" and f.estado() == "incluindo_advogado"
    resultado = f.protocolar()
    assert resultado["pendencia_advogado"] == "Confira a inclusão no GERID antes de tentar novamente."
    assert len(f.portal.posts("/procurador")) == 1
    f.portal.procurador = True  # conferido na tarefa: avança sem reenviar
    assert f.protocolar()["estado"] == "concluido" and len(f.portal.posts("/procurador")) == 1


def test_sem_advogado_no_caso(fluxo):
    f = fluxo("TAA", advogado=None)
    f.preparar()
    resultado = f.protocolar()
    assert resultado["estado"] == "protocolado" and resultado["advogado_incluido"] is None
    assert resultado["comprovante"] and not f.portal.posts("/procurador")


def test_comprovante(fluxo, monkeypatch):
    f = fluxo("TBAI")
    f.preparar()
    f.portal.procurador = True
    monkeypatch.setattr(f.api, "comprovante", lambda *_: b"<html>")
    resultado = f.protocolar()
    assert resultado["estado"] == "protocolado" and resultado["comprovante"] is None
    assert "pendencia_comprovante" in resultado and f.estado() == "advogado_incluido"
    destino = f.registro.pasta / f"comprovante-{PROTOCOLO}.pdf"
    destino.write_bytes(b"corrompido")
    monkeypatch.setattr(f.api, "comprovante", lambda *_: b"%PDF-1.4\nok\n%%EOF\n")
    assert f.protocolar()["estado"] == "concluido" and destino.read_bytes().endswith(b"%%EOF\n")
    monkeypatch.setattr(f.api, "comprovante", lambda *_: pytest.fail("baixou de novo"))
    assert f.protocolar()["comprovante"] == str(destino)
    assert [p.name for p in f.registro.pasta.iterdir() if p.suffix != ".sqlite3"] == [destino.name]
