"""Requerimentos pelo MCP: as garantias de segurança do envio, sem rede (portal simulado no transporte)."""

import asyncio
import base64
import dataclasses
import json
import subprocess
import sys
import threading
from contextlib import closing
from functools import partial

import pytest

from gerid_adapter import mcp_requerimentos as req
from gerid_adapter import mcp_server
from gerid_adapter.http import Response
from gerid_adapter.requerimentos import execucao
from gerid_adapter.requerimentos.portal import PortalCadastro
from gerid_adapter.requerimentos.registro import Registro, trava
from gerid_adapter.requerimentos.servicos import SERVICOS
from tests.test_caracterizacao_requerimentos import CASO_ID, PROTOCOLO, TOKEN
from tests.test_caracterizacao_requerimentos import SERVICOS as CENARIOS
from tests.test_motor_requerimentos import Portal as PortalMotor

PDF = b"%PDF-1.4\nFicticio"
CRIACAO = "/cadastro/requerimento"
PROCURADOR = f"/ec/tarefa/{PROTOCOLO}/procurador"
PASTA_REGISTRO = {"TSMU": "salario-maternidade"}


class Portal(PortalMotor):
    """Portal do teste do motor, mais respostas HTTP cruas (401, corpo ilegível) e falha de rede por rota."""

    def __init__(self, sigla):
        super().__init__(sigla)
        self.cru = {}  # trecho final da rota de POST -> Response
        self.cair = set()  # trechos finais de rota de POST que derrubam a conexão

    def __call__(self, url, payload, headers=None):
        caminho = url.split("?")[0]
        for trecho, gancho in self.antes.items():
            if caminho.endswith(trecho):
                gancho(payload)
        for trecho in self.cair:
            if caminho.endswith(trecho):
                self.registrar("POST", url, headers, payload)
                raise RuntimeError("Falha de rede ao chamar o portal (ConnectionError)")
        for trecho, crua in self.cru.items():
            if caminho.endswith(trecho):
                self.registrar("POST", url, headers, payload)
                return crua
        antes, self.antes = self.antes, {}
        try:
            return super().__call__(url, payload, headers)
        finally:
            self.antes = antes


class Caso:
    """Um caso preparado pelo MCP com o motor real e o portal simulado."""

    def __init__(self, sigla, tmp_path, **mudancas):
        self.sigla = sigla
        self.portal = Portal(sigla)
        self.sessao = tmp_path / "sessao"
        self.pasta = tmp_path / "caso"
        self.pasta.mkdir()
        (self.pasta / "representacao.pdf").write_bytes(PDF)
        dados = {"caso_id": CASO_ID, **json.loads(json.dumps(CENARIOS[sigla]["caso"])), "idLocal": 42,
                 "idOrgaoPagador": 801 if CENARIOS[sigla]["orgao_pagador"] else None, **mudancas}
        self.dados = {k: v for k, v in dados.items() if v is not None}
        self.arquivo = self.pasta / "caso.json"
        self.arquivo.write_text(json.dumps(self.dados, ensure_ascii=False), encoding="utf-8")
        self.sessoes = []
        self.ambiente = dataclasses.replace(
            req.ambiente(lambda: self.sessao, self.sessoes.append),
            load_token=lambda _caminho: TOKEN,
            api=partial(PortalCadastro, transport=self.portal, poster=self.portal),
        )

    def preparar(self, **kwargs):
        kwargs = kwargs or {"arquivo_caso": str(self.arquivo)}
        resultado = req.do_preparar(self.sigla, ambiente=self.ambiente, **kwargs)
        self.confirmacao = resultado.get("confirmacao")
        return resultado

    def protocolar(self, confirmacao=None):
        codigo = self.confirmacao if confirmacao is None else confirmacao
        return req.do_protocolar(CASO_ID, codigo, ambiente=self.ambiente)

    def reconciliar(self, protocolo=None):
        return req.do_reconciliar(CASO_ID, protocolo, ambiente=self.ambiente)

    def registro(self):
        with closing(Registro(self.sessao / PASTA_REGISTRO.get(self.sigla, "requerimentos"))) as registro:
            return dict(registro.ler(CASO_ID) or {})

    def estado(self):
        return self.registro().get("estado")

    def posts(self, trecho):
        return self.portal.posts(trecho)

    def chamadas(self):
        return len(self.portal.chamadas)


@pytest.fixture
def caso(tmp_path):
    return lambda sigla="TBSBAPD", **mudancas: Caso(sigla, tmp_path, **mudancas)


def _preparado(c):
    resultado = c.preparar()
    assert resultado["estado"] == "preparado", resultado
    return resultado


# --- ferramentas e anotações -----------------------------------------------------------------


def _ferramentas():
    return {t.name: t for t in asyncio.run(mcp_server.server.list_tools())}


def test_ferramentas_de_requerimento_e_anotacoes():
    tools = _ferramentas()
    esperado = {  # readOnly, destructive, idempotent
        "gerid_requerimento_servicos": (True, False, True),
        "gerid_requerimento_preparar": (False, False, False),
        "gerid_requerimento_protocolar": (False, True, False),
        "gerid_requerimento_reconciliar": (False, True, False),
        "gerid_requerimento_consultar": (True, False, True),
        "gerid_requerimento_listar": (True, False, True),
    }
    for nome, (leitura, destrutiva, idempotente) in esperado.items():
        a = tools[nome].annotations
        assert (a.read_only_hint, a.destructive_hint, a.idempotent_hint) == (leitura, destrutiva, idempotente), nome
    descricao = tools["gerid_requerimento_protocolar"].description
    assert "'sim' explícito" in descricao and "gerid_requerimento_preparar" in descricao
    assert "`confirmacao`" in descricao and "irreversível" in descricao
    assert set(tools["gerid_requerimento_protocolar"].input_schema["required"]) == {"casoId", "confirmacao"}


def test_servicos_lista_o_modelo_e_as_regras_sem_rede(caso):
    c = caso()
    resultado = req.do_servicos(ambiente=c.ambiente)
    assert [s["servico"] for s in resultado["servicos"]] == list(SERVICOS)
    tsmu = resultado["servicos"][0]
    assert tsmu["cli"] == "gerid-sm" and "nascimento" in tsmu["caso"]["properties"]
    assert resultado["anexos_locais"]["max_mb_por_arquivo"] == 5
    assert c.chamadas() == 0 and c.sessoes == []


def test_servicos_consulta_o_catalogo_do_portal_so_com_get(caso):
    c = caso("TAA")
    resultado = req.do_servicos("TAA", True, ambiente=c.ambiente)
    assert resultado["portal"]["anexos"][0] == {"definicao": 7845, "nome": "Documento", "extensoes": ["pdf"],
                                                "obrigatorio": True}
    assert {ch["metodo"] for ch in c.portal.chamadas} == {"GET"}


# --- preparar ----------------------------------------------------------------------------------


@pytest.mark.parametrize("sigla", list(SERVICOS))
def test_preparar_nunca_cria_e_devolve_resumo_e_codigo(caso, sigla):
    c = caso(sigla)
    resultado = _preparado(c)
    assert not c.posts(CRIACAO) and not c.posts("/procurador")
    assert c.estado() == "preparado" and c.registro()["confirmacao"] == resultado["confirmacao"]
    assert len(resultado["confirmacao"]) == 64 and resultado["caso_id"] == CASO_ID
    assert "agencia" in resultado["resumo"] or "unidade" in resultado["resumo"]
    assert "gerid_requerimento_protocolar" in resultado["proximo_passo"]
    texto = json.dumps(resultado)
    assert base64.b64encode(PDF).decode() not in texto and "conteudoAnexo" not in texto
    assert TOKEN not in texto
    assert resultado["anexos"] == [{"definicao": CENARIOS[sigla]["definicao"] if sigla != "TSMU" else 1427,
                                    "nome": "representacao.pdf", "sha256": resultado["anexos"][0]["sha256"],
                                    "bytes": len(PDF)}]


def test_preparar_com_caso_informado_e_pasta_dos_anexos(caso):
    c = caso("TAA")
    dados = {k: v for k, v in c.dados.items() if k != "servico"}
    resultado = c.preparar(caso=dados, pasta_anexos=str(c.pasta))
    assert resultado["estado"] == "preparado"
    assert c.protocolar()["estado"] == "concluido" and len(c.posts(CRIACAO)) == 1


def test_preparar_com_pendencias_nao_grava_nada(caso):
    c = caso("TBAI", idLocal=None)
    resultado = c.preparar()
    assert resultado["estado"] == "revisar" and resultado["locais"] == [{"id": 42, "nome": "APS de Teste"}]
    assert c.estado() is None and not c.posts(CRIACAO)


@pytest.mark.parametrize("entrada", [
    {"arquivo_caso": "caso.json"},  # relativo
    {"arquivo_caso": "<pasta>"},  # diretório
    {"arquivo_caso": "<pasta>/nao-existe.json"},
    {"arquivo_caso": "<pasta>/representacao.pdf"},  # não é JSON
    {"caso": {"caso_id": CASO_ID}, "pasta_anexos": "<pasta>/nao-existe"},
    {"caso": {"caso_id": CASO_ID}},  # sem pasta
    {},  # nada
])
def test_preparar_recusa_caminhos_invalidos_sem_rede(caso, entrada):
    c = caso()
    entrada = {k: (v.replace("<pasta>", str(c.pasta)) if isinstance(v, str) else v) for k, v in entrada.items()}
    resultado = req.do_preparar("TBSBAPD", ambiente=c.ambiente, **entrada)
    assert resultado["estado"] == "revisar" and c.chamadas() == 0 and c.sessoes == []


@pytest.mark.parametrize("anexo, conteudo", [
    ("../fora.pdf", None), ("nao-existe.pdf", None), ("falso.pdf", b"<html>"), ("grande.pdf", 5 << 20),
], ids=["fora_da_pasta", "inexistente", "formato_falso", "acima_do_limite"])
def test_preparar_recusa_anexos_fora_das_regras(caso, anexo, conteudo):
    c = caso()
    if isinstance(conteudo, int):
        conteudo = b"%PDF-" + b"0" * conteudo
    if conteudo is not None:
        (c.pasta / anexo).write_bytes(conteudo)
    c.arquivo.write_text(json.dumps({**c.dados, "anexos": [{"arquivo": anexo, "definicao": 1477}]}), encoding="utf-8")
    resultado = c.preparar()
    assert resultado["estado"] == "revisar" and c.chamadas() == 0
    assert "<html>" not in json.dumps(resultado)


def test_caso_de_outro_servico_e_recusado(caso):
    c = caso("TBAI")
    assert req.do_preparar("TAA", arquivo_caso=str(c.arquivo), ambiente=c.ambiente)["estado"] == "revisar"
    assert c.chamadas() == 0


# --- protocolar ----------------------------------------------------------------------------------


@pytest.mark.parametrize("codigo", ["", "abc", "A" * 64, "0" * 64, "g" * 64])
def test_protocolar_sem_codigo_certo_recusa_sem_rede(caso, codigo):
    c = caso()
    _preparado(c)
    antes, sessoes = c.chamadas(), len(c.sessoes)
    resultado = c.protocolar(codigo)
    assert resultado["estado"] in ("recusado", "revisar")
    assert c.chamadas() == antes and len(c.sessoes) == sessoes and c.estado() == "preparado"


def test_protocolar_sem_preparo(caso):
    c = caso()
    assert c.protocolar("a" * 64)["estado"] == "sem_registro" and c.chamadas() == 0
    assert req.do_protocolar("../x", "a" * 64, ambiente=c.ambiente)["estado"] == "revisar"


@pytest.mark.parametrize("sigla", list(SERVICOS))
def test_enviando_e_gravado_antes_do_post_e_nao_protocola_de_novo(caso, sigla):
    c = caso(sigla)
    _preparado(c)
    vistos = []
    c.portal.antes[CRIACAO] = lambda _: vistos.append(c.estado())
    resultado = c.protocolar()
    assert vistos == ["enviando"]
    assert resultado["estado"] == "concluido" and resultado["protocolo"] == PROTOCOLO
    antes = c.chamadas()
    de_novo = c.protocolar()
    assert de_novo["recusado"] is True and de_novo["estado"] == "advogado_incluido"
    assert c.chamadas() == antes and len(c.posts(CRIACAO)) == 1


@pytest.mark.parametrize("falha", ["timeout", "conexao", "401", "500", "ilegivel", "erro_gerid", "sem_protocolo"])
def test_envio_indeterminado_fica_em_enviando_e_nunca_reenvia(caso, falha):
    c = caso("TAA")
    _preparado(c)
    if falha == "timeout":
        c.portal.timeout_protocolo = True
    elif falha == "conexao":
        c.portal.cair.add(CRIACAO)
    elif falha in ("401", "500"):
        c.portal.cru[CRIACAO] = Response("", int(falha), [], b'{"error":"Unauthorized"}')
    elif falha == "ilegivel":
        c.portal.cru[CRIACAO] = Response("", 200, [], b"<html>gateway</html>")
    else:
        c.portal.trocar[CRIACAO] = ({"messages": {"errors": ["Erro fictício."]}} if falha == "erro_gerid"
                                    else {"answer": {"protocoloRequerimento": "x"}})
    resultado = c.protocolar()
    assert resultado["estado"] == "protocolo_indeterminado"
    assert "reconciliar" in resultado["proximo_passo"]
    assert c.estado() == "enviando" and len(c.posts(CRIACAO)) == 1
    antes = c.chamadas()
    de_novo = c.protocolar()
    assert de_novo["recusado"] is True and de_novo["estado"] == "enviando"
    assert "gerid_requerimento_reconciliar" in de_novo["proximo_passo"]
    assert c.chamadas() == antes  # recusa sem tocar na rede

    c.portal.criado = True  # o portal tinha criado o pedido
    candidato = c.reconciliar()
    assert candidato["estado"] == "protocolo_indeterminado" and candidato["protocolo_candidato"] == PROTOCOLO
    assert c.estado() == "enviando"
    assert c.reconciliar("999")["estado"] == "revisar"
    c.portal.cru.clear(), c.portal.trocar.clear(), c.portal.cair.clear()
    assert c.reconciliar(PROTOCOLO)["estado"] == "concluido"
    assert c.estado() == "advogado_incluido" and len(c.posts(CRIACAO)) == 1


def test_reconciliar_sem_candidato_nao_reenvia(caso):
    c = caso("TBAI")
    _preparado(c)
    c.portal.cru[CRIACAO] = Response("", 502, [], b"")
    c.protocolar()
    resultado = c.reconciliar()
    assert resultado["protocolo_candidato"] is None and "não protocole de novo" in resultado["proximo_passo"]
    assert len(c.posts(CRIACAO)) == 1 and c.estado() == "enviando"


def test_reconciliar_nunca_parte_de_preparado(caso):
    c = caso("TSMU")
    _preparado(c)
    antes = c.chamadas()
    for protocolo in (None, PROTOCOLO):
        resultado = c.reconciliar(protocolo)
        assert resultado["recusado"] is True and resultado["estado"] == "preparado"
    assert c.chamadas() == antes and not c.posts(CRIACAO) and c.estado() == "preparado"


@pytest.mark.parametrize("mudanca", ["anexo_alterado", "anexo_trocado", "dados"])
def test_alteracao_depois_do_preparo_invalida_o_codigo(caso, mudanca):
    c = caso("TBSBAPD")
    _preparado(c)
    if mudanca == "anexo_alterado":
        (c.pasta / "representacao.pdf").write_bytes(PDF + b"\n% outra versao")
    elif mudanca == "anexo_trocado":
        (c.pasta / "representacao.pdf").unlink()
        (c.pasta / "outro.pdf").write_bytes(PDF)
        (c.pasta / "outro.pdf").rename(c.pasta / "representacao.pdf")
        (c.pasta / "representacao.pdf").write_bytes(b"%PDF-1.7\nTrocado")
    else:
        c.arquivo.write_text(json.dumps({**c.dados, "telefoneCelular": "34981234567"}), encoding="utf-8")
    antes = c.chamadas()
    resultado = c.protocolar()
    assert resultado == {"estado": "revisar", "pendencias": [execucao.PREPARE_DE_NOVO]}
    assert c.chamadas() == antes and c.estado() == "preparado" and not c.posts(CRIACAO)


def test_duas_threads_so_uma_envia(caso):
    c = caso("TSMU")
    _preparado(c)
    dentro, soltar = threading.Event(), threading.Event()

    def segura(_):
        dentro.set()
        assert soltar.wait(10)
    c.portal.antes[CRIACAO] = segura
    resultados = {}
    primeira = threading.Thread(target=lambda: resultados.setdefault("a", c.protocolar()))
    primeira.start()
    assert dentro.wait(10)
    antes = c.chamadas()
    resultados["b"] = c.protocolar()
    assert c.chamadas() == antes  # a segunda não tocou no portal
    soltar.set()
    primeira.join(10)
    assert resultados["b"]["estado"] == "execucao_concorrente"
    assert resultados["a"]["estado"] == "concluido" and len(c.posts(CRIACAO)) == 1


def test_trava_entre_processos_mcp_e_cli(caso):
    c = caso("TAA")
    _preparado(c)
    pasta = c.sessao / "requerimentos"
    codigo = ("import sys; from pathlib import Path; from gerid_adapter.requerimentos.registro import trava\n"
              "with trava(Path(sys.argv[1]), sys.argv[2]) as livre:\n"
              "    print('livre' if livre else 'ocupada', flush=True); sys.stdin.readline()\n")
    outro = subprocess.Popen([sys.executable, "-c", codigo, str(pasta), CASO_ID], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, text=True)
    try:
        assert outro.stdout.readline().strip() == "livre"
        antes = c.chamadas()
        assert c.protocolar()["estado"] == "execucao_concorrente"
        assert c.reconciliar()["estado"] == "execucao_concorrente"
        assert c.chamadas() == antes and c.estado() == "preparado"
    finally:
        outro.communicate("\n", timeout=30)
    assert c.protocolar()["estado"] == "concluido"


def test_cli_respeita_a_trava_do_caso(caso, monkeypatch, capsys):
    from gerid_adapter import req_cli

    c = caso("TBAI")
    _preparado(c)
    monkeypatch.setattr(req_cli, "ensure_session", lambda *_, **__: pytest.fail("tocou na sessão"))
    with trava(c.sessao / "requerimentos", CASO_ID) as livre:
        assert livre
        codigo = req_cli.main(["--dir", str(c.sessao), "protocolar", str(c.arquivo), "--confirmar", c.confirmacao])
    assert codigo == 1 and json.loads(capsys.readouterr().out)["estado"] == "execucao_concorrente"
    assert not c.posts(CRIACAO)


@pytest.mark.parametrize("falha", ["conexao", "401"])
def test_inclusao_do_procurador_nunca_e_repetida(caso, falha):
    c = caso("TSMU")
    _preparado(c)
    if falha == "conexao":
        c.portal.cair.add(PROCURADOR)
    else:
        c.portal.cru[PROCURADOR] = Response("", 401, [], b"")
    resultado = c.protocolar()
    assert resultado["estado"] == "protocolado" and resultado["pendencia_advogado"] == "incluir_advogado"
    assert c.estado() == "incluindo_advogado" and len(c.posts("/procurador")) == 1
    resultado = c.reconciliar()
    assert resultado["pendencia_advogado"] == "Confira a inclusão no GERID antes de tentar novamente."
    assert len(c.posts("/procurador")) == 1 and len(c.posts(CRIACAO)) == 1


def test_sessao_indisponivel_nao_envia_e_nao_vaza_segredo(caso):
    c = caso()
    _preparado(c)

    def falha(_pasta):
        raise RuntimeError("renovação falhou (Bearer abc.def.ghi; https://cas.exemplo/login)")
    c.ambiente = dataclasses.replace(c.ambiente, ensure_session=req.ambiente(lambda: c.sessao, falha).ensure_session)
    resultado = c.protocolar()
    assert resultado["estado"] == "sessao_indisponivel"
    assert "abc.def" not in resultado["motivo"] and "https://" not in resultado["motivo"]
    assert c.estado() == "preparado" and not c.posts(CRIACAO)


# --- consulta local ------------------------------------------------------------------------------


def test_consultar_e_listar_sem_rede(caso, tmp_path):
    c = caso("TBSBAPD")
    vazio = tmp_path / "vazio"
    assert req.do_listar(state_dir=lambda: vazio) == {"casos": []} and not vazio.exists()
    assert req.do_consultar(CASO_ID, state_dir=lambda: c.sessao)["estado"] == "sem_registro"
    _preparado(c)
    consulta = req.do_consultar(CASO_ID, state_dir=lambda: c.sessao)
    assert consulta["estado"] == "preparado" and "confirmacao" not in json.dumps(consulta)
    c.protocolar()
    antes = c.chamadas()
    consulta = req.do_consultar(CASO_ID, state_dir=lambda: c.sessao)
    assert consulta["estado"] == "advogado_incluido" and consulta["protocolo"] == PROTOCOLO
    assert consulta["comprovante"].endswith(f"comprovante-{PROTOCOLO}.pdf")
    assert consulta["servico"] == "TBSBAPD" and consulta["preparado_pelo_mcp"] is True
    assert req.do_listar(state_dir=lambda: c.sessao)["casos"] == [{
        "caso_id": CASO_ID, "servico": "TBSBAPD", "estado": "advogado_incluido", "protocolo": PROTOCOLO,
        "pasta": "requerimentos", "preparado_pelo_mcp": True}]
    assert c.chamadas() == antes


# --- pelo servidor MCP ---------------------------------------------------------------------------


def test_fluxo_pelas_ferramentas_sem_captcha_nem_repeticao(caso, monkeypatch):
    """Preparar → protocolar pelo servidor: sessão pelo do_ensure, nunca pelo captcha das consultas."""
    c = caso("TAA")
    ensures = []
    monkeypatch.setattr(mcp_server, "_state_dir", lambda: c.sessao)
    monkeypatch.setattr(mcp_server, "do_ensure", lambda pasta=None, **_opcoes: ensures.append(pasta) or {"ok": True})
    monkeypatch.setattr(mcp_server, "_mint", lambda *a, **k: pytest.fail("captcha nas rotas de cadastro"))
    monkeypatch.setattr(mcp_server, "_with_fresh_captcha", lambda *a, **k: pytest.fail("fila do captcha"))
    monkeypatch.setattr("gerid_adapter.api.load_token", lambda _caminho: TOKEN)
    monkeypatch.setattr(req, "PortalCadastro", partial(PortalCadastro, transport=c.portal, poster=c.portal))

    def chamar(nome, **args):
        resultado = asyncio.run(mcp_server.server.call_tool(nome, args))
        return resultado.structured_content

    preparo = chamar("gerid_requerimento_preparar", servico="TAA", arquivoCaso=str(c.arquivo))
    assert preparo["estado"] == "preparado" and not c.posts(CRIACAO)
    c.portal.timeout_protocolo = True
    envio = chamar("gerid_requerimento_protocolar", casoId=CASO_ID, confirmacao=preparo["confirmacao"])
    assert envio["estado"] == "protocolo_indeterminado"
    assert chamar("gerid_requerimento_protocolar", casoId=CASO_ID,
                  confirmacao=preparo["confirmacao"])["recusado"] is True
    assert chamar("gerid_requerimento_reconciliar", casoId=CASO_ID)["protocolo_candidato"] == PROTOCOLO
    c.portal.procurador = True
    assert chamar("gerid_requerimento_reconciliar", casoId=CASO_ID, protocolo=PROTOCOLO)["estado"] == "concluido"
    assert chamar("gerid_requerimento_consultar", casoId=CASO_ID)["estado"] == "advogado_incluido"
    assert len(c.posts(CRIACAO)) == 1 and all(e == c.sessao.resolve() for e in ensures)
    assert TOKEN not in json.dumps([preparo, envio])
