"""Caracterização dos fluxos `gerid-sm` e `gerid-req` no nível HTTP, sem rede.

Cada cenário roda as CLIs de ponta a ponta com a classe de API real e um portal simulado no
transporte: grava a saída JSON, o código de saída e cada chamada HTTP (método, URL, cabeçalhos e
corpo, na ordem). As fixtures em `tests/fixtures/caracterizacao/` foram geradas com o código da
main antes da extração do motor: o código de confirmação, o payload de envio e a ordem das
chamadas precisam continuar idênticos para que um preparo antigo possa ser protocolado.

Para regravar (só quando a mudança de comportamento for intencional e revisada):
    CARACTERIZACAO_GRAVAR=1 uv run pytest tests/test_caracterizacao_requerimentos.py
"""

import base64
import json
import os
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import partial
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from gerid_adapter import req_cli, sm_cli
from gerid_adapter.http import Response

FIXTURES = Path(__file__).parent / "fixtures" / "caracterizacao"
GRAVAR = os.environ.get("CARACTERIZACAO_GRAVAR") == "1"
PORTAL = "https://atendimento.inss.gov.br"
CPF = "01234567890"
PROTOCOLO = "123456789"
ADVOGADA = "98765432100"
AVISO = "Aviso fictício da validação."
CASO_ID = "2e0b6446-8191-4a52-9c27-162a75ba078a"


def _segmento(dados):
    return base64.urlsafe_b64encode(json.dumps(dados).encode()).decode().rstrip("=")


TOKEN = f"{_segmento({'alg': 'none'})}.{_segmento({'cpf': '1', 'auth-user-agent': 'teste'})}."

CAMPOS_SM = [
    ("TemCertid", ["SIM", "NÃO"]),
    ("FatoGerad", ["PARTO", "ADOÇÃO"]),
    ("CategReq", ["outras (todas as demais categorias)", "desempregada (último vínculo com carteira assinada)"]),
    ("MtRescisao", ["por justa causa"]),
    ("AfastApDIB", ["C) Sim, ainda está afastada"]),
]
CAMPOS_REQ = [
    {"id": 1, "sigla": None, "nome": "Você é Procurador?", "tipoMascara": "COMBOBOX", "tipoExigencia": "OBRIGATORIO",
     "visivelUsuario": True, "valores": [{"valor": "A) Sim", "idServicoCampoAdicionalRel": 2}, {"valor": "B) Não"}]},
    {"id": 2, "sigla": None, "nome": "Ciente", "tipoMascara": "COMBOBOX", "tipoExigencia": "OBRIGATORIO",
     "visivelUsuario": True, "valores": [{"valor": "Ciente", "idServicoCampoAdicionalRel": 3}]},
    {"id": 3, "sigla": "CPFPRLG", "nome": "Informe seu CPF", "tipoMascara": "CPF", "mascara": "999.999.999-99",
     "tipoExigencia": "OBRIGATORIO", "visivelUsuario": False, "valor": ADVOGADA, "valores": []},
    {"id": 4, "sigla": None, "nome": "Data do evento", "tipoMascara": "DATA", "mascara": "99/99/9999",
     "tipoExigencia": "OBRIGATORIO", "visivelUsuario": True, "valores": []},
    {"id": 5, "sigla": "GASTOS", "nome": "Campo interno", "tipoMascara": "COMBOBOX", "tipoExigencia": "OBRIGATORIO",
     "visivelUsuario": False, "valores": [{"valor": "a) Sim"}]},
    {"id": 6, "sigla": "NIT", "nome": "NIT", "tipoExigencia": "COMPLEMENTAR", "visivelUsuario": False,
     "valor": "11111111111", "valores": []},
    {"id": 7, "sigla": "RecebBenef", "nome": "Recebe outro benefício?", "tipoMascara": "COMBOBOX",
     "tipoExigencia": "OBRIGATORIO", "visivelUsuario": True, "valores": [{"valor": "Sim"}, {"valor": "C) Não "}]},
]

SERVICOS = {
    "TSMU": {"cli": sm_cli, "id": 1675, "orgao_pagador": True, "definicao": 1427, "nome": "Salário-Maternidade",
             "caso": {"cpf": CPF, "nascimento": {"matricula": "0" * 32, "dataNascimento": "2025-01-01",
                                                  "dataLavratura": "2025-01-02"},
                      "respostas": {"CategReq": "outras (todas as demais categorias)",
                                    "AfastApDIB": "C) Sim, ainda está afastada"},
                      "uf": "SP", "municipio": "Sao Jose", "telefoneCelular": "11900000000",
                      "acompanharAndamentoProcesso": True,
                      "anexos": [{"arquivo": "representacao.pdf", "definicao": 1427}],
                      "advogado": {"nome": "Advogada de Teste", "cpf": ADVOGADA}}},
    "TBSBAPD": {"cli": req_cli, "id": 1655, "orgao_pagador": True, "definicao": 1477, "nome": "BPC deficiente"},
    "TBAI": {"cli": req_cli, "id": 1657, "orgao_pagador": True, "definicao": 1477, "nome": "BPC idoso"},
    "TAA": {"cli": req_cli, "id": 4852, "orgao_pagador": False, "definicao": 7845, "nome": "Auxílio-Acidente"},
}
for _sigla in ("TBSBAPD", "TBAI", "TAA"):
    SERVICOS[_sigla]["caso"] = {
        "servico": _sigla, "cpf": CPF, "uf": "MG", "municipio": "Patos de Minas", "email": "pessoa@exemplo.com",
        "telefoneCelular": "34991234567",
        "respostas": {"1": "B) Não", "4": "01/06/2025", "RecebBenef": "C) Não"},
        "anexos": [{"arquivo": "representacao.pdf", "definicao": SERVICOS[_sigla]["definicao"]}],
        "advogado": {"nome": "Advogada de Teste", "cpf": ADVOGADA},
    }


def resposta(dados, status=200):
    corpo = dados if isinstance(dados, bytes) else json.dumps(dados).encode()
    return Response("", status, [], corpo)


class PortalHttp:
    """Portal simulado no transporte: GET pelo `get` e POST como `poster` da classe de API."""

    def __init__(self, sigla):
        self.sigla, self.cfg = sigla, SERVICOS[sigla]
        self.chamadas = []
        self.criado = False
        self.procurador = False
        self.timeout_protocolo = False
        self.aviso = AVISO
        self.data_vaga = "2027-02-01T00:00:00-03:00"
        self.falha_locais = False

    def registrar(self, metodo, url, headers, corpo=None):
        self.chamadas.append({"metodo": metodo, "url": url, "headers": dict(headers or {}), "corpo": corpo})

    def get(self, url, cookies=None, referer=None, headers=None):
        self.registrar("GET", url, headers)
        caminho = urlsplit(url).path
        cfg = self.cfg
        if caminho.endswith(f"/servico/{cfg['id']}/controle"):
            return resposta({"servico": {"sigla": self.sigla, "ativo": True, "tipoServico": "TAREFA",
                                         "nome": cfg["nome"], "orgaoPagador": cfg["orgao_pagador"]}})
        if caminho.endswith(f"/servico/{cfg['id']}/anexos"):
            return resposta({"configuracao": {"tamanhoMaximo": 5, "tamanhoMaximoTotal": 50},
                             "definicoes": [{"id": cfg["definicao"], "nome": "Documento", "extensoes": ["pdf"],
                                             "obrigatorio": True},
                                            {"id": 9, "nome": "Opcional", "extensoes": [".PDF"]}]})
        if caminho.endswith(f"/requerente/{CPF}/informacoes"):
            return resposta({"cpf": int(CPF), "nome": "RE***** DE TESTE", "dataNascimento": "1980-01-01"})
        if "/uf/municipio/" in caminho:
            return resposta([{"codigo": 710, "nome": "São José"}, {"codigo": 11480, "nome": "Patos de Minas"}])
        if "/orgaospagadores/" in caminho:
            return resposta([{"idOrgaoPagador": 801, "nomeOrgaoPagador": "Banco de Teste",
                              "nomePadronizadoOrgaoPagador": "BANCO TESTE", "pagamentoAutorizado": True},
                             {"idOrgaoPagador": 802, "nomeOrgaoPagador": "Banco Bloqueado",
                              "pagamentoAutorizado": False}])
        if caminho.endswith(f"/ec/tarefa/{PROTOCOLO}"):
            return resposta({"protocolo": int(PROTOCOLO), "idServico": cfg["id"], "cpfRequerente": int(CPF),
                             "status": "PENDENTE",
                             "procuradores": [{"cpf": int(ADVOGADA)}] if self.procurador else []})
        if caminho.endswith("/comprovante-interessado"):
            return resposta(b"%PDF-1.4\nComprovante\n%%EOF\n")
        raise AssertionError(f"GET inesperado: {url}")

    def __call__(self, url, payload, headers=None):
        self.registrar("POST", url, headers, payload)
        caminho = urlsplit(url).path
        if caminho.endswith("/servico/camposadicionais"):
            if self.sigla == "TSMU":
                return resposta([{"id": i, "sigla": s, "visivelUsuario": True, "tipoExigencia": "OBRIGATORIO",
                                  "valores": [{"valor": v} for v in opcoes]}
                                 for i, (s, opcoes) in enumerate(CAMPOS_SM)])
            return resposta(CAMPOS_REQ)
        if caminho.endswith("/requerimento/recuperar"):
            answer = {"protocoloRequerimento": int(PROTOCOLO)} if self.criado else None
            return resposta({"answer": answer, "messages": {"errors": [], "warnings": []}})
        if caminho.endswith(("/requerente/validacao", "/informacoesadicionais/validacao")):
            return resposta({"answer": {"divergencias": ["Divergência fictícia."]},
                             "messages": {"errors": [], "warnings": [self.aviso]}})
        if "/local/municipio/" in caminho:
            if self.falha_locais:
                return resposta(b"erro", 500)
            vaga = {"idServico": self.cfg["id"], "rastreio": "r-1"}
            if self.data_vaga:
                vaga["data"] = self.data_vaga
            return resposta([{"local": {"id": 42, "nome": "APS de Teste", "idUnidadeOrganica": "00770"},
                              "vaga": vaga}])
        if caminho.endswith("/local/42/validacao"):
            return resposta({"answer": True})
        if caminho.endswith("/cadastro/requerimento"):
            self.criado = True
            if self.timeout_protocolo:
                raise OSError("tempo esgotado")
            return resposta({"answer": {"protocoloRequerimento": int(PROTOCOLO)}})
        if caminho.endswith(f"/ec/tarefa/{PROTOCOLO}/procurador"):
            self.procurador = True
            return resposta({"successes": ["Procurador incluído."]})
        raise AssertionError(f"POST inesperado: {url}")


def _agora_normalizado(valor):
    if not isinstance(valor, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", valor):
        return valor
    momento = datetime.strptime(valor, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    return "<agora>" if abs(datetime.now(timezone.utc) - momento) < timedelta(minutes=10) else valor


def normalizar(valor, raiz):
    if isinstance(valor, dict):
        return {k: (_agora_normalizado(v) if k in ("dataCriacao", "dataDisponibilidade") else normalizar(v, raiz))
                for k, v in valor.items()}
    if isinstance(valor, list):
        return [normalizar(v, raiz) for v in valor]
    if isinstance(valor, str) and raiz in valor:
        return valor.replace(raiz, "<tmp>").replace("\\", "/")
    return valor


class Cenario:
    def __init__(self, sigla, tmp_path, monkeypatch, capsys):
        self.sigla, self.cfg = sigla, SERVICOS[sigla]
        self.cli = self.cfg["cli"]
        self.portal = PortalHttp(sigla)
        self.capsys = capsys
        self.raiz = str(tmp_path)
        self.sessao = tmp_path / "sessao"
        self.pasta = tmp_path / "caso"
        self.pasta.mkdir()
        (self.pasta / "representacao.pdf").write_bytes(b"%PDF-1.4\nFicticio")
        self.passos = []
        monkeypatch.setenv("GERID_TOKEN_SERVIDOR", "servidor-ficticio")
        monkeypatch.setattr(self.cli, "ensure_session", lambda *_, **__: 0)
        monkeypatch.setattr(self.cli, "load_token", lambda _caminho: TOKEN)
        classe = self.cli.SalarioMaternidadeApi
        monkeypatch.setattr(self.cli, "SalarioMaternidadeApi",
                            partial(classe, transport=self.portal, poster=self.portal))
        self.caso = {"caso_id": CASO_ID, **json.loads(json.dumps(self.cfg["caso"]))}

    def escrever_caso(self, **mudancas):
        caso = {**self.caso, **mudancas}
        caso = {k: v for k, v in caso.items() if v is not None}
        (self.pasta / "caso.json").write_text(json.dumps(caso, ensure_ascii=False), encoding="utf-8")

    def rodar(self, nome, *argv):
        inicio = len(self.portal.chamadas)
        comando = ["--dir", str(self.sessao), argv[0], str(self.pasta / "caso.json"), *argv[1:]]
        codigo = self.cli.main(comando)
        saida = json.loads(self.capsys.readouterr().out)
        self.passos.append(normalizar({"passo": nome, "argv": list(argv), "codigo_saida": codigo, "saida": saida,
                                       "chamadas": self.portal.chamadas[inicio:]}, self.raiz))
        return saida

    def registro(self):
        pasta = "salario-maternidade" if self.cli is sm_cli else "requerimentos"
        arquivo = self.sessao / pasta / "registro.sqlite3"
        with sqlite3.connect(arquivo) as db:
            esquema = [r[0] for r in db.execute("SELECT sql FROM sqlite_master ORDER BY name")]
            linhas = [list(r) for r in db.execute("SELECT * FROM casos ORDER BY caso")]
        db.close()
        return {"pasta": pasta, "esquema": esquema, "linhas": linhas}

    def conferir(self, nome, **extra):
        atual = {"servico": self.sigla, "cenario": nome, "passos": self.passos, **extra}
        arquivo = FIXTURES / f"{self.sigla}-{nome}.json"
        if GRAVAR:
            arquivo.parent.mkdir(parents=True, exist_ok=True)
            arquivo.write_text(json.dumps(atual, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        esperado = json.loads(arquivo.read_text(encoding="utf-8"))
        for antes, depois in zip(esperado["passos"], atual["passos"], strict=True):
            # Comparação sensível à ordem das chaves: o corpo enviado ao portal não pode mudar.
            assert json.dumps(depois, ensure_ascii=False) == json.dumps(antes, ensure_ascii=False), antes["passo"]
        assert json.dumps(atual, ensure_ascii=False) == json.dumps(esperado, ensure_ascii=False)


@pytest.fixture
def cenario(tmp_path, monkeypatch, capsys):
    return lambda sigla: Cenario(sigla, tmp_path, monkeypatch, capsys)


def confirmacao(saida):
    assert saida["estado"] == "preparado", saida
    return saida["confirmacao"]


@pytest.mark.parametrize("sigla", list(SERVICOS))
def test_fluxo_completo(cenario, sigla):
    c = cenario(sigla)
    c.escrever_caso()
    assert c.rodar("preparar_sem_local", "preparar")["estado"] == "revisar"
    if c.cfg["orgao_pagador"]:
        c.escrever_caso(idLocal=42)
        assert c.rodar("preparar_sem_pagador", "preparar")["estado"] == "revisar"
        c.escrever_caso(idLocal=42, idOrgaoPagador=801)
    else:
        c.escrever_caso(idLocal=42, idOrgaoPagador=801)
        assert c.rodar("preparar_pagador_indevido", "preparar")["estado"] == "revisar"
        c.escrever_caso(idLocal=42)
    codigo = confirmacao(c.rodar("preparar", "preparar"))
    assert c.rodar("protocolar", "protocolar", "--confirmar", codigo)["estado"] == "concluido"
    assert c.rodar("protocolar_de_novo", "protocolar", "--confirmar", codigo)["estado"] == "concluido"
    assert c.rodar("preparar_apos_protocolo", "preparar")["estado"] == "advogado_incluido"
    c.conferir("fluxo_completo", registro=c.registro())


@pytest.mark.parametrize("sigla", list(SERVICOS))
def test_envio_sem_resposta(cenario, sigla):
    c = cenario(sigla)
    c.escrever_caso(idLocal=42, idOrgaoPagador=801 if c.cfg["orgao_pagador"] else None)
    codigo = confirmacao(c.rodar("preparar", "preparar"))
    c.portal.timeout_protocolo = True
    c.portal.procurador = sigla != "TSMU"  # nos genéricos o procurador vem do formulário
    assert c.rodar("protocolar", "protocolar", "--confirmar", codigo)["estado"] == "protocolo_indeterminado"
    assert c.rodar("protocolar_de_novo", "protocolar", "--confirmar", codigo)["estado"] == "protocolo_indeterminado"
    assert c.rodar("reconciliar_errado", "reconciliar", "--confirmar", codigo, "--protocolo", "999")["estado"] == "revisar"
    assert c.rodar("reconciliar", "reconciliar", "--confirmar", codigo, "--protocolo", PROTOCOLO)["estado"] == "concluido"
    c.conferir("envio_sem_resposta", registro=c.registro())


@pytest.mark.parametrize("sigla", list(SERVICOS))
def test_mudancas_e_falhas(cenario, sigla):
    c = cenario(sigla)
    c.escrever_caso(idLocal=42, idOrgaoPagador=801 if c.cfg["orgao_pagador"] else None)
    codigo = confirmacao(c.rodar("preparar", "preparar"))
    c.rodar("protocolar_sem_preparo_desta_versao", "protocolar", "--confirmar", "a" * 64)
    c.portal.aviso = "Aviso mudou."
    assert c.rodar("protocolar_aviso_mudou", "protocolar", "--confirmar", codigo)["estado"] == "revisar"
    c.portal.falha_locais = True
    assert c.rodar("preparar_falha_portal", "preparar")["estado"] == "falha_portal"
    c.portal.falha_locais = False
    c.portal.data_vaga = None
    c.rodar("preparar_vaga_sem_data", "preparar")
    c.portal.data_vaga = "2027-02-01 - 10:00:00"
    c.rodar("preparar_vaga_sem_fuso", "preparar")
    c.portal.data_vaga = "data invalida"
    c.rodar("preparar_vaga_invalida", "preparar")
    c.escrever_caso(cpf="123")
    assert c.rodar("caso_invalido", "preparar")["estado"] == "revisar"
    c.escrever_caso(telefoneCelular="34999999999", email=None, anexos=[{"arquivo": "../fora.pdf", "definicao": 1}])
    c.rodar("entrada_incompleta", "preparar")
    c.conferir("mudancas_e_falhas")


@pytest.mark.parametrize("sigla", list(SERVICOS))
def test_sem_advogado_e_vaga_sem_data(cenario, sigla):
    c = cenario(sigla)
    c.portal.data_vaga = None
    c.escrever_caso(idLocal=42, idOrgaoPagador=801 if c.cfg["orgao_pagador"] else None,
                    advogado=None if sigla != "TSMU" else c.caso["advogado"])
    saida = c.rodar("preparar", "preparar")
    if saida["estado"] == "preparado":
        c.rodar("protocolar", "protocolar", "--confirmar", saida["confirmacao"])
    c.conferir("sem_advogado_e_vaga_sem_data")
