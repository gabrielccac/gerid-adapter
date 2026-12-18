"""Requerimentos genéricos (BPC/auxílio-acidente) com portal falso, sem rede."""

from contextlib import closing

import pytest

from gerid_adapter import req_cli
from gerid_adapter.requerimento import Caso, entrada, preparar, selecionar_campos, visiveis
from gerid_adapter.salario_maternidade import ErroPortal, Pendencias
from gerid_adapter.sm_cli import Registro

CPF = "01234567890"
PROTOCOLO = "123456789"
ADVOGADA = "98765432100"

# Formulário fictício no formato do GERID: 1 escolha que abre um CPF, 1 data, 1 oculto pré-preenchido.
CAMPOS = [
    {"id": 1, "sigla": None, "nome": "Você é Procurador?", "tipoMascara": "COMBOBOX", "tipoExigencia": "OBRIGATORIO",
     "visivelUsuario": True, "valores": [{"valor": "A) Sim", "idServicoCampoAdicionalRel": 2}, {"valor": "B) Não"}]},
    {"id": 2, "sigla": None, "nome": "Ciente", "tipoMascara": "COMBOBOX", "tipoExigencia": "OBRIGATORIO",
     "visivelUsuario": True, "valores": [{"valor": "Ciente", "idServicoCampoAdicionalRel": 3}]},
    {"id": 3, "sigla": "CPFPRLG", "nome": "Informe seu CPF", "tipoMascara": "CPF", "mascara": "999.999.999-99",
     "tipoExigencia": "OBRIGATORIO", "visivelUsuario": False, "valor": "98765432100", "valores": []},
    {"id": 4, "sigla": None, "nome": "Data do evento", "tipoMascara": "DATA", "mascara": "99/99/9999",
     "tipoExigencia": "OBRIGATORIO", "visivelUsuario": True, "valores": []},
    {"id": 5, "sigla": "GASTOS", "nome": "Campo interno", "tipoMascara": "COMBOBOX", "tipoExigencia": "OBRIGATORIO",
     "visivelUsuario": False, "valores": [{"valor": "a) Sim"}]},
    {"id": 6, "sigla": "NIT", "nome": "NIT", "tipoExigencia": "COMPLEMENTAR", "visivelUsuario": False,
     "valor": "11111111111", "valores": []},
]


class PortalFalso:
    """Portal simulado. Por padrão o envio é proibido; `envio=True` libera protocolar e incluir_advogado."""

    def __init__(self, orgao_pagador=True, envio=False, procurador_no_formulario=True, timeout_protocolo=False):
        self.chamadas = []
        self.orgao_pagador = orgao_pagador
        self.envio = envio
        self.procurador = procurador_no_formulario
        self.timeout_protocolo = timeout_protocolo
        self.criado = False

    def ler(self, etapa, caminho, query=None, *, pdf=False):
        self.chamadas.append(etapa)
        return {
            "servico": {"servico": {"sigla": "TAA", "ativo": True, "tipoServico": "TAREFA", "nome": "Auxílio-Acidente",
                                    "orgaoPagador": self.orgao_pagador}},
            "anexos": {"configuracao": {"tamanhoMaximo": 5, "tamanhoMaximoTotal": 50},
                       "definicoes": [{"id": 7845, "nome": "Documento com foto", "extensoes": ["pdf"], "obrigatorio": True}]},
            "requerente": {"cpf": int(CPF), "nome": "Requerente de Teste", "dataNascimento": "1980-01-01"},
            "municipios": [{"codigo": 11480, "nome": "Patos de Minas"}],
            "orgaos_pagadores": [{"idOrgaoPagador": 875792, "nomeOrgaoPagador": "Posto Teste", "pagamentoAutorizado": True}],
        }[etapa]

    def recuperar(self, dados):
        self.chamadas.append("recuperar")
        answer = {"protocoloRequerimento": PROTOCOLO} if self.criado else None
        return {"answer": answer, "messages": {"errors": [], "warnings": []}}

    def tarefa(self, protocolo):
        self.chamadas.append("tarefa")
        assert protocolo == PROTOCOLO
        return {"protocolo": int(protocolo), "idServico": 4852, "cpfRequerente": int(CPF), "status": "PENDENTE",
                "procuradores": [{"cpf": int(ADVOGADA)}] if self.procurador else []}

    def comprovante(self, protocolo, cpf):
        self.chamadas.append("comprovante")
        return b"%PDF-1.4\nTeste\n%%EOF\n"

    def enviar(self, etapa, caminho, dados, query=None):
        self.chamadas.append(etapa)
        if etapa == "campos_adicionais":
            return [dict(c) for c in CAMPOS]
        if etapa in ("validacao_requerente", "validacao_adicional"):
            return {"answer": {"divergencias": []}, "messages": {"errors": [], "warnings": []}}
        if etapa == "locais":
            return [{"local": {"id": 1871, "nome": "AGÊNCIA PATOS DE MINAS", "idUnidadeOrganica": "11029030"},
                     "vaga": {"data": "2027-02-01T00:00:00-03:00", "idServico": 4852}}]
        if etapa == "validacao_local":
            return {"answer": True}
        if self.envio and etapa == "protocolar":
            assert caminho.endswith("/cadastro/requerimento") and dados["anexos"][0]["dataCriacao"]
            self.criado = True
            if self.timeout_protocolo:
                raise ErroPortal("protocolar")
            return {"answer": {"protocoloRequerimento": PROTOCOLO}}
        if self.envio and etapa == "incluir_advogado":
            assert caminho.endswith(f"/{PROTOCOLO}/procurador") and dados["cpfProcurador"] == ADVOGADA
            self.procurador = True
            return {"successes": ["Procurador incluído."]}
        raise AssertionError(f"etapa proibida: {etapa}")


@pytest.fixture
def pasta(tmp_path):
    (tmp_path / "rg.pdf").write_bytes(b"%PDF-1.4\nFicticio")
    return tmp_path


def novo_caso(**extra):
    base = {"caso_id": "2e0b6446-8191-4a52-9c27-162a75ba078a", "servico": "TAA", "cpf": CPF,
            "uf": "MG", "municipio": "Patos de Minas", "telefoneCelular": "34991234567",
            "anexos": [{"arquivo": "rg.pdf", "definicao": 7845}]}
    return Caso.model_validate({**base, **extra})


def test_regra_de_exibicao_abre_em_cadeia():
    assert visiveis(CAMPOS, {}) == {1, 4}  # "Ciente" só aparece com "A) Sim"
    assert visiveis(CAMPOS, {1: "A) Sim"}) == {1, 2, 4}
    assert visiveis(CAMPOS, {1: "A) Sim", 2: "Ciente"}) == {1, 2, 3, 4}


def test_pendencias_listam_so_perguntas_visiveis():
    with pytest.raises(Pendencias) as exc:
        selecionar_campos(CAMPOS, {})
    perguntas = {p["campo"] for p in exc.value.resultado["perguntas"]}
    assert perguntas == {"1", "4"}  # o campo interno GASTOS nunca é cobrado


def test_respostas_invalidas_sao_apontadas():
    with pytest.raises(Pendencias) as exc:
        selecionar_campos(CAMPOS, {"1": "Talvez", "4": "2025-06-01", "GASTOS": "a) Sim", "X": "1"})
    erros = {e["campo"]: e["erro"] for e in exc.value.resultado["erros_respostas"]}
    assert erros["1"] == "opção inválida"
    assert erros["4"].startswith("formato inválido")
    assert erros["GASTOS"] == "o campo não aparece com as outras respostas"
    assert erros["X"] == "não existe neste serviço"


def test_campos_enviados_mantem_pre_preenchidos():
    campos, resumo = selecionar_campos(CAMPOS, {"1": "B) Não", "4": "01/06/2025"})
    valores = {c["id"]: (c["valor"], c["visivelUsuario"]) for c in campos}
    assert valores[1] == ("B) Não", True) and valores[4] == ("01/06/2025", True)
    assert valores[6] == ("11111111111", False)  # NIT pré-preenchido segue oculto
    assert valores[5] == ("", False)
    assert resumo == {"Você é Procurador?": "B) Não", "Data do evento": "01/06/2025"}


def test_opcao_com_espaco_sobrando_usa_a_do_gerid():
    campos = [dict(CAMPOS[0], valores=[{"valor": "C) Não "}]), CAMPOS[3]]
    saida, _ = selecionar_campos(campos, {"1": "C) Não", "4": "01/06/2025"})
    assert saida[0]["valor"] == "C) Não "


def test_preparar_vai_ate_a_agencia_e_nao_envia(pasta):
    caso = novo_caso(respostas={"1": "B) Não", "4": "01/06/2025"}, idLocal=1871)
    portal = PortalFalso(orgao_pagador=False)
    payload, revisao, confirmacao = preparar(portal, caso, entrada(caso, pasta)[0], "fp")
    assert "protocolar" not in portal.chamadas and "incluir_advogado" not in portal.chamadas
    assert revisao["agencia"] == "AGÊNCIA PATOS DE MINAS" and revisao["orgao_pagador"] is None
    assert payload["vaga"]["dataDisponivel"] == "2027-02-01T03:00:00.000Z"
    assert "idOrgaoPagador" not in payload and len(confirmacao) == 64


def test_preparar_pede_agencia_e_orgao_pagador(pasta):
    caso = novo_caso(respostas={"1": "B) Não", "4": "01/06/2025"})
    with pytest.raises(Pendencias) as exc:
        preparar(PortalFalso(), caso, entrada(caso, pasta)[0], "fp")
    assert exc.value.resultado["locais"] == [{"id": 1871, "nome": "AGÊNCIA PATOS DE MINAS"}]
    caso = novo_caso(respostas={"1": "B) Não", "4": "01/06/2025"}, idLocal=1871)
    with pytest.raises(Pendencias) as exc:
        preparar(PortalFalso(), caso, entrada(caso, pasta)[0], "fp")
    assert exc.value.resultado["orgaos_pagadores"][0]["idOrgaoPagador"] == 875792


def test_entrada_recusa_telefone_repetido(pasta):
    with pytest.raises(Pendencias) as exc:
        entrada(novo_caso(telefoneCelular="34999999999"), pasta)
    assert "dígitos repetidos" in exc.value.resultado["pendencias"][0]


def aprovado(portal, registro, caso, pasta):
    arquivos, _, fingerprint = entrada(caso, pasta)
    _, _, confirmacao = preparar(portal, caso, arquivos, fingerprint)
    assert registro.salvar_preparo(str(caso.caso_id), fingerprint, confirmacao)
    return arquivos, fingerprint, confirmacao


def caso_pronto(**extra):
    return novo_caso(respostas={"1": "B) Não", "4": "01/06/2025"}, idLocal=1871,
                     advogado={"nome": "Advogada de Teste", "cpf": ADVOGADA}, **extra)


def test_protocolo_uma_vez_e_procurador_ja_no_formulario(pasta, tmp_path):
    caso, portal = caso_pronto(), PortalFalso(orgao_pagador=False, envio=True)
    with closing(Registro(tmp_path / "reg")) as registro:
        args = aprovado(portal, registro, caso, pasta)
        assert "protocolar" not in portal.chamadas  # preparar nunca envia
        resultado = req_cli.protocolar(portal, registro, caso, *args)
        assert resultado["estado"] == "concluido" and resultado["protocolo"] == PROTOCOLO
        assert resultado["advogado_incluido"] is True and "incluir_advogado" not in portal.chamadas
        assert req_cli.protocolar(portal, registro, caso, *args)["estado"] == "concluido"
        assert portal.chamadas.count("protocolar") == 1  # repetir não reenvia


def test_inclui_procurador_so_se_faltar_na_tarefa(pasta, tmp_path):
    caso = caso_pronto()
    portal = PortalFalso(orgao_pagador=False, envio=True, procurador_no_formulario=False)
    with closing(Registro(tmp_path / "reg")) as registro:
        resultado = req_cli.protocolar(portal, registro, caso, *aprovado(portal, registro, caso, pasta))
        assert resultado["estado"] == "concluido" and portal.chamadas.count("incluir_advogado") == 1


def test_protocolar_exige_confirmacao_desta_versao(pasta, tmp_path):
    caso, portal = caso_pronto(), PortalFalso(orgao_pagador=False, envio=True)
    with closing(Registro(tmp_path / "reg")) as registro:
        arquivos, fingerprint, confirmacao = aprovado(portal, registro, caso, pasta)
        with pytest.raises(Pendencias):
            req_cli.protocolar(portal, registro, caso, arquivos, fingerprint, "0" * 64)
        (pasta / "rg.pdf").write_bytes(b"%PDF-1.4\nOutro arquivo")
        novos, _, outra = entrada(caso, pasta)
        with pytest.raises(Pendencias):
            req_cli.protocolar(portal, registro, caso, novos, outra, confirmacao)
        assert "protocolar" not in portal.chamadas


def test_envio_sem_resposta_exige_reconciliacao(pasta, tmp_path):
    caso = caso_pronto()
    portal = PortalFalso(orgao_pagador=False, envio=True, timeout_protocolo=True)
    with closing(Registro(tmp_path / "reg")) as registro:
        args = aprovado(portal, registro, caso, pasta)
        resultado = req_cli.protocolar(portal, registro, caso, *args)
        assert resultado["estado"] == "protocolo_indeterminado" and resultado["protocolo_candidato"] == PROTOCOLO
        assert req_cli.protocolar(portal, registro, caso, *args)["estado"] == "protocolo_indeterminado"
        with pytest.raises(Pendencias):
            req_cli.protocolar(portal, registro, caso, *args, reconciliacao="999")
        assert req_cli.protocolar(portal, registro, caso, *args, reconciliacao=PROTOCOLO)["estado"] == "concluido"
        assert portal.chamadas.count("protocolar") == 1


def test_protocolar_na_cli_sem_preparo_nao_abre_sessao(pasta, monkeypatch, capsys):
    caso = caso_pronto()
    (pasta / "caso.json").write_text(caso.model_dump_json(), encoding="utf-8")
    monkeypatch.setattr(req_cli, "ensure_session", lambda *a, **k: pytest.fail("abriu sessão"))
    assert req_cli.main(["--dir", str(pasta / "sessao"), "protocolar", str(pasta / "caso.json"),
                         "--confirmar", "a" * 64]) == 1
    assert "Prepare e confirme" in capsys.readouterr().out
