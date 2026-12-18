"""O que uma definição de serviço informa ao motor (ver docs/requerimentos.md, "Como adicionar um serviço")."""

from pydantic import BaseModel, ConfigDict, Field

# Como o órgão pagador entra no formulário.
CONFORME_SERVICO = "conforme_servico"  # só se o controle do serviço pedir; o caso não pode trazê-lo à toa
OBRIGATORIO = "obrigatorio"  # sempre consultado e exigido (salário-maternidade)


class Entrada(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Advogado(Entrada):
    cpf: str = Field(pattern=r"^[0-9]{11}$")
    nome: str = Field(min_length=3, max_length=150)


class Anexo(Entrada):
    arquivo: str = Field(min_length=1)
    definicao: int = Field(gt=0)


class Servico:
    """Definição de um serviço do GERID. Os padrões são os dos formulários genéricos.

    O motor consome: identificação (`sigla`, `id_servico`), o modelo pydantic do caso (`modelo`),
    as pendências locais do caso, o corpo de registro e de recuperação, a seleção dos campos
    adicionais, o requerente enviado, o órgão pagador e a revisão apresentada à pessoa.
    O procurador é sempre conferido na tarefa depois do protocolo e só incluído se faltar.
    """

    sigla: str
    id_servico: int
    modelo: type[BaseModel]
    orgao_pagador = CONFORME_SERVICO
    # Data de vaga que o Python não lê: True vira pendência; False, falha local (comportamento histórico).
    pendencia_data_vaga_ilegivel = False
    mensagem_local = "Selecione a agência (idLocal) entre as devolvidas pelo GERID."
    mensagem_local_invalido = "A agência selecionada não foi validada pelo GERID."

    def __repr__(self):
        return f"<Servico {self.sigla} ({self.id_servico})>"

    def pendencias_entrada(self, caso):
        """O que falta no arquivo do caso, antes de tocar no portal."""
        raise NotImplementedError

    def dados_registro(self, caso):
        """Corpo das rotas de campos adicionais e de validação do requerente."""
        return {"idServico": self.id_servico, "cpf": int(caso.cpf)}

    def dados_recuperacao(self, caso, nome):
        """Consulta de pedido existente; serve também para achar o protocolo de um envio sem resposta."""
        requerente = {k: v for k, v in self.dados_registro(caso).items() if k != "idServico"}
        return {"idServico": self.id_servico, "origemSolicitacao": "INTRANET",
                "requerente": requerente, "interessados": [{"cpf": int(caso.cpf), "nome": nome}]}

    def campos(self, definicoes, respostas):
        """Campos adicionais do envio e o resumo das respostas: (campos, resumo)."""
        raise NotImplementedError

    def existente(self, recuperado):
        """Dados devolvidos quando o portal já tem um pedido igual."""
        return {"resposta_gerid": recuperado.get("answer")}

    def requerente(self, caso, pessoa, registro, contatos):
        requerente = {"cpf": int(caso.cpf), "nome": pessoa["nome"], **contatos}
        if pessoa.get("dataNascimento"):
            requerente["dataNascimento"] = pessoa["dataNascimento"]
        return requerente

    def revisao(self, *, caso, servico, pessoa, campos, resumo, municipio, local, pagador, anexos, avisos):
        """O que a pessoa revisa antes de aprovar; entra no código de confirmação."""
        raise NotImplementedError
