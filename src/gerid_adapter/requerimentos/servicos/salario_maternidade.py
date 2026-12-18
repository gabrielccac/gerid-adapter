"""Salário-maternidade urbano (TSMU) por parto com certidão: campos e regras próprios."""

from datetime import date
from uuid import UUID

from pydantic import Field

from gerid_adapter.requerimentos.portal import Pendencias, candidato
from gerid_adapter.requerimentos.servicos.base import OBRIGATORIO, Advogado, Anexo, Entrada, Servico

TSMU_ID = 1675
DESEMPREGADA = "desempregada (último vínculo com carteira assinada)"
DECLARACOES = ("CategReq", "AfastApDIB")


class Nascimento(Entrada):
    matricula: str = Field(pattern=r"^[0-9]{32}$")
    dataNascimento: date
    dataLavratura: date


class Caso(Entrada):
    caso_id: UUID
    cpf: str | None = Field(default=None, pattern=r"^[0-9]{11}$")
    nascimento: Nascimento | None = None
    respostas: dict[str, str] = Field(default_factory=dict)
    idMunicipio: int | None = Field(default=None, gt=0)
    uf: str | None = Field(default=None, pattern=r"^[A-Z]{2}$")
    municipio: str | None = Field(default=None, min_length=2, max_length=100)
    idLocal: int | None = Field(default=None, gt=0)
    idOrgaoPagador: int | None = Field(default=None, gt=0)
    email: str | None = Field(default=None, pattern=r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
    telefoneCelular: str | None = Field(default=None, pattern=r"^[0-9]{10,11}$")
    acompanharAndamentoProcesso: bool | None = Field(default=None, strict=True)
    anexos: list[Anexo] = Field(default_factory=list, max_length=50)
    advogado: Advogado | None = None


def selecionar_campos(definicoes, respostas):
    """Cenário fixo (parto com certidão) e declarações confirmadas pela pessoa."""
    por_sigla = {campo.get("sigla"): campo for campo in definicoes if campo.get("sigla")}
    if any(sigla not in por_sigla for sigla in ("TemCertid", "FatoGerad", *DECLARACOES, "MtRescisao")):
        raise Pendencias(["O formulário TSMU mudou. Confira as definições do GERID."])
    valores = {"TemCertid": "SIM", "FatoGerad": "PARTO", **respostas}
    erros, opcoes = [], {}
    campos = []
    for campo in definicoes:
        if not campo.get("ativo", True):
            continue
        sigla = campo.get("sigla")
        valor = valores.get(sigla, campo.get("valor") or "")
        visivel = bool(campo.get("visivelUsuario"))
        if sigla == "MtRescisao" and respostas.get("CategReq") != DESEMPREGADA:
            if respostas.get(sigla):
                erros.append("Preencha MtRescisao somente para a categoria desempregada.")
            valor = ""
        elif ((sigla in DECLARACOES or sigla == "MtRescisao") and not respostas.get(sigla)
              or campo.get("tipoExigencia") == "OBRIGATORIO" and not valor):
            erros.append(f"Confirme o campo {sigla or campo.get('nome')}.")
        opcoes_campo = [v["valor"] for v in (campo.get("valores") or []) if "valor" in v]
        if sigla in {*DECLARACOES, "MtRescisao"}:
            opcoes[sigla] = opcoes_campo
        if valor and opcoes_campo and valor not in opcoes_campo:
            erros.append(f"Selecione uma opção vigente para {sigla or campo.get('nome')}.")
        campos.append({"id": campo["id"], "valor": valor, "visivelUsuario": visivel})
    if erros:
        raise Pendencias(erros, opcoes_gerid=opcoes)
    return campos


class SalarioMaternidade(Servico):
    sigla = "TSMU"
    id_servico = TSMU_ID
    descricao = "Salário-Maternidade Urbano (parto com certidão)"
    modelo = Caso
    orgao_pagador = OBRIGATORIO
    pendencia_data_vaga_ilegivel = True
    mensagem_local = "Selecione uma unidade retornada pelo GERID."
    mensagem_local_invalido = "A unidade selecionada não foi validada pelo GERID."

    def pendencias_entrada(self, caso):
        faltam = [f"Informe {chave}." for chave in (
            "cpf", "nascimento", "advogado", "acompanharAndamentoProcesso",
        ) if getattr(caso, chave) is None]
        if caso.idMunicipio is None and not (caso.uf and caso.municipio):
            faltam.append("Informe idMunicipio do GERID ou a UF e o nome do município.")
        if not (caso.email or caso.telefoneCelular):
            faltam.append("Informe um contato da requerente (email ou telefoneCelular).")
        if not caso.anexos:
            faltam.append("Adicione os documentos e informe a definição GERID de cada anexo.")
        if caso.nascimento and not (
            caso.nascimento.dataNascimento <= caso.nascimento.dataLavratura <= date.today()
        ):
            faltam.append("Confira as datas de nascimento e lavratura da certidão.")
        chaves = set(DECLARACOES) | {"MtRescisao"}
        if set(caso.respostas) - chaves:
            faltam.append("Use as respostas CategReq, AfastApDIB e MtRescisao quando aplicável.")
        return faltam

    def dados_registro(self, caso):
        return {"idServico": self.id_servico, "cpf": int(caso.cpf),
                "salarioMaternidade": {"registroNascimento": caso.nascimento.model_dump(mode="json")}}

    def campos(self, definicoes, respostas):
        return selecionar_campos(definicoes, respostas), None

    def existente(self, recuperado):
        return {"protocolo_candidato": candidato(recuperado)}

    def requerente(self, caso, pessoa, registro, contatos):
        requerente = {"cpf": int(caso.cpf), "nome": pessoa["nome"],
                      "salarioMaternidade": registro["salarioMaternidade"]}
        if pessoa.get("dataNascimento"):
            requerente["dataNascimento"] = pessoa["dataNascimento"]
        requerente.update(contatos)
        return requerente

    def revisao(self, *, caso, servico, pessoa, campos, resumo, municipio, local, pagador, anexos, avisos):
        return {"servico": self.sigla, "caso_id": str(caso.caso_id), "campos": len(campos),
                "requerente_cpf_final": caso.cpf[-4:], "idMunicipio": municipio,
                "nascimento": caso.nascimento.dataNascimento.isoformat(),
                "lavratura": caso.nascimento.dataLavratura.isoformat(),
                "unidade": local["local"]["nome"], "orgao_pagador": pagador["nomeOrgaoPagador"],
                "respostas": caso.respostas, "avisos_gerid": list(dict.fromkeys(map(str, avisos))),
                "advogado": {"nome": caso.advogado.nome, "cpf_final": caso.advogado.cpf[-4:]}}


TSMU = SalarioMaternidade()
