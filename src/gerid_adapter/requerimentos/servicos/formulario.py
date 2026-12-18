"""Serviços cujo formulário segue a regra genérica de exibição do portal (BPC, auxílio-acidente)."""

from typing import Literal
from uuid import UUID

from pydantic import Field

from gerid_adapter.requerimentos.campos import selecionar_campos
from gerid_adapter.requerimentos.servicos.base import Advogado, Anexo, Entrada, Servico

# Siglas aceitas no campo `servico` do caso; cada uma tem uma definição em `servicos/`.
SIGLAS = ("TBSBAPD", "TBAI", "TAA")


class Caso(Entrada):
    caso_id: UUID
    servico: Literal["TBSBAPD", "TBAI", "TAA"]
    cpf: str = Field(pattern=r"^[0-9]{11}$")
    respostas: dict[str, str] = Field(default_factory=dict)
    idMunicipio: int | None = Field(default=None, gt=0)
    uf: str | None = Field(default=None, pattern=r"^[A-Z]{2}$")
    municipio: str | None = Field(default=None, min_length=2, max_length=100)
    idLocal: int | None = Field(default=None, gt=0)
    idOrgaoPagador: int | None = Field(default=None, gt=0)
    email: str | None = Field(default=None, pattern=r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
    telefoneCelular: str | None = Field(default=None, pattern=r"^[0-9]{10,11}$")
    acompanharAndamentoProcesso: bool = Field(default=True, strict=True)
    anexos: list[Anexo] = Field(default_factory=list, max_length=50)
    # Procurador a conferir na tarefa depois do protocolo (e incluir se o GERID não o tiver posto).
    advogado: Advogado | None = None


class ServicoFormulario(Servico):
    """Perguntas respondidas pelo caso e abertas pela regra de exibição; órgão pagador se o serviço pedir."""

    modelo = Caso

    def __init__(self, sigla, id_servico, descricao):
        self.sigla, self.id_servico, self.descricao = sigla, id_servico, descricao

    def pendencias_entrada(self, caso):
        faltam = []
        if caso.idMunicipio is None and not (caso.uf and caso.municipio):
            faltam.append("Informe idMunicipio do GERID ou a UF e o nome do município.")
        if not (caso.email or caso.telefoneCelular):
            faltam.append("Informe um contato do requerente (email ou telefoneCelular).")
        if caso.telefoneCelular and len(set(caso.telefoneCelular[2:])) == 1:
            faltam.append("O GERID recusa telefone com dígitos repetidos depois do DDD.")
        if not caso.anexos:
            faltam.append("Adicione os documentos e informe a definição GERID de cada anexo.")
        return faltam

    def campos(self, definicoes, respostas):
        return selecionar_campos(definicoes, respostas)

    def revisao(self, *, caso, servico, pessoa, campos, resumo, municipio, local, pagador, anexos, avisos):
        return {"servico": caso.servico, "nome_servico": servico.get("nome"), "caso_id": str(caso.caso_id),
                "requerente": pessoa["nome"], "requerente_cpf_final": caso.cpf[-4:],
                "respostas": resumo, "idMunicipio": municipio, "agencia": local["local"]["nome"],
                "orgao_pagador": (pagador or {}).get("nomePadronizadoOrgaoPagador")
                or (pagador or {}).get("nomeOrgaoPagador"),
                "anexos": [{"definicao": a["idDefinicaoAnexo"], "documento": a["descricao"],
                            "arquivo": a["nomeArquivo"]} for a in anexos],
                "avisos_gerid": list(dict.fromkeys(map(str, avisos)))}
