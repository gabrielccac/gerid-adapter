"""Requerimentos genéricos no GERID (BPC/LOAS deficiente e idoso, auxílio-acidente).

`preparar` percorre as etapas do formulário do portal até a última validação e devolve a revisão
e um código de confirmação; só usa rotas de consulta ou de validação. A criação do requerimento
fica em `req_cli.protocolar`, que só roda com o código de uma preparação revisada.
Mapeamento das etapas: docs/requerimentos.md.
"""

import hashlib
import re
from datetime import datetime, timezone
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from gerid_adapter.salario_maternidade import (
    CADASTRO, Advogado, ErroPortal, Pendencias, anexos_gerid, arquivos_locais, aviso_ou_erro,
    checar_validacao, codigo_municipio, digest,
)

# Serviços mapeados (id do GERID). Ver docs/requerimentos.md antes de incluir outro.
SERVICOS = {"TBSBAPD": 1655, "TBAI": 1657, "TAA": 4852}


class Entrada(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Anexo(Entrada):
    arquivo: str = Field(min_length=1)
    definicao: int = Field(gt=0)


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


def entrada(caso, pasta):
    """Confere o arquivo do caso antes de tocar no GERID. Devolve (arquivos, manifesto, fingerprint)."""
    faltam = []
    if caso.idMunicipio is None and not (caso.uf and caso.municipio):
        faltam.append("Informe idMunicipio do GERID ou a UF e o nome do município.")
    if not (caso.email or caso.telefoneCelular):
        faltam.append("Informe um contato do requerente (email ou telefoneCelular).")
    if caso.telefoneCelular and len(set(caso.telefoneCelular[2:])) == 1:
        faltam.append("O GERID recusa telefone com dígitos repetidos depois do DDD.")
    if not caso.anexos:
        faltam.append("Adicione os documentos e informe a definição GERID de cada anexo.")
    arquivos, erros = arquivos_locais(caso, pasta)
    if faltam or erros:
        raise Pendencias(faltam + erros)
    manifest = [
        {"definicao": tipo, "nome": nome, "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}
        for tipo, nome, raw in arquivos
    ]
    return arquivos, manifest, digest([caso.model_dump(mode="json"), manifest])


def dados_recuperacao(caso, nome):
    """Mesma consulta da etapa 5: serve também para achar o protocolo de um envio sem resposta."""
    return {"idServico": SERVICOS[caso.servico], "origemSolicitacao": "INTRANET",
            "requerente": {"cpf": int(caso.cpf)}, "interessados": [{"cpf": int(caso.cpf), "nome": nome}]}


def chave(campo):
    """Como o campo é referido nas respostas: a sigla, se houver, senão o id."""
    return campo.get("sigla") or str(campo["id"])


def visiveis(campos, valores):
    """Regra de exibição do portal: um campo aparece se uma resposta escolhida aponta para ele
    (`idServicoCampoAdicionalRel`), ou se ninguém aponta para ele e ele é visível ao usuário."""
    apontam = {}
    for origem in campos:
        for opcao in origem.get("valores") or []:
            if opcao.get("idServicoCampoAdicionalRel"):
                apontam.setdefault(opcao["idServicoCampoAdicionalRel"], []).append((origem, opcao["valor"]))

    def mostra(campo, vistos):
        if campo["id"] in vistos:
            return False
        if campo["id"] in apontam:
            return any(valores.get(origem["id"]) == valor and mostra(origem, vistos | {campo["id"]})
                       for origem, valor in apontam[campo["id"]])
        return bool(campo.get("visivelUsuario"))
    return {c["id"] for c in campos if mostra(c, frozenset())}


def normalizar(campo, valor):
    mascara = campo.get("tipoMascara")
    if mascara == "CPF":
        digitos = re.sub(r"\D", "", valor)
        return digitos if len(digitos) == 11 else None
    if mascara == "DATA":
        try:
            datetime.strptime(valor, "%d/%m/%Y")
        except ValueError:
            return None
    return valor


def selecionar_campos(definicoes, respostas):
    """Aplica as respostas, abre os campos dependentes e lista o que falta, com as opções."""
    campos = [c for c in definicoes if c.get("ativo", True)]
    por_chave = {}
    for c in campos:
        for k in {chave(c), str(c["id"])}:
            por_chave.setdefault(k, []).append(c)
    erros, valores = [], {}
    for k, valor in respostas.items():
        alvo = por_chave.get(k)
        if not alvo:
            erros.append({"campo": k, "erro": "não existe neste serviço"})
        elif len(alvo) > 1:
            erros.append({"campo": k, "erro": "sigla repetida; use o id do campo",
                          "ids": [c["id"] for c in alvo]})
        else:
            valores[alvo[0]["id"]] = valor
    for c in campos:  # valores que o GERID já pré-preenche (CPF do procurador, NIT)
        if c["id"] not in valores and c.get("valor"):
            valores[c["id"]] = c["valor"]
    abertos = visiveis(campos, valores)
    pendentes, saida = [], []
    for c in campos:
        aberto = c["id"] in abertos
        opcoes = [v["valor"] for v in (c.get("valores") or []) if "valor" in v]
        valor = valores.get(c["id"], "")
        respondido = chave(c) in respostas or str(c["id"]) in respostas
        if respondido and not aberto:
            erros.append({"campo": chave(c), "erro": "o campo não aparece com as outras respostas"})
            valor = c.get("valor") or ""
        if aberto:
            if valor and opcoes:  # o GERID guarda opções com espaço sobrando ("C) Não "): envia a dele
                valor = next((o for o in opcoes if o.strip() == valor.strip()), valor)
            if valor and opcoes and valor not in opcoes:
                erros.append({"campo": chave(c), "erro": "opção inválida", "opcoes": opcoes})
            elif valor and normalizar(c, valor) is None:
                erros.append({"campo": chave(c), "erro": f"formato inválido ({c.get('mascara')})"})
            elif not valor and c.get("tipoExigencia") == "OBRIGATORIO":
                pendentes.append({"campo": chave(c), "pergunta": (c.get("nome") or "").strip(),
                                  "opcoes": opcoes, "formato": c.get("mascara")})
            if valor:
                valor = normalizar(c, valor) or valor
                valores[c["id"]] = valor
        saida.append({"id": c["id"], "valor": valor if (aberto or valor == c.get("valor")) else "",
                      "visivelUsuario": aberto})
    if erros or pendentes:
        raise Pendencias(["Responda as perguntas do formulário."] if pendentes else ["Confira as respostas."],
                         perguntas=pendentes, erros_respostas=erros)
    resumo = {(c.get("nome") or chave(c)).strip(): valores[c["id"]]
              for c in campos if c["id"] in abertos and valores.get(c["id"])}
    return saida, resumo


def preparar(api, caso, arquivos, fingerprint):
    """Etapas 1 a 9 do formulário. Devolve (payload, revisao, confirmacao). Não envia nada."""
    id_servico = SERVICOS[caso.servico]
    servico = (api.ler("servico", f"{CADASTRO}/servico/{id_servico}/controle") or {}).get("servico") or {}
    if servico.get("sigla") != caso.servico or not servico.get("ativo") or servico.get("tipoServico") != "TAREFA":
        raise Pendencias([f"Serviço {caso.servico} indisponível ou diferente do mapeado."])
    anexos = anexos_gerid(arquivos, api.ler("anexos", f"{CADASTRO}/servico/{id_servico}/anexos"))
    registro = {"idServico": id_servico, "cpf": int(caso.cpf)}
    definicoes = api.enviar("campos_adicionais", CADASTRO + "/servico/camposadicionais", registro)
    if not isinstance(definicoes, list):
        raise ErroPortal("campos_adicionais")
    campos, respostas_resumo = selecionar_campos(definicoes, caso.respostas)

    pessoa = api.ler("requerente", f"{CADASTRO}/requerente/{caso.cpf}/informacoes") or {}
    if not pessoa.get("nome") or str(pessoa.get("cpf", "")).zfill(11) != caso.cpf:
        raise Pendencias(["O cadastro devolvido pelo GERID precisa de conferência."])
    recuperado = api.recuperar(dados_recuperacao(caso, pessoa["nome"]))
    avisos = aviso_ou_erro(recuperado, "recuperar")
    if recuperado.get("answer"):
        raise Pendencias(["O GERID retornou um requerimento existente para revisão."],
                         resposta_gerid=recuperado.get("answer"))
    validacao = api.enviar("validacao_requerente", CADASTRO + "/requerente/validacao", registro)
    avisos += aviso_ou_erro(validacao, "validacao_requerente")
    avisos += checar_validacao(validacao)

    contatos = {k: v for k in ("email", "telefoneCelular") if (v := getattr(caso, k))}
    requerente = {"cpf": int(caso.cpf), "nome": pessoa["nome"], **contatos}
    if pessoa.get("dataNascimento"):
        requerente["dataNascimento"] = pessoa["dataNascimento"]
    interessado = {k: requerente[k] for k in ("cpf", "nome", "dataNascimento") if k in requerente}
    interessado["contatos"] = [{"tipo": {"email": "EMAIL", "telefoneCelular": "CELULAR"}[k], "valor": v}
                               for k, v in contatos.items()]
    previa = {"informacoesRequerimento": {
        "anexos": anexos, "camposAdicionaisInformados": campos, "interessados": [interessado],
        "acompanharAndamentoProcesso": caso.acompanharAndamentoProcesso,
        "requerentePossuiTempoExterior": False, "houveAtualizacaoDadosCadastrais": False,
        "numeroProcessoJudicial": None, "protocoloCumprimentoExigencia": None,
        "paisAcordoInternacional": None, "servidoresResponsaveis": [],
    }, "cpf": int(caso.cpf), "idServico": id_servico, "informacoesRequerente": contatos}
    validacao = api.enviar("validacao_adicional", CADASTRO + "/informacoesadicionais/validacao", previa)
    avisos += aviso_ou_erro(validacao, "validacao_adicional")
    avisos += checar_validacao(validacao)

    local_base = f"{CADASTRO}/servico/sigla/{caso.servico}/cidadao/{int(caso.cpf)}/local"
    municipio = codigo_municipio(api, caso)
    locais = api.enviar("locais", local_base + f"/municipio/{municipio}", None,
                        {"void": "", "acaoINSS": "false", "encaminharParaPresencial": "false"})
    if not isinstance(locais, list):
        raise ErroPortal("locais")
    local = next((i for i in locais if i["local"]["id"] == caso.idLocal), None)
    if local is None:
        raise Pendencias(["Selecione a agência (idLocal) entre as devolvidas pelo GERID."],
                         locais=[{k: i["local"].get(k) for k in ("id", "nome")} for i in locais],
                         avisos_gerid=avisos)
    ok = api.enviar("validacao_local", local_base + f"/{caso.idLocal}/validacao",
                    {"camposAdicionaisInformados": campos})
    avisos += aviso_ou_erro(ok, "validacao_local")
    if ok.get("answer") is not True:
        raise Pendencias(["A agência selecionada não foi validada pelo GERID."])
    id_uo = str(local["local"].get("idUnidadeOrganica") or "")
    if not id_uo.isascii() or not id_uo.isdigit():
        raise ErroPortal("unidade_organica")

    pagador = None
    if servico.get("orgaoPagador"):
        pagadores = api.ler("orgaos_pagadores", f"/apis/requerimentosPortalApi/orgaospagadores/{id_uo}")
        if not isinstance(pagadores, list):
            raise ErroPortal("orgaos_pagadores")
        autorizados = [p for p in pagadores if p.get("pagamentoAutorizado") is True]
        pagador = next((p for p in autorizados if p["idOrgaoPagador"] == caso.idOrgaoPagador), None)
        if pagador is None:
            raise Pendencias(["Selecione o órgão pagador (idOrgaoPagador) entre os autorizados."],
                             orgaos_pagadores=[{"idOrgaoPagador": p["idOrgaoPagador"],
                                                "nome": p.get("nomePadronizadoOrgaoPagador") or p.get("nomeOrgaoPagador")}
                                               for p in autorizados], avisos_gerid=avisos)
    elif caso.idOrgaoPagador is not None:
        raise Pendencias([f"O serviço {caso.servico} não usa órgão pagador; retire idOrgaoPagador."])

    vaga = local.get("vaga") or {}
    dados_vaga = {"idLocal": caso.idLocal, "idServico": vaga.get("idServico", id_servico), "idUO": id_uo,
                  "dataDisponivel": ""}
    if vaga.get("data"):
        data = datetime.fromisoformat(vaga["data"].replace(" - ", " ").replace("Z", "+00:00"))
        if data.tzinfo is None:
            raise Pendencias(["Formato de disponibilidade do GERID precisa de validação."])
        dados_vaga["dataDisponivel"] = data.astimezone(timezone.utc).isoformat(
            timespec="milliseconds").replace("+00:00", "Z")
    if vaga.get("rastreio") is not None:
        dados_vaga["rastreio"] = vaga["rastreio"]
    payload = {"idServico": id_servico, "origemSolicitacao": "INTRANET", "requerente": requerente,
               "interessados": [interessado], "camposAdicionais": campos, "vaga": dados_vaga,
               "servidoresResponsaveis": [], "houveAtualizacaoDadosCadastrais": False,
               "acompanharAndamentoProcesso": caso.acompanharAndamentoProcesso,
               "anexos": [{**a, "descricaoArquivo": a["descricao"], "tamanho": a["tamanhoAnexo"]} for a in anexos]}
    if pagador:
        payload["idOrgaoPagador"] = caso.idOrgaoPagador
    revisao = {"servico": caso.servico, "nome_servico": servico.get("nome"), "caso_id": str(caso.caso_id),
               "requerente": pessoa["nome"], "requerente_cpf_final": caso.cpf[-4:],
               "respostas": respostas_resumo, "idMunicipio": municipio, "agencia": local["local"]["nome"],
               "orgao_pagador": (pagador or {}).get("nomePadronizadoOrgaoPagador") or (pagador or {}).get("nomeOrgaoPagador"),
               "anexos": [{"definicao": a["idDefinicaoAnexo"], "documento": a["descricao"], "arquivo": a["nomeArquivo"]}
                          for a in anexos],
               "avisos_gerid": list(dict.fromkeys(map(str, avisos)))}
    return payload, revisao, digest([fingerprint, payload, revisao])
