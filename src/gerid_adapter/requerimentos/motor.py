"""Motor único de requerimentos: preparar, protocolar e reconciliar.

Estados no registro: preparado → enviando → protocolado → incluindo_advogado → advogado_incluido.
A saída `concluido` só aparece no resultado (procurador conferido e comprovante salvo).

Regras de segurança:
- `preparar` só usa rotas de consulta e de validação; nunca a de criação;
- `protocolar` refaz o preparo e só envia se o código de confirmação for o mesmo;
- o estado `enviando` é gravado ANTES do POST de criação;
- envio sem resposta vira `protocolo_indeterminado` e só sai de lá por `reconciliar`, nunca reenviando;
- o procurador só é incluído se faltar na tarefa.
"""

import hashlib
import json
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile

from gerid_adapter.requerimentos.anexos import anexos_gerid, arquivos_locais, manifesto
from gerid_adapter.requerimentos.portal import (
    BASE, CADASTRO, ErroPortal, Pendencias, aviso_ou_erro, candidato, checar_validacao,
)
from gerid_adapter.requerimentos.servicos.base import OBRIGATORIO


@dataclass(frozen=True)
class Preparo:
    payload: dict
    recuperar: dict
    revisao: dict
    confirmacao: str


def digest(dados):
    """Código de confirmação e fingerprint do caso. Não mude: preparos já revisados dependem dele."""
    raw = json.dumps(dados, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode()).hexdigest()


def entrada(definicao, caso, pasta):
    """Confere o arquivo do caso antes de tocar no GERID. Devolve (arquivos, manifesto, fingerprint)."""
    faltam = definicao.pendencias_entrada(caso)
    arquivos, erros = arquivos_locais(caso, pasta)
    if faltam or erros:
        raise Pendencias(faltam + erros)
    manifest = manifesto(arquivos)
    return arquivos, manifest, digest([caso.model_dump(mode="json"), manifest])


def codigo_municipio(api, caso):
    if caso.idMunicipio is not None:
        return caso.idMunicipio
    candidatos = api.ler("municipios", f"/apis/requerimentosPortalApi/uf/municipio/{caso.uf}/sigla")
    if not isinstance(candidatos, list):
        raise ErroPortal("municipios")

    def comparar(nome):
        return unicodedata.normalize("NFKD", nome).encode("ascii", "ignore").decode().casefold()

    matches = [m["codigo"] for m in candidatos if comparar(m["nome"]) == comparar(caso.municipio)]
    if len(matches) != 1 or not str(matches[0]).isdigit():
        raise Pendencias(["Confira o município informado para a UF ou forneça idMunicipio do GERID."])
    return int(matches[0])


def _orgaos_pagadores(api, id_uo):
    pagadores = api.ler("orgaos_pagadores", f"/apis/requerimentosPortalApi/orgaospagadores/{id_uo}")
    if not isinstance(pagadores, list):
        raise ErroPortal("orgaos_pagadores")
    return pagadores


def _pagador_obrigatorio(api, servico, id_uo, caso, avisos):
    pagadores = _orgaos_pagadores(api, id_uo)
    pagador = next((p for p in pagadores if p["idOrgaoPagador"] == caso.idOrgaoPagador
                    and p.get("pagamentoAutorizado") is True), None)
    if pagador is None:
        raise Pendencias(["Selecione um órgão pagador autorizado retornado pelo GERID."],
                         orgaos_pagadores=[{k: p.get(k) for k in ("idOrgaoPagador", "nomeOrgaoPagador")}
                                           for p in pagadores if p.get("pagamentoAutorizado") is True],
                         avisos_gerid=avisos)
    return pagador


def _pagador_conforme_servico(api, servico, id_uo, caso, avisos):
    if not servico.get("orgaoPagador"):
        if caso.idOrgaoPagador is not None:
            raise Pendencias([f"O serviço {caso.servico} não usa órgão pagador; retire idOrgaoPagador."])
        return None
    autorizados = [p for p in _orgaos_pagadores(api, id_uo) if p.get("pagamentoAutorizado") is True]
    pagador = next((p for p in autorizados if p["idOrgaoPagador"] == caso.idOrgaoPagador), None)
    if pagador is None:
        raise Pendencias(["Selecione o órgão pagador (idOrgaoPagador) entre os autorizados."],
                         orgaos_pagadores=[{"idOrgaoPagador": p["idOrgaoPagador"],
                                            "nome": p.get("nomePadronizadoOrgaoPagador") or p.get("nomeOrgaoPagador")}
                                           for p in autorizados], avisos_gerid=avisos)
    return pagador


def _dados_vaga(definicao, local, caso, id_uo):
    vaga = local.get("vaga") or {}
    dados = {"idLocal": caso.idLocal, "idServico": vaga.get("idServico", definicao.id_servico), "idUO": id_uo,
             "dataDisponivel": ""}
    if vaga.get("data"):
        try:
            data = datetime.fromisoformat(vaga["data"].replace(" - ", " ").replace("Z", "+00:00"))
        except ValueError:
            if not definicao.pendencia_data_vaga_ilegivel:
                raise
            data = None
        if data is None or data.tzinfo is None:
            raise Pendencias(["Formato de disponibilidade do GERID precisa de validação."])
        dados["dataDisponivel"] = data.astimezone(timezone.utc).isoformat(
            timespec="milliseconds").replace("+00:00", "Z")
    if vaga.get("rastreio") is not None:
        dados["rastreio"] = vaga["rastreio"]
    return dados


def controle_servico(definicao, api):
    """Controle do serviço no GERID (só leitura); barra serviço inativo ou diferente do mapeado."""
    sigla = definicao.sigla
    servico = (api.ler("servico", f"{CADASTRO}/servico/{definicao.id_servico}/controle") or {}).get("servico") or {}
    if servico.get("sigla") != sigla or not servico.get("ativo") or servico.get("tipoServico") != "TAREFA":
        raise Pendencias([f"Serviço {sigla} indisponível ou diferente do mapeado."])
    return servico


def catalogo_anexos(definicao, api):
    """Catálogo de anexos do serviço no GERID (só leitura)."""
    return api.ler("anexos", f"{CADASTRO}/servico/{definicao.id_servico}/anexos")


def preparar(definicao, api, caso, arquivos, fingerprint):
    """Etapas do formulário até a última validação. Devolve o `Preparo`. Não envia nada."""
    id_servico, sigla = definicao.id_servico, definicao.sigla
    servico = controle_servico(definicao, api)
    anexos = anexos_gerid(arquivos, catalogo_anexos(definicao, api))
    registro = definicao.dados_registro(caso)
    definicoes = api.enviar("campos_adicionais", CADASTRO + "/servico/camposadicionais", registro)
    if not isinstance(definicoes, list):
        raise ErroPortal("campos_adicionais")
    campos, resumo = definicao.campos(definicoes, caso.respostas)

    pessoa = api.ler("requerente", f"{CADASTRO}/requerente/{caso.cpf}/informacoes") or {}
    if not pessoa.get("nome") or str(pessoa.get("cpf", "")).zfill(11) != caso.cpf:
        raise Pendencias(["O cadastro devolvido pelo GERID precisa de conferência."])
    recuperar = definicao.dados_recuperacao(caso, pessoa["nome"])
    recuperado = api.recuperar(recuperar)
    avisos = aviso_ou_erro(recuperado, "recuperar")
    if recuperado.get("answer"):
        raise Pendencias(["O GERID retornou um requerimento existente para revisão."],
                         **definicao.existente(recuperado))
    validacao = api.enviar("validacao_requerente", CADASTRO + "/requerente/validacao", registro)
    avisos += aviso_ou_erro(validacao, "validacao_requerente")
    avisos += checar_validacao(validacao)

    contatos = {k: v for k in ("email", "telefoneCelular") if (v := getattr(caso, k))}
    requerente = definicao.requerente(caso, pessoa, registro, contatos)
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

    local_base = f"{CADASTRO}/servico/sigla/{sigla}/cidadao/{int(caso.cpf)}/local"
    municipio = codigo_municipio(api, caso)
    locais = api.enviar("locais", local_base + f"/municipio/{municipio}", None,
                        {"void": "", "acaoINSS": "false", "encaminharParaPresencial": "false"})
    if not isinstance(locais, list):
        raise ErroPortal("locais")
    local = next((i for i in locais if i["local"]["id"] == caso.idLocal), None)
    if local is None:
        raise Pendencias([definicao.mensagem_local],
                         locais=[{k: i["local"].get(k) for k in ("id", "nome")} for i in locais],
                         avisos_gerid=avisos)
    ok = api.enviar("validacao_local", local_base + f"/{caso.idLocal}/validacao",
                    {"camposAdicionaisInformados": campos})
    avisos += aviso_ou_erro(ok, "validacao_local")
    if ok.get("answer") is not True:
        raise Pendencias([definicao.mensagem_local_invalido])
    id_uo = str(local["local"].get("idUnidadeOrganica") or "")
    if not id_uo.isascii() or not id_uo.isdigit():
        raise ErroPortal("unidade_organica")

    obrigatorio = definicao.orgao_pagador == OBRIGATORIO
    escolher = _pagador_obrigatorio if obrigatorio else _pagador_conforme_servico
    pagador = escolher(api, servico, id_uo, caso, avisos)
    dados_vaga = _dados_vaga(definicao, local, caso, id_uo)
    payload = {"idServico": id_servico, "origemSolicitacao": "INTRANET", "requerente": requerente,
               "interessados": [interessado], "camposAdicionais": campos, "vaga": dados_vaga}
    # A posição de idOrgaoPagador segue a de cada fluxo original (só muda a ordem das chaves no corpo).
    if pagador and obrigatorio:
        payload["idOrgaoPagador"] = caso.idOrgaoPagador
    payload.update({
        "servidoresResponsaveis": [], "houveAtualizacaoDadosCadastrais": False,
        "acompanharAndamentoProcesso": caso.acompanharAndamentoProcesso,
        "anexos": [{**a, "descricaoArquivo": a["descricao"], "tamanho": a["tamanhoAnexo"]} for a in anexos],
    })
    if pagador and not obrigatorio:
        payload["idOrgaoPagador"] = caso.idOrgaoPagador
    revisao = definicao.revisao(caso=caso, servico=servico, pessoa=pessoa, campos=campos, resumo=resumo,
                                municipio=municipio, local=local, pagador=pagador, anexos=anexos, avisos=avisos)
    return Preparo(payload, recuperar, revisao, digest([fingerprint, payload, revisao]))


def payload_envio(payload):
    """Corpo da criação: o preparado mais as datas do momento do envio (fora do código de confirmação)."""
    agora = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return {**payload, "dataDisponibilidade": payload["vaga"]["dataDisponivel"] or agora,
            "anexos": [{**a, "dataCriacao": agora} for a in payload["anexos"]]}


def tarefa_confere(definicao, tarefa, caso, protocolo):
    return (isinstance(tarefa, dict) and str(tarefa.get("protocolo")) == protocolo
            and str(tarefa.get("idServico")) == str(definicao.id_servico)
            and tarefa.get("status") not in ("CANCELADO", "CANCELADA")
            and str(tarefa.get("cpfRequerente", "")).zfill(11) == caso.cpf)


def advogado_presente(tarefa, caso):
    return any(str(p.get("cpf", "")).zfill(11) == caso.advogado.cpf
               for p in tarefa.get("procuradores") or [])


def salvar_comprovante(api, pasta, protocolo, cpf):
    destino = pasta / f"comprovante-{protocolo}.pdf"
    if destino.is_file():
        with destino.open("rb") as file:
            inicio = file.read(5)
            file.seek(max(0, destino.stat().st_size - 2048))
            if inicio == b"%PDF-" and b"%%EOF" in file.read(2048):
                return str(destino)
    pdf = api.comprovante(protocolo, cpf)
    if not pdf or not pdf.startswith(b"%PDF-") or b"%%EOF" not in pdf[-2048:]:
        raise ErroPortal("comprovante")
    with NamedTemporaryFile(dir=pasta, delete=False) as file:
        tmp = Path(file.name)
        file.write(pdf)
    try:
        tmp.replace(destino)
    finally:
        tmp.unlink(missing_ok=True)
    return str(destino)


def reconciliar_envio(definicao, api, caso):
    """Procura o protocolo de um envio sem resposta. Nunca reenvia."""
    try:
        pessoa = api.ler("requerente", f"{CADASTRO}/requerente/{caso.cpf}/informacoes") or {}
        if not pessoa.get("nome") or str(pessoa.get("cpf", "")).zfill(11) != caso.cpf:
            raise ErroPortal("requerente")
        possivel = candidato(api.recuperar(definicao.dados_recuperacao(caso, pessoa["nome"])))
    except (ErroPortal, AttributeError):
        possivel = None
    return {"estado": "protocolo_indeterminado", "protocolo_candidato": possivel,
            "acao": "Confira o pedido no GERID antes de qualquer novo envio."}


def conferir_advogado(definicao, api, registro, caso, chave, confirmacao, estado, protocolo, resultado):
    """O procurador costuma entrar pelo próprio formulário; só é incluído se faltar na tarefa."""
    if caso.advogado is None:
        resultado["advogado_incluido"] = None
        resultado["pendencia_advogado"] = "Sem advogado no caso: confira o procurador no GERID."
        return
    try:
        tarefa = api.tarefa(protocolo)
        if not tarefa_confere(definicao, tarefa, caso, protocolo):
            raise ErroPortal("conferir_tarefa")
        if advogado_presente(tarefa, caso):
            registro.mover(chave, confirmacao, estado, "advogado_incluido")
            resultado["advogado_incluido"] = True
        elif estado == "incluindo_advogado":
            resultado["pendencia_advogado"] = "Confira a inclusão no GERID antes de tentar novamente."
        elif registro.mover(chave, confirmacao, "protocolado", "incluindo_advogado"):
            resposta = api.enviar("incluir_advogado", BASE + f"/ec/tarefa/{protocolo}/procurador", {
                "tipoPessoaRepresentante": "PESSOA_FISICA",
                "cpfProcurador": caso.advogado.cpf, "nomeProcurador": caso.advogado.nome,
            })
            aviso_ou_erro(resposta, "incluir_advogado")
            if not resposta.get("successes"):
                raise ErroPortal("incluir_advogado")
            registro.mover(chave, confirmacao, "incluindo_advogado", "advogado_incluido")
            resultado["advogado_incluido"] = True
        else:
            resultado["pendencia_advogado"] = "Outra execução está processando o advogado."
    except (ErroPortal, Pendencias) as exc:
        resultado["pendencia_advogado"] = getattr(exc, "etapa", "incluir_advogado")


def protocolar(definicao, api, registro, caso, arquivos, fingerprint, confirmacao, reconciliacao=None):
    """Cria o requerimento de um preparo revisado e segue até o comprovante; retoma de onde parou."""
    chave = str(caso.caso_id)
    atual = registro.ler(chave)
    if atual is None or atual["entrada"] != fingerprint or atual["confirmacao"] != confirmacao:
        raise Pendencias(["Prepare e confirme esta versão dos dados e dos anexos."])
    estado, protocolo = atual["estado"], atual["protocolo"]
    if reconciliacao is not None and estado != "enviando":
        raise Pendencias(["A reconciliação se aplica somente a envios de resultado indeterminado."])
    if estado == "enviando" and reconciliacao is None:
        return reconciliar_envio(definicao, api, caso)
    if estado == "enviando":
        encontrado = reconciliar_envio(definicao, api, caso)["protocolo_candidato"]
        if encontrado != reconciliacao or not tarefa_confere(definicao, api.tarefa(encontrado), caso, encontrado):
            raise Pendencias(["O protocolo informado não foi confirmado pela recuperação do GERID."])
        if not registro.mover(chave, confirmacao, "enviando", "protocolado", encontrado):
            return {"estado": "execucao_concorrente"}
        estado, protocolo = "protocolado", encontrado
    if estado == "preparado":
        preparo = preparar(definicao, api, caso, arquivos, fingerprint)
        if preparo.confirmacao != confirmacao:
            raise Pendencias(["Os dados, opções ou avisos do GERID mudaram. Revise um novo preparo."])
        if not registro.mover(chave, confirmacao, "preparado", "enviando"):
            return {"estado": "execucao_concorrente", "acao": "Consulte novamente com a mesma confirmação."}
        try:
            resposta = api.enviar("protocolar", CADASTRO + "/requerimento", payload_envio(preparo.payload))
            aviso_ou_erro(resposta, "protocolar")
            protocolo = candidato(resposta)
        except (ErroPortal, Pendencias):
            protocolo = None
        if not protocolo:
            return reconciliar_envio(definicao, api, caso)
        registro.mover(chave, confirmacao, "enviando", "protocolado", protocolo)
        estado = "protocolado"

    resultado = {"estado": "protocolado", "protocolo": protocolo,
                 "advogado_incluido": estado == "advogado_incluido", "comprovante": None}
    if estado in ("protocolado", "incluindo_advogado"):
        conferir_advogado(definicao, api, registro, caso, chave, confirmacao, estado, protocolo, resultado)
    try:
        resultado["comprovante"] = salvar_comprovante(api, registro.pasta, protocolo, caso.cpf)
    except (ErroPortal, OSError):
        resultado["pendencia_comprovante"] = "O pedido existe. Repita com a mesma confirmação para obter o PDF."
    if resultado["advogado_incluido"] and resultado["comprovante"]:
        resultado["estado"] = "concluido"
    return resultado
