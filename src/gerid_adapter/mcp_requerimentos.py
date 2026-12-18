"""Requerimentos pelo MCP: o mesmo motor das CLIs `gerid-sm` e `gerid-req`, com revisão humana.

Fluxo para o agente: `gerid_requerimento_preparar` (valida tudo no GERID, sem criar nada, e devolve
o resumo e o código de confirmação) → o usuário revisa o resumo e diz "sim" → o agente chama
`gerid_requerimento_protocolar` com o identificador do caso e o código exato.

Garantias (ver testes em `tests/test_mcp_requerimentos.py`):
- `preparar` nunca chama a rota de criação;
- `protocolar` só parte de `preparado`, com o código certo e os mesmos dados e anexos; sem isso
  recusa antes de qualquer rede;
- `enviando` é gravado antes do POST de criação (motor); um envio sem resultado fica em `enviando`
  e só sai de lá por `reconciliar`, que consulta o portal e nunca reenvia;
- uma execução por caso (trava entre threads e entre processos, a mesma da CLI);
- nenhuma chamada daqui repete POST: as rotas de cadastro não usam o captcha nem a fila de
  navegadores das consultas, e o cliente do portal não tem nova tentativa.

Nenhuma resposta traz conteúdo de anexo, token, cookie, PIN ou TOTP. Os dados pessoais do caso
só aparecem no resumo do preparo devolvido ao próprio usuário; nada é registrado em log.
"""

import json
import os
import re
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Annotated, Any, Literal
from uuid import UUID

from mcp.types import ToolAnnotations
from pydantic import Field

from gerid_adapter.requerimentos import execucao, motor
from gerid_adapter.requerimentos.anexos import MARCAS, MAX_TOTAL, MIB
from gerid_adapter.requerimentos.portal import Pendencias, PortalCadastro
from gerid_adapter.requerimentos.servicos import SERVICOS

LEITURA_LOCAL = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)  # pyright: ignore[reportCallIssue] (alias camelCase do pydantic)
LEITURA_PORTAL = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True)  # pyright: ignore[reportCallIssue] (alias camelCase do pydantic)
# Só consulta e valida no GERID; grava o preparo no registro local.
PREPARO = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=True)  # pyright: ignore[reportCallIssue] (alias camelCase do pydantic)
# Cria o requerimento no INSS: irreversível e não idempotente.
PROTOCOLO = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True)  # pyright: ignore[reportCallIssue] (alias camelCase do pydantic)
# Nunca recria o requerimento, mas pode incluir o procurador que faltar na tarefa já criada.
RECONCILIACAO = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True)  # pyright: ignore[reportCallIssue] (alias camelCase do pydantic)

Sigla = Literal["TSMU", "TBSBAPD", "TBAI", "TAA"]
CasoId = Annotated[str, Field(pattern=r"^[0-9a-fA-F-]{32,36}$", description="caso_id (UUID) do caso preparado")]
Codigo = Annotated[str, Field(min_length=1, max_length=200,
                              description="Código `confirmacao` devolvido por gerid_requerimento_preparar")]

MAX_ARQUIVO_CASO = 1 * MIB
DEPOIS_DO_PREPARO = ("enviando", "protocolado", "incluindo_advogado", "advogado_incluido")
RECONCILIAR = "Não protocole de novo: use gerid_requerimento_reconciliar."
PASTAS = {"salario-maternidade": "TSMU", "requerimentos": None}


class SessaoIndisponivel(Exception):
    """A sessão do GERID não pôde ser garantida (mensagem já sem segredos, do `do_ensure`)."""


def _comando(sigla):
    if sigla not in SERVICOS:
        raise Pendencias([f"Serviço desconhecido: use um de {', '.join(SERVICOS)}."])
    if sigla == "TSMU":
        from gerid_adapter import sm_cli

        return sm_cli.COMANDO
    from gerid_adapter import req_cli

    return req_cli.COMANDO


def ambiente(state_dir, ensure):
    """O `Ambiente` da execução no MCP: sessão pelo `do_ensure` do servidor, cliente de cadastro real."""
    from gerid_adapter.api import load_token

    def ensure_session(args, quiet=True):
        try:
            ensure(Path(args.dir))
        except Exception as error:  # noqa: BLE001 - a mensagem do do_ensure já é acionável e sem segredos
            raise SessaoIndisponivel(str(error)) from None
        return 0

    return execucao.Ambiente(state_dir=lambda _dir=None: Path(state_dir()), ensure_session=ensure_session,
                             load_token=load_token, api=PortalCadastro,
                             token_servidor=os.environ.get("GERID_TOKEN_SERVIDOR"))


def _resultado(operacao):
    """Falhas conhecidas viram o mesmo JSON da CLI; sessão indisponível traz o motivo."""
    try:
        return operacao()
    except SessaoIndisponivel as error:
        from gerid_adapter.mcp_server import sanitize

        return {"estado": "sessao_indisponivel", "motivo": sanitize(error),
                "acao": "Confira o token A3 e a sessão (gerid_diagnose) e tente de novo."}
    except Exception as exc:  # noqa: BLE001 - só as conhecidas viram resultado; o resto sobe ao _call
        resultado = execucao.resultado_de_erro(exc)
        if resultado is None:
            raise
        return resultado


def _uuid(caso_id):
    try:
        return str(UUID(str(caso_id)))
    except ValueError:
        raise Pendencias(["caso_id deve ser o UUID do caso."]) from None


def _arquivo_caso(caminho):
    path = Path(caminho).expanduser()
    if not path.is_absolute():
        raise Pendencias(["Informe o caminho absoluto do arquivo JSON do caso."])
    path = path.resolve()
    if path.suffix.lower() != ".json" or not path.is_file() or path.stat().st_size > MAX_ARQUIVO_CASO:
        raise Pendencias(["O arquivo do caso deve ser um JSON existente (até 1 MiB)."])
    return path


def _pasta_anexos(caminho):
    path = Path(caminho).expanduser() if caminho else None
    if path is None or not path.is_absolute() or not path.resolve().is_dir():
        raise Pendencias(["Informe em pasta_anexos o caminho absoluto da pasta dos anexos do caso."])
    return path.resolve()


def _carregar(sigla, fonte):
    """Modelo do caso e pasta dos anexos, a partir do arquivo ou do caso informado no preparo."""
    comando = _comando(sigla)
    if "arquivo" in fonte:
        caminho = _arquivo_caso(fonte["arquivo"])
        texto, pasta = caminho.read_text(encoding="utf-8-sig"), caminho.parent
    else:
        texto, pasta = json.dumps(fonte["caso"], ensure_ascii=False), _pasta_anexos(fonte["pasta"])
    caso = comando.modelo.model_validate_json(texto)
    if sigla != "TSMU" and caso.servico != sigla:
        raise Pendencias([f"O caso é de {caso.servico}, não de {sigla}."])
    return comando, caso, pasta


def _fonte_arquivo(pasta_registro, caso_id):
    return pasta_registro / "mcp" / f"{caso_id}.json"


def _gravar_fonte(pasta_registro, caso_id, fonte):
    """Guarda de onde o caso veio (pasta privada da sessão, 0600) para protocolar pelo identificador."""
    destino = _fonte_arquivo(pasta_registro, caso_id)
    destino.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with NamedTemporaryFile("w", encoding="utf-8", dir=destino.parent, delete=False) as file:
        tmp = Path(file.name)
        json.dump(fonte, file, ensure_ascii=False)
    try:
        os.chmod(tmp, 0o600)
        tmp.replace(destino)
    finally:
        tmp.unlink(missing_ok=True)


def _ler_fonte(sessao, caso_id):
    for pasta in PASTAS:
        arquivo = _fonte_arquivo(sessao / pasta, caso_id)
        if arquivo.is_file():
            return pasta, json.loads(arquivo.read_text(encoding="utf-8"))
    return None, None


def _ler_registros(sessao, caso_id=None):
    """Linhas dos registros locais, só leitura (não cria pasta nem banco)."""
    linhas = []
    for pasta, sigla in PASTAS.items():
        arquivo = sessao / pasta / "registro.sqlite3"
        if not arquivo.is_file():
            continue
        with closing(sqlite3.connect(arquivo.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            db.row_factory = sqlite3.Row
            consulta = "SELECT caso, estado, protocolo FROM casos" + (" WHERE caso = ?" if caso_id else "")
            for linha in db.execute(consulta + " ORDER BY caso", (caso_id,) if caso_id else ()):
                fonte = _fonte_arquivo(sessao / pasta, linha["caso"])
                servico = sigla or (json.loads(fonte.read_text(encoding="utf-8")).get("servico")
                                    if fonte.is_file() else None)
                linhas.append({"caso_id": linha["caso"], "servico": servico, "estado": linha["estado"],
                               "protocolo": linha["protocolo"], "pasta": pasta,
                               "preparado_pelo_mcp": fonte.is_file()})
    return linhas


def _proximo_passo(estado):
    return {
        "preparado": "Mostre o resumo do preparo ao usuário; com o 'sim' dele, chame gerid_requerimento_protocolar.",
        "enviando": "Envio sem resultado conhecido. " + RECONCILIAR,
        "protocolo_indeterminado": "Envio sem resultado conhecido. " + RECONCILIAR,
        "protocolado": "Requerimento criado. Pendências de procurador ou comprovante: gerid_requerimento_reconciliar.",
        "incluindo_advogado": "Inclusão do procurador sem resultado: confira no GERID e use gerid_requerimento_reconciliar.",
        "advogado_incluido": "Requerimento criado e procurador conferido.",
        "concluido": "Requerimento criado, procurador conferido e comprovante salvo.",
    }.get(estado)


def resumo_legivel(revisao):
    """O preparo em linhas de texto, para o agente mostrar ao usuário como está."""
    linhas = []

    def escrever(chave, valor, nivel=0):
        recuo = "  " * nivel
        if isinstance(valor, dict):
            linhas.append(f"{recuo}{chave}:")
            for k, v in valor.items():
                escrever(k, v, nivel + 1)
        elif isinstance(valor, list):
            linhas.append(f"{recuo}{chave}:" + ("" if valor else " (nenhum)"))
            for item in valor:
                if isinstance(item, dict):
                    linhas.append(f"{recuo}  - " + "; ".join(f"{k}: {v}" for k, v in item.items()))
                else:
                    linhas.append(f"{recuo}  - {item}")
        else:
            linhas.append(f"{recuo}{chave}: {'—' if valor in (None, '') else valor}")

    for chave, valor in revisao.items():
        if chave not in ("estado", "confirmacao", "aviso"):
            escrever(chave, valor)
    return "\n".join(linhas)


# --- operações ------------------------------------------------------------------------------


def do_servicos(sigla=None, consultar_portal=False, *, ambiente=None):
    """Serviços disponíveis, o modelo do arquivo do caso e as regras locais dos anexos.

    Com `consultar_portal`, lê no GERID (só GET) o controle e o catálogo de anexos do serviço.
    """
    def operacao():
        siglas = [sigla] if sigla else list(SERVICOS)
        servicos = []
        for item in siglas:
            definicao, comando = SERVICOS.get(item), _comando(item)
            servicos.append({
                "servico": item, "id_servico": definicao.id_servico, "nome": getattr(definicao, "descricao", None),
                "cli": comando.prog, "caso": comando.modelo.model_json_schema(),
            })
        resultado = {"servicos": servicos, "anexos_locais": {
            "formatos": sorted(MARCAS), "max_mb_por_arquivo": 5, "max_mb_total": MAX_TOTAL // MIB,
            "regra": "Cada anexo aponta para um arquivo regular dentro da pasta do caso (caminho relativo), "
                     "com nome único e conteúdo do formato da extensão.",
        }, "perguntas": "As perguntas do formulário, as agências e os órgãos pagadores vêm nas pendências de "
                        "gerid_requerimento_preparar quando faltarem."}
        if consultar_portal:
            if not sigla:
                raise Pendencias(["Informe o serviço para consultar o portal."])
            sessao = ambiente.state_dir().resolve()
            ambiente.ensure_session(_namespace(sessao), quiet=True)
            definicao = SERVICOS[sigla]
            api = ambiente.api(ambiente.load_token(sessao / "ifs_auth.jwt"), token_servidor=ambiente.token_servidor)
            controle = motor.controle_servico(definicao, api)
            catalogo = motor.catalogo_anexos(definicao, api) or {}
            resultado["portal"] = {
                "nome": controle.get("nome"), "usa_orgao_pagador": bool(controle.get("orgaoPagador")),
                "anexos": [{"definicao": d.get("id"), "nome": d.get("nome"), "extensoes": d.get("extensoes"),
                            "obrigatorio": bool(d.get("obrigatorio"))}
                           for d in catalogo.get("definicoes") or [] if d.get("ativo", True)],
                "limites_mb": {k: (catalogo.get("configuracao") or {}).get(k)
                               for k in ("tamanhoMaximo", "tamanhoMaximoTotal")},
            }
        return resultado
    return _resultado(operacao)


def _namespace(sessao):
    import argparse

    return argparse.Namespace(dir=str(sessao), module=None)


def do_preparar(servico, arquivo_caso=None, caso=None, pasta_anexos=None, *, ambiente):
    """Valida o caso no GERID sem criar nada e grava o preparo. Devolve o resumo e o código."""
    def operacao():
        if (arquivo_caso is None) == (caso is None):
            raise Pendencias(["Informe arquivo_caso, ou caso junto com pasta_anexos."])
        if arquivo_caso is not None:
            fonte = {"servico": servico, "arquivo": str(_arquivo_caso(arquivo_caso))}
        else:
            dados = dict(caso)  # pyright: ignore[reportCallIssue] (caso não é None aqui)
            if servico != "TSMU":
                dados.setdefault("servico", servico)
            fonte = {"servico": servico, "caso": dados, "pasta": str(_pasta_anexos(pasta_anexos))}
        comando, modelo, pasta = _carregar(servico, fonte)
        sessao = ambiente.state_dir().resolve()
        resultado = execucao.executar_caso("preparar", comando, ambiente, modelo, pasta, sessao)
        if resultado.get("estado") == "preparado":
            _gravar_fonte(sessao / comando.pasta_registro, str(modelo.caso_id), fonte)
            resultado = {"caso_id": str(modelo.caso_id), **resultado, "resumo": resumo_legivel(resultado),
                         "proximo_passo": "Nada foi enviado ao INSS. Mostre o `resumo` ao usuário e peça um 'sim' "
                                          "explícito; só então chame gerid_requerimento_protocolar com este "
                                          "caso_id e o código `confirmacao`."}
        elif _proximo_passo(resultado.get("estado")):
            resultado["proximo_passo"] = _proximo_passo(resultado["estado"])
        return resultado
    return _resultado(operacao)


def do_protocolar(caso_id, confirmacao, *, ambiente):
    """Cria o requerimento de um preparo revisado. Só parte de `preparado`; nunca repete o envio."""
    def operacao():
        if not re.fullmatch(r"[a-f0-9]{64}", confirmacao or ""):
            return {"estado": "recusado", "motivo": "Código de confirmação ausente ou inválido.",
                    "acao": "Use o código `confirmacao` exato devolvido por gerid_requerimento_preparar."}
        chave = _uuid(caso_id)
        sessao = ambiente.state_dir().resolve()
        _, fonte = _ler_fonte(sessao, chave)
        if fonte is None:
            return {"estado": "sem_registro", "acao": "Prepare o caso com gerid_requerimento_preparar."}
        comando, modelo, pasta = _carregar(fonte["servico"], fonte)
        if str(modelo.caso_id) != chave:
            raise Pendencias([execucao.PREPARE_DE_NOVO])
        resultado = execucao.executar_caso("protocolar", comando, ambiente, modelo, pasta, sessao, confirmacao,
                                           estados=("preparado",))
        if resultado.get("estado") in DEPOIS_DO_PREPARO:
            resultado = {**resultado, "recusado": True,
                         "motivo": "Este caso já saiu de `preparado`: o requerimento não é enviado de novo."}
        passo = _proximo_passo(resultado.get("estado"))
        if passo:
            resultado["proximo_passo"] = passo
        return resultado
    return _resultado(operacao)


def do_reconciliar(caso_id, protocolo=None, *, ambiente):
    """Resolve o que ficou depois do envio: acha o protocolo de um envio sem resposta (sem reenviar),
    confirma o protocolo candidato aprovado e retoma procurador e comprovante."""
    def operacao():
        if protocolo is not None and not re.fullmatch(r"[0-9]{1,24}", protocolo):
            raise Pendencias(["protocolo deve conter somente dígitos."])
        chave = _uuid(caso_id)
        sessao = ambiente.state_dir().resolve()
        _, fonte = _ler_fonte(sessao, chave)
        if fonte is None:
            return {"estado": "sem_registro", "acao": "Só casos preparados pelo MCP são reconciliados aqui."}
        comando, modelo, pasta = _carregar(fonte["servico"], fonte)
        if str(modelo.caso_id) != chave:
            raise Pendencias([execucao.PREPARE_DE_NOVO])
        # Nunca a partir de `preparado`: lá o motor criaria o requerimento.
        resultado = execucao.executar_caso("reconciliar" if protocolo else "protocolar", comando, ambiente,
                                           modelo, pasta, sessao, protocolo=protocolo, estados=DEPOIS_DO_PREPARO,
                                           confirmacao_registrada=True)
        if resultado.get("estado") == "preparado":
            resultado = {**resultado, "recusado": True, "motivo": "Nada a reconciliar: o caso ainda não foi enviado."}
        if resultado.get("estado") == "protocolo_indeterminado":
            resultado["proximo_passo"] = (
                "Mostre o protocolo_candidato ao usuário; se ele confirmar, chame de novo com protocolo=<candidato>."
                if resultado.get("protocolo_candidato") else
                "O portal ainda não mostra o pedido. Confira no GERID; não protocole de novo.")
        elif _proximo_passo(resultado.get("estado")):
            resultado["proximo_passo"] = _proximo_passo(resultado["estado"])
        return resultado
    return _resultado(operacao)


def do_consultar(caso_id, *, state_dir):
    """Estado local de um caso (sem rede)."""
    def operacao():
        chave = _uuid(caso_id)
        sessao = Path(state_dir()).resolve()
        linhas = _ler_registros(sessao, chave)
        if not linhas:
            return {"estado": "sem_registro", "caso_id": chave}
        linha = linhas[0]
        comprovante = sessao / linha["pasta"] / f"comprovante-{linha['protocolo']}.pdf"
        linha["comprovante"] = str(comprovante) if linha["protocolo"] and comprovante.is_file() else None
        passo = _proximo_passo("concluido" if linha["estado"] == "advogado_incluido" and linha["comprovante"]
                               else linha["estado"])
        return {**linha, "proximo_passo": passo}
    return _resultado(operacao)


def do_listar(*, state_dir):
    """Casos do registro local (CLI e MCP), sem rede e sem dados pessoais."""
    return _resultado(lambda: {"casos": _ler_registros(Path(state_dir()).resolve())})


# --- ferramentas -----------------------------------------------------------------------------


def registrar(server, call, ensure, state_dir):
    """Registra as ferramentas de requerimento no servidor MCP.

    `call` é o invólucro de erros do servidor (`_call`), `ensure(pasta)` garante a sessão e
    `state_dir()` dá a pasta de estado; todos lidos na hora de cada chamada.
    """
    def amb():
        return ambiente(state_dir, ensure)

    @server.tool(
        name="gerid_requerimento_servicos",
        title="List GERID requerimento services",
        description=(
            "Serviços de requerimento disponíveis (TSMU salário-maternidade, TBSBAPD/TBAI BPC-LOAS, TAA "
            "auxílio-acidente), o modelo JSON do caso de cada um e as regras dos anexos. Com consultarPortal=true "
            "e o serviço, lê no GERID (só consulta) o catálogo de anexos exigidos. Read-only."
        ),
        annotations=LEITURA_PORTAL,
    )
    async def servicos_tool(servico: Sigla | None = None, consultarPortal: bool = False) -> dict[str, Any]:
        return await call(lambda: do_servicos(servico, consultarPortal, ambiente=amb()),
                          "gerid_requerimento_servicos")

    @server.tool(
        name="gerid_requerimento_preparar",
        title="Prepare GERID requerimento (no submission)",
        description=(
            "Valida um caso de requerimento em todas as etapas do formulário do GERID SEM criar nada no INSS e "
            "grava o preparo no registro local. Passe arquivoCaso (caminho absoluto do JSON do caso; anexos "
            "relativos à pasta dele) OU caso (o objeto) com pastaAnexos (pasta absoluta dos anexos). Se faltar "
            "algo, devolve estado=revisar com as pendências (perguntas, agências, órgãos pagadores). Se der certo, "
            "devolve estado=preparado, caso_id, o `resumo` legível e o código `confirmacao`: mostre o resumo ao "
            "usuário e só protocole com o 'sim' explícito dele."
        ),
        annotations=PREPARO,
    )
    async def preparar_tool(
        servico: Sigla,
        arquivoCaso: Annotated[str | None, Field(max_length=4096)] = None,
        caso: dict[str, Any] | None = None,
        pastaAnexos: Annotated[str | None, Field(max_length=4096)] = None,
    ) -> dict[str, Any]:
        return await call(lambda: do_preparar(servico, arquivoCaso, caso, pastaAnexos, ambiente=amb()),
                          "gerid_requerimento_preparar")

    @server.tool(
        name="gerid_requerimento_protocolar",
        title="Submit GERID requerimento (irreversible)",
        description=(
            "CRIA O REQUERIMENTO NO INSS: irreversível. Antes de chamar, mostre ao usuário o `resumo` devolvido "
            "por gerid_requerimento_preparar e obtenha dele um 'sim' explícito para esse resumo; sem isso, não "
            "chame. Passe o caso_id e o código `confirmacao` exatamente como vieram do preparar (nunca invente). "
            "Se os dados ou anexos mudaram depois do preparo, recusa sem tocar na rede: prepare de novo. Só "
            "envia a partir de `preparado`; nunca envia duas vezes. Se a resposta for protocolo_indeterminado, ou "
            "o cliente desistir por tempo, NÃO chame de novo: use gerid_requerimento_consultar e "
            "gerid_requerimento_reconciliar. Depois do protocolo confere o procurador e salva o comprovante."
        ),
        annotations=PROTOCOLO,
    )
    async def protocolar_tool(casoId: CasoId, confirmacao: Codigo) -> dict[str, Any]:
        return await call(lambda: do_protocolar(casoId, confirmacao, ambiente=amb()),
                          "gerid_requerimento_protocolar")

    @server.tool(
        name="gerid_requerimento_reconciliar",
        title="Reconcile GERID requerimento",
        description=(
            "Para casos já enviados. Em `enviando` (envio sem resultado conhecido), consulta o portal e devolve o "
            "protocolo_candidato sem reenviar nada; mostre-o ao usuário e, se ele confirmar, chame de novo com "
            "protocolo=<candidato> para registrar e seguir. Em `protocolado`/`incluindo_advogado`, retoma a "
            "conferência do procurador (inclui só se faltar e nunca repete uma inclusão incerta) e o comprovante. "
            "Nunca cria o requerimento: recusa casos em `preparado`."
        ),
        annotations=RECONCILIACAO,
    )
    async def reconciliar_tool(
        casoId: CasoId, protocolo: Annotated[str | None, Field(pattern=r"^\d{1,24}$")] = None
    ) -> dict[str, Any]:
        return await call(lambda: do_reconciliar(casoId, protocolo, ambiente=amb()),
                          "gerid_requerimento_reconciliar")

    @server.tool(
        name="gerid_requerimento_consultar",
        title="Get local GERID requerimento state",
        description="Estado local de um caso (preparado, enviando, protocolado...), protocolo e comprovante. "
                    "Sem rede. Read-only.",
        annotations=LEITURA_LOCAL,
    )
    async def consultar_tool(casoId: CasoId) -> dict[str, Any]:
        return await call(lambda: do_consultar(casoId, state_dir=state_dir), "gerid_requerimento_consultar")

    @server.tool(
        name="gerid_requerimento_listar",
        title="List local GERID requerimentos",
        description="Casos do registro local (feitos pela CLI ou pelo MCP): caso_id, serviço, estado e protocolo. "
                    "Sem rede. Read-only.",
        annotations=LEITURA_LOCAL,
    )
    async def listar_tool() -> dict[str, Any]:
        return await call(lambda: do_listar(state_dir=state_dir), "gerid_requerimento_listar")
