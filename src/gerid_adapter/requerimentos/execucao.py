"""Execução de um caso sobre o motor: a camada comum da CLI (`gerid-sm`, `gerid-req`) e do MCP.

Daqui saem a leitura do caso, a conferência com o registro antes de qualquer rede, a trava do
caso, a sessão, o cliente do portal e a tradução das falhas em resultado JSON. As decisões de
negócio continuam no `motor`.
"""

import argparse
import sqlite3
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError

from gerid_adapter.requerimentos import motor
from gerid_adapter.requerimentos.portal import ErroPortal, Pendencias
from gerid_adapter.requerimentos.registro import Registro, trava

PREPARE_DE_NOVO = "Prepare e confirme esta versão dos dados e dos anexos."
CONCORRENTE = {"estado": "execucao_concorrente",
               "acao": "Outra execução deste caso está em andamento. Consulte o estado antes de repetir."}


@dataclass(frozen=True)
class Comando:
    prog: str
    descricao: str
    pasta_registro: str  # subpasta da sessão; registros já gravados dependem dela
    modelo: Any  # modelo pydantic do arquivo do caso
    definicao: Callable  # caso -> definição do serviço
    aviso_preparo: str | None = None
    ajudas: dict | None = None  # textos de ajuda dos subcomandos


@dataclass(frozen=True)
class Ambiente:
    state_dir: Callable
    ensure_session: Callable  # (Namespace(dir, module), quiet=True) -> 0 se a sessão está válida
    load_token: Callable
    api: Callable  # classe do cliente do portal
    token_servidor: str | None


def executar_caso(acao, comando, ambiente, caso, pasta, sessao, confirmacao=None, protocolo=None, *,
                  estados=None, confirmacao_registrada=False):
    """Prepara, protocola ou reconcilia um caso já validado pelo modelo.

    Tudo o que pode recusar sem rede é conferido antes da sessão: os anexos e o fingerprint
    (`motor.entrada`), a trava do caso e o código de confirmação gravado no preparo.

    - `estados`: se dado, só segue quando o registro está num deles (política do chamador);
    - `confirmacao_registrada`: usa o código gravado no registro (reconciliação pelo MCP, que nunca
      parte de `preparado`, por isso exige `estados`).
    """
    definicao = comando.definicao(caso)
    arquivos, manifest, fingerprint = motor.entrada(definicao, caso, pasta)
    with closing(Registro(sessao / comando.pasta_registro)) as registro:
        chave = str(caso.caso_id)
        with trava(registro.pasta, chave) as livre:
            if not livre:
                return dict(CONCORRENTE)
            anterior = registro.ler(chave)
            if estados is not None and (anterior is None or anterior["estado"] not in estados):
                if anterior is None:
                    return {"estado": "sem_registro", "acao": "Prepare o caso antes."}
                return {"estado": anterior["estado"], "protocolo": anterior["protocolo"]}
            if confirmacao_registrada:
                if estados is None or "preparado" in estados:
                    raise ValueError("a confirmação registrada só vale fora de `preparado`")
                confirmacao = anterior["confirmacao"]
            if acao == "preparar" and anterior is not None and anterior["estado"] != "preparado":
                return {"estado": anterior["estado"], "protocolo": anterior["protocolo"],
                        "acao": "Retome com o mesmo arquivo e a confirmação original."}
            if acao != "preparar" and (
                anterior is None or anterior["entrada"] != fingerprint or anterior["confirmacao"] != confirmacao
            ):
                raise Pendencias([PREPARE_DE_NOVO])
            if ambiente.ensure_session(argparse.Namespace(dir=str(sessao), module=None), quiet=True):
                return {"estado": "sessao_indisponivel", "acao": "Confira o certificado A3 e a sessão do GERID."}
            api = ambiente.api(ambiente.load_token(sessao / "ifs_auth.jwt"), token_servidor=ambiente.token_servidor)
            if acao != "preparar":
                return motor.protocolar(definicao, api, registro, caso, arquivos, fingerprint, confirmacao,
                                        protocolo if acao == "reconciliar" else None)
            preparo = motor.preparar(definicao, api, caso, arquivos, fingerprint)
            if not registro.salvar_preparo(chave, fingerprint, preparo.confirmacao):
                return {"estado": "execucao_concorrente"}
            resultado = {"estado": "preparado", **preparo.revisao, "anexos": manifest,
                         "confirmacao": preparo.confirmacao}
            if comando.aviso_preparo:
                resultado["aviso"] = comando.aviso_preparo
            return resultado


def resultado_de_erro(exc):
    """Falhas conhecidas viram resultado JSON sem dados de entrada nem corpo do portal; outras, None."""
    if isinstance(exc, Pendencias):
        return exc.resultado
    if isinstance(exc, ValidationError):
        return {"estado": "revisar", "pendencias": [
            {"campo": ".".join(map(str, error["loc"])), "tipo": error["type"]}
            for error in exc.errors(include_input=False, include_url=False)
        ]}
    if isinstance(exc, ErroPortal):
        resultado = {"estado": "falha_portal", "etapa": exc.etapa, "http_status": exc.status}
        if exc.status == 406:
            resultado["acao"] = "O portal bloqueou por excesso de chamadas; aguarde alguns minutos antes de repetir."
        return resultado
    if isinstance(exc, (OSError, ValueError, RuntimeError, sqlite3.Error, KeyError, TypeError)):
        return {"estado": "falha_local_ou_contrato", "acao": "Confira o arquivo e a versão do portal."}
    return None
