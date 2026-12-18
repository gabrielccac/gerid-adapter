"""Camada comum das CLIs `gerid-sm` e `gerid-req`: argumentos, sessão, registro e saída JSON.

As dependências externas (sessão, token, classe da API, pasta de estado) chegam pelo `Ambiente`
montado por cada CLI no momento da execução, para que os módulos das CLIs continuem sendo o
ponto de substituição nos testes.
"""

import argparse
import json
import re
import sqlite3
import sys
from contextlib import closing, redirect_stdout
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from pydantic import ValidationError

from gerid_adapter.requerimentos import motor
from gerid_adapter.requerimentos.portal import ErroPortal, Pendencias
from gerid_adapter.requerimentos.registro import Registro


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
    ensure_session: Callable
    load_token: Callable
    api: Callable  # classe do cliente do portal
    token_servidor: str | None


def executar(args, comando, ambiente):
    caminho = Path(args.caso).resolve()
    caso = comando.modelo.model_validate_json(caminho.read_text(encoding="utf-8-sig"))
    definicao = comando.definicao(caso)
    arquivos, manifest, fingerprint = motor.entrada(definicao, caso, caminho.parent)
    sessao = ambiente.state_dir(args.dir).resolve()
    with closing(Registro(sessao / comando.pasta_registro)) as registro:
        chave = str(caso.caso_id)
        anterior = registro.ler(chave)
        if args.comando == "preparar" and anterior is not None and anterior["estado"] != "preparado":
            return {"estado": anterior["estado"], "protocolo": anterior["protocolo"],
                    "acao": "Retome com o mesmo arquivo e a confirmação original."}
        if args.comando != "preparar" and (
            anterior is None or anterior["entrada"] != fingerprint or anterior["confirmacao"] != args.confirmar
        ):
            raise Pendencias(["Prepare e confirme esta versão dos dados e dos anexos."])
        if ambiente.ensure_session(argparse.Namespace(dir=str(sessao), module=None), quiet=True):
            return {"estado": "sessao_indisponivel", "acao": "Confira o certificado A3 e a sessão do GERID."}
        api = ambiente.api(ambiente.load_token(sessao / "ifs_auth.jwt"), token_servidor=ambiente.token_servidor)
        if args.comando != "preparar":
            return motor.protocolar(definicao, api, registro, caso, arquivos, fingerprint, args.confirmar,
                                    getattr(args, "protocolo", None))
        preparo = motor.preparar(definicao, api, caso, arquivos, fingerprint)
        if not registro.salvar_preparo(chave, fingerprint, preparo.confirmacao):
            return {"estado": "execucao_concorrente"}
        resultado = {"estado": "preparado", **preparo.revisao, "anexos": manifest,
                     "confirmacao": preparo.confirmacao}
        if comando.aviso_preparo:
            resultado["aviso"] = comando.aviso_preparo
        return resultado


def main(argv, comando, executar_args):
    ajudas = comando.ajudas or {}
    parser = argparse.ArgumentParser(prog=comando.prog, description=comando.descricao)
    parser.add_argument("--dir", help="Diretório privado da sessão GERID (padrão: GERID_STATE_DIR ou .local/).")
    sub = parser.add_subparsers(dest="comando", required=True)
    sub.add_parser("preparar", **_ajuda(ajudas, "preparar")).add_argument("caso", help="Arquivo JSON do caso.")
    for nome in ("protocolar", "reconciliar"):
        send = sub.add_parser(nome, **_ajuda(ajudas, nome))
        send.add_argument("caso", help="Mesmo arquivo JSON usado no preparo.")
        send.add_argument("--confirmar", required=True, help="Código exibido no preparo revisado.")
        if nome == "reconciliar":
            send.add_argument("--protocolo", required=True, help="Protocolo candidato conferido no portal.")
    args = parser.parse_args(argv)
    if args.comando != "preparar" and not re.fullmatch(r"[a-f0-9]{64}", args.confirmar):
        parser.error("--confirmar deve ser o código de 64 caracteres gerado no preparo.")
    if args.comando == "reconciliar" and not re.fullmatch(r"[0-9]{1,24}", args.protocolo):
        parser.error("--protocolo deve conter somente dígitos.")
    try:
        with redirect_stdout(sys.stderr):
            resultado = executar_args(args)
    except Pendencias as exc:
        resultado = exc.resultado
    except ValidationError as exc:
        resultado = {"estado": "revisar", "pendencias": [
            {"campo": ".".join(map(str, error["loc"])), "tipo": error["type"]}
            for error in exc.errors(include_input=False, include_url=False)
        ]}
    except ErroPortal as exc:
        resultado = {"estado": "falha_portal", "etapa": exc.etapa, "http_status": exc.status}
        if exc.status == 406:
            resultado["acao"] = "O portal bloqueou por excesso de chamadas; aguarde alguns minutos antes de repetir."
    except (OSError, ValueError, RuntimeError, sqlite3.Error, KeyError, TypeError):
        resultado = {"estado": "falha_local_ou_contrato", "acao": "Confira o arquivo e a versão do portal."}
    print(json.dumps(resultado, ensure_ascii=False, indent=2))
    return 0 if resultado["estado"] in ("preparado", "concluido") else 1


def _ajuda(ajudas, nome):
    return {"help": ajudas[nome]} if nome in ajudas else {}
