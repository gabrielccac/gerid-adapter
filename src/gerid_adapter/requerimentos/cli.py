"""Camada comum das CLIs `gerid-sm` e `gerid-req`: argumentos, sessão, registro e saída JSON.

As dependências externas (sessão, token, classe da API, pasta de estado) chegam pelo `Ambiente`
montado por cada CLI no momento da execução, para que os módulos das CLIs continuem sendo o
ponto de substituição nos testes.
"""

import argparse
import json
import re
import sys
from contextlib import redirect_stdout
from pathlib import Path

from gerid_adapter.requerimentos import execucao
from gerid_adapter.requerimentos.execucao import Ambiente, Comando

__all__ = ["Ambiente", "Comando", "executar", "main"]


def executar(args, comando, ambiente):
    caminho = Path(args.caso).resolve()
    caso = comando.modelo.model_validate_json(caminho.read_text(encoding="utf-8-sig"))
    return execucao.executar_caso(args.comando, comando, ambiente, caso, caminho.parent,
                                  ambiente.state_dir(args.dir).resolve(), getattr(args, "confirmar", None),
                                  getattr(args, "protocolo", None))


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
    except Exception as exc:
        resultado = execucao.resultado_de_erro(exc)
        if resultado is None:
            raise
    print(json.dumps(resultado, ensure_ascii=False, indent=2))
    return 0 if resultado["estado"] in ("preparado", "concluido") else 1


def _ajuda(ajudas, nome):
    return {"help": ajudas[nome]} if nome in ajudas else {}
