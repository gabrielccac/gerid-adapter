"""Comandos locais de preparação e protocolo explícito do salário-maternidade."""

import os
from functools import partial

from gerid_adapter.api import load_token
from gerid_adapter.paths import state_dir
from gerid_adapter.poc import ensure_session
from gerid_adapter.requerimentos import cli, motor
from gerid_adapter.requerimentos.motor import advogado_presente, salvar_comprovante
from gerid_adapter.requerimentos.registro import Registro
from gerid_adapter.salario_maternidade import DEFINICAO, Caso, SalarioMaternidadeApi

__all__ = ["Registro", "advogado_presente", "executar", "main", "protocolar", "reconciliar_envio",
           "salvar_comprovante", "tarefa_confere"]

COMANDO = cli.Comando(prog="gerid-sm", descricao=__doc__, pasta_registro="salario-maternidade",
                      modelo=Caso, definicao=lambda _caso: DEFINICAO)

tarefa_confere = partial(motor.tarefa_confere, DEFINICAO)
reconciliar_envio = partial(motor.reconciliar_envio, DEFINICAO)
protocolar = partial(motor.protocolar, DEFINICAO)


def _ambiente():
    # Lido na hora da execução: os testes substituem estes nomes neste módulo.
    return cli.Ambiente(state_dir=state_dir, ensure_session=ensure_session, load_token=load_token,
                        api=SalarioMaternidadeApi, token_servidor=os.environ.get("GERID_TOKEN_SERVIDOR"))


def executar(args):
    return cli.executar(args, COMANDO, _ambiente())


def main(argv=None):
    return cli.main(argv, COMANDO, executar)


if __name__ == "__main__":
    raise SystemExit(main())
