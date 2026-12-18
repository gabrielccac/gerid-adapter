"""Requerimentos no GERID: BPC/LOAS (deficiente e idoso) e auxílio-acidente.

`preparar` valida o caso em todas as etapas do formulário e devolve a revisão com um código de
confirmação, sem enviar nada. `protocolar` só cria o requerimento com o código de uma preparação
revisada, da mesma versão dos dados e dos anexos; um envio sem resposta é resolvido com
`reconciliar`, nunca reenviando. Mesmo modelo do `gerid-sm`.
"""

import os

from gerid_adapter.api import load_token
from gerid_adapter.paths import state_dir
from gerid_adapter.poc import ensure_session
from gerid_adapter.requerimento import Caso, definicao
from gerid_adapter.requerimentos import cli, motor
from gerid_adapter.salario_maternidade import SalarioMaternidadeApi

__all__ = ["conferir_advogado", "executar", "main", "protocolar", "reconciliar_envio", "tarefa_confere"]

COMANDO = cli.Comando(
    prog="gerid-req", descricao=__doc__, pasta_registro="requerimentos", modelo=Caso, definicao=definicao,
    aviso_preparo="Nada foi enviado ao INSS. Para protocolar, revise e use este código em `protocolar`.",
    ajudas={"preparar": "Valida o caso no GERID sem enviar.",
            "protocolar": "Cria o requerimento (exige o código do preparo revisado).",
            "reconciliar": "Resolve um envio de resultado indeterminado."},
)


def tarefa_confere(tarefa, caso, protocolo):
    return motor.tarefa_confere(definicao(caso), tarefa, caso, protocolo)


def reconciliar_envio(api, caso):
    return motor.reconciliar_envio(definicao(caso), api, caso)


def conferir_advogado(api, registro, caso, chave, confirmacao, estado, protocolo, resultado):
    motor.conferir_advogado(definicao(caso), api, registro, caso, chave, confirmacao, estado, protocolo, resultado)


def protocolar(api, registro, caso, arquivos, fingerprint, confirmacao, reconciliacao=None):
    return motor.protocolar(definicao(caso), api, registro, caso, arquivos, fingerprint, confirmacao, reconciliacao)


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
