"""Requerimentos genéricos no GERID (BPC/LOAS deficiente e idoso, auxílio-acidente).

`preparar` percorre as etapas do formulário do portal até a última validação e devolve a revisão
e um código de confirmação; só usa rotas de consulta ou de validação. A criação do requerimento
fica em `req_cli.protocolar`, que só roda com o código de uma preparação revisada.
Mapeamento das etapas: docs/requerimentos.md.

Módulo de compatibilidade: a implementação está em `gerid_adapter.requerimentos` (motor único)
e as definições em `gerid_adapter.requerimentos.servicos`.
"""

from gerid_adapter.requerimentos import motor
from gerid_adapter.requerimentos.campos import chave, normalizar, selecionar_campos, visiveis
from gerid_adapter.requerimentos.servicos import SERVICOS as DEFINICOES
from gerid_adapter.requerimentos.servicos.base import Anexo, Entrada
from gerid_adapter.requerimentos.servicos.formulario import SIGLAS, Caso

# Serviços mapeados (id do GERID). Ver docs/requerimentos.md antes de incluir outro.
SERVICOS = {sigla: DEFINICOES[sigla].id_servico for sigla in SIGLAS}

__all__ = ["SERVICOS", "Anexo", "Caso", "Entrada", "chave", "dados_recuperacao", "definicao", "entrada",
           "normalizar", "preparar", "selecionar_campos", "visiveis"]


def definicao(caso):
    return DEFINICOES[caso.servico]


def entrada(caso, pasta):
    """Confere o arquivo do caso antes de tocar no GERID. Devolve (arquivos, manifesto, fingerprint)."""
    return motor.entrada(definicao(caso), caso, pasta)


def dados_recuperacao(caso, nome):
    """Mesma consulta da etapa 5: serve também para achar o protocolo de um envio sem resposta."""
    return definicao(caso).dados_recuperacao(caso, nome)


def preparar(api, caso, arquivos, fingerprint):
    """Etapas 1 a 9 do formulário. Devolve (payload, revisao, confirmacao). Não envia nada."""
    preparo = motor.preparar(definicao(caso), api, caso, arquivos, fingerprint)
    return preparo.payload, preparo.revisao, preparo.confirmacao
