"""Preparação e protocolo do TSMU por parto com certidão no GERID.

Módulo de compatibilidade: a implementação está em `gerid_adapter.requerimentos` (motor único)
e a definição do serviço em `gerid_adapter.requerimentos.servicos.salario_maternidade`.
"""

from gerid_adapter.requerimentos import motor
from gerid_adapter.requerimentos.anexos import MARCAS, MAX_TOTAL, MIB, anexos_gerid, arquivos_locais
from gerid_adapter.requerimentos.motor import codigo_municipio, digest, payload_envio
from gerid_adapter.requerimentos.portal import (
    BASE, CADASTRO, ErroPortal, Pendencias, aviso_ou_erro, candidato, checar_validacao,
)
from gerid_adapter.requerimentos.portal import PortalCadastro as SalarioMaternidadeApi
from gerid_adapter.requerimentos.servicos import salario_maternidade as _definicao
from gerid_adapter.requerimentos.servicos.base import Advogado, Anexo, Entrada
from gerid_adapter.requerimentos.servicos.salario_maternidade import (
    DECLARACOES, DESEMPREGADA, Caso, Nascimento, selecionar_campos,
)

TSMU = _definicao.TSMU_ID
DEFINICAO = _definicao.TSMU

__all__ = [
    "BASE", "CADASTRO", "DECLARACOES", "DESEMPREGADA", "MARCAS", "MAX_TOTAL", "MIB", "TSMU", "Advogado",
    "Anexo", "Caso", "Entrada", "ErroPortal", "Nascimento", "Pendencias", "SalarioMaternidadeApi",
    "anexos_gerid", "arquivos_locais", "aviso_ou_erro", "candidato", "checar_validacao", "codigo_municipio",
    "dados_recuperacao", "dados_registro", "digest", "entrada", "payload_envio", "preparar",
    "selecionar_campos",
]


def entrada(caso, pasta):
    return motor.entrada(DEFINICAO, caso, pasta)


def dados_registro(caso):
    return DEFINICAO.dados_registro(caso)


def dados_recuperacao(caso, nome):
    return DEFINICAO.dados_recuperacao(caso, nome)


def preparar(api, caso, arquivos, fingerprint):
    """Devolve (payload, recuperar, revisao, confirmacao). Não envia nada."""
    preparo = motor.preparar(DEFINICAO, api, caso, arquivos, fingerprint)
    return preparo.payload, preparo.recuperar, preparo.revisao, preparo.confirmacao
