"""Uma definição por serviço do GERID, consumidas pelo mesmo motor."""

from gerid_adapter.requerimentos.servicos.auxilio_acidente import TAA
from gerid_adapter.requerimentos.servicos.bpc import TBAI, TBSBAPD
from gerid_adapter.requerimentos.servicos.salario_maternidade import TSMU

SERVICOS = {d.sigla: d for d in (TSMU, TBSBAPD, TBAI, TAA)}
