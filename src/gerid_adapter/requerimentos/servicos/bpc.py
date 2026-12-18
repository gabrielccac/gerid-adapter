"""BPC/LOAS. O procurador costuma entrar pelo próprio formulário (`DCPROC`/`CPFPROC`)."""

from gerid_adapter.requerimentos.servicos.formulario import ServicoFormulario

TBSBAPD = ServicoFormulario("TBSBAPD", 1655, "Benefício Assistencial à Pessoa com Deficiência - BPC/LOAS")
TBAI = ServicoFormulario("TBAI", 1657, "Benefício Assistencial ao Idoso - BPC/LOAS")
