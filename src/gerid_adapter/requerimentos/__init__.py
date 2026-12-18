"""Requerimentos no portal do INSS com revisão humana: um motor, os serviços como definições.

- `portal`: cliente das rotas de cadastro, erros e leitura das respostas;
- `anexos`: documentos locais, catálogo do serviço e manifesto;
- `registro`: o registro sqlite de cada caso;
- `campos`: seleção genérica dos campos pela regra de exibição;
- `motor`: preparar, protocolar e reconciliar, conferência da tarefa, procurador e comprovante;
- `cli`: a camada comum de `gerid-sm` e `gerid-req`;
- `servicos`: uma definição por serviço (TSMU, TBSBAPD, TBAI, TAA).
"""
