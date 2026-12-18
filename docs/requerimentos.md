# Requerimentos: BPC/LOAS e Auxílio-Acidente

O comando `gerid-req` segue o desenho do `gerid-sm`: `preparar` percorre o formulário do GERID até a última validação e **não envia nada**; `protocolar` cria o requerimento **somente** com o código de confirmação de uma preparação revisada, da mesma versão dos dados e dos anexos. Usa a mesma sessão do `gerid-adapter` e o mesmo motor do salário-maternidade (`gerid_adapter/requerimentos/`): cada serviço é uma definição consumida por ele.

O mesmo fluxo também está no servidor MCP (`gerid_requerimento_preparar`, `gerid_requerimento_protocolar`, `gerid_requerimento_reconciliar`...), com o mesmo motor, registro e trava por caso: veja "Requerimentos pelo agente (MCP)" no README.

| `servico` | Serviço no GERID | id |
|---|---|---|
| `TBSBAPD` | Benefício Assistencial à Pessoa com Deficiência - BPC/LOAS | 1655 |
| `TBAI` | Benefício Assistencial ao Idoso - BPC/LOAS (exige 65 anos ou mais) | 1657 |
| `TAA` | Auxílio-Acidente | 4852 |

## Como usar

Crie uma pasta privada com o JSON do caso e os documentos. Gere o `caso_id` (UUID) uma vez e mantenha-o nas revisões.

```powershell
uv run gerid-req preparar "C:\caminho\caso\caso.json"
```

Rode quantas vezes precisar. Cada rodada devolve `estado: revisar` com o que falta, nesta ordem:

1. **Arquivo do caso:** município, contato, anexos (nome, formato, tamanho).
2. **Documentos obrigatórios** do serviço, com o id de cada definição.
3. **Perguntas do formulário** (`perguntas`): só as que aparecem na tela, com as opções. Responda em `respostas` usando o `campo` devolvido (sigla ou id). Algumas respostas abrem novas perguntas, que aparecem na rodada seguinte (ex.: "Moro em residência" abre "Forma de Convívio"; "A) Sim" para procurador abre o "Comunicarei...").
4. **Validações do GERID:** pedido já existente, divergências do requerente, biometria, idade (o BPC idoso recusa quem tem menos de 65).
5. **Agência** (`locais`): informe `idLocal`.
6. **Órgão pagador** (`orgaos_pagadores`, só nos BPCs): informe `idOrgaoPagador`.

Com tudo certo, volta `estado: preparado` com a revisão (respostas, agência, órgão pagador, documentos com sha256, avisos do GERID) e um código `confirmacao`.

## Protocolar (só depois da revisão humana)

```powershell
uv run gerid-req protocolar "C:\caminho\caso\caso.json" --confirmar <codigo-de-64-caracteres>
```

- Refaz a preparação e só envia se o código for o mesmo: qualquer mudança no caso, nos anexos, nas opções ou nos avisos do GERID exige nova revisão.
- Um registro local (`<sessão>/requerimentos/registro.sqlite3`) grava a tentativa antes do envio. Repetir o comando nunca cria um segundo requerimento.
- Envio sem resposta → `protocolo_indeterminado` com o `protocolo_candidato` achado pela recuperação do GERID. Confira no portal e rode `gerid-req reconciliar caso.json --confirmar <codigo> --protocolo <numero>`.
- Depois de criar, confere a tarefa (protocolo, serviço, CPF) e o procurador. Nestes serviços o procurador costuma entrar pelo próprio formulário (`DCPROC`/`CPFPROC` nos BPCs; `CPFPRLG` no auxílio-acidente); se `advogado` estiver no caso e faltar na tarefa, ele é incluído pela rota da tarefa, como no salário-maternidade.
- Baixa o comprovante (`comprovante-<protocolo>.pdf` ao lado do registro). Com procurador conferido e comprovante salvo, `estado: concluido`.

## Modelo do caso (valores fictícios)

```json
{
  "caso_id": "6f1c1d2a-3b4e-4c5d-8e9f-0a1b2c3d4e5f",
  "servico": "TBSBAPD",
  "cpf": "01234567890",
  "uf": "MG",
  "municipio": "Patos de Minas",
  "telefoneCelular": "34991234567",
  "acompanharAndamentoProcesso": true,
  "anexos": [
    {"arquivo": "termo.pdf", "definicao": 1477},
    {"arquivo": "rg.pdf", "definicao": 1481}
  ],
  "respostas": {
    "Estrang": "B) Não",
    "DCREPL": "Não",
    "DCPROC": "Não",
    "ONVCMR": "Moro em residência",
    "FORCON": "Sozinho(a)",
    "RecebBenef": "C) Não",
    "BOLSAFAM": "Não há recebimento de Bolsa Família",
    "AlteraDER": "Sim",
    "117615": "Ciente"
  },
  "idLocal": 1871,
  "idOrgaoPagador": 875792,
  "advogado": {"nome": "Advogada de Teste", "cpf": "98765432100"}
}
```

- No BPC idoso o campo de outro benefício é `RecBenef` (no BPC deficiente, `RecebBenef`); "Onde você mora?" (`6558`), "Forma de Convívio" (`29218`) e as ciências (`73298`, `117613`) vão pelo id.
- No auxílio-acidente as perguntas não têm sigla e são referidas pelo id (`8747`, `44911`, `15375`, `15376`, `15377`); a data vai como `dd/mm/aaaa`.
- Opções com espaço sobrando no GERID (`"C) Não "`) podem ser escritas sem o espaço; o comando envia a versão do GERID.
- O GERID recusa celular com dígitos repetidos depois do DDD.
- Campos que o GERID já pré-preenche (CPF de quem declara ser procurador, NIT) seguem como vieram.
- Os campos internos (grupo familiar, gastos com saúde, biometria etc.) não aparecem no formulário e não são cobrados na validação.

## O que foi verificado

Em 18/12/2026, com a conta conveniada OAB, sem criar nenhum requerimento:
- **BPC deficiente** e **auxílio-acidente**: `preparado` em Patos de Minas (agência 1871), com um CPF de teste autorizado.
- **BPC idoso**: `preparado` (agência e órgão pagador) com o CPF de um titular de pedido anterior, com 65 anos ou mais. A lista de órgãos pagadores devolvida pela agência inclui postos de outras cidades.
- Os documentos foram PDFs de teste: a validação confere presença e formato, não o conteúdo.
- `protocolar`/`reconciliar`: testados só com o portal simulado (`tests/test_requerimento.py`, `tests/test_motor_requerimentos.py` e a caracterização HTTP em `tests/test_caracterizacao_requerimentos.py`).

## Antes do primeiro protocolo real

- O envio nunca foi aceito pelo portal real: acompanhe o primeiro caso de cada serviço e confira a tarefa criada no GERID.
- O GERID devolve o nome do requerente mascarado (`GA***** ...`). O salário-maternidade envia o nome assim no protocolo; confirme no primeiro caso.
- Menor com representante legal: o representante vai pelos campos do formulário (`DCREPL`, `TIPREP`, `CPFRL`); confirme na tarefa criada que ele aparece.
- O mapeamento completo das perguntas e documentos de cada serviço está em `mapeamento-gerid-bpc-auxilio-acidente.md`.

## Estrutura do código

| Módulo | Papel |
|---|---|
| `requerimentos/portal.py` | Cliente das rotas de cadastro (`PortalCadastro`), `ErroPortal`, `Pendencias` e leitura das respostas |
| `requerimentos/anexos.py` | Anexos locais, catálogo de anexos do serviço e manifesto |
| `requerimentos/registro.py` | `Registro` sqlite (`<sessão>/requerimentos/` e `<sessão>/salario-maternidade/`, mesmo esquema) |
| `requerimentos/campos.py` | Seleção genérica dos campos pela regra de exibição |
| `requerimentos/motor.py` | `preparar`, `protocolar`, reconciliação, conferência da tarefa, procurador e comprovante |
| `requerimentos/cli.py` | Camada comum de `gerid-sm` e `gerid-req` |
| `requerimentos/servicos/` | Uma definição por serviço: `TSMU`, `TBSBAPD`, `TBAI`, `TAA` |

`sm_cli.py`, `req_cli.py`, `salario_maternidade.py` e `requerimento.py` continuam importáveis, mas só delegam ao motor.

## Como adicionar um serviço

1. Mapeie o formulário no portal (perguntas, documentos, órgão pagador) sem enviar nada.
2. Crie a definição em `requerimentos/servicos/`. Se o formulário segue a regra genérica de exibição, basta uma instância: `ServicoFormulario("SIGLA", id_servico, "Nome do serviço")`, e a sigla entra em `SIGLAS` e no `Literal` de `servico` em `servicos/formulario.py`. Se tiver regras próprias, crie uma subclasse de `Servico` (`servicos/base.py`) como a do salário-maternidade.
3. O que a definição informa ao motor:
   - `sigla`, `id_servico` e `modelo` (o modelo pydantic do arquivo do caso);
   - `pendencias_entrada(caso)`: o que falta no arquivo, antes de tocar no portal;
   - `campos(definicoes, respostas)`: campos adicionais do envio e o resumo das respostas;
   - `dados_registro(caso)`: corpo das rotas de campos e de validação do requerente (a recuperação deriva dele);
   - `requerente(...)` e `existente(recuperado)`, se o envio ou o pedido já existente tiverem dados próprios;
   - `orgao_pagador`: `CONFORME_SERVICO` (só quando o controle do serviço pede) ou `OBRIGATORIO`;
   - `revisao(...)`: o que a pessoa revisa antes de aprovar (entra no código de confirmação).
4. Registre a definição em `SERVICOS` (`servicos/__init__.py`) e acrescente o serviço à caracterização (`tests/test_caracterizacao_requerimentos.py`), gravando as fixtures com `CARACTERIZACAO_GRAVAR=1`.
5. O procurador é sempre conferido na tarefa depois do protocolo e só incluído se faltar; o motor não precisa de nada novo para isso.

Não mude `motor.digest`, `Registro` nem o corpo de serviços já mapeados sem migração: preparos revisados e registros gravados dependem deles.
