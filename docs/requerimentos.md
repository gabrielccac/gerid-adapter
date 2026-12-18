# Requerimentos: BPC/LOAS e Auxílio-Acidente

O comando `gerid-req` segue o desenho do `gerid-sm`: `preparar` percorre o formulário do GERID até a última validação e **não envia nada**; `protocolar` cria o requerimento **somente** com o código de confirmação de uma preparação revisada, da mesma versão dos dados e dos anexos. Usa a mesma sessão do `gerid-adapter` e as mesmas rotas do salário-maternidade, trocando o serviço.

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
- `protocolar`/`reconciliar`: testados só com o portal simulado (`tests/test_requerimento.py`).

## Antes do primeiro protocolo real

- O envio nunca foi aceito pelo portal real: acompanhe o primeiro caso de cada serviço e confira a tarefa criada no GERID.
- O GERID devolve o nome do requerente mascarado (`GA***** ...`). O salário-maternidade envia o nome assim no protocolo; confirme no primeiro caso.
- Menor com representante legal: o representante vai pelos campos do formulário (`DCREPL`, `TIPREP`, `CPFRL`); confirme na tarefa criada que ele aparece.
- O mapeamento completo das perguntas e documentos de cada serviço está em `mapeamento-gerid-bpc-auxilio-acidente.md`.
