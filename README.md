# gerid-adapter

Prova de conceito **pausada** de autenticação no GERID (INSS/Dataprev) com
certificado ICP-Brasil A3, usando a chave do token via PKCS#11.

## Estado atual

O que foi validado manualmente, em etapas separadas:

1. Inventário do token (StarSign CUT S, driver SafeSign) via PKCS#11, sem PIN.
2. Handshake TLS 1.2 com `geridinss.dataprev.gov.br:8443`. A assinatura do
   `CertificateVerify` é feita dentro do token (`CKM_RSA_PKCS`); a chave privada
   não sai do token.
3. O CAS devolve o cookie de sessão (`TGC`) depois do login por certificado.
4. O passo OAuth do portal (`client_id=SAG`) exige o código do autenticador
   (TOTP) do GERID antes de emitir o `access_token`.

A troca do `access_token` pelo token do portal e a escolha do papel foram
observadas no JavaScript público do portal, mas **não estão implementadas
neste repositório**.

Não há comando único de login, e não há planos de wrapper da API interna do
portal. Para o uso do dia a dia, use o portal no navegador. Para pedir o PIN
menos vezes, configure o PinTimeout do SafeSign. Para acesso automatizado,
consulte o INSS e a OAB sobre canais oficiais para entidades conveniadas.

## Estrutura

| Caminho | Conteúdo |
|---|---|
| `tools/inventario_token.py` | Inventário do token, só leitura e sem login |
| `src/gerid_adapter/token.py` | Acesso PKCS#11: certificados, um único `C_Login`, assinatura. Para se o contador de PIN indicar tentativa errada |
| `src/gerid_adapter/tlskey.py` | Chave RSA do tlslite-ng com a assinatura delegada ao assinador (`SignerRSAKey`; `Pkcs11RSAKey` é o nome antigo) |
| `src/gerid_adapter/signers/` | Interface de assinador (`base.py`) e implementações: Windows/CNG (`windows.py`), arquivo A1 (`pfx.py`), escolha por `GERID_SIGNER` (`select.py`) |
| `src/gerid_adapter/pin.py` | Segredos no cofre do sistema (`keyring`), nunca em arquivo |
| `src/gerid_adapter/totp.py` | TOTP (RFC 6238) |
| `src/gerid_adapter/poc.py` | CLI `gerid-poc` (`check`, `pin-set`, `login`, `totp-set`, `authorize`, `session`, `ensure`, `diagnose`, `watch`, `api`): só argumentos e impressão |
| `src/gerid_adapter/auth.py` | Núcleo da sessão, sem `print`: login A3, authorize (OAuth + TOTP), troca + papel, logout, cascata `ensure` com trava, diagnóstico estruturado e falhas com motivo (`Motivo`) |
| `src/gerid_adapter/session.py` | Troca do `access_token` + papel e o estado do `localStorage` p/ transferir a sessão ao browser, tudo sem PIN |
| `src/gerid_adapter/recaptcha.py` | Geração de `tokenReCAPTCHA` na página autenticada, com Chrome do sistema ou CloakBrowser |
| `src/gerid_adapter/recaptcha_http.py` | EXPERIMENTAL: `tokenReCAPTCHA` só por HTTP (anchor + reload do reCAPTCHA Enterprise), sem navegador |

Para testar o Chrome headed fora da tela pelo CLI, com o Chrome instalado:

```bash
uv run --locked gerid-poc api --notifications --browser cdp-headed
```

`cdp-headed` cria um perfil temporário vazio. O backend `cdp` usa o perfil
existente em `chrome-cdp-profile/` dentro da pasta de estado. Sem `--browser`,
a CLI usa `INSS_BROWSER` ou, sem ela, `cloak`; o MCP tem fila própria
(`cdp-headed` primeiro, `cloak` de reserva).

## Credenciais de clientes

`customers/<cliente>/.env` (fora do git) guarda `GERID_TOTP_SECRET` (Base32 ou `otpauth://`) e
`GERID_A3_PIN`. O operador gera um pacote criptografado (scrypt + AES-256-GCM, mesmo formato do
Jurisync) e envia o arquivo e a senha por canais diferentes:

```bash
uv run gerid-poc export --customer victor --out ~/victor.gerid
```

Na máquina do cliente, com o token plugado, `uv run gerid-poc import victor.gerid` pede a senha numa
página local (127.0.0.1) e grava PIN (pela série do token, sem login) e TOTP no cofre do sistema. O
passo a passo para o cliente colar no Claude fica em `customers/<cliente>/INSTALACAO.md`.
O token é detectado sozinho: o adaptador testa as bibliotecas PKCS#11 conhecidas da plataforma
(SafeSign, SafeNet, Feitian ePass2003, Watchdata, StarSign e, por último, o OpenSC genérico) e usa a
que enxergar o token plugado; caminhos absolutos que não existem na máquina nem são carregados.
Para fixar uma ou mais: `GERID_PKCS11_MODULE=<biblioteca>[;<outra>]` (ou `--module`).

O certificado do titular é escolhido sem login (nenhuma tentativa de PIN), na ordem: não é de AC;
está na validade; serve para autenticação de cliente (`clientAuth`/`digitalSignature`, quando as
extensões existem); tem chave no token (só descarta com evidência: chaves visíveis sem o mesmo
`CKA_ID`); chave RSA. Se sobrar mais de um: `GERID_CERT_CPF` (CPF do titular, pelo otherName
ICP-Brasil 2.16.76.1.3.1 ou pelo `NOME:CPF` do CN) e/ou `GERID_CERT_SERIAL` (série em hex ou decimal);
sem preferência, e-CPF antes de e-CNPJ e, do mesmo titular, o de validade mais longa (ex.: o renovado
ao lado do vencido). Titulares diferentes ou empate de validade viram erro listando CN, validade e
série de cada um, dizendo qual variável definir. A cadeia sobe pelo emissor (subject, desempatado por
AKI/SKI e pela assinatura), sem a raiz.

## Persistência da sessão

`gerid-poc ensure` garante sessão válida e só refaz o que expirou, sem digitar
nada (PIN e TOTP saem do cofre; o token A3 precisa estar plugado):

1. `ifs_auth` válido (> 2 min) **e vivo no servidor** (prova de vida; o `exp`
   local pode mentir — sessão derrubada no servidor renova mesmo no prazo) → reusar;
2. `access_token` fresco → só troca + papel (`session`);
3. TGC válido → `authorize` (TOTP) + troca + papel;
4. senão → `login` (PIN) + authorize + session.

A prova de vida (uma chamada ao portal) só acontece quando a verificação é
pedida: `gerid-poc ensure`, a ferramenta `gerid_ensure_session` e as CLIs de
requerimentos (`gerid-sm`, `gerid-req`), uma vez por execução. Nas consultas
(`gerid-poc api` e as ferramentas de leitura do MCP) o `ifs_auth` dentro do prazo
é usado direto; se a chamada real voltar **401** (token derrubado no servidor
apesar do prazo), a sessão é renovada pulando o degrau "reusar" e a consulta é
repetida **uma** vez. Um segundo 401 sobe como erro. As rotas que criam
protocolo ou incluem procurador nunca são repetidas automaticamente.
Os comandos `api` renovam sozinhos antes de chamar (`--no-refresh` desliga).

### Ritmo e conexão com o portal

O portal bloqueia com HTTP 406 por volta de 2 chamadas/s. Toda chamada à API do
portal (inclusive troca + papel) passa por um limitador único do processo,
compartilhado entre threads: intervalo mínimo de `GERID_API_MIN_INTERVAL`
segundos entre requisições (padrão 0,6). Um 406 vira o erro "O portal bloqueou
por excesso de chamadas (HTTP 406); aguarde..." e nunca é repetido.

As consultas à API do portal reaproveitam a conexão TLS entre requisições
seguidas (keep-alive; `GERID_KEEPALIVE=0` volta a uma conexão por requisição).
Cada conexão nova verifica o certificado do servidor antes de enviar dados; se o
servidor fechou a conexão ociosa sem devolver nenhum byte, só um GET é reaberto
e repetido; POST nunca é repetido sozinho. O CAS (login/authorize/logout) segue
com uma conexão por requisição.

## Servidor MCP (Claude)

`gerid-mcp` expõe 10 ferramentas de consulta (`gerid_diagnose`, `gerid_ensure_session`, `gerid_end_session`,
`gerid_list_notifications`, `gerid_search_tasks`, `gerid_get_task`,
`gerid_get_process`, `gerid_get_attachment`, `gerid_read_document`,
`gerid_list_downloads`) e 6 de requerimento (ver "Requerimentos pelo agente (MCP)" abaixo). Documentos são salvos na pasta de downloads (`GERID_DOWNLOAD_DIR`, 0600)
e a ferramenta devolve a 1ª janela do **texto extraído do PDF** para o agente
analisar/resumir; `gerid_read_document` (com `nextOffset`) continua a leitura.
A sessão renova sozinha. Nas rotas com CAPTCHA, o MCP usa `cdp-headed` por
padrão. O Chrome fica fora da tela e o MCP reaproveita a instância para emitir
um token novo a cada tentativa. No macOS, onde o sistema não deixa janela fora
da tela, o Chrome sobe sem janela inicial e a aba nasce em segundo plano, sem
roubar o foco (modo `discreto`; ver "Chrome do captcha no macOS"). Na busca de tarefas, o extra opcional de OCR
resolve o desafio HTTP 428. Para habilitá-lo, use `uv sync --locked --extra captcha-ocr`.
Se nenhum navegador passar, o erro traz a causa de cada um (ex.: `cdp-headed:
Google Chrome não encontrado; ... | cloak: POST ... falhou (400): ...`). Chrome
ausente é tentado uma vez só: o MCP segue direto para o próximo navegador.

### Chrome do captcha no macOS

O macOS reposiciona janelas pedidas fora da tela, e o binário do Chrome executado direto
ativa o aplicativo: sem cuidado, o Chrome do `cdp-headed` vem para a frente e rouba o foco.
`INSS_CHROME_MAC` escolhe como ele sobe (só no macOS; sem efeito no Windows e no Linux):

| Modo | Como sobe | Medido no CI (`macos-latest`, Chrome 158/159) |
| --- | --- | --- |
| `discreto` (padrão) | Binário direto com `--no-startup-window` e `--disable-features=MacWebContentsOcclusion`; a aba nasce por `Target.createTarget` com `background: true` | App da frente não muda (Finder → Finder → Finder); timers 99–100%; JavaScript ok; `visibilityState` visible |
| `oculto` | `open -n -g -j -a <Chrome.app>` | Com a quarentena do Gatekeeper ainda não aprovada, o `open` não devolve e o Chrome não sobe. Sem a quarentena sobe em ~1–5 s, mas **o Chrome vem para a frente** apesar do `-g -j` |
| `fundo` | `open -n -g -a <Chrome.app>` | Igual ao `oculto`: pendurado com quarentena; sem ela, o Chrome vem para a frente |
| `normal` | Binário direto, como antes | Sobe em ~2–3 s, timers ~100%, **o Chrome vem para a frente** |

O que o `discreto` não esconde: a janela existe (posição medida: canto superior esquerdo; a
ordem das janelas não foi medida) e o Chrome aparece como app aberto no Dock. Quem passar a ver o captcha recusado num modo pode voltar ao
`normal`. Valor inválido avisa e usa o padrão.

Ressalvas do runner: não há usuário (o app da frente inicial é `UserNotificationCenter` ou
`Finder`) e o Chrome vem do Homebrew Cask com `com.apple.quarantine`. Os modos com `open` são
medidos numa cópia sem quarentena, como num Mac em que o Chrome já foi aberto uma vez. A janela
coberta por outra não estrangulou os timers no runner nem com a oclusão do macOS ligada, então o
efeito de `--disable-features=MacWebContentsOcclusion` não foi medido; a flag fica por precaução.

### Captcha sem navegador (`http`, EXPERIMENTAL)

O backend `http` cunha o `tokenReCAPTCHA` sem abrir navegador nenhum: repete direto no Google as
duas requisições que o `grecaptcha.enterprise.execute` faz (anchor e reload, com TLS imitando o
Chrome via `curl_cffi`; ver `src/gerid_adapter/recaptcha_http.py`). Não há janela no macOS, nem
Chrome, nem playwright, nem `portal-session.json`. **Ainda não se sabe se o portal aceita esses
tokens**: o Google os entrega, mas a nota é avaliada pelo INSS.

- Ligar no MCP: `INSS_BROWSER=http` no ambiente do `gerid-mcp`. A fila vira `http` primeiro e
  `cdp-headed` de reserva: se o portal recusar o token com 400, a mesma consulta segue no Chrome
  como hoje (então o Chrome continua necessário como reserva).
- Ligar na CLI: `uv run gerid-poc api --notifications --browser http` (ou `--search`).
- O que esperar: o portal pode recusar com 400 ("Erro de validação do reCAPTCHA"). Na busca de
  tarefas pode vir o desafio de imagem (428), resolvido pelo OCR opcional, que exige o extra
  `captcha-ocr` (`uv sync --locked --extra captcha-ocr`); sem ele, a fila passa ao próximo backend.
- Medir: a cada consulta com captcha sai em stderr qual backend passou e as recusas antes dele
  (`captcha: aceito com o backend http (recusas/falhas antes: nenhuma)`; na CLI,
  `captcha: backend http, tentativa 1: aceito`). No MCP, o `gerid_diagnose` passa a trazer
  `captcha_medicao` (por backend: `aceitos`, `recusados`, `desafios_ocr`, `falhas_mint`) desde que o
  servidor subiu. Nenhum token aparece nessas linhas.
- Voltar: tire `INSS_BROWSER` (ou volte ao valor anterior) e reinicie o `gerid-mcp`; na CLI, não
  passe `--browser http`. Sem a variável nada muda: o `http` nunca entra sozinho na fila padrão.

- `gerid_get_task` devolve uma visão compacta (decisão com resultado/NB/motivo,
  interessados com idade, agendamentos, comentários em texto, anexos únicos);
  `full=true` traz o JSON bruto do portal.
- `gerid_get_process` reaproveita a cópia de até 1 h de `<protocolo>-processo.pdf`
  (`refresh=true` baixa de novo e substitui); o texto extraído fica em cache em
  `<arquivo>.text.json`, então `gerid_read_document` não reprocessa o PDF.
- Renovações são serializadas por uma trava (`session.lock` na pasta de estado) entre as
  ferramentas em paralelo e o CLI: um login A3 por vez.
- Protocolo/anexo inexistente vira erro claro ("protocolo X não encontrado").

Pré-verificação (`gerid-poc diagnose` ou `gerid_diagnose`): A3 plugado? PIN e
TOTP no cofre? Chrome do captcha instalado? O `ensure` consulta isso antes de
tentar login e aborta com o motivo (sem gastar tentativa de PIN); toda falha vira
mensagem acionável em vez de traceback, e nenhum segredo chega ao agente.

O navegador do captcha aparece sempre (`ok (<caminho>)` ou `ausente (...)`). No
`gerid_diagnose`, Chrome ausente entra em `problemas`: notificações e busca de
tarefas dependem dele. No `gerid-poc diagnose`, ele é só reportado e não muda o
código de saída, que continua respondendo "dá para logar?" (token, PIN, TOTP e
8443): quem usa apenas rotas sem captcha não depende do Chrome.

## Encerrar a sessão

`uv run gerid-poc logout` (ou a ferramenta `gerid_end_session`) faz o mesmo que o botão "Sair" do portal:
`GET /cas/logout` na 8443 (o CAS) com o TGC, que encerra o SSO no servidor ("Sucesso ao se deslogar"), e
apaga os tokens e cookies locais; os PDFs baixados ficam. O logout **não revoga** o `ifs_auth` já emitido:
é um JWT sem estado, validado na API só por assinatura e `exp`, e não há endpoint de revogação no fluxo
`response_type=token`. Validado em produção: depois do logout, o mesmo bearer ainda passa em `alive()` e
puxa notificações até o `exp` (~16h). Por isso o encerramento de verdade é apagar o token local; antes de
apagar, o comando testa o token antigo e imprime a prova (`tokenAntigoAindaValidoNoServidor`). A próxima
consulta refaz o login com o A3. O A3 em si já é liberado a cada login (`Token.close()`).

## Rede dinâmica

O login mTLS exige TCP na 8443. `gerid-poc login` sonda a porta antes de
encostar no token (sem rota → código 3, sem `C_Login` à toa); `gerid-poc
diagnose` mostra 443/8443, IP de saída e veredito; e `gerid-poc watch
[--timeout 3600] [--interval 30]` espera a porta voltar e credencia sozinho.
Códigos: 0 ok, 1 falha, 2 PIN, 3 rede.

Se a sua rede filtra a 8443, um túnel SSH resolve sem mudar o fluxo — o mTLS
termina na Dataprev e o túnel só vê bytes cifrados. O login usa a 8443 e o
`authorize` (TGC) precisa sair pelo MESMO egresso, então encaminhe as duas:

```bash
ssh -N -L 127.0.0.1:8444:geridinss.dataprev.gov.br:8443 \
       -L 127.0.0.1:8445:geridinss.dataprev.gov.br:443 usuario@servidor-fora-da-rede
GERID_TUNNEL=127.0.0.1:8444 GERID_TUNNEL_443=127.0.0.1:8445 uv run gerid-poc login
```

O usuário SSH do salto precisa de `PermitOpen` para os dois destinos (só
encaminhamento, sem shell). Sem isso, o CAS rejeita o TGC mintado por outro IP.

O arquivo `.mcp.json` na raiz já deixa o servidor pronto para o Claude Code (abra o Claude Code nesta pasta).
Claude Desktop (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "gerid": {
      "command": "uv",
      "args": ["run", "--directory", "/caminho/para/gerid-adapter", "gerid-mcp"]
    }
  }
}
```

Claude Code:

```bash
claude mcp add gerid -- uv run --directory /caminho/para/gerid-adapter gerid-mcp
```

Na máquina que roda o MCP, instale o Google Chrome e rode `uv sync --locked`.
O Chrome é procurado em `/Applications` e `~/Applications` (macOS), em Arquivos
de Programas e `%LOCALAPPDATA%\Google\Chrome\Application` (Windows) e no `PATH`
(`google-chrome`, `google-chrome-stable`, `chromium`, `chromium-browser`) no Linux;
em outro lugar, defina `INSS_CHROME_PATH`.
Para renovar a sessão automaticamente, configure o A3 e os segredos no cofre.
O Chrome sobe na primeira chamada com CAPTCHA. Em Linux, disponibilize uma
sessão gráfica ou rode o MCP sob Xvfb. `uv run gerid-poc prepare-browser`
prepara o CloakBrowser usado como opção de reserva.

## Variáveis de ambiente

| Variável | Efeito |
|---|---|
| `GERID_TUNNEL=127.0.0.1:8444` | Desvia a 8443 (mTLS/login) para um túnel SSH local |
| `GERID_TUNNEL_443=127.0.0.1:8445` | Desvia a 443 do GERID para o túnel (o TGC exige o mesmo egresso do login) |
| `GERID_STATE_DIR` | Pasta de estado: cookies/TGC, `oauth-fragment.txt`, tokens, `portal-session.json`, trava e perfil do Chrome (padrão `.local/` do repositório). Vale para a cascata inteira (login, authorize, session, ensure, logout, watch, API e captcha); o `--dir` da CLI tem precedência |
| `GERID_DOWNLOAD_DIR` | Pasta dos PDFs baixados (padrão `~/.local/share/jurisync/documents`). As respostas trazem `savedAs` (nome portável): outro sistema lê o arquivo dessa pasta por esse nome |
| `GERID_PKCS11_MODULE` | Fixa a(s) biblioteca(s) PKCS#11, separadas por `;` (padrão: detecção automática) |
| `GERID_CERT_CPF` | CPF (11 dígitos) do titular do certificado a usar, quando o token tem mais de um titular |
| `GERID_CERT_SERIAL` | Série (hex ou decimal) do certificado a usar, quando o token tem mais de um |
| `GERID_DEBUG_PAGES=1` | Grava, na pasta de estado, o HTML e os cabeçalhos (cookies sem valor) de cada salto do CAS: `pos-login.html`, `authorize-N.html`, `authorize-Nb.html` e os `*.headers.txt`. Sem ela, só `cookies.json`, `oauth-fragment.txt` e os JWTs são gravados |
| `GERID_SIGNER` | `pkcs11` (padrão) \| `windows` \| `pfx` \| `auto`: origem da chave no login, no `diagnose`, no `check`, no `pin-set` e no `import` (ver "Assinadores") |
| `GERID_PFX_PATH` | Caminho do arquivo A1 quando `GERID_SIGNER=pfx` (a senha fica no cofre, gravada com `gerid-poc pin-set`; nunca em variável nem em argumento) |
| `GERID_API_MIN_INTERVAL` | Intervalo mínimo, em segundos, entre requisições à API do portal, compartilhado pelo processo inteiro (padrão `0.6`; aceita vírgula). O portal bloqueia com 406 por volta de 2 chamadas/s |
| `GERID_KEEPALIVE=0` | Desliga o reaproveitamento da conexão TLS com a API do portal (padrão: ligado). O CAS nunca usa keep-alive |
| `GERID_CAPTCHA_BUDGET` | Segundos até o MCP responder com um aviso em vez de estourar o tempo do cliente (padrão 50) |
| `INSS_BROWSER=cdp-headed` \| `cdp` \| `cloak` \| `http` | Backend preferido. No MCP, vai na frente da fila (padrão `cdp-headed`, com `cloak` de reserva). Na CLI, é o padrão de `--browser` (sem ela, `cloak`). `http` é experimental (sem navegador; ver "Captcha sem navegador") |
| `INSS_CHROME_PATH` | Caminho do executável do Chrome, se não estiver num local padrão |
| `INSS_CHROME_MAC=discreto` \| `oculto` \| `fundo` \| `normal` | Só no macOS: como o Chrome do captcha (`cdp-headed` e `cdp` com janela) sobe. `discreto` (padrão): sem janela inicial e aba em segundo plano, sem roubar o foco. `oculto`/`fundo`: pelo `open -g` (medido: o Chrome vem para a frente mesmo assim). `normal`: o binário direto, como antes. Medições em "Chrome do captcha no macOS". Valor inválido avisa e usa `discreto`. Sem efeito no Windows e no Linux |
| `INSS_RECAPTCHA_KEY` | Sobrescreve a site key lida na página real (uso normal: não definir) |
| `src/gerid_adapter/api.py` | Chamadas read-only à API interna do portal com o token do GERID (tarefa, anexo, processo), por HTTP puro e sem PIN |
| `src/gerid_adapter/mcp_server.py` | Servidor MCP: 10 ferramentas de consulta sobre `session`+`api`+`docs`, com renovação e captcha automáticos, e o registro das de requerimento |
| `src/gerid_adapter/mcp_requerimentos.py` | Ferramentas MCP de requerimento sobre o mesmo motor das CLIs (`requerimentos/execucao.py` + `motor.py`) |
| `src/gerid_adapter/docs.py` | Leitura local dos PDFs baixados (texto via pypdf) em janelas paginadas |
| `src/gerid_adapter/net.py` | Prova de conectividade (TCP 443/8443, IP de saída) e espera (`watch`) — sem tocar no token |
| `src/gerid_adapter/http.py` | Único transporte HTTP/1.1 (tlslite-ng): API do portal (`TlsHttp`) e CAS (`CasHttp`), com túnel, certificado de cliente na 8443 e verificação do servidor antes de enviar dados |
| `src/gerid_adapter/pages.py` | **Incompleto**: parte da consolidação interrompida; ninguém usa |
| `tests/` | Chave do token com um token falso, handshake mTLS local, vetores do RFC 6238 e as chamadas do `api.py` |
| `.local/` | Pasta de estado padrão (cookies, tokens e, com `GERID_DEBUG_PAGES=1`, páginas). Fora do git, permissão 700; `GERID_STATE_DIR` troca |

## Assinadores (origem da chave do mTLS)

O login precisa de um "assinador": quem guarda o certificado do titular e faz a assinatura RSA
PKCS#1 v1.5 do handshake. A interface fica em `gerid_adapter.signers.base.Signer` (`end_entity`,
`unlock`, `private_key`, `sign_pkcs1`, `close`); a escolha do certificado segue sempre as mesmas
regras e as variáveis `GERID_CERT_CPF` / `GERID_CERT_SERIAL`. `open_signer()` escolhe por
`GERID_SIGNER`:

| `GERID_SIGNER` | Origem | PIN/senha |
|---|---|---|
| `pkcs11` (padrão) | Token A3 pela biblioteca PKCS#11 do fabricante (`token.Token`): exatamente o comportamento de sempre | PIN no cofre, pela série do token (`pin:<série>`): um único `C_Login` |
| `windows` | Repositório `CurrentUser\My` do Windows com a chave por CNG: qualquer token/cartão cujo driver registre o certificado no Windows, ou A1 importado | Nada no cofre: se a chave pedir PIN, quem pede é a janela do próprio driver/CSP |
| `pfx` | Arquivo A1 `.pfx`/`.p12` em `GERID_PFX_PATH` | Senha no cofre, pelo SHA-256 do arquivo (`pin:pfx-sha256:<hash>`), gravada com `gerid-poc pin-set` |
| `auto` | PKCS#11 primeiro; no Windows, só quando **nenhum** token é achado por PKCS#11, o repositório do sistema | Conforme o assinador escolhido |

O login (`gerid-poc login`, `ensure`, `watch`, o MCP) segue sempre a mesma ordem: sonda a 8443 antes
de abrir o assinador; abre o assinador de `GERID_SIGNER`; com `pfx`, lê a senha do cofre e abre o
arquivo uma vez (ele só mostra o certificado depois disso); escolhe o certificado; com `pkcs11`, para
se o token já registra tentativa errada/bloqueio e senão faz um único `C_Login` com o PIN do cofre;
assina o handshake mTLS e verifica o certificado do servidor antes de mandar qualquer dado. PIN ou
senha recusados nunca são repetidos e nunca levam a tentar outro assinador (nem no `auto`: a troca
só acontece antes de qualquer PIN, quando não há token PKCS#11).

```bash
# A1 em arquivo: a senha vai para o cofre (digitada no terminal e conferida no arquivo)
export GERID_SIGNER=pfx GERID_PFX_PATH=~/certificados/titular.pfx
uv run gerid-poc pin-set
uv run gerid-poc check      # assinador, titular e cadeia
uv run gerid-poc diagnose   # "Assinador (pfx, GERID_SIGNER): ..." e "Senha do A1: ok (...)"

# Token/cartão visto pelo Windows (sem PIN no cofre)
set GERID_SIGNER=windows
uv run gerid-poc diagnose
```

`gerid-poc diagnose`, `check` e a ferramenta `gerid_diagnose` dizem qual assinador está em uso (o
dicionário ganhou a chave `assinador`; as demais não mudaram). Sem `GERID_SIGNER`, a saída da CLI é a
mesma de antes. Com `windows`, o diagnóstico e o `check` nunca abrem janela; só o login deixa o driver
mostrar a dele (uma assinatura por login; PIN recusado na janela vira erro e não se repete). Fora do
login (por exemplo, nos testes), o assinador `windows` continua silencioso: com PIN informado, ele vai
para a chave sem janela. Um A1 em disco é menos seguro que um A3 (o arquivo pode ser copiado e a
senha atacada por força bruta).

## Desenvolvimento

```bash
uv sync
uv run pytest
uv run python tools/inventario_token.py
```

Módulos PKCS#11 padrão do SafeSign: `libaetpkss.dylib` (macOS),
`aetpkss1.dll` (Windows) e `libaetpkss.so` (Linux).

## Requerimento de Salário-Maternidade Urbano

O comando `gerid-sm` prepara e valida um caso de parto com certidão, gera uma confirmação para revisão e, após aprovação, protocola e inclui o advogado. Veja o [guia do fluxo e da validação](docs/salario-maternidade.md).

## Requerimentos de BPC/LOAS e Auxílio-Acidente

O comando `gerid-req` prepara e valida um caso de BPC/LOAS (deficiente ou idoso) ou de auxílio-acidente em todas as etapas do formulário, até a agência e o órgão pagador, gera uma confirmação para revisão e, só após aprovação, protocola, confere o procurador e salva o comprovante. Veja o [guia](docs/requerimentos.md).

## Requerimentos pelo agente (MCP)

As mesmas operações do `gerid-sm` e do `gerid-req`, pelo mesmo motor e o mesmo registro local
(`<pasta de estado>/salario-maternidade` e `<pasta de estado>/requerimentos`), com revisão humana
obrigatória antes do envio:

| Ferramenta | O que faz | Anotação |
|---|---|---|
| `gerid_requerimento_servicos` | Serviços (TSMU, TBSBAPD, TBAI, TAA), o modelo JSON do caso e as regras dos anexos; com `consultarPortal=true`, o catálogo de anexos do GERID (só GET) | somente leitura |
| `gerid_requerimento_preparar` | Valida o caso em todas as etapas do formulário **sem criar nada** e grava o preparo; devolve `caso_id`, o `resumo` legível e o código `confirmacao` (ou `estado=revisar` com as pendências) | grava localmente |
| `gerid_requerimento_protocolar` | Cria o requerimento a partir de `caso_id` + `confirmacao`; segue até procurador e comprovante | destrutiva, não idempotente |
| `gerid_requerimento_reconciliar` | Para casos já enviados: acha o protocolo de um envio sem resposta (sem reenviar), registra o candidato aprovado e retoma procurador e comprovante | destrutiva, não idempotente |
| `gerid_requerimento_consultar` | Estado local de um caso, protocolo e comprovante | somente leitura, sem rede |
| `gerid_requerimento_listar` | Casos do registro local (CLI e MCP) | somente leitura, sem rede |

Fluxo pelo agente: **preparar → mostrar o resumo ao usuário → "sim" explícito → protocolar.**

1. `gerid_requerimento_preparar` com `servico` e `arquivoCaso` (caminho absoluto do JSON do caso;
   anexos relativos à pasta dele, como na CLI) ou `caso` (o objeto) com `pastaAnexos`. Pendências
   (perguntas do formulário, agência, órgão pagador) voltam em `estado=revisar`: complete e prepare de novo.
2. O agente mostra o `resumo` ao usuário e só segue com a aprovação dele.
3. `gerid_requerimento_protocolar` com o `caso_id` e o código `confirmacao` exatos.
4. Se a resposta for `protocolo_indeterminado` (ou o cliente desistir por tempo), **não** protocole de
   novo: `gerid_requerimento_reconciliar` mostra o `protocolo_candidato`; com a confirmação do usuário,
   chame de novo com `protocolo=<candidato>`.

Garantias (testadas em `tests/test_mcp_requerimentos.py`):

- `preparar` só usa rotas de consulta e validação; nunca a de criação.
- `protocolar` recusa sem tocar na rede (nem na sessão) sem o código certo, com dados ou anexos
  alterados depois do preparo (o código cobre o sha256 de cada anexo) ou fora de `preparado`.
- `enviando` é gravado antes do POST de criação. Envio sem resultado (tempo esgotado, conexão caída,
  401/5xx, resposta ilegível) fica em `enviando`; só `reconciliar` resolve, e nunca reenvia.
- Uma execução por caso: trava por caso (`travas/<caso>.lock` no registro) entre threads do MCP e
  entre processos MCP × CLI; quem chega durante outra execução recebe `execucao_concorrente`.
- Nenhum POST de criação ou de inclusão do procurador é repetido automaticamente: as rotas de
  cadastro não passam pela fila do captcha das consultas, e o cliente do portal não tem nova tentativa.
- As respostas não trazem conteúdo de anexo (só nome, tamanho e sha256), token, cookie, PIN ou TOTP;
  os dados do requerente aparecem só no resumo devolvido ao usuário.

Um caso preparado pela CLI só é protocolado pela CLI (o MCP guarda a origem do caso que ele mesmo preparou).
