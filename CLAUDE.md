# CLAUDE.md

Login no GERID/INSS com certificado ICP-Brasil (A3 por PKCS#11, repositório do Windows ou A1 em
PFX), sessão do portal `atendimento.inss.gov.br`, CLIs (`gerid-poc`, `gerid-sm`, `gerid-req`) e
servidor MCP (`gerid-mcp`). O README é o manual do operador; aqui fica o que um agente de código
precisa saber antes de mexer.

## Mapa dos módulos (`src/gerid_adapter/`)

- `auth.py`: núcleo da sessão, sem `print`. `login`, `authorize`, `complete_session`, `logout`,
  `ensure` (cascata) sob `session_lock`, `diagnose`, `repetir_apos_401`. Falhas são `FalhaSessao`
  com `Motivo`; progresso sai por `on_event` (`Evento`).
- `http.py`: único transporte HTTP/1.1, sobre tlslite-ng (o GERID só fala TLS 1.2 com troca RSA).
  `TlsHttp` (API do portal, keep-alive opcional), `CasHttp` (CAS, uma conexão por pedido),
  túnel `GERID_TUNNEL`/`GERID_TUNNEL_443`, `verify_server`, `impersonated_post_json` (curl_cffi
  imitando o Chrome, para as rotas POST do portal).
- `api.py`: `PortalApi` (leituras do portal com o `ifs_auth`), `ApiError`/`PortalBloqueado` (406)/
  `CaptchaChallenge` (428), limitador `RITMO` do processo, transportes compartilhados por User-Agent.
- `session.py`: troca do `access_token` (`exchange`) + papel (`select_role`), `save_session`
  (JWTs e `portal-session.json`), estado do `localStorage` para o navegador do captcha.
- `token.py`: assinador PKCS#11 (`Token`), detecção da biblioteca, escolha do certificado
  (`select_certificate`), cadeia (`build_chain`). Reexporta `PinError`.
- `signers/`: `base.py` (contrato `Signer`, `PinError`, `PinGuard`), `select.py` (`open_signer`
  por `GERID_SIGNER`), `windows.py` (CurrentUser\My + CNG via ctypes), `pfx.py` (A1 em arquivo).
- `tlskey.py`: `SignerRSAKey` do tlslite que delega a assinatura ao assinador (`Pkcs11RSAKey` é alias).
- `pin.py`: PIN, senha do PFX e segredo TOTP no cofre do sistema (`keyring`), nunca em arquivo.
- `totp.py`: TOTP RFC 6238 (`fresh_code` espera a janela se faltar pouco).
- `bundle.py`: pacote cifrado de credenciais de cliente (`gerid-poc export/import`, scrypt + AES-GCM).
- `recaptcha.py`: minta o `tokenReCAPTCHA` na página autenticada (backends `cdp-headed`, `cdp`, `cloak`).
  No macOS (`INSS_CHROME_MAC`, `_launch_chrome`) o padrão `discreto` sobe sem janela e cria a aba
  por CDP em segundo plano (`_mac_open_window`); `oculto`/`fundo` usam `open` e `_ChromeMac`, que
  encerra por CDP e, de reserva, só pelos PIDs do perfil temporário `gerid-mint-*`, nunca pelo nome.
- `recaptcha_http.py`: EXPERIMENTAL, backend `http` (sem navegador): anchor + reload do Enterprise no Google.
- `captcha_image.py`: OCR opcional (ddddocr, extra `captcha-ocr`) do desafio 428 da busca.
- `mcp_server.py`: ferramentas MCP de consulta, `do_*` testáveis sem o MCP, `_call` (nunca vaza
  traceback, `sanitize`), `_com_portal` (renovação no 401), fila de navegadores do captcha.
- `mcp_requerimentos.py`: ferramentas MCP de requerimento sobre o mesmo motor das CLIs.
- `requerimentos/`: `portal.py` (rotas de cadastro, `ErroPortal`, `Pendencias`), `anexos.py`
  (arquivos locais, catálogo, manifesto), `registro.py` (sqlite + trava por caso), `campos.py`
  (regra de exibição dos campos), `motor.py` (preparar/protocolar/reconciliar), `execucao.py`
  (camada comum CLI × MCP), `cli.py` (argparse/JSON), `servicos/` (uma definição por serviço).
- `poc.py` (`gerid-poc`), `sm_cli.py` (`gerid-sm`), `req_cli.py` (`gerid-req`): CLIs finas, só
  argumentos e impressão. `salario_maternidade.py` e `requerimento.py` são módulos de compatibilidade.
- `paths.py`: pasta de estado (`--dir` → `GERID_STATE_DIR` → `<repo>/.local`), lida a cada chamada.
- `docs.py`: PDFs baixados: gravação 0600, texto via pypdf em janelas, cache `<arquivo>.text.json`.
- `net.py`: sondas TCP 443/8443, IP de saída e `wait_for_port` (`watch`), sem tocar no token.
- `pages.py`: consolidação interrompida; ninguém importa.

Reexportações são contrato: `poc.py`, `sm_cli.py`, `req_cli.py`, `salario_maternidade.py`,
`requerimento.py` e `signers/__init__.py` expõem nomes usados por outros módulos e pelos testes
(os testes fazem `monkeypatch` nesses módulos). `api.py`, `session.py` e `recaptcha.py` têm
`__getattr__` de compatibilidade para caminhos padrão. Não remova nem "limpe" esses nomes.

## Cascata da sessão (`auth.ensure`)

Pasta de estado: `cookies.json` (TGC), `oauth-fragment.txt` (access_token), `gerid_token.jwt`,
`ifs_auth.jwt`, `portal-session.json`, `session.lock`, `chrome-cdp-profile/` e, com
`GERID_DEBUG_PAGES=1`, `*.html`/`*.headers.txt`. Tudo sob `session_lock` (thread + arquivo), então
só uma renovação por vez entre threads do MCP e processos CLI.

1. `ifs_auth.jwt` com mais de `REUSE_MARGIN` (120 s) → reusar. Sem rede no padrão. Com
   `verificar=True`, prova de vida (`PortalApi.alive()`, um GET); morto no servidor → desce.
   Com `forcar=True` (veio de um 401) desce, salvo se o token em disco já é outro que o `recusado`
   (outra thread renovou: reusa).
2. `oauth-fragment.txt` escrito há menos de `FRAGMENT_TTL` (600 s) → só troca + papel. Falhou: desce.
3. TOTP no cofre (senão para) → `authorize` com o TGC. Falha sem TOTP enviado (`SEM_TGC`,
   `CAS_RECUSOU`) desce; qualquer outra, ou com TOTP já enviado, sobe.
4. Pré-verificação (`diagnose`: assinador, PIN) → `login` → `authorize` → troca + papel.

Prova de vida (`verificar=True`): `gerid-poc ensure`, `gerid_ensure_session`, `gerid-sm`/`gerid-req`
e as ferramentas MCP de requerimento. Leituras (`gerid-poc api`, ferramentas de consulta do MCP)
confiam no prazo e passam por `auth.repetir_apos_401`: no 401, `ensure(forcar=True, recusado=...)`
e repete uma vez; segundo 401 sobe. Rotas que criam protocolo ou incluem procurador nunca passam
por ali.

## Requerimentos

Fluxo: `preparar` → revisão humana do resumo → `protocolar` com `caso_id`/arquivo + código
`confirmacao` (sha256 de fingerprint do caso e anexos + payload + revisão; `motor.digest`) →
`reconciliar` se o envio ficou indeterminado. CLI e MCP usam `execucao.executar_caso`, que confere
anexos, fingerprint, trava do caso (`travas/<caso>.lock`) e código antes de abrir a sessão.

Registro sqlite (`registro.sqlite3` em `<estado>/salario-maternidade/` ou `<estado>/requerimentos/`),
transições atômicas em `Registro.mover`:

```
preparado → enviando → protocolado → incluindo_advogado → advogado_incluido
```

`concluido`, `protocolo_indeterminado`, `revisar`, `execucao_concorrente` etc. só existem no JSON
de resultado. `enviando` sem resposta só sai por reconciliação (candidato confirmado pela tarefa →
`protocolado`). Esquema do registro, `motor.digest` e payloads mapeados são contrato com casos já
preparados em clientes; `tests/test_caracterizacao_requerimentos.py` compara com as fixtures de
`tests/fixtures/caracterizacao/` (não regrave sem mudança intencional e revisada).

## Regras de segurança: nunca

- Nunca mais de um login no dispositivo por tentativa; `PinError` nunca é repetido nem seguido de
  outro assinador (nem no `auto`). Testes: `test_auth.py::test_login_pin_error_is_never_retried`,
  `test_signers.py::test_pin_errado_e_uma_tentativa_so`,
  `test_login_signer.py::test_auto_com_pin_recusado_nao_cai_para_o_windows`,
  `test_signer_windows.py::test_pin_recusado_vira_pin_error_e_nao_se_repete`.
- Nunca tocar no token com estado de PIN inseguro ou sem rota para a 8443:
  `test_auth.py::test_login_unsafe_pin_does_not_try`, `test_ensure.py::test_login_preflight_blocks_dead_port`.
- Nunca mais de um TOTP por `ensure`: `test_auth.py::test_authorize_refused_totp_is_never_resent`,
  `::test_cascade_never_sends_a_second_totp_nor_logs_in_after_it`.
- Nunca enviar `_eventId_requestDeviceReset` (reseta o autenticador):
  `test_auth.py::test_authorize_sends_totp_once_and_saves_fragment`.
- `preparar` nunca chama a rota de criação: `test_motor_requerimentos.py::test_preparar_nunca_chama_a_criacao`,
  `test_mcp_requerimentos.py::test_preparar_nunca_cria_e_devolve_resumo_e_codigo`.
- Nunca fazer o POST de criação sem antes gravar `enviando`:
  `test_mcp_requerimentos.py::test_enviando_e_gravado_antes_do_post_e_nao_protocola_de_novo`.
- Nunca reenviar após envio indeterminado; o caminho é reconciliar:
  `test_motor_requerimentos.py::test_envio_sem_resposta_nunca_reenvia`,
  `test_mcp_requerimentos.py::test_envio_indeterminado_fica_em_enviando_e_nunca_reenvia`,
  `::test_reconciliar_sem_candidato_nao_reenvia`, `::test_inclusao_do_procurador_nunca_e_repetida`.
- Nunca repetir POST sozinho (keep-alive só repete GET sem nenhum byte de resposta) nem criação/
  procurador no 401: `test_keepalive.py::test_post_is_never_repeated_after_reused_connection_dies`,
  `test_renovacao_401.py::test_creation_and_attorney_routes_are_never_repeated_on_401`.
- Nunca repetir um 406: `test_ritmo.py::test_406_on_get_is_a_clear_error_and_not_repeated`,
  `::test_406_on_post_is_a_clear_error_and_not_repeated`, `test_renovacao_401.py::test_mcp_406_is_a_clear_error_and_never_repeated`.
- Nunca mandar dados antes de verificar o certificado do servidor (`TlsHttp._connect` chama
  `verify_server` logo após o handshake): `test_http.py::test_verify_server_rejects_other_host`,
  `test_keepalive.py` (cada conexão nova conta uma verificação). A ordem em si não tem teste próprio.
- Nunca pôr segredo (PIN, TOTP, cookies, TGC, tokens/JWT, senha do PFX) em logs, eventos,
  exceções, respostas MCP ou arquivos novos: `test_auth.py::test_events_carry_no_secret_values`,
  `test_mcp.py::test_sanitize_strips_urls_and_secrets`, `::test_call_never_leaks_traceback`,
  `test_signers.py::test_pfx_senha_no_construtor_e_repr_sem_segredo`,
  `test_ritmo.py::test_406_message_never_carries_the_access_token`,
  `test_mcp_requerimentos.py::test_sessao_indisponivel_nao_envia_e_nao_vaza_segredo`.
- Nunca criar pasta de estado/registro sem 0700 nem arquivo de sessão, download ou pacote sem 0600:
  `test_login_signer.py` (estado e `cookies.json`), `test_session.py`, `test_docs.py`, `test_bundle.py`.
- Nunca mudar a ordem dos cabeçalhos do `CasHttp` (o CAS pode ser sensível e não há como testar
  contra o real): `test_http.py::test_cas_get_headers_match_the_historic_login_flow`,
  `::test_cas_post_headers_match_the_historic_totp_post`, `::test_api_transport_headers_unchanged`.

## Como trabalhar

```bash
uv sync                 # inclui o grupo dev (pytest, ruff, pyright)
uv run pytest -q        # ~1 min; roda no CI em ubuntu, macOS e Windows
uv run ruff check       # lint (sem verificação de formatação; não rode `ruff format`)
uv run pyright          # tipos em src/, modo básico e permissivo (ver [tool.pyright])
```

- Nada pode ser testado contra o GERID/INSS real a partir de uma máquina de desenvolvimento.
  Testes nunca fazem chamada de rede a eles: usam transportes falsos, servidores TLS locais e
  `monkeypatch`. O portal bloqueia com 406 por volta de 2 chamadas/s; o `conftest.py` zera
  `GERID_API_MIN_INTERVAL` só porque não há portal de verdade nos testes.
- Pyright: silencie falso positivo na linha, com motivo (`# pyright: ignore[regra] (motivo)`);
  erro real se corrige.
- O CI só roda o que está em `.github/workflows/ci.yml`; `uv.lock` precisa estar em dia
  (`uv sync --locked`): depois de mexer em dependências, rode `uv lock`.
- Novo serviço de requerimento: siga "Como adicionar um serviço" em `docs/requerimentos.md`.
- Idioma: código novo, mensagens ao usuário, docstrings e commits em português (há nomes em
  inglês antigos; não os traduza à toa, quebraria reexportações e testes).
- `customers/` (credenciais de clientes) e `.local/` (sessão) são locais e nunca vão para o git.
