"""CLI do GERID: handshake mTLS com a chave do token A3, sessão do portal e API.

  uv run gerid-poc check     # sem PIN: assinador, cadeia e handshake sem certificado de cliente
  uv run gerid-poc pin-set   # grava o PIN no cofre do sistema (você digita no terminal)
  uv run gerid-poc login     # UM login no token + handshake com certificado + GET no GERID
  uv run gerid-poc authorize # OAuth + TOTP com o TGC salvo (sem PIN)
  uv run gerid-poc session   # troca do access_token + papel e estado p/ o browser (sem PIN)
  uv run gerid-poc api       # chamadas read-only à API do portal com o token salvo (sem PIN)

O assinador vem de GERID_SIGNER (padrão: token A3 por PKCS#11; também windows, pfx e auto).
Só argparse e impressão: o trabalho é do núcleo (`auth.py`), que não imprime nada.
"""

import argparse
import json
import re
import sys
from pathlib import Path

from cryptography import x509

from gerid_adapter import auth
from gerid_adapter import pin as pin_store
from gerid_adapter import totp
from gerid_adapter.auth import (  # noqa: F401  (reexportados: sm_cli, req_cli, mcp_server e testes)
    AUTHORIZE_PATH,
    CAS_PATH,
    HOST,
    LOGOUT_PATH,
    PORT,
    SAG_CLIENT_ID,
    SAG_REDIRECT,
    SESSION_FILES,
    Acao,
    FalhaSessao,
    Motivo,
    end_session,
    hide_query,
    session_lock,
)
from gerid_adapter.http import CasHttp
from gerid_adapter.paths import state_dir
from gerid_adapter.token import PinError, Token


def __getattr__(name):
    # Compatibilidade: ``STATE_DIR`` segue a pasta de estado efetiva (ver `paths.state_dir`);
    # o código daqui usa ``state_dir()`` ou a pasta recebida por parâmetro, nunca uma cópia.
    if name == "STATE_DIR":
        return state_dir()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


# --- impressão ------------------------------------------------------------------


def describe_response(summary):
    """Resposta do CAS sem valores: status, Location (oculto), nomes dos cookies, tipo e tamanho."""
    print(f"  resposta: {summary.linha_status}")
    if summary.location:
        print(f"  Location: {summary.location}")
    for name in summary.cookies:
        print(f"  Set-Cookie: {name}=<oculto>")
    if summary.content_type:
        print(f"  Content-Type: {summary.content_type}")
    if summary.server:
        print(f"  Server: {summary.server}")
    print(f"  corpo: {summary.bytes_corpo} bytes")


def describe_page(page):
    if page is None:
        return
    print(f"  título: {page.title or '-'}")
    for heading in page.headings[:12]:
        print(f"  texto: {heading}")
    for text in page.texts[:12]:
        print(f"  aviso: {text}")
    for form in page.forms:
        print(f"  formulário id={form['id']} method={form['method']} action={form['action']}")
        for field in form["fields"]:
            print("    campo: " + ", ".join(f"{k}={v}" for k, v in field.items()))


def describe_session(handshake):
    print(f"  handshake: {handshake.elapsed:.1f}s | {handshake.version} | {handshake.cipher} ({handshake.implementation})")
    if handshake.server_cert is not None:
        print(f"  servidor: {handshake.server_cert.subject.rfc4514_string()} (cadeia válida)")


def _describe_hop(summary):
    """Um salto do authorize: [n] GET url / [nb] POST url, status, Location e cookies (sem valores)."""
    hop = summary.passo.removeprefix("authorize-")
    note = " (código TOTP gerado do segredo no cofre, não exibido)" if summary.metodo == "POST" else ""
    print(f"\n[{hop}] {summary.metodo} {summary.url}{note}")
    print(f"  resposta: {summary.linha_status} | corpo: {summary.bytes_corpo} bytes")
    if summary.location:
        print(f"  Location: {summary.location}")
    for name in summary.cookies:
        print(f"  Set-Cookie: {name}=<oculto>")
    describe_page(summary.pagina)


def show(event):
    """Imprime o progresso do núcleo (as mesmas linhas de sempre, sem segredos)."""
    data = event.dados
    if event.tipo == "aviso":
        print(event.mensagem)
    elif event.tipo == "detalhe":
        print(f"  {event.mensagem}")
    elif event.tipo == "token":
        print(f"Token: {data['rotulo']} | titular: {data['titular']}")
    elif event.tipo == "handshake":
        describe_session(data["handshake"])
        print(f"  assinaturas feitas pelo token: {data['assinaturas']}")
    elif event.tipo == "resposta":
        summary = data["resposta"]
        if summary.passo.startswith("authorize-"):
            _describe_hop(summary)
        else:
            describe_response(summary)
            describe_page(summary.pagina)
    elif event.tipo == "sessao":
        print(f"Papel: {data['papel']} | {data['nome_papel']}")
        print(f"Token: {data['nome']} | CPF {data['cpf']} | válido por mais {data['segundos'] // 60} min")
        print(f"Sessão salva em {data['pasta']} (gerid_token.jwt, ifs_auth.jwt, portal-session.json).")


def _report(problems):
    print("Pré-verificação:")
    for problem in problems:
        print(f"  - {problem}")


# --- comandos ---------------------------------------------------------------------


def _signer_kind():
    from gerid_adapter.signers.select import signer_kind

    try:
        return signer_kind()
    except ValueError as error:
        raise RuntimeError(str(error)) from None


def _open_signer(args):
    """Assinador de GERID_SIGNER, sem PIN. O padrão (pkcs11) é o `Token` de sempre."""
    from gerid_adapter.signers.select import open_signer

    kind = _signer_kind()
    if kind == "pkcs11":
        return Token(args.module)
    return open_signer(kind, args.module)


def _kind(signer):
    kind = getattr(signer, "kind", "pkcs11")
    return kind if kind in ("pkcs11", "windows", "pfx") else "pkcs11"


WINDOWS_PIN = "não usado (o driver do Windows pede o PIN na janela dele, se precisar)"


def cmd_check(args):
    token = _open_signer(args)
    kind = _kind(token)
    try:
        if kind == "pkcs11":
            print(f"Token: {token.label} (série {token.serial})")
            problems = token.unsafe_pin_state()
            print("  estado do PIN: " + ("; ".join(problems) if problems else "OK, nenhuma tentativa errada"))
        else:
            print(f"Assinador: {kind} (GERID_SIGNER) | {token.describe()}")
        opened = True
        if kind == "pfx":  # o A1 só mostra o certificado aberto com a senha (arquivo: sem contador de tentativas)
            try:
                password = pin_store.get_pin(token.pin_id())
            except LookupError:
                print("  senha do A1 no cofre: não (rode: uv run gerid-poc pin-set)")
                opened = False
            else:
                try:
                    token.unlock(password)  # PinError: main() mostra "PARADO" e não repete
                finally:
                    password = None
        ident, chain = token.end_entity() if opened else (None, None)
        if chain:
            print(f"  titular: {chain[0].subject.rfc4514_string()}")
            print(f"  cadeia enviada: {' <- '.join(c.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value for c in chain)}")
            print(f"  validade: até {chain[0].not_valid_after_utc:%d/%m/%Y}")
        if kind == "windows":
            provider = token.provider(ident)  # pyright: ignore[reportAttributeAccessIssue] (só o assinador windows chega aqui)
            if provider:
                print(f"  provedor da chave: {provider}")
            print(f"  PIN no cofre: {WINDOWS_PIN}")
        elif kind == "pfx":
            if chain:
                print("  senha do A1 no cofre: sim")
        else:
            try:
                pin_store.get_pin(token.pin_id())
                print("  PIN no cofre: sim")
            except LookupError:
                print("  PIN no cofre: não (rode: uv run gerid-poc pin-set)")
    finally:
        token.close()

    print(f"\nHandshake SEM certificado de cliente com {HOST}:{PORT} (esperado: o servidor recusar ou pedir o certificado)")
    url = f"https://{HOST}:{PORT}{CAS_PATH}"
    try:
        response = CasHttp().get(url)
        describe_session(response.handshake)
        describe_response(auth.summarize("check", "GET", url, response, response.location))
    except Exception as error:  # o resultado esperado aqui é informativo, não uma falha da PoC
        print(f"  {type(error).__name__}: {error}")


def cmd_pin_set(args):
    token = _open_signer(args)
    kind = _kind(token)
    try:
        if kind == "windows":
            print("GERID_SIGNER=windows não guarda PIN no cofre: o driver do Windows pede o PIN na janela dele,"
                  " se precisar. Nada foi gravado.")
            return 1
        if kind == "pfx":
            def check(password):  # o arquivo confere a senha antes de gravar (uma abertura, sem repetir)
                try:
                    token.unlock(password)
                except PinError:
                    raise SystemExit("O arquivo A1 recusou a senha; nada foi gravado.") from None

            pin_store.set_pin_interactive(token.pin_id(), prompt=f"Senha do {token.label}", check=check)
        else:
            pin_store.set_pin_interactive(token.pin_id())
    finally:
        token.close()


def cmd_totp_set(args):
    """Grava o segredo do autenticador do GERID no cofre (do .env do Jurisync ou digitado)."""
    import getpass

    if args.from_jurisync_env:
        env = Path.home() / ".config" / "jurisync" / ".env"
        raw = next(
            (line.split("=", 1)[1] for line in env.read_text(encoding="utf-8").splitlines()
             if re.match(r"\s*(export\s+)?INSS_GERID_TOTP_SECRET=", line)),
            "",
        )
        if not raw.strip():
            print(f"INSS_GERID_TOTP_SECRET não encontrado ou vazio em {env}.")
            return 1
    else:
        raw = getpass.getpass("Segredo do autenticador do GERID (Base32 ou otpauth://): ")
    try:
        secret = totp.normalize_secret(raw)
    except ValueError as error:
        print(f"Não gravei: {error}")
        return 1
    pin_store.set_totp_secret(secret)
    print(f"Segredo TOTP gravado no cofre ({pin_store.SERVICE} / {pin_store.TOTP_ACCOUNT}), {len(secret)} caracteres.")
    print(f"Confira no app autenticador: o código atual termina em ...{totp.code(secret)[-2:]}"
          f" (válido por mais {int(totp.seconds_left())}s).")
    return 0


def cmd_export(args):
    """Operador: gera o pacote criptografado com PIN e TOTP de customers/<cliente>/.env."""
    from gerid_adapter import bundle

    env_file = bundle.CUSTOMERS_DIR / args.customer / ".env"
    if not env_file.is_file():
        print(f"Não achei {env_file}.")
        return 1
    values = bundle.read_env(env_file)
    missing = [name for name in (bundle.TOTP_VAR, bundle.PIN_VAR) if not values.get(name)]
    if missing:
        print(f"Preencha em {env_file}: {', '.join(missing)}.")
        return 1
    try:
        secret = totp.normalize_secret(values[bundle.TOTP_VAR])
    except ValueError as error:
        print(f"{bundle.TOTP_VAR}: {error}")
        return 1
    env = {bundle.TOTP_VAR: secret, bundle.PIN_VAR: values[bundle.PIN_VAR]}
    passphrase = bundle.generate_passphrase()
    out = Path(args.out or f"{args.customer}.gerid").expanduser()
    bundle.write_private(out, bundle.seal(env, passphrase, customer=args.customer) + "\n")
    print(f"Pacote criado: {out} (variáveis: {', '.join(sorted(env))})")
    print(f"Senha do pacote (envie por OUTRO canal, aparece só aqui): {passphrase}")
    return 0


def cmd_import(args):
    """Máquina do cliente: abre o pacote e grava PIN (pela série do token plugado) e TOTP no cofre."""
    import getpass

    from gerid_adapter import bundle

    text = Path(args.bundle).expanduser().read_text(encoding="utf-8")
    if args.passphrase_stdin:
        passphrase = sys.stdin.readline().strip()
    elif args.terminal:
        passphrase = getpass.getpass("Senha do pacote: ")
    else:
        passphrase = bundle.passphrase_from_page(print)
    try:
        env = bundle.unseal(text, passphrase)["env"]
        secret = totp.normalize_secret(env.get(bundle.TOTP_VAR, ""))
    except ValueError as error:
        print(f"Não instalei nada: {error}")
        return 1
    pin = env.get(bundle.PIN_VAR, "")
    windows = _signer_kind() == "windows"  # o driver pede o PIN na janela dele: nada de PIN no cofre
    if not pin and not windows:
        print(f"Não instalei nada: o pacote não tem {bundle.PIN_VAR}.")
        return 1
    token = _open_signer(args)  # só lê a identificação; nenhum login, nenhuma tentativa de PIN
    kind = _kind(token)
    try:
        serial, unsafe = token.serial, token.unsafe_pin_state()
        pin_id = None if kind == "windows" else token.pin_id()
        label = token.label if kind == "pfx" else None
    finally:
        token.close()
    pin_store.set_totp_secret(secret)
    if kind == "windows":
        print("Credenciais gravadas no cofre do sistema: TOTP (GERID_SIGNER=windows não usa PIN no cofre;"
              " o PIN do pacote, se havia, foi ignorado).")
    elif kind == "pfx":
        pin_store.set_pin(pin_id, pin)
        print(f"Credenciais gravadas no cofre do sistema: TOTP e senha do {label}.")
    else:
        pin_store.set_pin(pin_id, pin)
        print(f"Credenciais gravadas no cofre do sistema: TOTP e PIN do token série {serial}.")
    pin = None
    print(f"Confira no app autenticador: o código atual termina em ...{totp.code(secret)[-2:]}.")
    if unsafe:
        print("ATENÇÃO, o token já registra: " + "; ".join(unsafe) + ". Não tente login até conferir o PIN.")
        return 2
    return 0


def cmd_prepare_browser(args):
    """Baixa já o Chromium do captcha (cloak), para a primeira consulta do MCP não estourar o tempo."""
    from gerid_adapter import recaptcha

    print("Baixando o navegador do captcha se faltar (centenas de MB na primeira vez)...")
    print(f"Pronto: {recaptcha.prepare_cloak()}")
    return 0


def cmd_login(args):
    folder = state_dir(getattr(args, "dir", None))
    try:
        result = auth.login(folder, getattr(args, "module", None), path=getattr(args, "path", CAS_PATH), on_event=show)
    except FalhaSessao as error:
        if error.motivo is Motivo.REDE_8443:
            print(error)
            for line in error.detalhes:
                print(line)
            return 3
        if error.motivo in auth.PIN_MOTIVOS:
            print(f"\nPARADO: {error}")
            return 2
        raise
    if getattr(result, "assinador", "pkcs11") == "pkcs11":
        print("\nOK: handshake mTLS com a chave do token concluído sem digitar o PIN.")
    else:
        print(f"\nOK: handshake mTLS concluído com o assinador {result.assinador} (GERID_SIGNER).")
    return 0


def cmd_authorize(args):
    """Passo OAuth (implicit) do portal do INSS reaproveitando o TGC salvo: sem login no token."""
    try:
        auth.authorize(state_dir(getattr(args, "dir", None)), on_event=show)
    except FalhaSessao as error:
        print(f"  {error}")
        return 1
    return 0


def cmd_session(args):
    """Troca do access_token + papel, sem browser: completa a sessão do portal."""
    args.dir = str(state_dir(getattr(args, "dir", None)))
    try:
        auth.complete_session(args.dir, fragment_file=getattr(args, "fragment", None) or None, on_event=show)
    except FalhaSessao as error:
        print(error)
        return 1
    return 0


def _captcha_call(args, client, operation):
    """Minta e chama; diante de 400 (ex.: perfil ainda aquecendo), tenta 1x com token novo."""
    from gerid_adapter import api as api_mod
    from gerid_adapter import recaptcha as recaptcha_mod
    from gerid_adapter.session import read_state

    which = args.browser or recaptcha_mod.backend()
    try:
        state = read_state(args.session_state)
    except OSError:
        if which != "http":
            return None, f"Sem estado do portal em {args.session_state}; rode antes: uv run gerid-poc session"
        state = {}  # o backend http (experimental) não usa o estado do navegador
    if which == "http" and getattr(client, "token", None):
        state = {**state, "ifs_auth": client.token}  # só para o User-Agent do login (ver `recaptcha_http`)
    last = None
    for attempt in range(1, 3):
        minted = False
        try:
            captcha = recaptcha_mod.mint(state, backend_name=which, headless=args.headless)
            minted = True
            if operation == "notifications":
                result = client.notifications(captcha, first=args.first)
            else:
                result = client.search_tasks(captcha, page=args.page, page_size=args.page_size)
            print(f"captcha: backend {which}, tentativa {attempt}: aceito", file=sys.stderr)
            return result, None
        except (api_mod.ApiError, OSError, RuntimeError) as error:
            status = getattr(error, "status", None)
            outcome = f"recusado ({status})" if minted and status else ("falha no mint" if not minted else "erro")
            print(f"captcha: backend {which}, tentativa {attempt}: {outcome}", file=sys.stderr)
            if status == 401:
                raise  # token recusado: quem chama renova e repete (ver `auth.repetir_apos_401`)
            last = error
            if status != 400 or not api_mod.recusa_de_captcha(error):
                break  # 400 de validação do pedido (ex.: período maior que 6 meses) não se repete
    return None, f"Falhou: {last}"


def ensure_session(args, quiet=False, verificar=True, forcar=False, recusado=None):
    """Garante sessão válida, renovando sozinho só o que expirou (sem digitar nada).

    Cascata (ver `auth.ensure`): ifs_auth válido → reusar; access_token fresco →
    só troca+papel; TGC válido → authorize; senão login completo. Devolve 0/1.
    Por padrão faz a prova de vida do ifs_auth no servidor (`gerid-poc ensure` e as
    CLIs de requerimentos); `gerid-poc api` passa ``verificar=False`` e renova no 401.
    """
    try:
        result = auth.ensure(state_dir(getattr(args, "dir", None)), getattr(args, "module", None), on_event=show,
                             verificar=verificar, forcar=forcar, recusado=recusado)
    except FalhaSessao as error:
        if str(error).startswith("Pré-verificação"):
            _report(error.detalhes)
        else:
            print(error)
            for line in error.detalhes:
                print(line)
            print("Não renovei (veja o motivo acima; se for rede, troque de rede ou rode `gerid-poc watch`).")
        return 1
    if result.acao is Acao.REUSADA:
        if not quiet:
            print(f"Sessão válida por mais {result.minutos} min (nada a renovar).")
    elif result.acao is Acao.TROCA:
        print("Sessão renovada (troca + papel).")
    else:
        print("Sessão renovada.")
    return 0


def cmd_logout(args):
    args.dir = str(state_dir(getattr(args, "dir", None)))
    result = end_session(args.dir)
    server = result["servidor"]
    if server["encerrada"] is True:
        print(f"Sessão encerrada no servidor ({server['detalhe']}).")
    elif server["encerrada"] is False:
        print(f"Não consegui encerrar no servidor: {server['detalhe']}. Os arquivos locais foram apagados mesmo assim.")
    else:
        print(f"Servidor: {server['detalhe']}.")
    valid = result["tokenAntigoAindaValidoNoServidor"]
    if valid is not None:
        print("Prova: o token antigo " + ("AINDA vale no servidor (vence só no prazo dele)." if valid
                                          else "foi recusado pelo servidor (sessão derrubada)."))
    print(f"Apagados em {args.dir}: {', '.join(result['arquivosApagados']) or 'nada'}.")
    print("A próxima consulta fará um novo login com o A3.")
    return 0 if server["encerrada"] is not False else 1


def cmd_ensure(args):
    return ensure_session(args)


def cmd_watch(args):
    """Espera a 8443 voltar e roda a cadeia completa sozinho (login→authorize→session)."""
    from gerid_adapter import net as netprobe

    print(f"Aguardando {netprobe.HOST}:8443 por até {args.timeout}s "
          f"(verifico a cada {args.interval}s; sem tocar no token)...")
    if not netprobe.wait_for_port(timeout_total=args.timeout, interval=args.interval):
        print("8443 continuou sem responder; nada foi tentado no token.")
        return 3
    print("8443 respondeu; rodando a cadeia completa.")
    try:
        auth.full_login(state_dir(getattr(args, "dir", None)), getattr(args, "module", None), on_event=show)
    except FalhaSessao as error:
        print(error)
        return 1
    return 0


def diagnose(module=None):
    """Compatibilidade: o dicionário de strings de `auth.diagnose` (token, pin, totp, navegador).

    Só estado, nunca segredos; os prefixos ("ausente", "inseguro", "cofre", "ok") são contrato.
    """
    return auth.diagnose(module).como_dict()


def cmd_diagnose(args):
    from gerid_adapter import net as netprobe

    state = auth.diagnose(getattr(args, "module", None))
    if state.assinador in (None, "pkcs11"):
        print(f"Token A3: {state.token.detalhe}")
        print(f"PIN: {state.pin.detalhe}")
    else:
        print(f"Assinador ({state.assinador}, GERID_SIGNER): {state.token.detalhe}")
        print(f"{'Senha do A1' if state.assinador.endswith('pfx') else 'PIN'}: {state.pin.detalhe}")
    print(f"TOTP: {state.totp.detalhe}")
    net = netprobe.gerid_status()
    print(f"Rede 443: {net['tcp_443']}")
    print(f"Rede 8443: {net['tcp_8443']} (login mTLS)")
    print(f"Saída: {net['egress_ip'] or 'desconhecida'} | {net['veredito']}")
    # O navegador é reportado sempre, mas não muda o código de saída: o "diagnose" responde
    # "dá para logar?" (token, PIN, TOTP, 8443), e quem só usa rotas sem captcha não depende dele.
    browser = state.navegador or auth._browser_state()
    print(f"Navegador do captcha: {browser.detalhe}")
    ok = (
        state.token.estado is not auth.Estado.AUSENTE
        and state.pin.estado is auth.Estado.OK
        and state.totp.estado is auth.Estado.OK
        and net["tcp_8443"].startswith("ok")
    )
    return 0 if ok else 1


def cmd_api(args):
    """Chamadas read-only à API do portal com o token salvo: sem PIN, sem tocar no token A3."""
    from gerid_adapter import api as api_mod

    folder = state_dir(getattr(args, "dir", None))
    if not getattr(args, "session_state", None):
        args.session_state = str(folder / "portal-session.json")
    refresh = not args.no_refresh and args.token is None
    state = argparse.Namespace(dir=str(folder), module=args.module)
    # Confia no prazo do ifs_auth (sem prova de vida); um 401 da chamada real renova e repete uma vez.
    if refresh and ensure_session(state, quiet=True, verificar=False):
        return 1
    token = api_mod.load_token(args.token or folder / "ifs_auth.jwt")
    remaining = api_mod.seconds_left(token)
    if remaining <= 0:
        print(f"Token expirado há {-remaining}s; rode antes: uv run gerid-poc authorize")
        return 1
    client = api_mod.PortalApi(token)
    print(f"Token: {client.claims.get('nome')} | CPF {client.claims.get('cpf')} | válido por mais {remaining // 60} min")
    if not (args.task or args.process or args.attachment or args.notifications or args.search):
        print("Escolha uma operação: --task, --process, --attachment, --notifications ou --search.")
        return 2
    current = {"client": client}

    def operation():
        api = current["client"]
        if args.task:
            return api.get_task(args.task), None
        if args.process:
            return api.process(args.process), None
        if args.attachment:
            return api.attachment(*args.attachment), None
        return _captcha_call(args, api, "notifications" if args.notifications else "search")

    def renew():
        rejected = current["client"].token
        if ensure_session(state, quiet=True, forcar=True, recusado=rejected):
            raise RuntimeError("a API recusou o token (401) e a renovação falhou")
        current["client"] = api_mod.PortalApi(api_mod.load_token(folder / "ifs_auth.jwt"))

    try:
        result, failure = auth.repetir_apos_401(operation, renew) if refresh else operation()
    except (api_mod.ApiError, ValueError, OSError, RuntimeError) as error:
        print(f"Falhou: {error}")
        return 1
    if failure:
        print(failure)
        return 1
    if args.attachment:
        print(json.dumps(result, ensure_ascii=False, indent=2)[:4000] if result is not None else "(204: nada encontrado)")
    else:
        print(json.dumps(result, ensure_ascii=False, indent=2) if result is not None else "(204: nada encontrado)")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="gerid-poc", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--module", help="biblioteca PKCS#11 (padrão: SafeSign do sistema)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check", help="sem PIN: assinador (GERID_SIGNER), cadeia e handshake sem certificado").set_defaults(
        func=cmd_check)
    sub.add_parser("pin-set", help="grava no cofre o PIN do token (ou a senha do A1 com GERID_SIGNER=pfx)").set_defaults(
        func=cmd_pin_set)
    dir_help = "pasta de estado (padrão: GERID_STATE_DIR ou .local/ do repositório)"
    login = sub.add_parser("login")
    login.add_argument("--path", default=CAS_PATH, help="caminho do GET depois do handshake")
    login.add_argument("--dir", help=dir_help)
    login.set_defaults(func=cmd_login)
    totp_set = sub.add_parser("totp-set", help="grava o segredo TOTP do GERID no cofre")
    totp_set.add_argument("--from-jurisync-env", action="store_true", help="lê INSS_GERID_TOTP_SECRET do .env do Jurisync")
    totp_set.set_defaults(func=cmd_totp_set)
    export = sub.add_parser("export", help="operador: pacote criptografado com PIN e TOTP de um cliente")
    export.add_argument("--customer", required=True, help="pasta em customers/ (ex.: victor)")
    export.add_argument("--out", help="arquivo de saída (padrão <cliente>.gerid)")
    export.set_defaults(func=cmd_export)
    import_ = sub.add_parser("import", help="cliente: instala PIN e TOTP de um pacote no cofre (token plugado)")
    import_.add_argument("bundle", help="arquivo .gerid")
    import_.add_argument("--terminal", action="store_true", help="pedir a senha no terminal em vez da página local")
    import_.add_argument("--passphrase-stdin", action="store_true", help="ler a senha da entrada padrão")
    import_.set_defaults(func=cmd_import)
    sub.add_parser("prepare-browser", help="baixa o navegador do captcha (cloak) antes do primeiro uso").set_defaults(
        func=cmd_prepare_browser
    )
    authorize = sub.add_parser("authorize", help="OAuth do portal do INSS com o TGC salvo (sem PIN)")
    authorize.add_argument("--dir", help=dir_help)
    authorize.set_defaults(func=cmd_authorize)
    session = sub.add_parser("session", help="troca do access_token + papel e estado p/ o browser (sem PIN)")
    session.add_argument("--fragment", help="arquivo do fragmento OAuth (padrão: oauth-fragment.txt da pasta de estado)")
    session.add_argument("--dir", help=dir_help)
    session.set_defaults(func=cmd_session)
    ensure = sub.add_parser("ensure", help="garante sessão válida, renovando sozinho só o que expirou")
    ensure.add_argument("--dir", help=dir_help)
    ensure.set_defaults(func=cmd_ensure)
    logout = sub.add_parser("logout", help="encerra a sessão no GERID (CAS) e apaga os tokens locais")
    logout.add_argument("--dir", help=dir_help)
    logout.set_defaults(func=cmd_logout)
    watch = sub.add_parser("watch", help="espera a 8443 voltar e credencia sozinho")
    watch.add_argument("--timeout", type=int, default=3600, help="tempo máximo de espera em segundos")
    watch.add_argument("--interval", type=int, default=30, help="intervalo entre verificações em segundos")
    watch.add_argument("--dir", help=dir_help)
    watch.set_defaults(func=cmd_watch)
    sub.add_parser("diagnose", help="pré-verificação: A3 plugado? PIN/TOTP no cofre?").set_defaults(func=cmd_diagnose)
    api = sub.add_parser("api", help="chamadas read-only à API do portal com o token salvo (sem PIN)")
    api.add_argument("--dir", help=dir_help)
    api.add_argument("--token", help="arquivo do token (padrão: ifs_auth.jwt da pasta de estado)")
    api.add_argument("--module", help="biblioteca PKCS#11 (só usada se a sessão precisar de login)")
    api.add_argument("--no-refresh", action="store_true", help="não renovar a sessão sozinho")
    api.add_argument("--task", metavar="PROTOCOLO", help="detalhes de uma tarefa")
    api.add_argument("--process", metavar="PROTOCOLO", help="relatório consolidado do processo")
    api.add_argument("--attachment", nargs=2, metavar=("PROTOCOLO", "ANEXO"), help="anexo em Base64")
    api.add_argument("--notifications", action="store_true", help="notificações (exige captcha: minta em headless)")
    api.add_argument("--first", type=int, default=0, help="deslocamento das notificações")
    api.add_argument("--search", action="store_true", help="busca de tarefas (exige captcha: minta em headless)")
    api.add_argument("--page", type=int, default=1, help="página da busca")
    api.add_argument("--page-size", type=int, default=20, help="itens por página (1-100)")
    api.add_argument("--session-state", help="estado do portal (padrão: portal-session.json da pasta de estado)")
    api.add_argument("--browser", choices=("cloak", "cdp", "cdp-headed", "http"),
                     help="mint do captcha: cloak, cdp (perfil existente), cdp-headed (Chrome com a janela "
                          "fora da tela) ou http (EXPERIMENTAL: sem navegador, direto no Google). Padrão da "
                          "CLI: INSS_BROWSER ou cloak. O MCP usa cdp-headed primeiro e cloak de reserva")
    api.add_argument("--headless", action="store_true",
                     help="cdp em headless (sem janela; exige o perfil já aquecido)")
    api.set_defaults(func=cmd_api)
    args = parser.parse_args(argv)
    try:
        return_code = args.func(args) or 0
    except PinError as error:
        print(f"\nPARADO: {error}")
        return_code = 2
    except (OSError, RuntimeError) as error:
        print(f"\nFalhou antes de concluir: {error}")
        return_code = 1
    sys.exit(return_code)


if __name__ == "__main__":
    main()
