"""Limitador central de ritmo do portal e o 406 (bloqueio por excesso de chamadas). Sem rede."""

import threading

import pytest

from gerid_adapter import api as api_mod
from gerid_adapter import session as session_mod
from gerid_adapter.api import PortalApi, PortalBloqueado, Ritmo
from tests.test_api import FakeTransport, response, token_with


class FakeClock:
    """Relógio parado (ou avançado à mão): o teste nunca dorme de verdade."""

    def __init__(self, start=100.0):
        self.now = start
        self.slept = []
        self.lock = threading.Lock()

    def __call__(self):
        with self.lock:
            return self.now

    def sleep(self, seconds):
        with self.lock:
            self.slept.append(round(seconds, 6))


def test_interval_between_sequential_requests():
    clock = FakeClock()
    ritmo = Ritmo(0.6, relogio=clock, dormir=clock.sleep)
    assert ritmo.aguardar() == 100.0 and clock.slept == []
    assert ritmo.aguardar() == pytest.approx(100.6) and clock.slept == [0.6]
    clock.now = 105.0  # passou bastante tempo: sai na hora
    assert ritmo.aguardar() == 105.0 and clock.slept == [0.6]
    clock.now = 105.2
    assert ritmo.aguardar() == pytest.approx(105.6) and clock.slept[-1] == pytest.approx(0.4)


def test_interval_is_shared_between_threads():
    clock = FakeClock()
    ritmo = Ritmo(0.6, relogio=clock, dormir=clock.sleep)
    slots = []
    lock = threading.Lock()
    start = threading.Barrier(8)

    def worker():
        start.wait()
        slot = ritmo.aguardar()
        with lock:
            slots.append(slot)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    slots.sort()
    assert slots[0] == 100.0
    assert all(b - a == pytest.approx(0.6) for a, b in zip(slots, slots[1:], strict=False))
    assert sorted(clock.slept) == [pytest.approx(0.6 * i) for i in range(1, 8)]


def test_interval_comes_from_the_environment(monkeypatch):
    monkeypatch.delenv(api_mod.INTERVALO_ENV, raising=False)
    assert api_mod.intervalo_configurado() == 0.6
    monkeypatch.setenv(api_mod.INTERVALO_ENV, "1,5")
    assert api_mod.intervalo_configurado() == 1.5
    for bad in ("abc", "-1"):
        monkeypatch.setenv(api_mod.INTERVALO_ENV, bad)
        assert api_mod.intervalo_configurado() == 0.6
    clock = FakeClock()
    ritmo = Ritmo(relogio=clock, dormir=clock.sleep)  # sem intervalo fixo: lê a variável
    monkeypatch.setenv(api_mod.INTERVALO_ENV, "2")
    ritmo.aguardar()
    ritmo.aguardar()
    assert clock.slept == [2.0]


def test_every_portal_client_shares_the_process_limiter():
    assert PortalApi(token_with(cpf="1"), transport=FakeTransport([])).ritmo is api_mod.RITMO
    assert PortalApi(token_with(cpf="2"), transport=FakeTransport([])).ritmo is api_mod.RITMO


def test_portal_calls_go_through_the_limiter():
    clock = FakeClock()
    ritmo = Ritmo(0.6, relogio=clock, dormir=clock.sleep)
    transport = FakeTransport([response(200, b'{"a": 1}'), response(204), response(204)])
    posts = []
    api = PortalApi(token_with(cpf="1"), transport=transport, ritmo=ritmo,
                    poster=lambda url, payload, headers: posts.append(url) or response(200, b"{}"))
    api.get_task("1")
    api.get_task("2")
    api.alive()
    api.notifications("RC")
    assert clock.slept == [0.6, 1.2, 1.8]  # relógio parado: cada uma espera a sua vez


def test_406_on_get_is_a_clear_error_and_not_repeated():
    transport = FakeTransport([response(406, b"Not Acceptable"), response(200, b"{}")])
    api = PortalApi(token_with(cpf="1"), transport=transport)
    with pytest.raises(PortalBloqueado, match="excesso de chamadas.*aguarde") as caught:
        api.get_task("1")
    assert caught.value.status == 406 and len(transport.requests) == 1


def test_406_on_post_is_a_clear_error_and_not_repeated():
    posts = []
    api = PortalApi(token_with(cpf="1"), transport=FakeTransport([]),
                    poster=lambda url, payload, headers: posts.append(url) or response(406, b"bloqueado"))
    with pytest.raises(PortalBloqueado, match="excesso de chamadas") as caught:
        api.notifications("RC-1")
    assert caught.value.status == 406 and len(posts) == 1
    assert "RC-1" not in str(caught.value)


def test_406_in_session_exchange_is_clear():
    transport = FakeTransport([response(406, b"")])
    with pytest.raises(PortalBloqueado, match="excesso de chamadas"):
        session_mod.exchange(transport, "AT-1")
    assert len(transport.requests) == 1


def test_406_message_never_carries_the_access_token():
    transport = FakeTransport([response(406, b"")])
    with pytest.raises(PortalBloqueado) as caught:
        session_mod.exchange(transport, "AT-segredo")
    assert "AT-segredo" not in str(caught.value)


def test_requerimentos_cli_reports_406_with_an_action(monkeypatch, capsys):
    from gerid_adapter.requerimentos import cli
    from gerid_adapter.requerimentos.portal import ErroPortal

    def blocked(args):
        raise ErroPortal("servico", 406)

    comando = cli.Comando(prog="x", descricao="x", pasta_registro="x", modelo=None, definicao=None)
    assert cli.main(["preparar", "caso.json"], comando, blocked) == 1
    out = capsys.readouterr().out
    assert '"http_status": 406' in out and "excesso de chamadas" in out


def test_shared_transport_uses_keep_alive_unless_disabled(monkeypatch):
    api_mod.fechar_transportes()
    try:
        monkeypatch.delenv(api_mod.KEEPALIVE_ENV, raising=False)
        first = api_mod.transporte_portal("ua-teste")
        assert first.keep_alive is True and api_mod.transporte_portal("ua-teste") is first
        assert PortalApi(token_with(cpf="1", **{"auth-user-agent": "ua-teste"})).transport is first
        api_mod.fechar_transportes()
        monkeypatch.setenv(api_mod.KEEPALIVE_ENV, "0")
        assert api_mod.transporte_portal("ua-teste").keep_alive is False
    finally:
        api_mod.fechar_transportes()
