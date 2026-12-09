"""The mailbox password and every email cross SMTP/IMAP, so neither may be in the clear.

Before this, STARTTLS was requested only for port 587 and implicit TLS only for
465: on any other port (25, 2525, 8025, ...) the password went out unencrypted.
IMAP also used imaplib's default context, which does not verify the server's
certificate. Everything here talks to loopback fakes: no real mail server.
"""

import asyncio
import ssl
from types import SimpleNamespace

import pytest

from sellbird.integrations import smtp_mail
from sellbird.integrations.smtp_mail import (
    SECURITY_MODES,
    SmtpSecurityError,
    SmtpSettings,
    tls_options,
)

STARTTLS = {"start_tls": True, "use_tls": False}
IMPLICIT = {"start_tls": False, "use_tls": True}
PLAIN = {"start_tls": False, "use_tls": False}


@pytest.mark.parametrize("port", [25, 587, 2525, 2587, 8025, 1025, 26])
def test_auto_requires_starttls_on_every_port_but_465(port):
    assert tls_options(port, "auto", "smtp.example.org") == STARTTLS
    assert tls_options(port, "", "smtp.example.org") == STARTTLS  # blank means auto


def test_auto_uses_implicit_tls_on_465():
    assert tls_options(465, "auto", "smtp.example.org") == IMPLICIT


@pytest.mark.parametrize("mode,expected", [("starttls", STARTTLS), ("ssl", IMPLICIT),
                                           ("STARTTLS", STARTTLS), (" SSL ", IMPLICIT)])
def test_explicit_modes_win_over_the_port(mode, expected):
    assert tls_options(465, mode, "smtp.example.org") == expected
    assert tls_options(25, mode, "smtp.example.org") == expected


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "127.9.9.9", "::1", "[::1]",
                                  "LOCALHOST", "mail.localhost"])
def test_none_is_allowed_for_this_machine_only(host):
    assert tls_options(25, "none", host) == PLAIN


@pytest.mark.parametrize("host", ["smtp.example.org", "10.0.0.5", "192.168.1.10",
                                  "127.0.0.1.example.org", "", "0.0.0.0"])
def test_none_is_refused_for_anything_on_a_network(host):
    with pytest.raises(SmtpSecurityError, match="unencrypted"):
        tls_options(25, "none", host)


def test_an_unknown_mode_is_refused_not_ignored():
    with pytest.raises(SmtpSecurityError, match="SMTP_SECURITY"):
        tls_options(587, "tls1", "smtp.example.org")
    assert set(SECURITY_MODES) == {"auto", "starttls", "ssl", "none"}


def _provider(port, security="auto", host="127.0.0.1"):
    config = SimpleNamespace(persona=SimpleNamespace(name="Dana", email="dana@example.org"),
                             channels=SimpleNamespace(email=SimpleNamespace(signature=None)))
    return smtp_mail.SmtpImapProvider(
        config, SimpleNamespace(),
        smtp=SmtpSettings(host=host, username="dana@example.org", password="hunter2",
                          port=port, security=security))


@pytest.mark.asyncio
@pytest.mark.parametrize("port,security,expected", [
    (587, "auto", STARTTLS), (2525, "auto", STARTTLS), (25, "auto", STARTTLS),
    (465, "auto", IMPLICIT), (8025, "ssl", IMPLICIT), (465, "starttls", STARTTLS),
])
async def test_send_passes_the_tls_mode_to_aiosmtplib(monkeypatch, port, security, expected):
    seen = {}

    async def fake_send(msg, **kw):
        seen.update(kw)

    monkeypatch.setattr(smtp_mail.aiosmtplib, "send", fake_send)
    result = await _provider(port, security, "smtp.example.org").send_email(
        "lee@example.net", "Hello", "Hi.")
    assert result.ok
    assert {k: seen[k] for k in ("start_tls", "use_tls")} == expected


@pytest.mark.asyncio
async def test_send_over_a_network_with_none_fails_before_connecting(monkeypatch):
    async def must_not_connect(msg, **kw):
        raise AssertionError("connected with security=none to a remote host")

    monkeypatch.setattr(smtp_mail.aiosmtplib, "send", must_not_connect)
    result = await _provider(25, "none", "smtp.example.org").send_email(
        "lee@example.net", "Hello", "Hi.")
    assert not result.ok and "unencrypted" in result.error
    assert not result.uncertain  # nothing left the machine


async def _fake_server(advertise_starttls=False):
    """A loopback SMTP server that records every line it is sent."""
    received: list[str] = []

    async def handle(reader, writer):
        writer.write(b"220 fake ESMTP\r\n")
        await writer.drain()
        while line := await reader.readline():
            text = line.decode(errors="replace").strip()
            received.append(text)
            verb = text.upper()
            if verb.startswith("EHLO"):
                lines = [b"250-fake", b"250-AUTH PLAIN LOGIN"]
                if advertise_starttls:
                    lines.append(b"250-STARTTLS")
                lines.append(b"250 SIZE 1000000")
                writer.write(b"\r\n".join(lines) + b"\r\n")
            elif verb == "QUIT":
                writer.write(b"221 bye\r\n")
                await writer.drain()
                break
            else:
                writer.write(b"250 ok\r\n")
            await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1], received


@pytest.mark.asyncio
async def test_a_server_without_starttls_never_receives_the_password():
    """The real regression: on a non-587 port the password used to be sent in the clear."""
    server, port, received = await _fake_server(advertise_starttls=False)
    try:
        result = await _provider(port, "auto").send_email("lee@example.net", "Hello", "Hi.")
    finally:
        server.close()
        await server.wait_closed()
    assert not result.ok
    joined = "\n".join(received).upper()
    assert "AUTH" not in joined and "MAIL FROM" not in joined and "DATA" not in joined


@pytest.mark.asyncio
async def test_test_connection_refuses_a_server_without_starttls():
    server, port, received = await _fake_server(advertise_starttls=False)
    try:
        ok, detail = await _provider(port, "auto").test_connection()
    finally:
        server.close()
        await server.wait_closed()
    assert not ok and "SMTP" in detail
    assert not any(line.upper().startswith("AUTH") for line in received)


@pytest.mark.asyncio
async def test_none_on_loopback_still_works_for_a_local_relay():
    server, port, received = await _fake_server(advertise_starttls=False)
    try:
        result = await _provider(port, "none", "127.0.0.1").send_email(
            "lee@example.net", "Hello", "Hi.")
    finally:
        server.close()
        await server.wait_closed()
    # The fake server doesn't speak AUTH, so the send fails there, but only after the
    # plaintext conversation was allowed to start: that is what loopback "none" means.
    assert any(line.upper().startswith("EHLO") for line in received)
    assert result is not None


def test_security_survives_the_stored_settings_round_trip():
    settings = SmtpSettings(host="h", username="u", password="pw", port=2525, security="ssl")
    public = settings.public()
    assert public["security"] == "ssl" and "pw" not in str(public)
    assert SmtpSettings(**public, password="pw").security == "ssl"
    assert SmtpSettings(host="h", username="u", password="pw").security == "auto"


def test_env_security_is_read_and_defaults_to_auto(monkeypatch):
    from sellbird.config import load_env
    monkeypatch.delenv("SMTP_SECURITY", raising=False)
    assert load_env().smtp_security == "auto"
    monkeypatch.setenv("SMTP_SECURITY", " STARTTLS ")
    assert load_env().smtp_security == "starttls"


def test_imap_connects_with_certificate_and_hostname_verification(monkeypatch):
    seen = {}

    class FakeImap:
        def __init__(self, host, port, **kw):
            seen.update(host=host, port=port, **kw)

    monkeypatch.setattr(smtp_mail.imaplib, "IMAP4_SSL", FakeImap)
    smtp_mail._imap_connect("imap.example.org", 993)
    ctx = seen["ssl_context"]
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname is True
    assert seen["timeout"] == smtp_mail.IMAP_TIMEOUT_SECONDS


def test_every_imap_connection_in_the_provider_goes_through_the_verifying_helper():
    import inspect
    source = inspect.getsource(smtp_mail)
    assert source.count("imaplib.IMAP4_SSL(") == 1  # only inside _imap_connect
