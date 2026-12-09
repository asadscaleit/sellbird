"""Cold email carries a List-Unsubscribe mailto, and the Unsubscribe button works.

A mail client's Unsubscribe button sends the mailto: with its subject and no body.
The Handler used to skip every message with an empty body, so a header that promised an
opt-out would have done nothing. These tests pin both halves: the header that goes out,
and the subject-only message that comes back being honoured as an opt-out.
"""

import asyncio
from types import SimpleNamespace

import pytest

from sellbird.config import ComplianceConfig
from sellbird.integrations import smtp_mail
from sellbird.integrations.mail_provider import InboundMessage, MailIdentity, SendResult
from tests.test_outbox_native import (  # noqa: F401  (state is a fixture)
    FakeProvider, _logged, make_handler, make_sender, seed_prospect, state,
)

ADDRESS = "Acme Co, 100 Main St, Austin, TX 78701"


class HeaderProvider(FakeProvider):
    """A provider that can carry custom headers, like Gmail and SMTP."""

    carries_headers = True

    def __init__(self, address="sellbird@sales.example"):
        super().__init__()
        self.identity = MailIdentity(address, "Sam")
        self.headers_seen = []

    async def send_email(self, to_email, subject, body, thread_ref="", in_reply_to="", headers=()):
        self.headers_seen.append(list(headers))
        return await super().send_email(to_email, subject, body, thread_ref, in_reply_to)


def _now_iso():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).replace(tzinfo=None).isoformat()


async def _approved(state, pid, kind="sequence"):
    return await state.add_outbox_item(
        prospect_id=pid, to_email="jane@acme.com", subject="hello there",
        body="A short, plain note. Question?", send_at=_now_iso(), status="approved",
        campaign_id="c1" if kind == "sequence" else "", step=2, kind=kind)


def _sender(state, provider, **compliance):
    sender = make_sender(state, provider)
    sender.config.compliance = ComplianceConfig(postal_address=ADDRESS, **compliance)
    return sender


# ── The header that goes out ──


@pytest.mark.asyncio
async def test_a_cold_email_carries_a_mailto_back_to_the_sending_inbox(state):
    pid = await seed_prospect(state, status="contacted")
    await _approved(state, pid)
    provider = HeaderProvider()
    await _sender(state, provider)._drain_due()
    assert provider.headers_seen == [[
        ("List-Unsubscribe", "<mailto:sellbird@sales.example?subject=unsubscribe>")]]


@pytest.mark.asyncio
async def test_a_reply_never_carries_it(state):
    pid = await seed_prospect(state, status="replied")
    await _approved(state, pid, kind="reply")
    provider = HeaderProvider()
    await _sender(state, provider)._drain_due()
    assert provider.sent and provider.headers_seen == [[]]


@pytest.mark.asyncio
async def test_an_inbox_that_cant_carry_headers_still_sends_and_is_not_held(state):
    pid = await seed_prospect(state, status="contacted")
    item_id = await _approved(state, pid)
    provider = FakeProvider()                       # carries_headers is False, like Microsoft Graph
    await _sender(state, provider)._drain_due()
    assert provider.sent and (await state.get_outbox_item(item_id))["status"] == "sent"


@pytest.mark.asyncio
async def test_it_can_be_turned_off(state):
    pid = await seed_prospect(state, status="contacted")
    await _approved(state, pid)
    provider = HeaderProvider()
    await _sender(state, provider, list_unsubscribe=False)._drain_due()
    assert provider.headers_seen == [[]]


def test_an_extensions_own_list_unsubscribe_is_left_alone():
    sender = SimpleNamespace(config=SimpleNamespace(compliance=ComplianceConfig()))
    from sellbird.agents.sender import Sender
    provider = HeaderProvider()
    mine = [("list-unsubscribe", "<https://example.com/u/1>")]
    assert Sender._with_list_unsubscribe(sender, mine, {"kind": "sequence"}, provider) == mine


@pytest.mark.parametrize("address", ["", "not an address", "a@b", "x@y.example>\r\nBcc: z@z.example",
                                     "sam@sales.example\nBcc: z@z.example"])
def test_no_header_is_built_from_an_address_that_is_not_one(address):
    from sellbird.agents.sender import Sender
    sender = SimpleNamespace(config=SimpleNamespace(compliance=ComplianceConfig()))
    assert Sender._with_list_unsubscribe(
        sender, [], {"kind": "sequence"}, HeaderProvider(address)) == []


def test_a_trailing_newline_on_the_address_never_reaches_the_header():
    from sellbird.agents.sender import Sender
    sender = SimpleNamespace(config=SimpleNamespace(compliance=ComplianceConfig()))
    [(name, value)] = Sender._with_list_unsubscribe(
        sender, [], {"kind": "sequence"}, HeaderProvider("sam@sales.example\n"))
    assert name == "List-Unsubscribe" and "\n" not in value and "\r" not in value
    assert value == "<mailto:sam@sales.example?subject=unsubscribe>"


@pytest.mark.asyncio
async def test_the_smtp_provider_puts_the_header_on_the_wire(monkeypatch):
    seen = {}

    async def fake_send(msg, **kw):
        seen["msg"] = msg

    monkeypatch.setattr(smtp_mail.aiosmtplib, "send", fake_send)
    config = SimpleNamespace(persona=SimpleNamespace(name="Sam", email="sam@sales.example"),
                             channels=SimpleNamespace(email=SimpleNamespace(signature=None)))
    provider = smtp_mail.SmtpImapProvider(
        config, SimpleNamespace(), identity=MailIdentity("sam@sales.example", "Sam"),
        smtp=smtp_mail.SmtpSettings(host="smtp.example.org", username="sam@sales.example", password="pw"))
    result = await provider.send_email(
        "lee@example.net", "Hello", "Hi.",
        headers=[("List-Unsubscribe", "<mailto:sam@sales.example?subject=unsubscribe>")])
    assert isinstance(result, SendResult) and result.ok
    assert seen["msg"]["List-Unsubscribe"] == "<mailto:sam@sales.example?subject=unsubscribe>"


# ── The message that comes back ──


async def _inbound(state, subject, body):
    pid = await seed_prospect(state, status="contacted")
    await state.add_outbox_item(
        prospect_id=pid, to_email="jane@acme.com", subject="follow up", body="b",
        send_at=_now_iso(), status="approved", campaign_id="c1", step=2)
    provider = FakeProvider()
    provider.inbound = [InboundMessage(provider_id="u1", from_email="jane@acme.com",
                                       subject=subject, body=body)]
    await make_handler(state, provider)._run_native()
    return pid


@pytest.mark.asyncio
@pytest.mark.parametrize("subject", ["unsubscribe", "Unsubscribe", "UNSUBSCRIBE", "stop", "Remove me"])
async def test_a_subject_only_unsubscribe_is_an_opt_out(state, subject):
    pid = await _inbound(state, subject, "")
    assert (await state.get_prospect(pid)).status == "opted_out"
    assert len(await state.get_outbox(status="cancelled")) == 1       # the follow-up is cancelled
    assert await state.is_suppressed("jane@acme.com")


@pytest.mark.asyncio
@pytest.mark.parametrize("subject,body", [("Re: hello", ""), ("Re: Question about roofing", "   "), ("", "")])
async def test_an_empty_message_that_is_not_an_opt_out_is_still_ignored(state, subject, body):
    pid = await _inbound(state, subject, body)
    assert (await state.get_prospect(pid)).status == "contacted"
    assert await state.get_outbox(status="cancelled") == []


@pytest.mark.asyncio
async def test_a_body_still_wins_over_the_subject(state):
    """A real reply whose subject happens to say 'unsubscribe' is read by its words."""
    pid = await seed_prospect(state, status="contacted")
    provider = FakeProvider()
    provider.inbound = [InboundMessage(provider_id="u2", from_email="jane@acme.com",
                                       subject="Re: unsubscribe", body="Actually, tell me more.")]
    await make_handler(state, provider, intent="question")._run_native()
    assert (await state.get_prospect(pid)).status != "opted_out"


def test_the_subject_check_matches_what_the_header_asks_for():
    from sellbird.agents.handler import _subject_opts_out
    assert _subject_opts_out("unsubscribe")        # the subject in <mailto:...?subject=unsubscribe>
    assert not _subject_opts_out("Re: hello") and not _subject_opts_out("") and not _subject_opts_out(None)


def test_asyncio_marker_import_is_used():
    assert asyncio.iscoroutinefunction(HeaderProvider.send_email)


# ── An opt-out from an address Sellbird has no prospect for ──


@pytest.mark.asyncio
@pytest.mark.parametrize("subject,body", [("unsubscribe", ""), ("Re: hi", "Please remove me from your list.")])
async def test_an_opt_out_from_an_unknown_address_suppresses_it_and_says_so(state, subject, body):
    """A forwarding alias or another account: no prospect to stop by name, but that
    address is never emailed, and the Activity log shows who asked."""
    await seed_prospect(state, email="jane@acme.com", status="contacted")
    provider = FakeProvider()
    provider.inbound = [InboundMessage(provider_id="x1", from_email="jane.doe@gmail.example",
                                       subject=subject, body=body)]
    await make_handler(state, provider)._run_native()
    assert await state.is_suppressed("jane.doe@gmail.example") == "opted_out"
    [entry] = await _logged(state, "opt_out_unmatched")
    assert entry["from"] == "jane.doe@gmail.example" and entry["why"]


@pytest.mark.asyncio
async def test_an_unknown_sender_quoting_our_opt_out_line_is_not_suppressed(state):
    """Our own footer says 'won't email you again'; quoted back, it isn't their request."""
    await seed_prospect(state, email="jane@acme.com", status="contacted")
    provider = FakeProvider()
    quoted = ("Thanks for the note, I'll pass it on.\n\n> On Mon, Sam wrote:\n> Hello.\n"
              "> Not interested? Just let me know and I won't email you again.")
    provider.inbound = [InboundMessage(provider_id="x2", from_email="someone@else.example",
                                       subject="Re: hello", body=quoted)]
    await make_handler(state, provider)._run_native()
    assert await state.is_suppressed("someone@else.example") is None


@pytest.mark.asyncio
async def test_an_unknown_sender_who_is_not_opting_out_is_left_alone(state):
    provider = FakeProvider()
    provider.inbound = [InboundMessage(provider_id="x3", from_email="stranger@else.example",
                                       subject="Hi", body="Do you do commercial roofs?")]
    await make_handler(state, provider)._run_native()
    assert await state.is_suppressed("stranger@else.example") is None
