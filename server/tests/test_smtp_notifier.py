"""E-mail goes out over SMTP when configured, and failures never raise into the caller."""

import smtplib

from app.config import Settings
from app.services import notifier


class FakeSMTP:
    instances: list["FakeSMTP"] = []

    def __init__(self, host, port, timeout=None, context=None):
        self.host, self.port, self.started_tls, self.login_args, self.sent = host, port, False, None, None
        FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self, context=None):
        self.started_tls = True

    def login(self, user, password):
        self.login_args = (user, password)

    def send_message(self, msg):
        self.sent = msg


def _settings(**kw) -> Settings:
    base = {"smtp_host": "smtp.gmail.com", "smtp_user": "vras.notifications@gmail.com", "smtp_password": "app-pass"}
    return Settings(**{**base, **kw})


async def test_sends_through_smtp_with_starttls_and_login(monkeypatch):
    FakeSMTP.instances.clear()
    monkeypatch.setattr(notifier.smtplib, "SMTP", FakeSMTP)
    ok = await notifier.send_email(_settings(), ["a@example.com", "b@example.com"], "Hello", "<p>Hi <b>there</b></p>")
    assert ok
    s = FakeSMTP.instances[0]
    assert (s.host, s.port, s.started_tls) == ("smtp.gmail.com", 587, True)
    assert s.login_args == ("vras.notifications@gmail.com", "app-pass")
    assert s.sent["To"] == "a@example.com, b@example.com"
    assert s.sent["From"] == "VRAS <vras.notifications@gmail.com>"  # defaults to the SMTP account, which Gmail requires
    assert s.sent["Subject"] == "Hello"
    assert "<b>there</b>" in s.sent.get_body(("html",)).get_content()


async def test_port_465_uses_implicit_tls(monkeypatch):
    FakeSMTP.instances.clear()
    monkeypatch.setattr(notifier.smtplib, "SMTP_SSL", FakeSMTP)
    assert await notifier.send_email(_settings(smtp_port=465), ["a@example.com"], "S", "<p>x</p>")
    assert FakeSMTP.instances[0].started_tls is False


async def test_smtp_failure_returns_false_and_does_not_raise(monkeypatch):
    class Broken(FakeSMTP):
        def login(self, user, password):
            raise smtplib.SMTPAuthenticationError(535, b"bad credentials")

    monkeypatch.setattr(notifier.smtplib, "SMTP", Broken)
    assert await notifier.send_email(_settings(), ["a@example.com"], "S", "<p>x</p>") is False


async def test_nothing_configured_or_nobody_to_send_to(monkeypatch):
    monkeypatch.setattr(notifier.smtplib, "SMTP", FakeSMTP)
    assert await notifier.send_email(Settings(), ["a@example.com"], "S", "x") is False
    assert await notifier.send_email(_settings(), [], "S", "x") is False
