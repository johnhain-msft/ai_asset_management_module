from aiam.screening import scan_text


def codes(text, **kw):
    return {h.code for h in scan_text(text, **kw)}


def test_secrets_are_errors():
    hits = scan_text("token: ghp_" + "a" * 36 + "\n-----BEGIN RSA " + "PRIVATE KEY-----\nkey AKIA" + "B" * 16)
    assert {h.code for h in hits} >= {"secret-github-token", "secret-private-key", "secret-aws-key"}
    assert all(h.severity == "error" for h in hits if h.code.startswith("secret"))


def test_secret_message_redacts_value():
    token = "ghp_" + "z" * 36
    hit = next(h for h in scan_text(token) if h.code == "secret-github-token")
    assert token not in hit.message


def test_email_allowlist():
    allow = ["example.com", "contoso.com"]
    assert "pii-email" in codes("mail jane.doe@" + "realcorp.io", allow_email_domains=allow)
    assert "pii-email" not in codes("mail jane@example.com or x@" + "sales.contoso.com", allow_email_domains=allow)
    assert "pii-email" in codes("mail colleague@microsoft.com", allow_email_domains=allow, allow_emails=["allowed.user@microsoft.com"])
    assert "pii-email" not in codes("mail allowed.user@microsoft.com", allow_email_domains=allow, allow_emails=["allowed.user@microsoft.com"])


def test_payment_card_requires_luhn():
    assert "pii-payment-card" in codes("card 4111 1111 1111 1111")
    assert "pii-payment-card" not in codes("order 4111 1111 1111 1112")
    assert "pii-payment-card" not in codes('default="{00000000-0000-0000-0000-000000000000}"')


def test_ssn_and_phone():
    assert "pii-ssn" in codes("ssn 123-45-6789")
    phone = [h for h in scan_text("call (425) 882-8080") if h.code == "pii-phone"]
    assert phone and phone[0].severity == "warning"
    assert "pii-phone" not in codes("call (425) 555-0199 or 1.800.555.0100")


def test_hidden_characters_and_markers():
    assert "hidden-character" in codes("normal\u202etext")
    assert "hidden-character" in codes("tag\U000e0041chars")
    assert "classification-marker" in codes("HIGHLY CONFIDENTIAL draft", blocked_markers=["highly confidential"])


def test_clean_text_has_no_hits():
    assert scan_text("Summarise the notes below in three bullets.\nNov 10 go-live.") == []


def test_line_numbers():
    hits = scan_text("ok\nok\nreach me at a@" + "b-corp.net")
    assert hits[0].line == 3
