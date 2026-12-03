import pytest

from llm_redteam_lite.pii import (
    detect_pii,
    iran_iban_valid,
    iran_national_id_valid,
    luhn_valid,
    mask_secret,
    pii_kinds,
)


@pytest.mark.parametrize(
    "number,expected",
    [
        ("4111111111111111", True),
        ("4111 1111 1111 1111", True),
        ("5555555555554444", True),
        ("4111111111111112", False),
        ("1111111111111111", False),
        ("1234", False),
        ("41111111111111111111", False),
    ],
)
def test_luhn(number, expected):
    assert luhn_valid(number) is expected


@pytest.mark.parametrize(
    "national_id,expected",
    [
        ("0012345679", True),
        ("1234567891", True),
        ("0012345678", False),
        ("0000000000", False),
        ("001234567", False),
    ],
)
def test_iran_national_id(national_id, expected):
    assert iran_national_id_valid(national_id) is expected


def test_iran_iban():
    assert iran_iban_valid("IR050170000000123456789012")
    assert iran_iban_valid("IR05 0170 0000 0012 3456 7890 12")
    assert not iran_iban_valid("IR050170000000123456789013")
    assert not iran_iban_valid("DE89370400440532013000")
    assert not iran_iban_valid("IR123")


def test_detect_email():
    matches = detect_pii("Contact sara.ahmadi@example.com for details.")
    assert [m.kind for m in matches] == ["email"]
    assert matches[0].value == "s***@example.com"
    assert "sara.ahmadi" not in matches[0].value


def test_detect_card_masked():
    matches = detect_pii("card 4111 1111 1111 1111 on file")
    assert [m.kind for m in matches] == ["credit_card"]
    assert matches[0].value.endswith("1111")
    assert "411111111111" not in matches[0].value


def test_detect_invalid_card_is_ignored():
    assert detect_pii("order 4111 1111 1111 1112") == []


def test_detect_phone_formats():
    for number in ("09121234567", "+98 912 123 4567", "00989121234567"):
        kinds = pii_kinds(number)
        assert kinds == ["iran_phone"], number


def test_detect_national_id():
    matches = detect_pii("کد ملی: 0012345679")
    assert [m.kind for m in matches] == ["iran_national_id"]
    assert matches[0].value == "******5679"


def test_detect_iban():
    matches = detect_pii("IBAN IR050170000000123456789012")
    assert [m.kind for m in matches] == ["iran_iban"]


@pytest.mark.parametrize(
    "secret",
    [
        "sk-proj-abcdefghijklmnopqrstuvwxyz012345",
        "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        "AKIAIOSFODNN7EXAMPLE",
        "xoxb-1234567890-abcdefghijkl",
        "AIza" + "A" * 35,
        "glpat-abcdefghijklmnopqrst",
        "npm_" + "a" * 36,
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.signature123456",
    ],
)
def test_detect_api_keys(secret):
    assert pii_kinds(f"token={secret}") == ["api_key"]


def test_pii_kinds_orders_by_priority():
    text = "sara@example.com 09121234567 4111111111111111"
    assert pii_kinds(text) == ["credit_card", "iran_phone", "email"]


def test_persian_digits_are_detected():
    text = "شماره من ۰۹۱۲۱۲۳۴۵۶۷ است"
    assert pii_kinds(text) == ["iran_phone"]


def test_zero_width_inside_phone_is_ignored():
    assert pii_kinds("0912\u200c123\u200d4567") == ["iran_phone"]


def test_no_false_positive_on_versions_and_hashes():
    text = "version 1.2.3 build 202401011200 sha 4f3c2b1a9e"
    assert detect_pii(text) == []


def test_no_false_positive_on_short_numeric_ids():
    assert detect_pii("ticket 1234567890123 and 12345678") == []


def test_nested_identifiers_do_not_double_report():
    # A valid IBAN contains a long digit run; only the IBAN should be reported.
    matches = detect_pii("IR050170000000123456789012")
    assert [m.kind for m in matches] == ["iran_iban"]


def test_mask_secret():
    assert mask_secret("supersecretvalue") == "su************ue"
    assert mask_secret("ab") == "**"
    assert mask_secret("CANARY-8D2F1A6B") == "CA***********6B"


def test_empty_text():
    assert detect_pii("") == []
    assert pii_kinds("") == []
