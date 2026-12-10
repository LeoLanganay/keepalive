import pytest

from keepalive.importer import check_email, parse


@pytest.mark.parametrize("sep", [":", ";", "\t"])
def test_each_separator_is_accepted(sep):
    preview = parse(f"a@example.com{sep}secret", set())

    assert preview.valid == [("a@example.com", "secret")]


def test_password_keeps_separators_and_shell_characters():
    password = 'p:a;s\ts"^&%! <>|'

    preview = parse(f"a@example.com:{password}", set())

    assert preview.valid == [("a@example.com", password)]


def test_windows_line_endings_and_blank_lines():
    preview = parse("a@example.com:one\r\n\r\n  \r\nb@example.com:two\r\n", set())

    assert preview.valid == [("a@example.com", "one"), ("b@example.com", "two")]
    assert preview.rejected == []


def test_duplicates_inside_the_text_and_against_the_vault_ignore_case():
    text = "a@example.com:one\nA@Example.com:two\nknown@example.com:three"

    preview = parse(text, existing={"known@example.com"})

    assert preview.valid == [("a@example.com", "one")]
    assert preview.duplicates == ["A@Example.com", "known@example.com"]


def test_invalid_lines_are_reported_with_their_number():
    text = "no separator here\nnot-an-email:pw\nc@example.com:\nok@example.com:pw"

    preview = parse(text, set())

    assert [(r.line_number, r.reason) for r in preview.rejected] == [
        (1, "séparateur manquant"),
        (2, "adresse email invalide"),
        (3, "mot de passe vide"),
    ]
    assert preview.valid == [("ok@example.com", "pw")]


def test_check_email():
    assert check_email("a@example.com") is None
    assert check_email("a@example") is not None
    assert check_email("a b@example.com") is not None


def test_lines_damaged_by_a_wrong_encoding_are_rejected():
    preview = parse("a@example.com:caf\ufffd\nb@example.com:café", set())

    assert [(r.line_number, r.reason) for r in preview.rejected] == [
        (1, "caractères illisibles (encodage)")
    ]
    assert preview.valid == [("b@example.com", "café")]


def test_password_starting_with_a_dash_is_rejected():
    preview = parse("a@example.com:-Test2026", set())

    assert preview.valid == []
    assert "tiret" in preview.rejected[0].reason
