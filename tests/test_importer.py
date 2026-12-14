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


def test_excel_doubled_quotes():
    preview = parse('a@b.fr;"pa""ss"', set())

    assert preview.valid == [("a@b.fr", 'pa"ss')]


def test_comma_and_tab_csv():
    preview = parse('a@b.fr,"x,y"\nc@d.fr\t"p""q"', set())

    assert preview.valid == [("a@b.fr", "x,y"), ("c@d.fr", 'p"q')]


def test_quoted_email():
    preview = parse('"a@b.fr";secret', set())

    assert preview.valid == [("a@b.fr", "secret")]


def test_third_column_rejected():
    preview = parse("a@b.fr;pass;extra", set())

    assert [(r.line_number, r.reason) for r in preview.rejected] == [(1, "plus de deux colonnes")]


def test_unclosed_quote_rejected():
    preview = parse('a@b.fr;"pass', set())

    assert [(r.line_number, r.reason) for r in preview.rejected] == [(1, "guillemets mal fermés")]


def test_tab_password_with_inner_quote():
    preview = parse('a@b.fr\tab"cd', set())

    assert preview.valid == [("a@b.fr", 'ab"cd')]


def test_colon_format_unchanged():
    preview = parse('a@b.fr:"x;y,z', set())

    assert preview.valid == [("a@b.fr", '"x;y,z')]


def test_legacy_line_with_a_quote_in_the_password_stays_intact():
    preview = parse('a@b.fr:pa"ss', set())

    assert preview.valid == [("a@b.fr", 'pa"ss')]


def test_legacy_line_password_may_contain_semicolon_and_comma_and_colon():
    preview = parse("a@b.fr:p;a,s:s", set())

    assert preview.valid == [("a@b.fr", "p;a,s:s")]


def test_legacy_line_keeps_spaces_around_the_password_and_strips_the_email():
    preview = parse("  a@b.fr :  pw ", set())

    assert preview.valid == [("a@b.fr", "  pw ")]


def test_lone_quote_inside_an_unquoted_csv_field_is_literal():
    preview = parse('a@b.fr;pa"ss', set())

    assert preview.valid == [("a@b.fr", 'pa"ss')]


def test_closing_quote_followed_by_text_is_rejected():
    preview = parse('a@b.fr;"pa"ss', set())

    assert [r.reason for r in preview.rejected] == ["guillemets mal fermés"]


def test_csv_comma_with_quoted_separator_and_doubled_quotes():
    preview = parse('a@b.fr,"a,""b"",c"', set())

    assert preview.valid == [("a@b.fr", 'a,"b",c')]


@pytest.mark.parametrize("line", ["a@b.fr;", "a@b.fr;;", 'a@b.fr;""', "a@b.fr\t"])
def test_empty_password_cell_is_rejected(line):
    preview = parse(line, set())

    assert preview.valid == []
    assert [r.reason for r in preview.rejected] == ["mot de passe vide"]


def test_csv_password_starting_with_a_dash_is_rejected_even_when_quoted():
    preview = parse('a@b.fr;"-x"', set())

    assert preview.valid == []
    assert "tiret" in preview.rejected[0].reason


def test_dash_inside_or_after_a_space_is_accepted():
    preview = parse("a@b.fr:x-y\nb@b.fr: -y", set())

    assert [p for _, p in preview.valid] == ["x-y", " -y"]


def test_crlf_with_csv_lines():
    preview = parse('a@b.fr;"p""q"\r\nb@b.fr;two\r\n', set())

    assert preview.valid == [("a@b.fr", 'p"q'), ("b@b.fr", "two")]


def test_line_numbers_count_blank_lines():
    preview = parse("a@b.fr:one\n\n\nbad", set())

    assert [r.line_number for r in preview.rejected] == [4]


def test_unicode_password_and_email_local_part():
    preview = parse("é@b.fr:pässwörd日本\U0001f600", set())

    assert preview.valid == [("é@b.fr", "pässwörd日本\U0001f600")]


def test_empty_text_and_whitespace_only_text():
    assert parse("", set()).valid == []
    assert parse("  \n\t\n", set()).rejected == []


def test_very_long_password_and_many_lines():
    text = "\n".join(f"u{i}@b.fr:{'x' * 5000}" for i in range(2000))

    preview = parse(text, set())

    assert len(preview.valid) == 2000
    assert len(preview.valid[0][1]) == 5000


def test_duplicate_inside_csv_and_colon_formats_ignores_case():
    preview = parse("a@b.fr;one\nA@B.fr:two", set())

    assert preview.valid == [("a@b.fr", "one")]
    assert preview.duplicates == ["A@B.fr"]


def test_rejected_duplicate_does_not_hide_a_later_valid_line():
    preview = parse("a@b.fr:\na@b.fr:ok", set())

    assert preview.valid == [("a@b.fr", "ok")]


def test_utf8_bom_at_the_start_is_ignored():
    preview = parse("﻿a@b.fr:pw", set())

    assert preview.valid == [("a@b.fr", "pw")]


@pytest.mark.parametrize("char", [" ", "\x85", "\x0c", "\x1c"])
def test_password_containing_a_unicode_line_break_is_not_split(char):
    preview = parse(f"a@b.fr:pa{char}ss", set())

    assert preview.valid == [("a@b.fr", f"pa{char}ss")]


def test_quoted_field_without_escape_is_read_raw():
    preview = parse('a@b.fr;"abc"', set())

    assert preview.valid == [("a@b.fr", '"abc"')]


def test_quoted_field_holding_the_delimiter_is_decoded():
    preview = parse('a@b.fr;"x;y"', set())

    assert preview.valid == [("a@b.fr", "x;y")]


def test_empty_column_after_unquoted_password_is_rejected():
    preview = parse("a@b.fr;pass;", set())

    assert preview.valid == []
    assert "colonne vide" in preview.rejected[0].reason


def test_empty_columns_after_quoted_password_are_ignored():
    preview = parse('a@b.fr;"pa""ss";;', set())

    assert preview.valid == [("a@b.fr", 'pa"ss')]
