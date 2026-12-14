"""Turn pasted text or a comptes.txt file into accounts, with a preview of what is wrong."""

import csv
import re
from dataclasses import dataclass, field

# Two line formats. "email:password" (colon before any other separator): the password is the
# rest of the line, untouched. Otherwise the line is a CSV row (";" or "," or tab, whichever
# comes first), which is what Excel produces: a password containing a quote or the separator
# arrives quoted with its quotes doubled, e.g. a@b.fr;"pa""ss".
SEPARATOR = re.compile(r"[:;,\t]")
EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@dataclass
class Rejected:
    line_number: int
    reason: str


@dataclass
class Preview:
    valid: list[tuple[str, str]] = field(default_factory=list)
    duplicates: list[str] = field(default_factory=list)
    rejected: list[Rejected] = field(default_factory=list)


def check_email(email: str) -> str | None:
    """Return why the address is unusable, or None when it is fine."""
    if not EMAIL.match(email):
        return "adresse email invalide"
    return None


def check_password(password: str) -> str | None:
    """Return why MEGAcmd cannot use the password, or None when it is fine."""
    if not password:
        return "mot de passe vide"
    if password.startswith("-"):
        # MEGAclient reads a leading dash as options (-T -e -s ...), even without a shell.
        return "mot de passe commençant par un tiret, refusé par MEGAcmd"
    return None


QUOTED_EMAIL = re.compile(r'^"((?:[^"]|"")*)"([;,\t])')
LINE_BREAK = re.compile(r"\r\n|\n|\r")


def _split(line: str) -> tuple[str, str] | str:
    """Return (email, password), or the reason the line cannot be read.

    A password is never guessed: it is read raw, or decoded as CSV only when Excel must have
    quoted it (it holds a doubled quote or the delimiter), or the line is rejected.
    """
    quoted_email = QUOTED_EMAIL.match(line)
    if quoted_email:
        email, delimiter = quoted_email.group(1).replace('""', '"'), quoted_email.group(2)
        rest = line[quoted_email.end() :]
    else:
        match = SEPARATOR.search(line)
        if not match:
            return "séparateur manquant"
        if match.group() == ":":
            # The password is kept exactly as typed: a leading or trailing space may be real.
            return line[: match.start()].strip(), line[match.end() :]
        email, delimiter, rest = line[: match.start()].strip(), match.group(), line[match.end() :]
    try:
        row = next(csv.reader([rest], delimiter=delimiter, strict=True))
    except csv.Error:
        return "guillemets mal fermés"
    if not row or not row[0]:
        return "mot de passe vide"
    extra = row[1:]
    if any(extra):
        return "plus de deux colonnes"
    if extra:
        if not rest.startswith('"'):
            return "colonne vide en trop : vérifiez la ligne"
        rest = rest[: len(rest) - len(extra)]  # Excel pads quoted rows with empty columns
    inner = rest[1:-1] if len(rest) >= 2 and rest[0] == rest[-1] == '"' else None
    if inner is not None and ('""' in inner or delimiter in inner):
        return email, row[0]
    if reason := check_password(row[0]):
        return reason  # raw read keeps the quotes, but a quoted "-x" is too ambiguous to keep
    return email, rest


def parse(text: str, existing: set[str]) -> Preview:
    """existing holds the lowercased emails already in the vault."""
    preview = Preview()
    seen = set(existing)
    for number, line in enumerate(LINE_BREAK.split(text.removeprefix("\ufeff")), start=1):
        if not line.strip():
            continue
        if "\ufffd" in line:
            # Replacement character: the file was decoded with the wrong encoding, so the
            # password would be stored wrong.
            preview.rejected.append(Rejected(number, "caractères illisibles (encodage)"))
            continue
        split = _split(line)
        if isinstance(split, str):
            preview.rejected.append(Rejected(number, split))
            continue
        email, password = split
        if (reason := check_email(email)) or (reason := check_password(password)):
            preview.rejected.append(Rejected(number, reason))
        elif email.lower() in seen:
            preview.duplicates.append(email)
        else:
            seen.add(email.lower())
            preview.valid.append((email, password))
    return preview
