"""Turn pasted text or a comptes.txt file into accounts, with a preview of what is wrong."""

import re
from dataclasses import dataclass, field

# Each line is "email<sep>password". Only the first separator counts: passwords may contain
# any of them. Tab is what Excel produces when two columns are copied.
SEPARATOR = re.compile(r"[:;\t]")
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


def parse(text: str, existing: set[str]) -> Preview:
    """existing holds the lowercased emails already in the vault."""
    preview = Preview()
    seen = set(existing)
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        if "\ufffd" in line:
            # Replacement character: the file was decoded with the wrong encoding, so the
            # password would be stored wrong.
            preview.rejected.append(Rejected(number, "caractères illisibles (encodage)"))
            continue
        match = SEPARATOR.search(line)
        if not match:
            preview.rejected.append(Rejected(number, "séparateur manquant"))
            continue
        email = line[: match.start()].strip()
        # The password is kept exactly as typed: a leading or trailing space may be real.
        password = line[match.end() :]
        if (reason := check_email(email)) or (reason := check_password(password)):
            preview.rejected.append(Rejected(number, reason))
        elif email.lower() in seen:
            preview.duplicates.append(email)
        else:
            seen.add(email.lower())
            preview.valid.append((email, password))
    return preview
