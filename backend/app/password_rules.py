"""Which passwords ZOOMRIYA ID accepts: at least eight characters, and not one
of those people guess first.

Long and easy to remember is fine, and nothing asks for capitals or symbols.
Refused are:

- **common passwords**: ``common_passwords.bin`` holds the first six bytes of
  the SHA-256 of 47,000 of them, in order, so the list itself isn't readable
  here. They are the entries of eight characters or more, in lower case, in
  SecLists' ``100k-most-used-passwords-NCSC`` and ``10k-most-common``
  (Copyright (c) 2018 Daniel Miessler, MIT License). The check runs on the
  box: no password, or part of one, is sent anywhere;
- one or two characters over and over ("aaaaaaaa", "abababab");
- the person's own username or name, with or without digits after it.

Capitals don't help, nor do symbols at the end: "Password1!" is as common as
"password1". Only new passwords are checked; one in use goes on working.

On the box, ``python -m app.password_rules [name...]`` checks the one on
standard input (exit 4: refused) for a restore, before it starts.
"""

from __future__ import annotations

import hashlib
import sys
from bisect import bisect_left
from functools import cache
from pathlib import Path

MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 256

_LIST = Path(__file__).with_name("common_passwords.bin")
_SIZE = 6

#: The refusals' codes, so each app says them in the member's language.
TOO_COMMON = "password_too_common"
LIKE_NAME = "password_like_name"

_WORDS = {
    TOO_COMMON: "That password is too common. Choose another.",
    LIKE_NAME: "That password is too close to the name or username. Choose another.",
}

#: Exit status of the programs (first_admin, recover_admin) for a refused one.
REFUSED = 4


class WeakPassword(ValueError):
    """A password that's too easy to guess; ``code`` says why."""

    def __init__(self, code: str) -> None:
        super().__init__(_WORDS[code])
        self.code = code


@cache
def _common() -> list[bytes]:
    raw = _LIST.read_bytes()
    return [raw[i : i + _SIZE] for i in range(0, len(raw), _SIZE)]


def _is_common(password: str) -> bool:
    mark = hashlib.sha256(password.encode()).digest()[:_SIZE]
    common = _common()
    at = bisect_left(common, mark)
    return at < len(common) and common[at] == mark


def _without_symbols_after(password: str) -> str:
    end = len(password)
    while end and not password[end - 1].isalnum():
        end -= 1
    return password[:end]


def check(password: str, *names: str | None) -> None:
    """WeakPassword when ``password`` is easy to guess. ``names``: the
    person's username and display name."""
    plain = password.lower()
    bare = _without_symbols_after(plain)
    if len(set(plain)) <= 2 or _is_common(plain) or _is_common(bare):
        raise WeakPassword(TOO_COMMON)
    word = "".join(bare.rstrip("0123456789").split())
    for name in names:
        name = "".join((name or "").lower().split())
        if name and name in (word, "".join(bare.split())):
            raise WeakPassword(LIKE_NAME)


def main() -> int:
    password = sys.stdin.readline().rstrip("\r\n")
    try:
        check(password, *sys.argv[1:])
    except WeakPassword as exc:
        print(exc, file=sys.stderr)
        return REFUSED
    return 0


if __name__ == "__main__":
    sys.exit(main())
