"""New passwords that are easy to guess are refused (app.password_rules)."""

from __future__ import annotations

import pytest

from app import password_rules
from app.password_rules import LIKE_NAME, TOO_COMMON, WeakPassword


@pytest.mark.parametrize(
    ("password", "code"),
    [
        ("password", TOO_COMMON),
        ("12345678", TOO_COMMON),
        ("PassWord", TOO_COMMON),
        ("Password1!", TOO_COMMON),
        ("qwertyuiop", TOO_COMMON),
        ("aaaaaaaaaaaaaaa", TOO_COMMON),
        ("ababababab", TOO_COMMON),
        ("admin123", TOO_COMMON),
        ("emma.wilson", LIKE_NAME),
        ("EmmaWilson2015!", LIKE_NAME),
        ("emma wilson 1", LIKE_NAME),
    ],
)
def test_refused(password: str, code: str) -> None:
    with pytest.raises(WeakPassword) as refused:
        password_rules.check(password, "emma.wilson", "Emma Wilson")
    assert refused.value.code == code


@pytest.mark.parametrize(
    "password", ["blue kettle on tuesday", "x7Rk-pQz2", "emma likes purple boats", "éléphant-rose"]
)
def test_accepted(password: str) -> None:
    password_rules.check(password, "emma.wilson", "Emma Wilson", None, "")


def test_the_list_is_in_order() -> None:
    common = password_rules._common()
    assert len(common) > 40_000 and common == sorted(set(common))
