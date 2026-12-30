"""Errors shared by configuration loading and validation."""

from collections.abc import Iterable
from dataclasses import dataclass
from itertools import chain, islice

MAX_REPORTED_ISSUES = 100
MAX_ECHOED_CHARACTERS = 80

TRUNCATION_NOTICE = (
    "Additional errors were omitted because the validation error limit was reached."
)


@dataclass(frozen=True, slots=True)
class ConfigIssue:
    """A single problem and where it was found."""

    location: str
    message: str

    def __str__(self) -> str:
        return f"{self.location}: {self.message}"


class ConfigError(Exception):
    """Raised when a configuration cannot be loaded or is invalid.

    ``truncated`` is true when more issues exist than ``issues`` contains.
    """

    def __init__(
        self, issues: Iterable[ConfigIssue], *, truncated: bool = False
    ) -> None:
        self.issues = tuple(issues)
        self.truncated = truncated
        lines = ["Configuration error:", *(f"- {issue}" for issue in self.issues)]
        if truncated:
            lines.append(TRUNCATION_NOTICE)
        super().__init__("\n".join(lines))


class ConfigSystemError(Exception):
    """Raised when PROOF itself is broken, whatever the configuration contains."""


def collect_issues(*stages: Iterable[ConfigIssue]) -> ConfigError | None:
    """Combine validation stages into one error, or return None without issues.

    All stages share a single limit. They must be lazy: nothing is consumed beyond
    the first issue over the limit, which only proves that more issues exist.
    """
    issues = chain(*stages)
    reported = tuple(islice(issues, MAX_REPORTED_ISSUES))
    if not reported:
        return None
    return ConfigError(reported, truncated=next(issues, None) is not None)


def escape(text: str) -> str:
    """Escape characters that could affect a terminal or misrepresent the text."""
    return "".join(
        character
        if character.isprintable()
        else character.encode("unicode_escape").decode("ascii")
        for character in text
    )


def shorten(text: str) -> str:
    """Limit how much untrusted text an error message repeats."""
    if len(text) <= MAX_ECHOED_CHARACTERS:
        return text
    return f"{text[:MAX_ECHOED_CHARACTERS]}..."


def quote(text: str) -> str:
    """Shorten and quote untrusted text, escaping control characters."""
    return repr(shorten(text))
