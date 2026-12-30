"""Safe, strict loading of PROOF configuration files.

Only the JSON-compatible subset of YAML is accepted. Constructs that could make
a file mean something other than what a reader sees are rejected.
"""

import os
import re
import stat
import unicodedata
from pathlib import Path
from typing import Any

import yaml

from proof.config.errors import ConfigError, ConfigIssue, escape, quote

MAX_CONFIG_BYTES = 1024 * 1024
MAX_NESTING_DEPTH = 32
MAX_NODES = 20_000

# O_NONBLOCK keeps a FIFO from blocking the open, and O_NOCTTY keeps a terminal
# from becoming the controlling one. O_BINARY matters only on Windows.
_OPEN_FLAGS = os.O_RDONLY
for _name in ("O_NONBLOCK", "O_NOCTTY", "O_BINARY"):
    _OPEN_FLAGS |= getattr(os, _name, 0)

_TAG_PREFIX = "tag:yaml.org,2002:"
_STR_TAG = f"{_TAG_PREFIX}str"
_INT_TAG = f"{_TAG_PREFIX}int"
_BOOL_TAG = f"{_TAG_PREFIX}bool"
_SUPPORTED_TAGS = tuple(
    f"{_TAG_PREFIX}{name}"
    for name in ("null", "bool", "int", "float", "str", "seq", "map")
)
# Standard tags that are safe to name in errors. Any other tag is user content.
_KNOWN_UNSUPPORTED_TAGS = {
    f"{_TAG_PREFIX}{name}": f"!!{name}"
    for name in ("binary", "merge", "omap", "pairs", "set", "timestamp", "value")
}
# PyYAML breaks lines at these, but many editors and diff viewers do not, so a
# comment could hide a configuration entry.
_LINE_SEPARATORS = "\x85\u2028\u2029"
# All characters with the Unicode property Bidi_Control. They can make text
# display in a different order than it is processed.
_BIDI_CONTROLS = "\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069"
_BIDI_CONTROL = re.compile(f"[{_BIDI_CONTROLS}]")
_MISLEADING_CHARACTER = re.compile(f"[{_LINE_SEPARATORS}{_BIDI_CONTROLS}]")
_BOOLEAN_PROBLEM = (
    "booleans must be written as plain true or false; quote the value if it is text"
)
_DECIMAL_INTEGER = re.compile(r"[-+]?(0|[1-9][0-9]*)")


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader restricted to unambiguous, JSON-compatible YAML."""

    yaml_constructors = {
        tag: yaml.SafeLoader.yaml_constructors[tag] for tag in _SUPPORTED_TAGS
    }

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._depth = 0
        self._node_count = 0

    def fetch_directive(self) -> None:
        raise _error("YAML directives are not supported", self.get_mark())

    def compose_node(self, parent: yaml.Node | None, index: Any) -> yaml.Node:
        event = self.peek_event()  # type: ignore[no-untyped-call]
        if isinstance(event, yaml.AliasEvent):
            raise _error("YAML aliases are not supported", event.start_mark)
        if getattr(event, "anchor", None) is not None:
            raise _error("YAML anchors are not supported", event.start_mark)
        # Only the event tells an explicit "!!bool true" from a plain "true".
        if getattr(event, "tag", None) == _BOOL_TAG:
            raise _error(_BOOLEAN_PROBLEM, event.start_mark)
        if self._depth >= MAX_NESTING_DEPTH:
            raise _error(
                f"nesting exceeds {MAX_NESTING_DEPTH} levels", event.start_mark
            )
        if self._node_count >= MAX_NODES:
            raise _error(
                f"document has more than {MAX_NODES} YAML nodes", event.start_mark
            )
        self._node_count += 1
        self._depth += 1
        node = super().compose_node(parent, index)
        self._depth -= 1
        return node

    def construct_object(self, node: yaml.Node, deep: bool = False) -> Any:
        if node.tag not in self.yaml_constructors:
            known = _KNOWN_UNSUPPORTED_TAGS.get(node.tag)
            kind = f"YAML tag '{known}'" if known else "custom YAML tag"
            raise _error(
                f"unsupported {kind}; quote the value if it is text", node.start_mark
            )
        # YAML 1.1 reads 0600 as 384 and 10:00 as 600.
        if (
            node.tag == _INT_TAG
            and isinstance(node, yaml.ScalarNode)
            and not _DECIMAL_INTEGER.fullmatch(node.value)
        ):
            raise _error(
                "integers must be plain decimal numbers; quote the value if it is text",
                node.start_mark,
            )
        # YAML 1.1 also reads yes, no, on, off, and other capitalizations.
        if node.tag == _BOOL_TAG and node.value not in ("true", "false"):
            raise _error(_BOOLEAN_PROBLEM, node.start_mark)
        try:
            value = super().construct_object(node, deep=deep)
            if isinstance(value, str):
                value.encode("utf-8")  # Rejects lone surrogates such as "\ud800".
        except (ValueError, LookupError) as error:
            raise _error("invalid scalar value", node.start_mark) from error
        # Every key and value passes through here. Raw characters were rejected
        # before parsing, so this finds those written as escapes.
        if isinstance(value, str) and (match := _BIDI_CONTROL.search(value)):
            raise _error(_describe_misleading(match[0]), node.start_mark)
        return value

    def construct_mapping(
        self, node: yaml.MappingNode, deep: bool = False
    ) -> dict[Any, Any]:
        if not isinstance(node, yaml.MappingNode):
            raise _error("expected a mapping", node.start_mark)
        mapping: dict[Any, Any] = {}
        for key_node, value_node in node.value:
            if key_node.tag == f"{_TAG_PREFIX}merge":
                raise _error("YAML merge keys are not supported", key_node.start_mark)
            if key_node.tag != _STR_TAG:
                raise _error(
                    "mapping keys must be strings; quote the key", key_node.start_mark
                )
            key = self.construct_object(key_node, deep=True)
            if key in mapping:
                raise _error(f"duplicate key {quote(key)}", key_node.start_mark)
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def read_config(path: Path) -> dict[str, Any]:
    """Read a configuration file into plain data without validating its contents.

    Raises:
        ConfigError: If the file cannot be read or is not an acceptable YAML mapping.
    """
    data = _parse(_read_text(path), path)
    if data is None:
        raise _file_error(path, "configuration is empty")
    if not isinstance(data, dict):
        raise _file_error(path, "root of the configuration must be a mapping")
    return data


def _read_text(path: Path) -> str:
    try:
        content = _read_regular_file(path)
    except FileNotFoundError as error:
        raise _file_error(path, "file not found") from error
    except OSError as error:
        raise _file_error(path, f"cannot read file: {error.strerror}") from error
    except ValueError as error:
        raise _file_error(path, "not a valid file path") from error

    if len(content) > MAX_CONFIG_BYTES:
        raise _file_error(
            path, f"file exceeds the maximum size of {MAX_CONFIG_BYTES} bytes"
        )
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError as error:
        raise _file_error(
            path, f"file is not valid UTF-8 (invalid byte at offset {error.start})"
        ) from error


def _read_regular_file(path: Path) -> bytes:
    """Read at most one byte more than the size limit from a regular file."""
    descriptor = os.open(path, _OPEN_FLAGS)
    try:
        # Inspect the opened file: the path may be replaced at any moment.
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise _file_error(path, "not a regular file")
        with open(descriptor, "rb", closefd=False) as file:
            return file.read(MAX_CONFIG_BYTES + 1)
    finally:
        os.close(descriptor)


def _reject_misleading_characters(text: str) -> None:
    match = _MISLEADING_CHARACTER.search(text)
    if match is None:
        return
    # This is the first match, so all earlier line breaks are ordinary ones.
    lines = re.split(r"\r\n|\r|\n", text[: match.start()].removeprefix("\ufeff"))
    mark = yaml.Mark("", match.start(), len(lines) - 1, len(lines[-1]), None, None)
    raise _error(_describe_misleading(match[0]), mark)


def _describe_misleading(character: str) -> str:
    # U+0085 is a control character and has no formal Unicode name.
    name = unicodedata.name(character, "NEXT LINE")
    return (
        f"character U+{ord(character):04X} ({name}) is not allowed because it can "
        "make the file display differently from how it is processed"
    )


def _parse(text: str, path: Path) -> Any:
    try:
        _reject_misleading_characters(text)
        loader = _StrictLoader(text)
        try:
            return loader.get_single_data()
        finally:
            loader.dispose()
    except yaml.MarkedYAMLError as error:
        mark = error.problem_mark or error.context_mark
        position = f" (line {mark.line + 1}, column {mark.column + 1})" if mark else ""
        message = _safe_problem(error.problem or "cannot parse document")
        raise _file_error(path, f"invalid YAML: {message}{position}") from error
    except yaml.reader.ReaderError as error:
        raise _file_error(
            path,
            f"invalid YAML: character U+{error.character:04X} is not allowed "
            f"(offset {error.position})",
        ) from error
    except (ValueError, OverflowError) as error:
        # PyYAML leaks these for escapes outside Unicode, such as "\UFFFFFFFF".
        raise _file_error(path, "invalid YAML: invalid character escape") from error


def _safe_problem(problem: str) -> str:
    # PyYAML repeats the tag handle in full. It is user content, like a tag name.
    if "tag handle" in problem:
        return "undefined YAML tag handle"
    return problem


def _error(message: str, mark: Any) -> yaml.MarkedYAMLError:
    return yaml.MarkedYAMLError(problem=message, problem_mark=mark)


def _file_error(path: Path, message: str) -> ConfigError:
    return ConfigError([ConfigIssue(escape(str(path)), message)])
