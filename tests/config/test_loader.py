"""Tests for safe YAML loading."""

import os
import tracemalloc
from collections.abc import Callable
from pathlib import Path
from subprocess import CompletedProcess

import pytest
import yaml

from proof.config import loader
from proof.config.errors import ConfigError
from proof.config.loader import MAX_CONFIG_BYTES, MAX_NODES, read_config


@pytest.fixture
def config_file(tmp_path: Path) -> Path:
    return tmp_path / "proof.yaml"


def load_error(path: Path) -> str:
    with pytest.raises(ConfigError) as caught:
        read_config(path)
    (issue,) = caught.value.issues
    assert issue.location == str(path)
    return issue.message


def test_loads_valid_yaml(config_file: Path, example_yaml: str) -> None:
    config_file.write_text(example_yaml, encoding="utf-8")

    data = read_config(config_file)

    assert data["version"] == 1
    assert data["verification"]["checks"][0]["command"] == ["php", "artisan", "test"]


def test_accepts_non_ascii_text_byte_order_mark_and_standard_tags(
    config_file: Path,
) -> None:
    config_file.write_text(
        '\ufeffname: Проєкт 🚀\ntext: !!str 1\nport: "8080"\nn: -5\nz: 0\n',
        encoding="utf-8",
    )

    assert read_config(config_file) == {
        "name": "Проєкт 🚀",
        "text": "1",
        "port": "8080",
        "n": -5,
        "z": 0,
    }


def test_missing_file(config_file: Path) -> None:
    assert load_error(config_file) == "file not found"


def test_directory_is_rejected(tmp_path: Path) -> None:
    assert load_error(tmp_path) == "not a regular file"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="requires FIFO support")
def test_fifo_is_rejected_without_blocking(
    config_file: Path, run_proof: Callable[..., CompletedProcess[str]]
) -> None:
    os.mkfifo(config_file)

    # A blocking open would stop the child process, which has a time limit.
    result = run_proof("validate")

    assert result.returncode == 1
    assert result.stderr == ("Configuration error:\n- proof.yaml: not a regular file\n")


def test_operating_system_errors_are_reported(config_file: Path) -> None:
    config_file.write_text("a: 1", encoding="utf-8")

    assert "cannot read file" in load_error(config_file / "child")


def test_invalid_utf8(config_file: Path) -> None:
    config_file.write_bytes(b"name: \xff\n")

    assert load_error(config_file) == (
        "file is not valid UTF-8 (invalid byte at offset 6)"
    )


def test_size_limit(config_file: Path) -> None:
    content = b"a: 1\n#"
    config_file.write_bytes(content.ljust(MAX_CONFIG_BYTES, b"x"))
    assert read_config(config_file) == {"a": 1}

    config_file.write_bytes(content.ljust(MAX_CONFIG_BYTES + 1, b"x"))
    assert "exceeds the maximum size of 1048576 bytes" in load_error(config_file)


@pytest.mark.parametrize("content", ["", "# only a comment\n", "null\n"])
def test_empty_configuration(config_file: Path, content: str) -> None:
    config_file.write_text(content, encoding="utf-8")

    assert load_error(config_file) == "configuration is empty"


@pytest.mark.parametrize("content", ["- item\n", "text\n", "42\n"])
def test_root_must_be_a_mapping(config_file: Path, content: str) -> None:
    config_file.write_text(content, encoding="utf-8")

    assert load_error(config_file) == "root of the configuration must be a mapping"


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        pytest.param("a: [1, 2\n", "(line 2, column 1)", id="malformed"),
        pytest.param("a: 1\n---\nb: 2\n", "another document", id="multi-document"),
        pytest.param("a: \x07\n", "U+0007 is not allowed", id="control-character"),
        pytest.param(
            "a: 1\nb: 2\na: 3\n", "duplicate key 'a' (line 3, column 1)", id="duplicate"
        ),
        pytest.param(
            "a:\n  - b: 1\n    b: 1\n", "duplicate key 'b'", id="nested-duplicate"
        ),
        pytest.param('a: 1\n"a": 2\n', "duplicate key 'a'", id="quoted-duplicate"),
        pytest.param("yes: 1\n", "mapping keys must be strings", id="boolean-key"),
        pytest.param("? [a]\n: 1\n", "mapping keys must be strings", id="list-key"),
        pytest.param("a: *x\n", "aliases are not supported", id="alias"),
        pytest.param("a: &x [*x]\n", "anchors are not supported", id="recursive"),
        pytest.param("<<: {a: 1}\n", "merge keys are not supported", id="merge"),
        pytest.param("a: !custom 1\n", "unsupported custom YAML tag", id="custom"),
        pytest.param(
            "a: !!python/object/apply:os.system ['exit 1']\n",
            "unsupported custom YAML tag",
            id="python-object",
        ),
        pytest.param("a: !!set {b}\n", "unsupported YAML tag '!!set'", id="set"),
        pytest.param(
            "a: 2026-01-02\n", "unsupported YAML tag '!!timestamp'", id="timestamp"
        ),
        pytest.param("a: 0600\n", "plain decimal", id="octal"),
        pytest.param("a: 10:00\n", "plain decimal", id="sexagesimal"),
        pytest.param("a: 0xFF\n", "plain decimal", id="hexadecimal"),
        pytest.param("a: " + "9" * 5000, "invalid scalar value", id="huge-integer"),
        pytest.param("a: !!bool maybe\n", "plain true or false", id="bad-boolean"),
        pytest.param("a: !!map text\n", "expected a mapping", id="bad-map"),
        pytest.param('a: "\\ud800"\n', "invalid scalar value", id="surrogate"),
        pytest.param('a: "\\UFFFFFFFF"\n', "invalid character escape", id="escape"),
        pytest.param("a: " + "[" * 100_000, "nesting exceeds 32", id="deep-nesting"),
    ],
)
def test_rejects_unsafe_or_ambiguous_yaml(
    config_file: Path, content: str, expected: str
) -> None:
    config_file.write_text(content, encoding="utf-8")

    message = load_error(config_file)

    assert message.startswith("invalid YAML: ")
    assert expected in message


LINE_SEPARATORS = ["\x85", "\u2028", "\u2029"]
BIDI_CONTROLS = [
    "\u061c",
    "\u200e",
    "\u200f",
    *map(chr, range(0x202A, 0x202F)),
    *map(chr, range(0x2066, 0x206A)),
]


def code_point(character: str) -> str:
    return f"U+{ord(character):04X}"


@pytest.mark.parametrize("character", LINE_SEPARATORS + BIDI_CONTROLS, ids=code_point)
@pytest.mark.parametrize(
    ("line", "column"),
    [
        pytest.param("# reviewed{}    - {{id: hidden}}", 11, id="comment"),
        pytest.param("b: plain{}value", 9, id="plain"),
        pytest.param('b: "quoted{}value"', 11, id="quoted"),
        pytest.param("key{}: value", 4, id="key"),
    ],
)
def test_misleading_raw_characters_are_rejected(
    config_file: Path, character: str, line: str, column: int
) -> None:
    config_file.write_text(f"a: 1\n{line.format(character)}\nc: 1\n", encoding="utf-8")

    message = load_error(config_file)

    assert f"character {code_point(character)} (" in message
    assert "is not allowed because" in message
    assert message.endswith(f"(line 2, column {column})")
    assert character not in message
    assert "reviewed" not in message
    assert "value" not in message


@pytest.mark.parametrize(
    ("prefix", "position"),
    [
        ("", "(line 1, column 1)"),
        ("\ufeff", "(line 1, column 1)"),
        ("a: 1\r\nb: 1\r\n", "(line 3, column 1)"),
        ("a: 1\rb: 1\r", "(line 3, column 1)"),
    ],
)
def test_misleading_character_position(
    config_file: Path, prefix: str, position: str
) -> None:
    config_file.write_bytes(f"{prefix}\u2028".encode())

    assert load_error(config_file).endswith(position)


@pytest.mark.parametrize("character", BIDI_CONTROLS, ids=code_point)
@pytest.mark.parametrize(
    "content",
    [
        pytest.param('a: 1\nb: "{}example"\n', id="value"),
        pytest.param('a: 1\n"{}example": 1\n', id="key"),
        pytest.param('a: 1\nb: [{{c: ["{}example"]}}]\n', id="nested"),
    ],
)
def test_escaped_bidi_controls_are_rejected(
    config_file: Path, character: str, content: str
) -> None:
    escaped = f"\\u{ord(character):04x}"
    config_file.write_text(content.format(escaped), encoding="ascii")

    message = load_error(config_file)

    assert f"character {code_point(character)} (" in message
    assert "(line 2, column " in message
    assert "example" not in message


@pytest.mark.parametrize(
    "text",
    [
        "Перевірка якості: ґанок, їжак, є",
        "naïve café 日本語 العربية עברית हिन्दी",
        "🚀 👩\u200d💻 🇺🇦 ❤\ufe0f",
    ],
    ids=["ukrainian", "unicode", "emoji"],
)
def test_ordinary_unicode_is_accepted(config_file: Path, text: str) -> None:
    config_file.write_text(f'"{text}": "{text}" # {text}\n', encoding="utf-8")

    assert read_config(config_file) == {text: text}


def nodes(count: int) -> str:
    """Return a document with exactly this many nodes."""
    # The root mapping, its key, and the list account for three nodes.
    return "a: [" + "1," * (count - 3) + "]\n"


def test_node_limit_is_inclusive(config_file: Path) -> None:
    config_file.write_text(nodes(MAX_NODES), encoding="utf-8")
    assert len(read_config(config_file)["a"]) == MAX_NODES - 3

    config_file.write_text(nodes(MAX_NODES + 1), encoding="utf-8")
    assert "document has more than 20000 YAML nodes (line 1," in load_error(config_file)


def test_node_limit_applies_during_composition(
    config_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    created = 0
    original = yaml.ScalarNode.__init__

    def counting_init(self, *args, **kwargs) -> None:
        nonlocal created
        created += 1
        original(self, *args, **kwargs)

    monkeypatch.setattr(yaml.ScalarNode, "__init__", counting_init)
    # Composing the whole document would fail on the syntax error at its end.
    config_file.write_text(nodes(10 * MAX_NODES) + "]", encoding="utf-8")

    assert "YAML nodes" in load_error(config_file)
    assert created == MAX_NODES - 2  # All but the root mapping and the list.


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        pytest.param("a: !s3cret-token 1\n", "unsupported custom YAML tag", id="tag"),
        pytest.param("a: !!s3cret-token 1\n", "unsupported custom", id="standard"),
        pytest.param("a: !<s3cret-token> 1\n", "unsupported custom", id="verbatim"),
        pytest.param("a: !s3cret!token 1\n", "YAML tag handle", id="handle"),
        pytest.param(
            "%TAG !s3cret! token\n---\na: 1\n", "directives are not", id="directive"
        ),
    ],
)
def test_custom_tag_names_are_not_echoed(
    config_file: Path, content: str, expected: str
) -> None:
    config_file.write_text(content, encoding="utf-8")

    message = load_error(config_file)

    assert expected in message
    assert "(line " in message
    assert "s3cret" not in message
    assert "token" not in message


@pytest.mark.parametrize(
    "content",
    [
        pytest.param("a: !{} 1\n", id="tag"),
        pytest.param("a: !{}!b 1\n", id="tag-handle"),
        pytest.param('? "{0}"\n: 1\n? "{0}"\n: 2\n', id="duplicate-key"),
    ],
)
def test_oversized_content_gives_bounded_errors(
    config_file: Path, content: str
) -> None:
    config_file.write_text(content.format("x" * 100_000), encoding="utf-8")

    message = load_error(config_file)

    assert "(line " in message
    assert len(message) < 200


def test_oversized_file_is_not_read_completely(config_file: Path) -> None:
    with config_file.open("wb") as file:
        file.truncate(64 * MAX_CONFIG_BYTES)

    tracemalloc.start()
    try:
        message = load_error(config_file)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert "exceeds the maximum size" in message
    assert peak < 4 * MAX_CONFIG_BYTES


def test_path_with_null_character(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match=r"a\\x00b: not a valid file path"):
        read_config(Path("a\0b"))


needs_fifo = pytest.mark.skipif(
    not hasattr(os, "mkfifo"), reason="requires FIFO support"
)


@needs_fifo
def test_file_replaced_by_fifo_before_opening(
    config_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_file.write_text("a: 1\n", encoding="utf-8")
    real_open = os.open

    def replace_then_open(path: Path, flags: int) -> int:
        # Without this flag, opening the FIFO would block forever.
        assert flags & os.O_NONBLOCK
        config_file.unlink()
        os.mkfifo(config_file)
        return real_open(path, flags)

    monkeypatch.setattr(loader.os, "open", replace_then_open)

    assert load_error(config_file) == "not a regular file"


@needs_fifo
def test_file_replaced_after_opening_does_not_matter(
    config_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_file.write_text("a: original\n", encoding="utf-8")
    real_open = os.open

    def open_then_replace(path: Path, flags: int) -> int:
        descriptor = real_open(path, flags)
        config_file.unlink()
        os.mkfifo(config_file)
        return descriptor

    monkeypatch.setattr(loader.os, "open", open_then_replace)

    assert read_config(config_file) == {"a": "original"}


@pytest.mark.parametrize("kind", ["valid", "encoding", "oversized", "directory"])
def test_descriptor_is_always_closed(
    config_file: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    if kind == "directory":
        if os.name != "posix":
            pytest.skip("only POSIX can open directories")
        config_file.mkdir()
    else:
        size = MAX_CONFIG_BYTES + 1
        content = {"valid": b"a: 1", "encoding": b"\xff", "oversized": b"#" * size}
        config_file.write_bytes(content[kind])
    opened: list[int] = []
    real_open = os.open

    def recording_open(path: Path, flags: int) -> int:
        opened.append(real_open(path, flags))
        return opened[-1]

    monkeypatch.setattr(loader.os, "open", recording_open)

    if kind == "valid":
        read_config(config_file)
    else:
        load_error(config_file)

    (descriptor,) = opened
    with pytest.raises(OSError, match="Bad file descriptor"):
        os.fstat(descriptor)


def test_plain_booleans_are_accepted(config_file: Path) -> None:
    config_file.write_text("a: true\nb: false\n", encoding="utf-8")

    data = read_config(config_file)

    assert data["a"] is True
    assert data["b"] is False


BOOLEAN_SPELLINGS = [
    variant
    for word in ("yes", "no", "on", "off", "true", "false")
    for variant in (word, word.capitalize(), word.upper())
]


@pytest.mark.parametrize(
    "value",
    [
        *(word for word in BOOLEAN_SPELLINGS if word not in ("true", "false")),
        *(f"!!bool {word}" for word in BOOLEAN_SPELLINGS),
        '!!bool "true"',
        "!!bool [true]",
        "!<tag:yaml.org,2002:bool> true",
    ],
)
def test_other_booleans_are_rejected(config_file: Path, value: str) -> None:
    config_file.write_text(f"a: {value}\n", encoding="utf-8")

    assert load_error(config_file) == (
        "invalid YAML: booleans must be written as plain true or false; "
        "quote the value if it is text (line 1, column 4)"
    )


@pytest.mark.parametrize("word", [*BOOLEAN_SPELLINGS, "tRuE", "Yep"])
@pytest.mark.parametrize("quoting", ['"{}"', "'{}'", "!!str {}"])
def test_quoted_booleans_stay_text(config_file: Path, word: str, quoting: str) -> None:
    config_file.write_text(f"a: {quoting.format(word)}\n", encoding="utf-8")

    assert read_config(config_file) == {"a": word}


LONG = "x" * 100_000


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        ("a: &name 1\n", "YAML anchors are not supported (line 1, column 4)"),
        ("a: &name [1]\n", "YAML anchors are not supported (line 1, column 4)"),
        ("&name a: 1\n", "YAML anchors are not supported (line 1, column 1)"),
        ("a: &n 1\nb: &n 2\n", "YAML anchors are not supported (line 1, column 4)"),
        (f"a: &{LONG} 1\n", "YAML anchors are not supported (line 1, column 4)"),
        ("a: 1\nb: *name\n", "YAML aliases are not supported (line 2, column 4)"),
        (f"a: *{LONG}\n", "YAML aliases are not supported (line 1, column 4)"),
        *(
            (
                f"# comment\n{directive}\n---\na: 1\n",
                "YAML directives are not supported (line 2, column 1)",
            )
            for directive in (
                "%YAML 1.2",
                "%YAML 9.9",
                f"%YAML 1.{'1' * 5_000}",
                "%TAG ! tag:yaml.org,2002:",
                "%UNKNOWN text",
                f"%{LONG}",
            )
        ),
    ],
    ids=lambda value: value[:24].strip(),
)
def test_anchors_aliases_and_directives_are_rejected(
    config_file: Path, content: str, expected: str
) -> None:
    config_file.write_text(content, encoding="utf-8")

    assert load_error(config_file) == f"invalid YAML: {expected}"


def test_reserved_characters_are_ordinary_inside_values(config_file: Path) -> None:
    config_file.write_text(
        'a: "&x *y %z"\nb: 100%\nc: a&b*c\nd: |\n  %TAG\n', encoding="utf-8"
    )

    assert read_config(config_file) == {
        "a": "&x *y %z",
        "b": "100%",
        "c": "a&b*c",
        "d": "%TAG\n",
    }
