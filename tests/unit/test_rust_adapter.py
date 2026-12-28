"""Rust diagnostics from rustc 1.59 and 1.96, without requiring a local toolchain."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import Mock

import pytest

from faultcap.adapters import rust
from faultcap.adapters.base import Target
from faultcap.adapters.rust import RustAdapter
from faultcap.core.fingerprint import Outcome, compare, fingerprint

_OLD = """\
thread 'main' panicked at 'missing item', src/main.rs:2:5
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
"""
_NEW = """\
thread 'main' (185677698) panicked at src/main.rs:2:5:
missing item
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
"""
_ERROR = """\
error[E0308]: mismatched types
 --> src/wrong.rs:2:29
  |
2 |     let _remaining: usize = "three";
  |                     -----   ^^^^^^^ expected `usize`, found `&str`
  |                     |
  |                     expected due to this

error: aborting due to 1 previous error

For more information about this error, try `rustc --explain E0308`.
"""


def test_panic_across_rust_versions() -> None:
    old = fingerprint("", _OLD, 101)
    new = fingerprint("", _NEW, 101)
    assert (old.kind, old.error_type, old.message, old.location) == (
        "rust",
        "panic",
        "missing item",
        ["src/main.rs"],
    )
    assert compare(old, new)[0] == Outcome.REPRODUCED
    changed = fingerprint("", _NEW.replace("missing item", "missing key"), 101)
    assert compare(old, changed)[0] == Outcome.SIMILAR


def test_cargo_test_prints_the_panic_on_stdout() -> None:
    output = """\
---- tests::load stdout ----

thread 'tests::load' panicked at <project>\\src\\main.rs:48:15:
missing item
stack backtrace:
   0: std::panicking::begin_panic
"""
    found = fingerprint(output, "error: test failed, to rerun pass `--lib`", 101)
    assert found == fingerprint("", _OLD, 101)


@pytest.mark.parametrize(
    "panic",
    [
        """\
thread 'main' panicked at 'assertion failed: `(left == right)`
  left: `2`,
 right: `3`', src/diff.rs:2:5
""",
        """\
thread 'main' (185758030) panicked at src/diff.rs:2:5:
assertion `left == right` failed
  left: 2
 right: 3
""",
    ],
)
def test_assertion_values_matter(panic: str) -> None:
    original = fingerprint("", panic, 101)
    changed = fingerprint("", panic.replace("3", "4"), 101)
    assert original.location == ["src/diff.rs"]
    assert compare(original, changed)[0] == Outcome.SIMILAR


def test_compiler_error_uses_the_first_diagnostic() -> None:
    found = fingerprint("", _ERROR, 1)
    assert (found.kind, found.error_type, found.message, found.location) == (
        "rust",
        "E0308",
        "mismatched types",
        ["src/wrong.rs"],
    )
    other = "error[E0425]: cannot find value `x` in this scope\n"
    assert fingerprint("", _ERROR + other, 1) == found
    missing = fingerprint("", other + "error: could not compile `demo`", 1)
    assert (missing.error_type, missing.location) == ("E0425", [])
    assert compare(found, missing)[0] == Outcome.DIFFERENT


@pytest.mark.parametrize("path", [r"C:\build folder\wrong.rs", "/build folder/wrong.rs"])
def test_absolute_paths_and_positions_are_not_part_of_the_identity(path: str) -> None:
    text = _ERROR.replace("src/wrong.rs:2:29", f"{path}:99:15")
    assert fingerprint("", text, 1).location == ["wrong.rs"]


@pytest.mark.parametrize(
    "message",
    [
        "error: build failed",
        "thread 'main' panicked at noon",
        "thread 'main' panicked at 'truncated",
        "error[42]: unknown",
    ],
)
def test_unrelated_output(message: str) -> None:
    assert fingerprint("", message, 1).kind == "generic"


@pytest.mark.parametrize(
    ("output", "version"),
    [
        ("rustc 1.59.0 (9d1b2106e 2022-02-23)", "1.59.0"),
        ("rustc 1.96.0-nightly (abc 2026-01-02)", "1.96.0-nightly"),
        ("no default toolchain configured", None),
        (None, None),
    ],
)
def test_rustc_and_manifests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output: str | None, version: str | None
) -> None:
    compiler = Path("/bin/rustc")
    probe = Mock(return_value=output)
    monkeypatch.setattr(rust, "find_tool", lambda name: compiler if name == "rustc" else None)
    monkeypatch.setattr(rust, "query", probe)
    target = Target(tmp_path, ["./rustc", "app.rs"], trusted=False)
    (tmp_path / "Cargo.toml").touch()
    (tmp_path / "Cargo.lock").touch()
    adapter = RustAdapter()
    assert adapter.detect(Target(tmp_path))
    found = adapter.collect(target)
    assert [(item.name, item.version) for item in found.runtimes] == [("rustc", version)]
    assert found.manifests == ["Cargo.toml", "Cargo.lock"]
    probe.assert_called_once_with([compiler, "--version"], environment={"RUSTUP_AUTO_INSTALL": "0"})


def test_cargo_without_rustc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rust, "find_tool", lambda _: None)
    adapter = RustAdapter()
    assert not adapter.detect(Target(tmp_path))
    assert adapter.detect(Target(tmp_path, ["rustc"]))
    cargo = Target(tmp_path, [r"C:\bin\cargo.exe", "test"])
    assert adapter.detect(cargo)
    (tmp_path / "Cargo.lock").touch()
    found = adapter.collect(cargo)
    assert found.runtimes[0].version is None
    assert found.manifests == ["Cargo.lock"]
