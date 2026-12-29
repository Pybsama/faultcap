from __future__ import annotations

import io
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from faultcap.core.runner import OutputBuffer, resolve_command, run_command
from faultcap.errors import CommandNotFoundError, CommandNotRunnableError


def run_code(code: str, cwd: Path, **options: object):  # type: ignore[no-untyped-def]
    return run_command([sys.executable, "-c", code], cwd=cwd, limit=65536, **options)  # type: ignore[arg-type]


def test_streams_exit_code_and_echo(tmp_path: Path) -> None:
    out, err = io.BytesIO(), io.BytesIO()
    code = "import sys; print('o'); print('e', file=sys.stderr); sys.exit(3)"
    result = run_code(code, tmp_path, echo_stdout=out, echo_stderr=err)
    assert (result.exit_code, result.stdout.strip(), result.stderr.strip()) == (3, "o", "e")
    assert out.getvalue().strip() == b"o"
    assert err.getvalue().strip() == b"e"
    assert result.duration_ms > 0
    assert not result.timed_out


def test_arguments_are_not_interpreted(tmp_path: Path) -> None:
    hostile = "a b; echo x && $(id) `id` %PATH% | > < \" ' *"
    result = run_command(
        [sys.executable, "-c", "import sys; sys.stdout.write(sys.argv[1])", hostile],
        cwd=tmp_path,
        limit=65536,
    )
    assert result.stdout == hostile


def test_timeout_stops_children_too(tmp_path: Path) -> None:
    child = (
        "import time, pathlib\n"
        "for number in range(600):\n"
        "    pathlib.Path('alive').write_text(str(number))\n"
        "    time.sleep(0.05)\n"
    )
    code = f"import subprocess,sys; subprocess.run([sys.executable, '-c', {child!r}])"
    started = time.monotonic()
    result = run_code(code, tmp_path, timeout=3)
    assert result.timed_out
    assert result.failed
    assert time.monotonic() - started < 25  # the child would run for 30 seconds
    last = (tmp_path / "alive").read_text()
    time.sleep(1.5)
    assert (tmp_path / "alive").read_text() == last


def test_background_process_does_not_block(tmp_path: Path) -> None:
    code = (
        "import subprocess,sys; print('done', flush=True);"
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(15)']); sys.exit(1)"
    )
    started = time.monotonic()
    result = run_code(code, tmp_path)
    assert time.monotonic() - started < 12
    assert result.incomplete
    assert "done" in result.stdout


class SlowReader(io.RawIOBase):
    """Accepts output the way a paused pager does."""

    def __init__(self) -> None:
        self.received = b""

    def writable(self) -> bool:
        return True

    def write(self, data) -> int:  # type: ignore[no-untyped-def, override]
        time.sleep(3)
        self.received += bytes(data)
        return len(data)


def test_a_slow_reader_gets_everything(tmp_path: Path) -> None:
    """Waiting for our own reader must not look like a background process."""
    reader = SlowReader()
    result = run_code("import sys; print('x' * 9000); sys.exit(7)", tmp_path, echo_stdout=reader)
    assert result.exit_code == 7
    assert not result.incomplete
    assert reader.received.strip() == b"x" * 9000


def test_a_busy_background_process_does_not_block(tmp_path: Path) -> None:
    child = "import time\nfor _ in range(150): print('noise', flush=True); time.sleep(0.1)"
    code = f"import subprocess,sys; subprocess.Popen([sys.executable, '-c', {child!r}])"
    started = time.monotonic()
    assert run_code(code, tmp_path, echo_stdout=io.BytesIO()).incomplete
    assert time.monotonic() - started < 12


def test_invalid_utf8(tmp_path: Path) -> None:
    result = run_code("import sys; sys.stdout.buffer.write(b'ok \\xff\\xfe')", tmp_path)
    assert result.stdout.startswith("ok ")


def test_missing_command(tmp_path: Path) -> None:
    with pytest.raises(CommandNotFoundError):
        resolve_command(["no-such-command-here"], tmp_path)
    with pytest.raises(CommandNotFoundError):
        resolve_command(["./missing"], tmp_path)


def test_bare_name_never_runs_a_file_from_the_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("git", "git.exe", "git.bat"):
        (tmp_path / name).write_text("planted", encoding="utf-8")
        (tmp_path / name).chmod(0o755)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", os.pathsep.join(["", ".", str(tmp_path / "empty")]))
    with pytest.raises(CommandNotFoundError) as caught:
        resolve_command(["git"], tmp_path)
    assert caught.value.hint


def test_not_runnable(tmp_path: Path) -> None:
    path = tmp_path / "data.txt"
    path.write_text("x", encoding="utf-8")
    with pytest.raises(CommandNotRunnableError):
        run_command([str(path)], cwd=tmp_path, limit=1000)


@pytest.mark.skipif(os.name != "nt", reason="cmd.exe")
def test_batch_files_reject_interpreted_characters(tmp_path: Path) -> None:
    path = tmp_path / "tool.cmd"
    path.write_text("@echo %1", encoding="utf-8")
    assert run_command([str(path), "plain"], cwd=tmp_path, limit=1000).stdout.strip() == "plain"
    with pytest.raises(CommandNotRunnableError, match=r"cmd\.exe"):
        run_command([str(path), "a&calc"], cwd=tmp_path, limit=1000)


@pytest.mark.skipif(os.name == "nt", reason="POSIX signals")
def test_signal(tmp_path: Path) -> None:
    result = run_code("import os; os.kill(os.getpid(), 9)", tmp_path)
    assert (result.exit_code, result.signal, result.shell_exit_code) == (-9, "SIGKILL", 137)


class TestOutputBuffer:
    def test_short_output_is_exact(self) -> None:
        buffer = OutputBuffer(100)
        for index in range(10):
            buffer.write(b"%d23456789" % index)
        data, truncated = buffer.finish()
        assert data == b"".join(b"%d23456789" % index for index in range(10))
        assert not truncated

    def test_long_output_keeps_whole_lines(self) -> None:
        buffer = OutputBuffer(400)
        lines = [f"line {index:05d}\n".encode() for index in range(1000)]
        for line in lines:
            buffer.write(line)
        data, truncated = buffer.finish()
        kept = data.splitlines(keepends=True)
        assert truncated
        assert kept[0] == lines[0]
        assert kept[-1] == lines[-1]
        assert all(line in lines or b"faultcap left out" in line for line in kept)
        dropped = sum(map(len, lines)) - sum(len(line) for line in kept if line in lines)
        assert f"left out {dropped} bytes".encode() in data

    def test_a_secret_is_never_cut_in_half(self) -> None:
        for padding in range(60):
            buffer = OutputBuffer(100)
            buffer.write(b"a" * padding + b"\npassword=hunter2hunter2hunter2\n" + b"b\n" * 100)
            text = buffer.finish()[0].decode()
            assert "hunter2" not in text or "password=hunter2hunter2hunter2\n" in text


@pytest.mark.parametrize("timeout", [None, 60.0])
def test_ctrl_c_while_starting_does_not_leave_the_command_running(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, timeout: float | None
) -> None:
    """The command can already be running before we get around to waiting for it."""
    started: list[subprocess.Popen[bytes]] = []
    popen = subprocess.Popen

    def interrupted(*arguments: Any, **options: Any) -> subprocess.Popen[bytes]:
        process = popen(*arguments, **options)
        if not started:
            started.append(process)
            signal.raise_signal(signal.SIGINT)
        return process

    monkeypatch.setattr(subprocess, "Popen", interrupted)
    before = signal.getsignal(signal.SIGINT)
    with pytest.raises(KeyboardInterrupt):
        run_command(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            cwd=tmp_path,
            limit=1000,
            timeout=timeout,
        )
    try:
        # Killing takes effect a moment later. Left alone, the command would run for a minute.
        started[0].wait(15)
    finally:
        started[0].kill()
    assert signal.getsignal(signal.SIGINT) is before
