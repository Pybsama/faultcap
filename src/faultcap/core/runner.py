"""Run a command without a shell, showing its output while keeping a copy."""

from __future__ import annotations

import contextlib
import locale
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import FrameType
from typing import IO, Any, BinaryIO

from faultcap.collectors.tools import find_tool
from faultcap.errors import CommandNotFoundError, CommandNotRunnableError

_CHUNK = 65536
# How long to wait for a background process that still holds the pipes open.
_DRAIN_SECONDS = 2.0
_BATCH_UNSAFE = set('&|<>^%!"\r\n')


class OutputBuffer:
    """Keep the beginning and end of a stream within a fixed amount of memory."""

    def __init__(self, limit: int) -> None:
        self._head_limit = limit // 4
        self._tail_limit = limit - self._head_limit
        self._head = bytearray()
        self._tail = bytearray()
        self._lock = threading.Lock()
        self.total = 0

    def write(self, data: bytes) -> None:
        with self._lock:
            self.total += len(data)
            room = self._head_limit - len(self._head)
            if room > 0:
                self._head += data[:room]
                data = data[room:]
            self._tail += data
            if len(self._tail) > 2 * self._tail_limit:
                del self._tail[: -self._tail_limit]

    def finish(self) -> tuple[bytes, bool]:
        """Return the kept bytes and whether anything was dropped.

        Partial lines at the cut are removed, because half of a secret would no
        longer be recognised as one.
        """
        with self._lock:
            head, tail = bytes(self._head), bytes(self._tail)
        if self.total <= self._head_limit + self._tail_limit:
            return head + tail, False
        tail = tail[-self._tail_limit :]
        head = head[: head.rfind(b"\n") + 1]
        newline = tail.find(b"\n")
        tail = tail[newline + 1 :] if newline >= 0 else b""
        dropped = self.total - len(head) - len(tail)
        return head + f"[... faultcap left out {dropped} bytes ...]\n".encode() + tail, True


@dataclass(frozen=True)
class RunResult:
    argv: list[str]
    exit_code: int
    signal: str | None
    timed_out: bool
    duration_ms: int
    stdout: str
    stderr: str
    stdout_bytes: int
    stderr_bytes: int
    stdout_truncated: bool
    stderr_truncated: bool
    incomplete: bool
    """A background process kept the output open after the command ended."""

    @property
    def failed(self) -> bool:
        # A stopped command can still report success, for example through a launcher.
        return self.timed_out or self.exit_code != 0

    @property
    def shell_exit_code(self) -> int:
        """The code to exit with, using the conventions of shells and ``timeout``."""
        if self.timed_out:
            return 124
        if self.exit_code < 0 and os.name != "nt":
            return 128 - self.exit_code
        return self.exit_code


def decode(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        encoding = locale.getpreferredencoding(False)
        if encoding.lower().replace("-", "") != "utf8":
            with contextlib.suppress(UnicodeDecodeError, LookupError):
                return data.decode(encoding)
        return data.decode("utf-8", "replace")


def resolve_command(argv: Sequence[str], cwd: Path) -> Path:
    """Find the program. A bare name is looked up on PATH only, on every system."""
    name = argv[0]
    if not name:
        raise CommandNotFoundError("The command is empty.")
    if Path(name).name == name:
        found = find_tool(name)
        if found is None:
            hint = None
            if (cwd / name).is_file():
                hint = f"To run the file in this directory, use .{os.sep}{name}"
            raise CommandNotFoundError(f"Command not found: {name}", hint=hint)
        return found
    path = cwd / name
    suffixes = [""]
    if os.name == "nt" and not path.suffix:
        suffixes += [".exe", ".cmd", ".bat"]
    for suffix in suffixes:
        candidate = path.with_name(path.name + suffix)
        if candidate.is_file():
            return candidate
    raise CommandNotFoundError(f"Command not found: {name}")


def _check_batch(executable: Path, argv: Sequence[str]) -> None:
    """Windows hands batch files to cmd.exe, which would interpret their arguments."""
    if os.name != "nt" or executable.suffix.lower() not in {".bat", ".cmd"}:
        return
    if any(_BATCH_UNSAFE & set(argument) for argument in argv[1:]):
        raise CommandNotRunnableError(
            f"{executable.name} is a batch file, and an argument contains a character that "
            'cmd.exe would interpret (& | < > ^ % ! " or a line break).',
            hint="Call the underlying program directly, for example node instead of npm.",
        )


class _Copier(threading.Thread):
    """Copies one stream to a buffer and, as it arrives, to our own output."""

    def __init__(self, source: IO[bytes], buffer: OutputBuffer, echo: BinaryIO | None) -> None:
        super().__init__(daemon=True)
        self._source = source
        self._buffer = buffer
        # Unbuffered, because a thread stuck inside a buffered write would hold a
        # lock that Python needs when it exits.
        self._echo: BinaryIO | None = getattr(echo, "raw", echo)
        self._write_started: float | None = None
        self._write_seconds = 0.0

    def seconds_waiting_for_us(self) -> float:
        """Time spent on whoever reads our output, including a write in progress."""
        started = self._write_started
        return self._write_seconds + (time.monotonic() - started if started else 0.0)

    def run(self) -> None:
        descriptor = self._source.fileno()
        while True:
            try:
                data = os.read(descriptor, _CHUNK)
            except OSError:
                return
            if not data:
                return
            self._buffer.write(data)
            if self._echo is not None:
                self._write_started = time.monotonic()
                self._write(self._echo, data)
                self._write_seconds += time.monotonic() - self._write_started
                self._write_started = None

    def _write(self, echo: BinaryIO, data: bytes) -> None:
        view = memoryview(data)
        try:
            while view:
                written: int | None = echo.write(view)
                if written is None:  # a non-blocking pipe that is full
                    time.sleep(0.01)
                else:
                    view = view[written:]
        except (OSError, ValueError):
            self._echo = None  # the reader went away; keep capturing


def _drain(copiers: Sequence[_Copier]) -> bool:
    """Wait for remaining output. Returns False if something keeps the pipes open.

    Only a background process can keep a pipe open after the command has ended.
    Time that our own slow reader takes, such as a pager, does not count.
    """
    start = time.monotonic()
    before = [copier.seconds_waiting_for_us() for copier in copiers]
    while any(copier.is_alive() for copier in copiers):
        elapsed = time.monotonic() - start
        if all(
            not copier.is_alive()
            or elapsed - (copier.seconds_waiting_for_us() - earlier) > _DRAIN_SECONDS
            for copier, earlier in zip(copiers, before, strict=True)
        ):
            return False
        for copier in copiers:
            copier.join(0.05)
    return True


def _kill_tree(process: subprocess.Popen[bytes]) -> None:
    if sys.platform == "win32":
        taskkill = Path(os.environ.get("SYSTEMROOT", r"C:\Windows"), "System32", "taskkill.exe")
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            subprocess.run(
                [str(taskkill), "/T", "/F", "/PID", str(process.pid)],
                capture_output=True,
                timeout=10,
                check=False,
            )
    else:
        with contextlib.suppress(OSError):
            os.killpg(process.pid, signal.SIGKILL)
    with contextlib.suppress(OSError):
        process.kill()


def _wait(process: subprocess.Popen[bytes], deadline: float | None) -> bool:
    """Wait in short steps, so Ctrl-C works on Windows. Returns False on timeout."""
    while True:
        step = 0.25
        if deadline is not None:
            step = min(step, deadline - time.monotonic())
            if step <= 0:
                return False
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(step)
            return True


class _HeldInterrupt:
    """Delays Ctrl-C until ``release``.

    Without it, an interrupt that arrives while the command is being started would
    end us before anything is ready to pass it on, and leave the command running.
    """

    def __init__(self) -> None:
        self._pending = False
        self._previous: Callable[[int, FrameType | None], Any] | None = None
        if threading.current_thread() is threading.main_thread():
            previous = signal.getsignal(signal.SIGINT)
            if callable(previous):  # not ignored, and not set outside Python
                self._previous = previous
                signal.signal(signal.SIGINT, self._remember)

    def _remember(self, _number: int, _frame: FrameType | None) -> None:
        self._pending = True

    def release(self) -> None:
        """Restore the handler, and let it deal with an interrupt that arrived."""
        if self._previous is not None:
            signal.signal(signal.SIGINT, self._previous)
            if self._pending:
                self._pending = False
                signal.raise_signal(signal.SIGINT)


def _signal_name(code: int) -> str | None:
    if os.name == "nt":
        # Crashes appear as NTSTATUS values.
        return f"0x{code:08X}" if code >= 0xC0000000 else None
    if code >= 0:
        return None
    try:
        return signal.Signals(-code).name
    except ValueError:
        return f"signal {-code}"


def run_command(
    argv: Sequence[str],
    *,
    cwd: Path,
    limit: int,
    timeout: float | None = None,
    echo_stdout: BinaryIO | None = None,
    echo_stderr: BinaryIO | None = None,
) -> RunResult:
    """Run ``argv`` in ``cwd`` with the current environment and standard input."""
    executable = resolve_command(argv, cwd)
    _check_batch(executable, argv)
    started = time.monotonic()
    interrupt = _HeldInterrupt()
    try:
        process = subprocess.Popen(
            [str(executable), *argv[1:]] if os.name == "nt" else list(argv),
            executable=None if os.name == "nt" else str(executable),
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            # A new session lets a timeout stop child processes too, but detaches
            # the command from the terminal, so it is only used with a timeout.
            start_new_session=timeout is not None and os.name != "nt",
        )
    except (OSError, ValueError) as error:
        interrupt.release()
        reason = getattr(error, "strerror", None) or str(error)
        raise CommandNotRunnableError(f"Cannot run {argv[0]}: {reason}") from error

    buffers = OutputBuffer(limit), OutputBuffer(limit)
    timed_out = False
    try:
        interrupt.release()
        if process.stdout is None or process.stderr is None:  # pragma: no cover
            raise CommandNotRunnableError("The command's output could not be captured.")
        copiers = [
            _Copier(process.stdout, buffers[0], echo_stdout),
            _Copier(process.stderr, buffers[1], echo_stderr),
        ]
        for copier in copiers:
            copier.start()
        if not _wait(process, started + timeout if timeout is not None else None):
            timed_out = True
            _kill_tree(process)
            process.wait()
    except KeyboardInterrupt:
        # The terminal already interrupted the command, unless it has its own session.
        if sys.platform != "win32" and timeout is not None:
            with contextlib.suppress(OSError):
                os.killpg(process.pid, signal.SIGINT)
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(5)
        if process.poll() is None or timeout is not None:
            _kill_tree(process)
        raise
    duration = time.monotonic() - started

    incomplete = not _drain(copiers)
    if not incomplete:
        process.stdout.close()
        process.stderr.close()

    (stdout, stdout_cut), (stderr, stderr_cut) = (buffer.finish() for buffer in buffers)
    code = process.returncode
    return RunResult(
        argv=list(argv),
        # Windows codes are unsigned 32-bit; exit() needs the signed form.
        exit_code=code - 2**32 if os.name == "nt" and code >= 2**31 else code,
        signal=_signal_name(code),
        timed_out=timed_out,
        duration_ms=round(duration * 1000),
        stdout=decode(stdout),
        stderr=decode(stderr),
        stdout_bytes=buffers[0].total,
        stderr_bytes=buffers[1].total,
        stdout_truncated=stdout_cut,
        stderr_truncated=stderr_cut,
        incomplete=incomplete,
    )
