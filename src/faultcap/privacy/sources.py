"""Find local secret values, only so that they can be removed from a report."""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Iterable, Mapping
from pathlib import Path

from faultcap.privacy.redactor import is_sensitive_name

_MAX_DOTENV_BYTES = 1_000_000
_DOTENV_ENTRY = re.compile(
    r"^[ \t]*(?:export[ \t]+)?(?P<name>[A-Za-z_][\w.\-]*)[ \t]*=[ \t]*"
    r"(?:\"(?P<double>(?:[^\"\\]|\\.)*)\"|'(?P<single>[^']*)'|`(?P<tick>[^`]*)`|(?P<bare>[^\r\n]*))",
    re.M | re.S,
)

# "PWD" means "password" in names such as DB_PWD, but not in these two.
_SHELL_FOLDERS = frozenset({"PWD", "OLDPWD"})

SENSITIVE_FILES: tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.env",
    ".envrc",
    ".git-credentials",
    ".htpasswd",
    ".netrc",
    "_netrc",
    ".npmrc",
    ".pgpass",
    ".pypirc",
    ".yarnrc.yml",
    "*.jks",
    "*.kdbx",
    "*.key",
    "*.keystore",
    "*.p12",
    "*.pem",
    "*.pfx",
    "*.ppk",
    "*.tfstate",
    "*.tfvars",
    "credentials",
    "credentials.*",
    "id_dsa*",
    "id_ecdsa*",
    "id_ed25519*",
    "id_rsa*",
    "kubeconfig",
    "secrets.*",
)


def is_sensitive_file(path: Path, extra: Iterable[str] = ()) -> bool:
    name = path.name.lower()
    return any(fnmatch.fnmatch(name, pattern.lower()) for pattern in (*SENSITIVE_FILES, *extra))


def _is_shell_folder(name: str, value: str) -> bool:
    """Whether this is the current or previous folder, which shells export after ``cd``."""
    if name not in _SHELL_FOLDERS:
        return False
    try:
        return Path(value).is_absolute() and Path(value).is_dir()
    except (OSError, ValueError):
        return False


def environment_secrets(environment: Mapping[str, str]) -> set[str]:
    return {
        value
        for name, value in environment.items()
        if value and is_sensitive_name(name) and not _is_shell_folder(name, value)
    }


def _dotenv_values(match: re.Match[str]) -> set[str]:
    """Every way in which common loaders would read the entry."""
    if (double := match.group("double")) is not None:
        plain = re.sub(r"\\(.)", r"\1", double, flags=re.S)
        return {double, plain, double.replace("\\n", "\n")}
    for group in ("single", "tick"):
        if (quoted := match.group(group)) is not None:
            return {quoted}
    bare = match.group("bare").strip()
    # An unquoted value may be followed by a comment.
    return {bare, re.split(r"\s+#", bare, maxsplit=1)[0]}


def dotenv_secrets(directories: Iterable[Path]) -> set[str]:
    """Read secret values from .env files next to the project."""
    found: set[str] = set()
    for directory in dict.fromkeys(directories):
        try:
            candidates = [
                item
                for item in directory.iterdir()
                if (item.name == ".env" or item.name.startswith(".env."))
                and item.is_file()
                and item.stat().st_size <= _MAX_DOTENV_BYTES
            ]
        except OSError:
            continue
        for path in candidates:
            try:
                text = path.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                continue
            for match in _DOTENV_ENTRY.finditer(text):
                if is_sensitive_name(match.group("name")):
                    found |= _dotenv_values(match)
    found.discard("")
    return found
