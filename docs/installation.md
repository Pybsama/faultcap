# Installation

Faultcap needs Python 3.11 or newer. It installs as a separate tool, so it does not have to share
an environment with the project you are debugging, or even its Python version.

## Install a release

```console
pipx install https://github.com/wolf32b/faultcap/releases/download/v0.1.1/faultcap-0.1.1-py3-none-any.whl
```

With uv:

```console
uv tool install https://github.com/wolf32b/faultcap/releases/download/v0.1.1/faultcap-0.1.1-py3-none-any.whl
```

`pip install` with the same address works inside any virtual environment.

Faultcap is not on PyPI yet. If you find a package with this name there before this page says
otherwise, it is not ours.

## Check the download

Each release has a `SHA256SUMS` file. Download it next to the wheel and run
`sha256sum --check --ignore-missing SHA256SUMS`, or in PowerShell compare it with
`Get-FileHash faultcap-0.1.1-py3-none-any.whl`.

## Install the development version

```console
pipx install git+https://github.com/wolf32b/faultcap
```

## Check that it works

```console
faultcap doctor
```

This shows the system, the project it detects here and the result of a redaction self-test.

## Remove it

```console
pipx uninstall faultcap
```

Faultcap keeps no files of its own. Only reports you made and any `faultcap.toml` remain.
