"""Offline unit tests: no network beyond loopback, no Docker, no DNSid Local, no dnsid CLI.

`src/` and `scripts/` are put on the import path by `[tool.pytest.ini_options] pythonpath` in
pyproject.toml; this directory is added here so tests can import `helpers`.
"""
import sys
from pathlib import Path

HERE = str(Path(__file__).resolve().parent)
if HERE not in sys.path:
    sys.path.insert(0, HERE)
