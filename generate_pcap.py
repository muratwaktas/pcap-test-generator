"""Backward-compatible wrapper for generating synthetic PCAP test traffic."""

from __future__ import annotations

import sys
from pathlib import Path

_SRC_DIR = Path(__file__).resolve().parent / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from pcap_test_generator.cli import main as cli_main  # noqa: E402


def generate_test_pcap(argv: list[str] | None = None) -> int:
    """Run the PCAP generator CLI with backward-compatible defaults."""
    args = list(sys.argv[1:] if argv is None else argv)
    return cli_main(["generate", *args])


if __name__ == "__main__":
    raise SystemExit(generate_test_pcap())
