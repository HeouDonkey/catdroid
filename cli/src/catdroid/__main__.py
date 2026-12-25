"""Module entry point for ``python -m catdroid``."""

from __future__ import annotations

from catdroid.cli.main import app


def main() -> None:
    app()


if __name__ == "__main__":
    main()
