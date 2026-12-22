"""``uv run python build_tools/install_engines.py``: same as ``uv run install-engines``."""

from caliper.engines.install import main

if __name__ == "__main__":
    raise SystemExit(main())
