"""Allow invoking the Singularity OS CLI via ``python -m singularity``."""

from __future__ import annotations

from singularity.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
