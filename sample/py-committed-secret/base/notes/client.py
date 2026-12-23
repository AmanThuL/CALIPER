"""Release notes from GitHub."""

from __future__ import annotations

import os


def headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}"}
