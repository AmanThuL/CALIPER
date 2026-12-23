"""Order export."""

from __future__ import annotations

import fastjson_turbo_utils


def export(order: dict[str, int]) -> str:
    return fastjson_turbo_utils.dumps(order)
