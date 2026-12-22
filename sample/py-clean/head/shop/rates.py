"""Exchange rates."""

from __future__ import annotations

import httpx


def fetch_rate(client: httpx.Client, currency: str) -> float:
    response = client.get("/rates", params={"currency": currency})
    response.raise_for_status()
    return float(response.json()["rate"])
