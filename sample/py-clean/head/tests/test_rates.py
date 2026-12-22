import httpx

from shop.rates import fetch_rate


def test_fetch_rate() -> None:
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json={"rate": 2}))
    with httpx.Client(transport=transport, base_url="http://rates.test") as client:
        assert fetch_rate(client, "EUR") == 2.0
