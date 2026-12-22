from shop.checksum import checksum


def test_checksum() -> None:
    assert checksum("abc") == 294
