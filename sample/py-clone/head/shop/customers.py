"""Record clean-up."""

from __future__ import annotations


def clean_name(record: dict[str, str]) -> str:
    first = record.get("first", "").strip()
    last = record.get("last", "").strip()
    joined = f"{first} {last}".strip()
    return joined.title()


def clean_email(record: dict[str, str]) -> str:
    address = record.get("email", "").strip().lower()
    if "@" not in address:
        return ""
    local, _, domain = address.partition("@")
    return f"{local.split('+')[0]}@{domain}"


def clean_phone(record: dict[str, str]) -> str:
    digits = [char for char in record.get("phone", "") if char.isdigit()]
    while digits and digits[0] == "0":
        digits.pop(0)
    return "".join(digits[-10:])


def clean_address(record: dict[str, str]) -> list[str]:
    keys = ("street", "city", "region", "postcode", "country")
    parts = [record[key].strip() for key in keys if key in record]
    parts = [part for part in parts if part]
    return list(dict.fromkeys(parts))


def clean_tags(record: dict[str, str]) -> list[str]:
    raw = record.get("tags", "").replace(";", ",")
    unique = {tag.strip().lower() for tag in raw.split(",")}
    unique.discard("")
    return sorted(unique)


def clean_amount(record: dict[str, str]) -> int:
    text = record.get("amount", "0").replace(",", "").strip()
    whole, _, cents = text.partition(".")
    cents = (cents + "00")[:2]
    return int(whole or "0") * 100 + int(cents)


def clean_date(record: dict[str, str]) -> tuple[int, int, int]:
    year, month, day = (record.get("date") or "1970-01-01").split("-")
    clamped_month = min(12, max(1, int(month)))
    clamped_day = min(31, max(1, int(day)))
    return int(year), clamped_month, clamped_day


def clean_country(record: dict[str, str]) -> str:
    code = record.get("country", "").strip().upper()
    aliases = {"UK": "GB", "USA": "US"}
    code = aliases.get(code, code)
    if len(code) != 2 or not code.isalpha():
        return "ZZ"
    return code


def clean_score(record: dict[str, str]) -> float:
    try:
        value = float(record.get("score", "0") or "0")
    except ValueError:
        return 0.0
    bounded = min(100.0, max(0.0, value))
    return round(bounded / 100.0, 3)


def clean_language(record: dict[str, str]) -> str:
    tag = record.get("language", "").strip().replace("_", "-")
    primary, _, region = tag.partition("-")
    if not primary:
        return "und"
    if region:
        return f"{primary.lower()}-{region.upper()}"
    return primary.lower()


def clean_record(record: dict[str, str]) -> dict[str, object]:
    result: dict[str, object] = {}
    result["name"] = clean_name(record)
    result["email"] = clean_email(record)
    result["phone"] = clean_phone(record)
    result["address"] = clean_address(record)
    result["tags"] = clean_tags(record)
    result["amount"] = clean_amount(record)
    result["date"] = clean_date(record)
    result["country"] = clean_country(record)
    result["score"] = clean_score(record)
    result["language"] = clean_language(record)
    return result
