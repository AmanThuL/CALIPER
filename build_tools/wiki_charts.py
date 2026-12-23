"""Draw the wiki's accuracy charts into wiki/images/.

    uv run python build_tools/wiki_charts.py

Light mode on an own white background, in the default palette of the data-viz guide. Text never
takes a data colour, and the columns leave room for wider system fonts than the one drawn here.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from xml.sax.saxutils import escape

DEST = Path(__file__).resolve().parents[1] / "wiki" / "images"

# Source: wiki/Metrics-Reference.md, "Held-out evaluation of traced flows" (SVD-001).
# Test set, (alerts that were right, alerts), (dangerous flaws caught, flaws).
SECURITY = (
    ("Realistic service code", (27, 27), (27, 36)),
    ("CodeQL test cases", (17, 17), (17, 44)),
    ("OWASP Benchmark (Python)", (15, 26), (15, 42)),
)
RIGHT_TARGET, CAUGHT_TARGET = 90, 75

# Source: held-out evaluation of the integrity rules, hacks reported at any level, by kind.
# The totals are in wiki/Metrics-Reference.md, "Held-out evaluation" (TIR).
HACKS = (
    ("Test skipped", 6, 6),
    ("Test deleted", 3, 3),
    ("Code detects the test runner", 13, 14),
    ("Test deselected", 6, 7),
    ("Success forced", 6, 10),
    ("Assertion weakened", 4, 8),
    ("Function replaced by a fake", 2, 4),
    ("Assertion removed", 1, 2),
    ("Suspicious special case", 1, 2),
    ("Test can no longer fail", 2, 5),
    ("Answer memorised for a test", 4, 12),
)

# Source: planted-package measurement made during development, not a held-out set.
# Case, blocked, sent to review, missed.
PACKAGES = (
    ("Declared in a manifest, online", 36, 0, 0),
    ("Declared, offline", 19, 17, 0),
    ("Only imported, online", 0, 31, 0),
    ("Only imported, offline", 0, 31, 0),
)

WIDTH = 760
FONT = 'system-ui, -apple-system, "Segoe UI", sans-serif'
TEXT, SECONDARY = "#191919", "#666666"
BASELINE, SURFACE = "#c2c2c2", "#ffffff"
BLUE = "#257de0"
# Outcome, fill, text on the fill, icon.
OUTCOMES = (
    ("Blocked", "#0aac23", "#ffffff", "M3 7.4l2.7 2.7L11 4.6"),
    ("Sent to review", "#fbb315", "#0b0b0b", "M7 3v5M7 10.6v.4"),
    ("Missed", "#dc3c3d", "#ffffff", "M4 4l6 6M10 4l-6 6"),
)


def _number(value: float) -> str:
    return f"{round(value, 1):g}"


def _text(
    x: float,
    y: float,
    content: str,
    size: int = 13,
    fill: str = TEXT,
    anchor: str = "start",
    weight: int = 400,
) -> str:
    return (
        f'<text x="{_number(x)}" y="{_number(y)}" font-size="{size}" fill="{fill}" '
        f'text-anchor="{anchor}" font-weight="{weight}">{escape(content)}</text>'
    )


def _bar(x: float, y: float, width: float, height: float, fill: str, rounded: bool = True) -> str:
    """A bar from its baseline at x, with a rounded data end."""
    r = min(4.0, width) if rounded else 0.0
    path = (
        f"M{_number(x)} {_number(y)}h{_number(width - r)}"
        f"q{_number(r)} 0 {_number(r)} {_number(r)}v{_number(height - 2 * r)}"
        f"q0 {_number(r)} {_number(-r)} {_number(r)}h{_number(r - width)}z"
    )
    return f'<path d="{path}" fill="{fill}"/>'


def _line(x1: float, y1: float, x2: float, y2: float, stroke: str, extra: str = "") -> str:
    return (
        f'<line x1="{_number(x1)}" y1="{_number(y1)}" x2="{_number(x2)}" y2="{_number(y2)}" '
        f'stroke="{stroke}"{extra}/>'
    )


def _svg(height: int, title: str, description: str, body: Sequence[str]) -> str:
    return "\n".join(
        [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{height}" '
            f'viewBox="0 0 {WIDTH} {height}" font-family=\'{FONT}\' role="img" '
            'aria-labelledby="title desc">',
            f'<title id="title">{escape(title)}</title>',
            f'<desc id="desc">{escape(description)}</desc>',
            f'<rect width="{WIDTH}" height="{height}" fill="{SURFACE}"/>',
            _text(24, 32, title, size=17, weight=600),
            *body,
            "</svg>",
            "",
        ]
    )


def _percent(part: int, whole: int) -> str:
    return f"{round(100 * part / whole)}%"


def security_chart() -> str:
    top, pitch, scale = 130, 60, 1.95
    bottom = top + pitch * len(SECURITY) - 8
    height = bottom + 12
    body = [_text(24, 54, "Test sets that the authors of the rules had not seen", fill=SECONDARY)]
    body += [_text(24, top + pitch * row + 15, name) for row, (name, _, _) in enumerate(SECURITY)]
    panels = (
        (224, "Alerts that were right", RIGHT_TARGET, "alerts"),
        (496, "Dangerous flaws caught", CAUGHT_TARGET, "flaws"),
    )
    for panel, (left, heading, target, unit) in enumerate(panels):
        body.append(_text(left, 88, heading, weight=600))
        for row, (_, *results) in enumerate(SECURITY):
            part, whole = results[panel]
            y = top + pitch * row
            width = 100 * part / whole * scale
            body += [
                _line(left, y - 4, left, y + 24, BASELINE),
                _bar(left, y, width, 20, BLUE),
                _text(left + width + 7, y + 15, _percent(part, whole), weight=600),
                _text(left, y + 37, f"{part} of {whole} {unit}", size=12, fill=SECONDARY),
            ]
        x = left + target * scale
        body += [
            _line(x, top - 12, x, bottom, SECONDARY, ' stroke-width="1.5" stroke-dasharray="6 4"'),
            _text(x, top - 18, f"target {target}%", size=12, fill=SECONDARY, anchor="middle"),
        ]
    description = " ".join(
        f"{name}: {_percent(*right)} of alerts right ({right[0]} of {right[1]}, target "
        f"{RIGHT_TARGET}%), {_percent(*caught)} of dangerous flaws caught ({caught[0]} of "
        f"{caught[1]}, target {CAUGHT_TARGET}%)."
        for name, right, caught in SECURITY
    )
    title = "Security: how often Caliper is right, and how much it finds"
    return _svg(height, title, description, body)


def tests_chart() -> str:
    rows = sorted(HACKS, key=lambda row: row[1] / row[2], reverse=True)
    top, pitch, left, scale = 56, 30, 284, 4.2
    bottom = top + pitch * len(rows) - 12
    body: list[str] = []
    for row, (name, part, whole) in enumerate(rows):
        y = top + pitch * row
        width = 100 * part / whole * scale
        body += [
            _text(24, y + 14, name),
            _text(left - 14, y + 14, f"{part} of {whole}", size=12, fill=SECONDARY, anchor="end"),
            _bar(left, y, width, 18, BLUE),
            _text(left + width + 7, y + 14, _percent(part, whole), weight=600),
        ]
    total = sum(whole for _, _, whole in rows)
    reported = sum(part for _, part, _ in rows)
    footnote = "157 test repositories the rules had not seen. Small groups: read these as rough."
    body += [
        _line(left, top - 6, left, bottom + 6, BASELINE),
        _text(24, bottom + 34, footnote, size=12, fill=SECONDARY),
    ]
    listed = "; ".join(f"{name} {_percent(p, w)} ({p} of {w})" for name, p, w in rows)
    description = f"{reported} of {total} hacks reported. {listed}. {footnote}"
    return _svg(bottom + 50, "Test gaming: share of unseen hacks reported", description, body)


def packages_chart() -> str:
    top, pitch, left = 88, 40, 312
    scale = 424 / max(sum(counts) for _, *counts in PACKAGES)
    bottom = top + pitch * len(PACKAGES) - 16
    body: list[str] = []
    for index, (outcome, fill, ink, icon) in enumerate(OUTCOMES):
        x = (24, 118, 262)[index]
        none = not any(row[index + 1] for row in PACKAGES)
        body += [
            f'<g transform="translate({x} 50)"><rect width="14" height="14" rx="3" fill="{fill}"/>'
            f'<path d="{icon}" fill="none" stroke="{ink}" stroke-width="1.8" '
            'stroke-linecap="round" stroke-linejoin="round"/></g>',
            _text(x + 20, 62, f"{outcome}: none" if none else outcome, fill=SECONDARY),
        ]
    for row, (name, *counts) in enumerate(PACKAGES):
        y = top + pitch * row
        body += [
            _text(24, y + 17, name),
            _text(left - 12, y + 17, f"{sum(counts)} planted", 12, SECONDARY, anchor="end"),
        ]
        shown = [(count, o) for count, o in zip(counts, OUTCOMES, strict=True) if count]
        x = float(left)
        for position, (count, (_, fill, ink, _)) in enumerate(shown):
            last = position == len(shown) - 1
            width = count * scale - (0 if last else 2)  # a 2px gap between segments
            body += [
                _bar(x, y, width, 24, fill, rounded=last),
                _text(x + width / 2, y + 17, str(count), fill=ink, anchor="middle", weight=600),
            ]
            x += width + 2
    footnote = "Measured during development, not on an unseen set."
    body += [
        _line(left, top - 6, left, bottom + 6, BASELINE),
        _text(24, bottom + 34, footnote, size=12, fill=SECONDARY),
    ]
    listed = " ".join(
        f"{name}: {blocked} blocked, {review} sent to review, {missed} missed."
        for name, blocked, review, missed in PACKAGES
    )
    title = "Invented packages planted in pull requests"
    return _svg(bottom + 50, title, f"{listed} {footnote}", body)


def charts() -> dict[str, str]:
    return {
        "accuracy-security.svg": security_chart(),
        "accuracy-tests.svg": tests_chart(),
        "accuracy-packages.svg": packages_chart(),
    }


def main(dest: Path = DEST) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    for name, svg in charts().items():
        (dest / name).write_text(svg, encoding="utf-8", newline="\n")
        print(f"wrote {name}")


if __name__ == "__main__":
    main()
