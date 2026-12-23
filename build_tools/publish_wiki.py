"""Check wiki/ and publish it to the repository's GitHub wiki.

    uv run python build_tools/publish_wiki.py --check   # links, images, anchors, sidebar, mermaid
    uv run python build_tools/publish_wiki.py           # show what publishing would change
    uv run python build_tools/publish_wiki.py --push    # publish

Pages link each other as `Page-Name.md`, so that they work in the repository. The published copy
links `Page-Name`, and files outside wiki/ on github.com. Wiki pages that are not in wiki/ are kept.
"""

from __future__ import annotations

import argparse
import html
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, unquote

ROOT = Path(__file__).resolve().parents[1]
SIDEBAR = "_Sidebar.md"
BAD_IN_NAME = set('\\/:*?"<>|#')
DIAGRAMS = frozenset(
    re.split(
        r"\s+",
        """graph flowchart sequenceDiagram classDiagram classDiagram-v2 stateDiagram stateDiagram-v2
        erDiagram journey gantt pie quadrantChart requirementDiagram gitGraph C4Context C4Container
        C4Component C4Dynamic C4Deployment mindmap timeline zenuml sankey sankey-beta xychart
        xychart-beta block block-beta packet packet-beta kanban architecture-beta radar-beta
        treemap-beta""",
    )
)
FENCE = re.compile(r"[ \t>]*(?:(?:[-*+]|\d+[.)]) +)?(`{3,}|~{3,})[ \t]*([^`]*?)\s*$")
COMMENT_OR_CODE = re.compile(
    r"(?P<comment><!--.*?-->)|(?<![\\`])(?P<ticks>`+)(?!`)(?:(?!\n[ \t]*\n).)+?(?<!`)(?P=ticks)(?!`)",
    re.DOTALL,
)
REFERENCE = re.compile(r"^ {0,3}\[(?!\^)[^\]\n]+\]:[ \t]*<?([^>\s]+)", re.MULTILINE)
TAG = re.compile(r"<(?:a|img|source|video)\b[^<>]*>", re.IGNORECASE)
ATTRIBUTE = re.compile(r"""\s(src|href)\s*=\s*(["'])(.*?)\2""", re.IGNORECASE)
HTML_ANCHOR = re.compile(r"""<\w+\b[^<>]*?\s(?:id|name)\s*=\s*["']([^"']+)["']""")
ATX = re.compile(r" {0,3}(?:> ?)*#{1,6}[ \t]+(.*?)(?:[ \t]+#+)?\s*$")
UNDERLINE = re.compile(r" {0,3}(?:=+|-+)\s*$")
NOT_PARAGRAPH = re.compile(r"\s*(?:$|#|>|\||[-*+] |\d+[.)] )")
EXTERNAL = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*:|//")


@dataclass(frozen=True)
class Link:
    start: int  # where the target stands in the page
    end: int
    target: str
    image: bool


@dataclass(frozen=True)
class Page:
    text: str
    prose: str  # text with code and comments blanked, at the same offsets
    anchors: frozenset[str]
    diagrams: tuple[tuple[int, str], ...]  # line number and body of each mermaid block


def _blank(text: str) -> str:
    return re.sub(r"[^\n]", " ", text)


def slug(heading: str) -> str:
    """The anchor GitHub gives a heading, before numbering duplicates."""
    text = re.sub(r"!\[[^\]]*\]\([^)]*\)", "", heading)
    text = re.sub(r"\[((?:[^\[\]]|\[[^\]]*\])*)\](?:\([^)]*\)|\[[^\]]*\])", r"\1", text)
    parts = re.split(r"(`+)(.+?)\1", text)  # plain, ticks, code, plain, ...
    for i in range(0, len(parts), 3):
        plain = re.sub(r"<[^>]*>", "", parts[i])
        plain = re.sub(r"(?<!\w)(_{1,3})(?=\S)(.+?)(?<=\S)\1(?!\w)", r"\2", plain)
        parts[i] = html.unescape(plain)
    text = "".join(part for i, part in enumerate(parts) if i % 3 != 1).strip().lower()
    return re.sub(r"[^\w\- ]", "", text).replace(" ", "-")


def _anchors(visible: str) -> frozenset[str]:
    seen: dict[str, int] = {}
    previous = ""
    for line in visible.split("\n"):
        heading = None
        if match := ATX.match(line):
            heading = match[1]
        elif UNDERLINE.match(line) and not NOT_PARAGRAPH.match(previous):
            heading = previous.strip()
        previous = line
        if heading is None:
            continue
        base = anchor = slug(heading)
        while anchor in seen:
            seen[base] += 1
            anchor = f"{base}-{seen[base]}"
        seen[anchor] = 0
    explicit = HTML_ANCHOR.findall(COMMENT_OR_CODE.sub(lambda m: _blank(m[0]), visible))
    return frozenset(seen).union(explicit)


def parse(text: str) -> Page:
    kept: list[str] = []
    diagrams: list[tuple[int, str]] = []
    fence, language, opened = "", "", 0
    body: list[str] = []
    for number, line in enumerate(text.splitlines(keepends=True), 1):
        match = FENCE.match(line)
        if not fence and not match:
            kept.append(line)
            continue
        kept.append(_blank(line))
        if not fence and match:
            fence, opened, body = match[1], number, []
            language = match[2].split()[0] if match[2] else ""
        elif match and match[1].startswith(fence) and not match[2]:
            if language == "mermaid":
                diagrams.append((opened, "".join(body)))
            fence = ""
        else:
            body.append(line)
    if fence and language == "mermaid":
        diagrams.append((opened, "".join(body)))
    unfenced = "".join(kept)
    visible = COMMENT_OR_CODE.sub(lambda m: _blank(m[0]) if m["comment"] else m[0], unfenced)
    prose = COMMENT_OR_CODE.sub(lambda m: _blank(m[0]), unfenced)
    return Page(text, prose, _anchors(visible), tuple(diagrams))


def _is_image(prose: str, close: int) -> bool:
    depth = 0
    for i in range(close, -1, -1):
        depth += {"]": 1, "[": -1}.get(prose[i], 0)
        if depth == 0:
            return i > 0 and prose[i - 1] == "!"
    return False


def _destination(prose: str, start: int) -> tuple[int, int]:
    if prose.startswith("<", start):
        return start + 1, max(prose.find(">", start), start + 1)
    depth, end = 0, start
    while end < len(prose) and not prose[end].isspace():
        depth += {"(": 1, ")": -1}.get(prose[end], 0)
        if depth < 0:
            break
        end += 1
    return start, end


def links(page: Page) -> list[Link]:
    spans: list[tuple[int, int, bool]] = []
    spans += [
        (*_destination(page.prose, match.end()), _is_image(page.prose, match.start()))
        for match in re.finditer(r"\]\([ \t]*", page.prose)
    ]
    spans += [(*match.span(1), False) for match in REFERENCE.finditer(page.prose)]
    for tag in TAG.finditer(page.prose):
        for attribute in ATTRIBUTE.finditer(tag[0]):
            start, end = attribute.span(3)
            spans.append((tag.start() + start, tag.start() + end, attribute[1].lower() == "src"))
    return [
        Link(start, end, page.text[start:end], image)
        for start, end, image in sorted(spans)
        if end > start
    ]


def _resolve(file: Path, target: str) -> tuple[Path, str]:
    """The file and anchor a relative link points at."""
    path, _, anchor = target.partition("#")
    path = unquote(path.partition("?")[0])
    return Path(os.path.normpath(file.parent / path)) if path else file, unquote(anchor)


def _source_files(source: Path) -> list[str]:
    return sorted(
        path.relative_to(source).as_posix()
        for path in source.rglob("*")
        if path.is_file()
        and not any(part.startswith(".") for part in path.relative_to(source).parts)
    )


def _read(path: Path) -> Page:
    return parse(path.read_bytes().decode("utf-8", errors="replace"))


def _diagram_problem(body: str) -> str | None:
    body = re.sub(r"%%\{.*?\}%%", "", body, flags=re.DOTALL)
    lines = [line.strip().lstrip("> ") for line in body.splitlines()]
    lines = [line for line in lines if line and not line.startswith("%%")]
    if lines[:1] == ["---"] and "---" in lines[1:]:
        lines = lines[lines.index("---", 1) + 1 :]
    if not lines:
        return "empty mermaid block"
    kind = lines[0].split()[0].rstrip(";")
    return None if kind in DIAGRAMS else f"unknown mermaid diagram type {kind!r}"


def check(source: Path) -> list[str]:
    """Every problem that would show on the published wiki."""
    source = source.resolve()
    root = source.parent
    if not source.is_dir():
        return [f"there is no {source.name}/ folder"]
    files = set(_source_files(source))
    pages = {name: _read(source / name) for name in sorted(files) if name.endswith(".md")}
    problems = [f"there is no {name}" for name in ("Home.md", SIDEBAR) if name not in pages]
    edges: dict[str, set[str]] = {name: set() for name in pages}
    lower: dict[str, str] = {}

    for name, page in pages.items():
        label = f"{source.name}/{name}"
        stem = name.removesuffix(".md")
        if "/" in name:
            problems.append(f"{label}: pages must lie directly in {source.name}/")
        elif bad := sorted({c for c in stem if c in BAD_IN_NAME or c.isspace()}):
            problems.append(f"{label}: GitHub rejects {' '.join(map(repr, bad))} in a page name")
        if (other := lower.setdefault(name.lower(), name)) != name:
            problems.append(f"{label}: differs from {other} only in case")

        for number, body in page.diagrams:
            if problem := _diagram_problem(body):
                problems.append(f"{label}:{number}: {problem}")

        for link in links(page):
            if EXTERNAL.match(link.target):
                continue
            where = f"{label}:{page.text.count(chr(10), 0, link.start) + 1}"
            kind = "image" if link.image else "link"
            if link.target.startswith("/"):
                problems.append(f"{where}: {kind} {link.target} must be a relative path")
                continue
            path, anchor = _resolve(source / name, link.target)
            if not path.is_relative_to(root):
                problems.append(f"{where}: {kind} {link.target} leads out of the repository")
                continue
            inside = path.relative_to(source).as_posix() if path.is_relative_to(source) else None
            if not (inside in files if inside is not None else path.exists()):
                problems.append(f"{where}: {kind} {link.target} does not resolve")
                continue
            if inside in pages:
                edges[name].add(inside)
            if anchor and path.suffix == ".md":
                there = pages[inside] if inside in pages else _read(path)
                if anchor not in there.anchors:
                    problems.append(f"{where}: {kind} {link.target}: no heading has that anchor")

    if SIDEBAR in pages:
        reached, waiting = {SIDEBAR}, [SIDEBAR]
        while waiting:
            found = edges[waiting.pop()] - reached
            reached |= found
            waiting += found
        problems += [
            f"{source.name}/{name}: not reachable from {SIDEBAR}"
            for name in pages
            if name not in reached and not name.startswith("_")
        ]
    return problems


def convert(file: Path, source: Path, web: str) -> str:
    """The text of a page as the GitHub wiki needs it."""
    page = _read(file)
    text = file.read_bytes().decode("utf-8")
    parts: list[str] = []
    done = 0
    for link in links(page):
        target = link.target
        if EXTERNAL.match(target) or target.startswith(("#", "?", "/")):
            continue
        path, _ = _resolve(file, target)
        suffix = re.search(r"[?#].*|$", target)
        assert suffix is not None
        if path.is_relative_to(source):
            if path.suffix != ".md":
                continue
            new = path.stem + suffix[0]
        elif path.is_relative_to(source.parent):
            view = "raw" if link.image else "blob"
            below = quote(path.relative_to(source.parent).as_posix())
            new = f"{web}/{view}/main/{below}{suffix[0]}"
        else:
            continue
        parts += text[done : link.start], new
        done = link.end
    return "".join(parts) + text[done:]


def redact(text: str) -> str:
    """Without the user name and password of any URL."""
    return re.sub(r"(?<=://)\S*@", "", text)


def _git(folder: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args], cwd=folder, capture_output=True, text=True, errors="replace", check=False
    )


def _must(folder: Path, *args: str) -> str:
    result = _git(folder, *args)
    if result.returncode:
        raise SystemExit(redact(f"git {args[0]} failed:\n{result.stderr or result.stdout}".strip()))
    return result.stdout.rstrip()


def remote_urls(origin: str) -> tuple[str, str]:
    """The wiki's clone URL and the repository's web address, from the origin URL."""
    bare = origin.rstrip("/").removesuffix(".git")
    match = re.search(r"([^/:]+)/([^/:]+)$", bare)
    if match is None:
        raise SystemExit(f"cannot tell owner and repository from origin {redact(origin)}")
    return f"{bare}.wiki.git", f"https://github.com/{match[1]}/{match[2]}"


def publish(root: Path, push: bool) -> int:
    source = root.resolve() / "wiki"
    wiki, web = remote_urls(_must(root, "remote", "get-url", "origin"))
    with tempfile.TemporaryDirectory(prefix="wiki-") as temporary:
        clone = Path(temporary) / "wiki"
        options = ("-c", "core.autocrlf=false", "-c", "core.symlinks=false")
        result = _git(root, "clone", "--quiet", *options, wiki, str(clone))
        if result.returncode:
            reason = (result.stderr.strip().splitlines() or ["git clone failed"])[-1]
            print(redact(f"Cannot clone {wiki} ({reason})"), file=sys.stderr)
            print(
                "Open the repository's Wiki tab, create the first page (any content; a private "
                "repository needs a paid plan), then run this again.",
                file=sys.stderr,
            )
            return 1

        files = _source_files(source)
        for name in files:
            target = clone / name
            target.parent.mkdir(parents=True, exist_ok=True)
            if name.endswith(".md"):
                target.write_bytes(convert(source / name, source, web).encode("utf-8"))
            else:
                shutil.copyfile(source / name, target)
        extra = [
            name
            for name in _must(clone, "-c", "core.quotepath=false", "ls-files").splitlines()
            if name not in files
        ]

        _must(clone, "add", "--all", "--force")
        status = _must(clone, "status", "--short")
        if extra:
            print("Kept in the wiki, although not in wiki/:", *extra, sep="\n  ")
        if not status:
            print("The wiki is up to date.")
            return 0
        print(status, _must(clone, "diff", "--cached", "--stat"), sep="\n\n")
        if not push:
            print("\nNothing was published. Run again with --push.")
            return 0
        _must(clone, "commit", "--quiet", "-m", "docs: update the wiki from wiki/")
        _must(clone, "push", "--quiet", "origin", "HEAD")
        print(f"\nPublished to {web}/wiki")
    return 0


def main(argv: Sequence[str] | None = None, *, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description="Check and publish wiki/ as the GitHub wiki.")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--check", action="store_true", help="only check the pages, offline")
    action.add_argument("--push", action="store_true", help="commit and push the wiki")
    args = parser.parse_args(argv)

    problems = check(root / "wiki")
    if problems:
        print(*problems, f"{len(problems)} problem(s) in wiki/", sep="\n", file=sys.stderr)
        return 1
    if args.check:
        print("wiki/ is fine")
        return 0
    return publish(root, args.push)


if __name__ == "__main__":
    sys.exit(main())
