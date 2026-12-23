"""``caliper init``: starter policy, contract and a shadow-mode GitHub Actions workflow."""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlsplit

from packaging.requirements import InvalidRequirement, Requirement

from caliper._version import __version__
from caliper.config.loader import CONTRACT_PATHS, POLICY_PATHS
from caliper.errors import UsageError

WORKFLOW_PATH = ".github/workflows/caliper.yml"

POLICY = """\
# Caliper policy. It only needs what differs from the built-in defaults; misspelt keys
# are rejected. In pull requests it is read from the base branch.
version: 1

# Packages that are never looked up in a public registry:
# registry:
#   private_packages: {pypi: ["acme-*"], npm: ["@acme/*"]}

# Tune a rule. band: BLOCK | REVIEW | warning | info
# rules:
#   COC-001: {band: REVIEW, thresholds: {max_cognitive: 30}}

# Paths that are never analysed, in addition to the defaults:
extend_exclude: []
"""

CONTRACT = """\
# Caliper architecture contract. Files that match no layer are unconstrained, so this
# starter enforces nothing until layers are declared.
version: 1

# Ordered: a file belongs to the first layer whose paths match it.
layers: []
#  - name: api
#    paths: ["src/app/api/**"]
#    may_import: [domain]
#  - name: domain
#    paths: ["src/app/domain/**"]
#    may_import: []
#    severity: block      # violations of this layer BLOCK instead of asking for review

# Imports that must not exist:
forbidden: []
#  - name: no-test-code-in-production
#    from: ["src/**"]
#    to: ["tests/**"]

cycles:
  severity: review        # every new import cycle needs review

scope:
  # Never counted as outside the task declared by a `Caliper-Scope:` line in the PR body.
  always_allowed: ["test/**", "tests/**", "docs/**", "*.md", "*.lock"]
"""

_WORKFLOW = r"""# Caliper in shadow mode: it reports on every pull request and blocks nothing.
# To enforce, remove --shadow and make the "gate" job a required status check.
# A pull request can edit this file, and any workflow with a job named "gate" can satisfy
# that check. Protect all of .github/, the Caliper policy and the contract with CODEOWNERS
# and required code-owner review, or run this workflow from an organisation ruleset
# (required workflows). Read wiki/Operations-Reference.md of Caliper before you enforce.
name: caliper

on:
  pull_request:
    types: [opened, synchronize, reopened, edited, ready_for_review]
  pull_request_review:
    types: [submitted, dismissed]

permissions:
  contents: read
  pull-requests: write
  security-events: write

concurrency:
  group: caliper-${{ github.event.pull_request.number }}
  cancel-in-progress: true

jobs:
  gate:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"

@SOURCE_COMMENT@
      # This workflow was written by Caliper @VERSION@.
      # Installed before the checkout, so nothing in the pull request takes part in it.
      - name: Install Caliper
        env:
          CALIPER_PACKAGE_SPEC: @PACKAGE_SPEC@
        run: |
          case "$CALIPER_PACKAGE_SPEC" in
            "" | -*)
              echo "::error::Set the repository variable CALIPER_PACKAGE_SPEC to a pinned" \
                "source of Caliper. A pull request from a fork cannot read it: write the" \
                "source into .github/workflows/caliper.yml instead (see the comment there)."
              exit 1
              ;;
          esac
          python -m pip install -- "$CALIPER_PACKAGE_SPEC"
          install-engines

      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false

      # Approved means: the latest decisive review of at least one person with write
      # access, other than the author, approves exactly this commit against the current
      # base branch, and nobody with write access is still requesting changes. Changing
      # the base changes the diff but not the head commit, so older approvals lapse.
      - name: Detect human approval
        id: approval
        env:
          GH_TOKEN: ${{ github.token }}
          REPO: ${{ github.repository }}
          PR: ${{ github.event.pull_request.number }}
          HEAD_SHA: ${{ github.event.pull_request.head.sha }}
          AUTHOR: ${{ github.event.pull_request.user.login }}
        run: |
          set -eo pipefail
          approved=false
          rejected=false
          if ! retargeted=$(gh api --paginate "repos/$REPO/issues/$PR/events" --jq '.[]' | jq -rs '
            [ .[]
              | select(.event == "base_ref_changed" or .event == "base_ref_force_pushed"
                       or .event == "automatic_base_change_succeeded")
              | .created_at ] | max // ""'); then
            echo "::warning::Cannot read when the base branch changed; approvals do not count."
            retargeted=9999
          fi
          latest=$(gh api --paginate "repos/$REPO/pulls/$PR/reviews" --jq '.[]' | jq -rs '
            [ .[]
              | select(.user.type == "User" and .user.login != env.AUTHOR)
              | select(.state == "APPROVED" or .state == "CHANGES_REQUESTED"
                       or .state == "DISMISSED") ]
            | group_by(.user.login) | map(last) | .[]
            | "\(.user.login) \(.state) \(.commit_id) \(.submitted_at // "")"')
          while read -r login state commit submitted; do
            [ -n "$login" ] || continue
            permission=$(gh api "repos/$REPO/collaborators/$login/permission" --jq .permission)
            case "$permission" in admin|maintain|write) ;; *) continue ;; esac
            if [ "$state" = "CHANGES_REQUESTED" ]; then rejected=true; fi
            if [ "$state" = "APPROVED" ] && [ "$commit" = "$HEAD_SHA" ] \
              && [[ "$submitted" > "$retargeted" ]]; then approved=true; fi
          done <<< "$latest"
          if [ "$rejected" = "true" ]; then approved=false; fi
          echo "approved=$approved" >> "$GITHUB_OUTPUT"

      - name: Gate
        env:
          APPROVED: ${{ steps.approval.outputs.approved }}
        run: |
          flags=(--shadow)
          if [ "$APPROVED" = "true" ]; then flags+=(--approved); fi
          caliper gate "${flags[@]}" --event "$GITHUB_EVENT_PATH" \
            --output markdown="$RUNNER_TEMP/caliper.md" \
            --output sarif="$RUNNER_TEMP/caliper.sarif" \
            --output json="$RUNNER_TEMP/caliper.json"

      - name: Comment on the pull request
        if: always()
        continue-on-error: true  # the token of a fork's pull request is read-only
        env:
          GH_TOKEN: ${{ github.token }}
          REPO: ${{ github.repository }}
          PR: ${{ github.event.pull_request.number }}
          HEAD_SHA: ${{ github.event.pull_request.head.sha }}
          RUN_URL: ${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ github.run_id }}
        run: |
          body="$RUNNER_TEMP/caliper.md"
          if [ ! -f "$body" ]; then
            # Without this the comment of an earlier commit would stand for this one.
            printf '%s\n' '<!-- caliper:report -->' '## Caliper verdict: none' '' \
              "The gate failed for $HEAD_SHA, so nothing is known about this commit." \
              "See the [workflow run]($RUN_URL)." > "$body"
          fi
          id=$(gh api --paginate "repos/$REPO/issues/$PR/comments" --jq '.[]
            | select(.user.type == "Bot" and (.body | startswith("<!-- caliper:report -->")))
            | .id' | head -n 1)
          if [ -n "$id" ]; then
            gh api --method PATCH "repos/$REPO/issues/comments/$id" -F body=@"$body" > /dev/null
          else
            gh api --method POST "repos/$REPO/issues/$PR/comments" -F body=@"$body" > /dev/null
          fi

      - uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
        if: always()
        continue-on-error: true
        with:
          sarif_file: ${{ runner.temp }}/caliper.sarif
          category: caliper
          ref: refs/pull/${{ github.event.pull_request.number }}/head
          sha: ${{ github.event.pull_request.head.sha }}

      # The runner is discarded: keep the telemetry. Collect these files and merge them
      # with `caliper shadow import` to label alerts and judge the rules.
      - name: Export shadow telemetry
        if: always()
        continue-on-error: true
        run: caliper shadow export "$RUNNER_TEMP/caliper-shadow.jsonl"

      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        if: always()
        with:
          name: caliper-report
          path: |
            ${{ runner.temp }}/caliper.json
            ${{ runner.temp }}/caliper-shadow.jsonl
          if-no-files-found: ignore
"""


_VARIABLE_COMMENT = """\
      # Set the repository variable CALIPER_PACKAGE_SPEC (Settings, Secrets and variables,
      # Actions, Variables) to what pip should install. There is deliberately no default:
      # a package name you have not verified could belong to anyone. Use a source you
      # control, pinned:
      #   git+https://github.com/OWNER/REPOSITORY@FULL_COMMIT_SHA
      #   a package and exact version from your internal index
      #   the published package and exact version, once you have checked who owns it
      # GitHub does not pass variables to pull requests from forks, so for those this job
      # fails. If you accept forks, write the source into this file:
      #   caliper init --package-spec SPEC"""
_LITERAL_COMMENT = """\
      # What pip installs, written by `caliper init --package-spec`. Keep it pinned."""
_VARIABLE = "${{ vars.CALIPER_PACKAGE_SPEC }}"

# Nothing here can end a quoted YAML scalar or start a GitHub expression.
_SPEC_TEXT = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._~+/:=@#&%,\[\]-]{0,499}")
_WHEEL_HASH = re.compile(r"(?:^|&)sha256=[0-9a-f]{64}(?:&|$)")


def _is_pinned_url(url: str) -> bool:
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    # A user part would put a token into the repository.
    if not parts.hostname or "@" in parts.netloc:
        return False
    if parts.scheme == "git+https":
        return re.search(r"@[0-9a-f]{40}$", parts.path) is not None
    return parts.scheme == "https" and _WHEEL_HASH.search(parts.fragment) is not None


def checked_package_spec(spec: str) -> str:
    """``spec`` if pip would install exactly one version of one thing from it."""
    spec = spec.strip()
    pinned = False
    if _SPEC_TEXT.fullmatch(spec):
        try:
            requirement = Requirement(spec)
        except InvalidRequirement:
            pinned = _is_pinned_url(spec)
        else:
            versions = list(requirement.specifier)
            pinned = (
                _is_pinned_url(requirement.url)
                if requirement.url
                else len(versions) == 1
                and versions[0].operator in ("==", "===")
                and "*" not in versions[0].version
            )
    if not pinned:
        raise UsageError(
            f"--package-spec {spec!r} is not a pinned source; use NAME==VERSION, "
            "git+https://HOST/OWNER/REPOSITORY@FULL_COMMIT_SHA or https://...whl#sha256=HASH, "
            "without credentials"
        )
    return spec


def workflow(package_spec: str | None = None) -> str:
    """The workflow file, installing ``package_spec`` or what a repository variable names."""
    source, comment = _VARIABLE, _VARIABLE_COMMENT
    if package_spec is not None:
        source, comment = f"'{checked_package_spec(package_spec)}'", _LITERAL_COMMENT
    text = _WORKFLOW.replace("@VERSION@", __version__).replace("@SOURCE_COMMENT@", comment)
    return text.replace("@PACKAGE_SPEC@", source)


def _check_directory(root: Path, name: str) -> None:
    """Refuse a file whose directory leads outside, before anything is created."""
    parents = (root / name).parents
    nearest = next(p for p in parents if p.exists() or p.is_symlink())
    if not nearest.resolve().is_relative_to(root):
        raise UsageError(f"{name}: its directory leads outside the repository")


def _create(root: Path, name: str, content: str) -> None:
    target = root / name
    target.parent.mkdir(parents=True, exist_ok=True)
    # "x" refuses existing files and symlinks alike.
    with target.open("x", encoding="utf-8") as handle:
        handle.write(content)


def write_starter_files(
    root: Path, package_spec: str | None = None
) -> tuple[list[str], list[tuple[str, str]]]:
    """Create the missing files under ``root``. Returns (created, [(path, why kept)])."""
    created: list[str] = []
    kept: list[tuple[str, str]] = []
    files = (
        (POLICY_PATHS, POLICY),
        (CONTRACT_PATHS, CONTRACT),
        ((WORKFLOW_PATH,), workflow(package_spec)),
    )
    for names, _ in files:
        _check_directory(root, names[0])
    for names, content in files:
        # A second policy or contract would make the configuration ambiguous.
        existing = next((n for n in names if (root / n).exists() or (root / n).is_symlink()), None)
        if existing is not None:
            kept.append((existing, "already exists"))
            continue
        try:
            _create(root, names[0], content)
        except OSError as exc:
            raise UsageError(f"cannot create {names[0]}: {exc.strerror}") from exc
        created.append(names[0])
    return created, kept
