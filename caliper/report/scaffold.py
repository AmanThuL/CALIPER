"""``caliper init``: starter policy, contract and a shadow-mode GitHub Actions workflow."""

from __future__ import annotations

from pathlib import Path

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
# Protect this file and the Caliper policy with CODEOWNERS: a pull request can edit them.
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
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      # Set the repository variable CALIPER_PACKAGE_SPEC (Settings, Secrets and variables,
      # Actions, Variables) to what pip should install. There is deliberately no default:
      # a package name you have not verified could belong to anyone. Use a source you
      # control, pinned:
      #   git+https://github.com/OWNER/REPOSITORY@FULL_COMMIT_SHA
      #   a package and exact version from your internal index
      #   the published package and exact version, once you have checked who owns it
      # This workflow was written by Caliper @VERSION@.
      # Installed before the checkout, so nothing in the pull request takes part in it.
      - name: Install Caliper
        env:
          CALIPER_PACKAGE_SPEC: ${{ vars.CALIPER_PACKAGE_SPEC }}
        run: |
          case "$CALIPER_PACKAGE_SPEC" in
            "" | -*)
              echo "::error::Set the repository variable CALIPER_PACKAGE_SPEC to a pinned" \
                "source of Caliper (see the comment in .github/workflows/caliper.yml)."
              exit 1
              ;;
          esac
          python -m pip install -- "$CALIPER_PACKAGE_SPEC"
          install-engines

      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false

      # Approved means: the latest decisive review of at least one person with write
      # access, other than the author, approves exactly this commit, and nobody with
      # write access is still requesting changes.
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
          latest=$(gh api --paginate "repos/$REPO/pulls/$PR/reviews" --jq '.[]' | jq -rs '
            [ .[]
              | select(.user.type == "User" and .user.login != env.AUTHOR)
              | select(.state == "APPROVED" or .state == "CHANGES_REQUESTED"
                       or .state == "DISMISSED") ]
            | group_by(.user.login) | map(last) | .[]
            | "\(.user.login) \(.state) \(.commit_id)"')
          while read -r login state commit; do
            [ -n "$login" ] || continue
            permission=$(gh api "repos/$REPO/collaborators/$login/permission" --jq .permission)
            case "$permission" in admin|maintain|write) ;; *) continue ;; esac
            if [ "$state" = "CHANGES_REQUESTED" ]; then rejected=true; fi
            if [ "$state" = "APPROVED" ] && [ "$commit" = "$HEAD_SHA" ]; then approved=true; fi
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
        run: |
          body="$RUNNER_TEMP/caliper.md"
          [ -f "$body" ] || exit 0
          id=$(gh api --paginate "repos/$REPO/issues/$PR/comments" --jq '.[]
            | select(.user.type == "Bot" and (.body | startswith("<!-- caliper:report -->")))
            | .id' | head -n 1)
          if [ -n "$id" ]; then
            gh api --method PATCH "repos/$REPO/issues/comments/$id" -F body=@"$body" > /dev/null
          else
            gh api --method POST "repos/$REPO/issues/$PR/comments" -F body=@"$body" > /dev/null
          fi

      - uses: github/codeql-action/upload-sarif@v3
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

      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: caliper-report
          path: |
            ${{ runner.temp }}/caliper.json
            ${{ runner.temp }}/caliper-shadow.jsonl
          if-no-files-found: ignore
"""


def workflow() -> str:
    return _WORKFLOW.replace("@VERSION@", __version__)


def _create(root: Path, name: str, content: str) -> None:
    target = root / name
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.parent.resolve().is_relative_to(root):
        raise UsageError(f"{name}: its directory leads outside the repository")
    # "x" refuses existing files and symlinks alike.
    with target.open("x", encoding="utf-8") as handle:
        handle.write(content)


def write_starter_files(root: Path) -> tuple[list[str], list[tuple[str, str]]]:
    """Create the missing files under ``root``. Returns (created, [(path, why kept)])."""
    created: list[str] = []
    kept: list[tuple[str, str]] = []
    files = (
        (POLICY_PATHS, POLICY),
        (CONTRACT_PATHS, CONTRACT),
        ((WORKFLOW_PATH,), workflow()),
    )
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
