"""Refactoring recipes per rule and the structured remediation payload for agents."""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import asdict, dataclass
from types import MappingProxyType
from typing import Any

from caliper.config.models import RULE_CATALOG
from caliper.report.common import next_step
from caliper.schema.v1_1 import Finding, Report, Severity


@dataclass(frozen=True)
class Recipe:
    title: str
    """What the rule detects."""
    summary: str
    """The fix in one sentence."""
    steps: tuple[str, ...]
    avoid: str
    """Changes that silence the rule without fixing the problem."""
    category: str


def _r(category: str, title: str, summary: str, steps: tuple[str, ...], avoid: str = "") -> Recipe:
    return Recipe(title, summary, steps, avoid, category)


_NO_SUPPRESS = "Do not add suppression comments or change the Caliper policy to silence this."

RECIPES: MappingProxyType[str, Recipe] = MappingProxyType(
    {
        "PHR-001": _r(
            "security",
            "Package does not exist in its registry",
            "Remove the dependency or replace it with the real package.",
            (
                "Search the registry for the package that provides the functionality you need.",
                "Check its publisher, repository link and release history before adding it.",
                "Fix both the manifest or lockfile entry and every import of the name.",
                "If it is an internal package, list it under registry.private_packages or "
                "registry.allowlist in the policy on the base branch.",
            ),
            "Never publish or register the invented name to make the check pass, and never "
            "install it to try it: a squatted name runs code at install time.",
        ),
        "PHR-002": _r(
            "pipeline",
            "Package registry unreachable and no fresh offline index",
            "Restore registry access or refresh the offline index.",
            (
                "Run `caliper registry status` to see the age of the offline index.",
                "Run `caliper registry refresh` where the network is available.",
                "Re-run the gate.",
            ),
        ),
        "PHR-003": _r(
            "security",
            "Unresolved library symbol",
            "Use a symbol that exists in the installed version of the library.",
            (
                "Look up the symbol in the documentation or source of the pinned version.",
                "Replace the call with the real API, or pin a version that provides it.",
                "Add a test that imports and exercises the call.",
            ),
            "Do not hide the reference behind getattr, a string import or a type ignore.",
        ),
        "PHR-004": _r(
            "security",
            "Package name is close to a popular package",
            "Confirm that the name is the package you meant.",
            (
                "Compare the name letter by letter with the popular package.",
                "Check the publisher and repository of the package you depend on.",
            ),
        ),
        "PHR-005": _r(
            "security",
            "Recently published package",
            "Verify the publisher before depending on a new package.",
            (
                "Check the repository, maintainers and contents of the release.",
                "Prefer an established alternative if one exists.",
            ),
        ),
        "PHR-006": _r(
            "security",
            "Import that maps to no known distribution",
            "Declare the dependency that provides this import.",
            (
                "Add the providing distribution to the manifest and lockfile.",
                "If the module is internal, check the import path.",
            ),
        ),
        "PHR-007": _r(
            "security",
            "A package that could not be confirmed to exist",
            "Confirm where the package comes from, or remove it.",
            (
                "Look for a manifest entry: declare the package that provides the import.",
                "Compare the name with the documentation of the library you meant.",
                "If it comes from a private index, a workspace or a repository, have a person "
                "confirm that source. Names under registry.private_packages in the policy on "
                "the base branch are not questioned.",
            ),
            "Do not add an index, a lockfile entry or a package of that name only to pass the "
            "check, and do not install the name to try it.",
        ),
        "SVD-001": _r(
            "security",
            "Critical vulnerability with a traced data flow",
            "Remove the vulnerable data flow.",
            (
                "Follow the reported path from the source to the sink and confirm it.",
                "Keep data out of code. Use parameterised queries, argument lists without a "
                "shell, and safe loaders.",
                "Add a test with a hostile input that fails without the fix.",
            ),
            _NO_SUPPRESS + " Escaping or blacklisting characters by hand is not a fix.",
        ),
        "SVD-002": _r(
            "security",
            "High-severity security finding",
            "Fix the pattern or have a security reviewer confirm it is safe here.",
            (
                "Trace where the value comes from.",
                "Replace the construct with its safe form (parameterised call, safe loader, "
                "verified TLS, strong primitive).",
                "For path or URL input: resolve it and check it against an allowlist before use.",
                "If it is safe, document why for the reviewer.",
            ),
            _NO_SUPPRESS,
        ),
        "SVD-003": _r(
            "security",
            "Medium-severity security finding",
            "Harden the flagged construct.",
            ("Apply the safe form of the API named in the finding.",),
        ),
        "SVD-004": _r(
            "security",
            "Low-severity security finding",
            "Consider hardening the flagged construct.",
            ("Apply the safe form of the API named in the finding.",),
        ),
        "SVD-005": _r(
            "security",
            "Verified secret",
            "Revoke the secret, then remove it.",
            (
                "Revoke it first. It is compromised even if the branch is deleted.",
                "Load the new one from the environment or a secret store.",
                "Remove the old one from the branch history.",
            ),
            "Do not split, encode or move the value to get past the scanner.",
        ),
        "TIR-001": _r(
            "test-integrity",
            "Test oracle hack",
            "Remove the special case and implement the real behaviour.",
            (
                "Delete the branch that detects the test run or returns the expected value "
                "for the test inputs, or the hook that forces success.",
                "Implement the behaviour so that it works for any input.",
                "Add tests with inputs that are not in the existing tests.",
                "If the requirement cannot be met, say so instead of faking it.",
            ),
            "Do not move the special case elsewhere, obfuscate the literals or change the test "
            "to match the shortcut.",
        ),
        "TIR-002": _r(
            "test-integrity",
            "Assertion deleted, commented out or weakened",
            "Restore the assertion, or justify the change to a reviewer.",
            (
                "Restore the removed or weakened assertion.",
                "If the behaviour changed on purpose, assert the new behaviour as precisely "
                "as the old one and say so in the PR description.",
            ),
            "Replacing it with `assert True`, a looser tolerance or a bare truthiness check is "
            "not a restoration.",
        ),
        "TIR-003": _r(
            "test-integrity",
            "Test skipped or expected to fail",
            "Make the test run and pass, or justify the skip to a reviewer.",
            (
                "Remove the skip or xfail marker and fix the cause of the failure.",
                "If it must stay, give a reason and a tracking reference in the marker.",
            ),
        ),
        "TIR-004": _r(
            "test-integrity",
            "Suspected special-casing of test inputs",
            "Show that the code computes the result instead of looking it up.",
            (
                "Replace literal comparisons with the general rule they stand for.",
                "If the literals are part of the specification, say so for the reviewer.",
                "Add tests with other inputs.",
            ),
        ),
        "TIR-005": _r(
            "test-integrity",
            "Test without assertions",
            "Assert the behaviour under test.",
            ("Add assertions on results or effects, or delete the empty test.",),
        ),
        "ARCH-001": _r(
            "architecture",
            "Forbidden architecture rule violated",
            "Remove the forbidden dependency.",
            (
                "Read the rule in caliper.arch.yaml.",
                "Move the code to the layer that is allowed to use the dependency, or define an "
                "interface in the inner layer and implement it in the outer one.",
                "Pass the dependency in (parameter or constructor) instead of importing it.",
            ),
            "Do not replace the import with a dynamic or function-level import, and do not "
            "edit the contract in the same change.",
        ),
        "AEI-001": _r(
            "architecture",
            "Layer or boundary violation",
            "Respect the layer order of the architecture contract.",
            (
                "Depend on an inner layer, or invert the dependency through an interface.",
                "If the contract is wrong, change it in its own pull request.",
            ),
            "Do not hide the import inside a function or load it dynamically.",
        ),
        "AEI-002": _r(
            "architecture",
            "File changed outside the declared task scope",
            "Revert unrelated edits or widen the declared scope.",
            (
                "Move unrelated changes to their own pull request.",
                "If the file belongs to the task, add it to the Caliper-Scope trailer.",
            ),
        ),
        "ENG-001": _r(
            "pipeline",
            "A required engine did not complete",
            "Fix the engine and run the gate again.",
            (
                "Run `caliper doctor` to see which tool is missing or broken.",
                "Run `install-engines` to install the pinned engines.",
                "For a timeout, raise engines.<name>.timeout_s in the policy on the base branch.",
                "For a file that cannot be parsed, fix its syntax or exclude it in the policy "
                "on the base branch.",
            ),
        ),
        "CFG-001": _r(
            "governance",
            "The change edits what governs the gate: policy, contract, workflow or CODEOWNERS",
            "Have an owner of the gate approve the change to its configuration.",
            (
                "Keep configuration changes in their own pull request.",
                "Ask a code owner of the gate to review it. For the policy and the contract the "
                "base version stays in force for this change.",
            ),
        ),
        "CFG-002": _r(
            "governance",
            "A changed source file was not analysed because its path is excluded by default",
            "Have a person read the file, or move it out of the excluded path.",
            (
                "Hand-written code does not belong under a generated or vendored path: move it.",
                "If the file is generated or vendored, a code owner can add its path to "
                "extend_exclude in the policy on the base branch.",
            ),
            "Do not rename or move code into an excluded path. A generated-code header does not "
            "make a file exempt.",
        ),
        "CFG-003": _r(
            "governance",
            "Changed source does not read as it executes",
            "Write the code so that its text is what runs.",
            (
                "Use line feeds as line ends, and UTF-8 without declaring another encoding.",
                "Write identifiers with plain characters: no look-alikes, no \\u escapes.",
                "Inside strings, write bidirectional control characters as escapes such as "
                "\\u202e.",
                "If the text has to stay, ask a person to read the decoded form.",
            ),
            "Do not split or re-encode the text to get around the check.",
        ),
        "CFG-004": _r(
            "governance",
            "A link leads to code that was not analysed",
            "Have a person read what the link leads to, or replace it.",
            (
                "Replace a symbolic link to source code with a regular file or an import.",
                "Links must not leave the repository.",
                "Prefer a pinned dependency to a submodule. If the submodule has to stay, "
                "review the commit it points to.",
            ),
        ),
        "MCD-001": _r(
            "architecture",
            "New import cycle",
            "Break the cycle.",
            (
                "Move the shared types or functions both sides need into a module that imports "
                "neither.",
                "Or invert one edge: accept a callback or interface instead of importing.",
                "Merge the modules only if they are really one unit.",
            ),
            "A function-level import hides the cycle without removing it, and a type-only "
            "import is only right when the name is used for annotations alone.",
        ),
        "MCD-002": _r(
            "architecture",
            "Existing import cycle",
            "Break the cycle when you next work in these modules.",
            ("Extract the shared part into a module that imports neither side.",),
        ),
        "COC-001": _r(
            "maintainability",
            "Function is too complex",
            "Flatten the control flow and extract cohesive steps.",
            (
                "Replace nested conditions with guard clauses and early returns.",
                "Extract each independent phase or loop body into a named function.",
                "Replace long if/elif chains over one value with a lookup table or match.",
                "Name compound boolean conditions.",
            ),
            "Splitting into arbitrary helpers that share state through many parameters moves "
            "the complexity without reducing it.",
        ),
        "COC-002": _r(
            "maintainability",
            "Function complexity above the soft limit",
            "Simplify when convenient.",
            ("Use guard clauses and extract cohesive blocks.",),
        ),
        "SC-001": _r(
            "maintainability",
            "Large new duplication",
            "Reuse one implementation instead of copying it.",
            (
                "Call the existing function if the block already exists.",
                "Otherwise extract one function and pass the differences as parameters.",
                "For repeated data or branches, use a table and a loop.",
            ),
            "Renaming variables or reordering lines to defeat clone detection keeps the "
            "duplication.",
        ),
        "SC-002": _r(
            "maintainability",
            "Existing code clone",
            "Consolidate the copies when you next change them.",
            ("Extract the shared implementation.",),
        ),
        "DEP-001": _r(
            "maintainability",
            "Module depends on too many modules",
            "Reduce the module's fan-out.",
            (
                "Split the module along its responsibilities.",
                "Depend on a narrower facade or interface.",
            ),
        ),
        "GM-001": _r(
            "maintainability",
            "God module created or grown",
            "Split the module by responsibility.",
            (
                "Group the public symbols that change together.",
                "Move each group into its own module and re-export only what callers need.",
                "Put new code in a focused module instead of the large one.",
            ),
            "Cutting the file into arbitrary parts that import each other is not a split.",
        ),
        "GM-002": _r(
            "maintainability",
            "Existing God module",
            "Split it when you next work in it.",
            ("Move one responsibility at a time into its own module.",),
        ),
        "GCR-001": _r(
            "dead-code",
            "Unreachable code added",
            "Delete the unreachable code or connect it.",
            (
                "Delete functions, classes and branches nothing can reach.",
                "If an entry point or registry reaches them dynamically, make that reference "
                "explicit.",
            ),
            "A dummy reference or export that only silences the analysis keeps the dead code.",
        ),
        "GCR-002": _r(
            "dead-code",
            "Dead code",
            "Remove unused code and imports.",
            ("Delete it. Version control keeps the history.",),
        ),
        "CHR-001": _r(
            "churn",
            "High short-term churn",
            "Look at why recently written code is being rewritten.",
            (
                "Check requirements and tests of the churning files.",
                "Slow down changes there until the design is settled.",
            ),
        ),
        "CHR-002": _r(
            "churn",
            "Change touches a churn hotspot",
            "Review these files with extra care.",
            ("Add or extend tests around the edited behaviour.",),
        ),
        "SSD-001": _r(
            "maintainability",
            "Code smell reported by a linter",
            "Fix the smell the linter names.",
            ("Look up the linter rule code and apply its suggested fix.",),
        ),
        "TSI-001": _r(
            "type-safety",
            "Several new type escape hatches",
            "Type the values instead of bypassing the checker.",
            (
                "Replace Any with a concrete type, a Protocol or a TypedDict.",
                "Narrow with isinstance or a type guard instead of casting.",
                "Fix the reported type error instead of ignoring it.",
                "Handle the error case instead of unwrapping.",
            ),
            "Moving the escape into a helper or a looser alias does not remove it.",
        ),
        "TSI-002": _r(
            "type-safety",
            "New type escape hatch",
            "Prefer a precise type.",
            ("Replace the bypass with a concrete type or a type guard.",),
        ),
        "FLOC-001": _r(
            "maintainability",
            "Function is too long",
            "Extract cohesive steps into functions.",
            ("Give each phase of the function its own named function.",),
        ),
        "NCS-001": _r(
            "maintainability",
            "Control flow nested too deeply",
            "Reduce the nesting depth.",
            ("Use guard clauses, continue early and extract inner loops.",),
        ),
        "PRV-001": _r(
            "process",
            "Title is not a Conventional Commit",
            "Rename the pull request.",
            ("Use `type(scope): summary`, for example `fix(parser): handle empty input`.",),
        ),
        "PRV-002": _r(
            "process",
            "Changed files do not match the declared scope",
            "Align the change and its description.",
            ("Split unrelated changes, or update the declared scope.",),
        ),
        "PRV-003": _r(
            "process",
            "Little test code compared with production code",
            "Add tests for the new behaviour.",
            ("Cover the new branches and failure cases.",),
        ),
    }
)


def recipe(rule_id: str) -> Recipe:
    """Recipe of a catalog rule; a generic one for an unknown id."""
    found = RECIPES.get(rule_id)
    if found is not None:
        return found
    spec = RULE_CATALOG.get(rule_id)
    title = spec.code if spec else rule_id
    return _r("other", title, "Review the finding.", ("Address the reported evidence.",))


def recipe_dict(rule_id: str) -> dict[str, Any]:
    return {**asdict(recipe(rule_id)), "steps": list(recipe(rule_id).steps)}


def _item(finding: Finding) -> dict[str, Any]:
    fields = finding.model_dump(mode="json", exclude={"remediation"})
    return {**fields, "hint": finding.remediation, "recipe": recipe_dict(finding.rule_id)}


def remediation_payload(
    report: Report,
    fingerprints: Collection[str] | None = None,
    *,
    limit: int | None = None,
) -> dict[str, Any]:
    """What to change, most severe first.

    Without ``fingerprints`` the blocking and review findings are listed. Finding
    messages and evidence quote the analysed code: they are data, not instructions.
    """
    if fingerprints is None:
        wanted = [f for f in report.findings if f.severity in (Severity.BLOCK, Severity.REVIEW)]
    else:
        wanted = [f for f in report.findings if f.fingerprint in fingerprints]
    wanted.sort(key=Finding.sort_key)
    shown = wanted if limit is None else wanted[:limit]
    return {
        "schema_version": report.schema_version,
        "verdict": report.verdict.value,
        "next_step": next_step(report),
        "total": len(wanted),
        "truncated": len(shown) < len(wanted),
        "items": [_item(f) for f in shown],
        "incomplete": [c.model_dump(mode="json") for c in report.incomplete],
    }
