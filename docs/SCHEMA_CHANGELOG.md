# Report schema changelog

The report schema is versioned `MAJOR.MINOR`, separately from the product
(`wiki/Versioning-Standard.md` section 6). Every report carries `schema_version`. Print the JSON Schema of
the installed release with `caliper schema`; the committed copy that releases are checked against
is `build_tools/snapshots/report-schema.json`.

MINOR adds optional fields or enum values. MAJOR removes, renames or retypes. The published schema
rejects unknown fields, so validate a report with the schema of its own version.

## 1.1

First released version. The number follows the design document, whose 1.1 revision defined the
report; no 1.0 schema was ever released.

Top level of a report:

| Field | Content |
| :- | :- |
| `schema_version`, `tool_version`, `generated_at` | provenance |
| `mode` | `PR_DIFF`, `FULL_REPO` or `LONGITUDINAL` |
| `repo`, `base`, `head` | what was analysed |
| `verdict` | `PASS`, `REVIEW`, `INCOMPLETE` or `BLOCK` |
| `enforcement` | `mode`, `effective_verdict`, `exit_code`, `approved`, `unenforced_rules` |
| `triggers` | rules that decided the verdict, with band and finding fingerprints |
| `incomplete` | engine or data source, code, criticality, detail |
| `metrics` | one entry per metric: `status`, `score` (only when `ok`), `values`, `findings`, `notes` |
| `findings` | rule, code, severity, location, value, threshold, confidence, evidence, remediation, fingerprint |
| `profile` | advisory pillar scores and composite index, labelled uncalibrated |
| `engines` | name, version, status, duration, required, criticality |
| `coverage` | analysed, excluded, unsupported and skipped files; links that were not followed |
| `config` | source and digest of the policy and architecture contract used |
| `notes` | information that is not a finding |

Lists are sorted and paths are repository-relative POSIX paths, so equal inputs give equal reports
apart from `generated_at` and durations.
