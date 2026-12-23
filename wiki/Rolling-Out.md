# Rolling Out

Watch first, enforce later.

```mermaid
flowchart LR
    A["Set up<br/>caliper init"] --> B["Shadow mode<br/>reports only"]
    B --> C["Label alerts<br/>right or wrong"]
    C --> D{"Accurate<br/>enough?"}
    D -- not yet --> B
    D -- yes --> E["Enforce<br/>required check"]
```

## 1. Set up

```bash
caliper init --package-spec SPEC
```

Commit the three new files in their own pull request, and require code owner review for them and for
`.github/`.

## 2. Watch

The workflow comments on pull requests and never fails them. Leave it on for a few weeks.

## 3. Label

Tell Caliper whether an alert on a pull request was right:

```bash
caliper shadow label 42 SC-001 agree --fingerprint ID
caliper shadow label 42 SC-001 false_alert --fingerprint ID
```

## 4. Decide

```bash
caliper shadow report
```

It lists the rules that are accurate enough, and says when there is too little data.

| | Right at least | False alarms at most |
| :- | :- | :- |
| Rules that block | 90 % | 0.5 per 100 pull requests |
| Rules that ask for review | 50 % | 5 per 100 pull requests |

## 5. Enforce

Remove `--shadow` from the workflow and make the job a required check. To enforce a rule that ships
switched off, add this on the base branch:

```yaml
# caliper.policy.yaml
rules:
  SVD-001: {enforced: true}
```

**Before you do**, work through the [checks for a trial repository](Operations-Reference.md#before-enforcing).
The workflow has not been tested on GitHub yet.
