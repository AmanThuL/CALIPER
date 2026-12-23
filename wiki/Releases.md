# Releases

Versions look like `1.4.2`. For a tool that can stop merges, the numbers promise this:

| Number | When it goes up | Can a build that passed now fail? |
| :- | :- | :- |
| **1**.4.2 major | Rules get stricter, or protection is removed | Yes. Read the notes first |
| 1.**4**.2 minor | New commands, new warnings, better detection | Only when an existing rule finds more of what it promises |
| 1.4.**2** patch | Fixes | Only if a check that used to crash now runs |

## From beta to final

```mermaid
flowchart LR
    B["<b>beta</b><br/>1.0.0b1<br/>we are here"] -- "accuracy measured on<br/>600+ real pull requests" --> RC["<b>release candidate</b><br/>1.0.0rc1"]
    RC -- "14 days of use<br/>without a false block" --> F["<b>final</b><br/>1.0.0"]
```

A rule that is not accurate enough is not a reason to wait. It ships as "ask for review".

## Making a release

```mermaid
flowchart LR
    A["release.py bump"] --> B["Commit<br/>and push"] --> C["CI passes"] --> D["release.py check"] --> E["Tag"] --> F["GitHub builds<br/>and publishes"]
```

`release.py` compares every setting and command with the last release. It refuses a number that is too
small for what changed.

Tags are never moved or reused. A bad release is marked as yanked and replaced by a new one.

The full rules: [Versioning Standard](Versioning-Standard.md). What changed: [Changelog](../CHANGELOG.md).
