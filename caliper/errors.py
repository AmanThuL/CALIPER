"""Exception hierarchy. Every expected failure derives from CaliperError (CLI exit code 2)."""

from __future__ import annotations


class CaliperError(Exception):
    """Base class for errors that are reported to the user without a traceback."""


class UsageError(CaliperError):
    """Invalid command-line or API usage."""


class ConfigError(CaliperError):
    """A policy, language profile or architecture contract failed validation."""


class GitError(CaliperError):
    """A git command failed, or a ref or path was rejected before reaching git."""


class IngestError(CaliperError):
    """The repository content could not be turned into an AnalysisContext."""


class EngineError(CaliperError):
    """An analysis engine could not be set up.

    Engines never let this escape ``run``; they report a failed EngineResult instead.
    """
