"""What a source-to-sink trace of the taint engine is worth.

The pattern engine follows a value from a source to a sink inside one function. It does not
know whether a check in between is enforced, whether the text around the value is an SQL
statement, or whether only the path of a URL is under the caller's control. This package
answers that from the syntax tree of the analysed copy: a flow is proven, doubtful or
refuted.
"""

from caliper.engines.taint.flows import Flow, Judgement, Program, Span, Verdict
from caliper.engines.taint.respell import respell

__all__ = ["Flow", "Judgement", "Program", "Span", "Verdict", "respell"]
