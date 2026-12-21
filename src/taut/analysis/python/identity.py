"""Stable identity shared by Python analysis results and cache contracts."""

from taut.analysis.contracts import AdapterIdentity

# Version 23 links constructor, return-path and value-flow evidence across modules.
PYTHON_AST_IDENTITY = AdapterIdentity(name="python-ast", version="23")
