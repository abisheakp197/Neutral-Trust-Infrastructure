"""A neutral verifier and conformance suite for execution receipts.

Nothing here is a reference implementation. Each format keeps its own verifier,
the vectors keep the answer their producer documented, and this package only
reports where the two part company.
"""

from .matrix import DISAGREEMENT, GAP, MISMATCH, exit_code, load_vectors, run

__all__ = ["DISAGREEMENT", "GAP", "MISMATCH", "exit_code", "load_vectors", "run"]
