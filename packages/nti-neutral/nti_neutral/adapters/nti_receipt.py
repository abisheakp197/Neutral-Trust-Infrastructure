"""NTI receipts, checked by two implementations written independently.

The Python verifier and the TypeScript verifier share no code. Running both over
the same vectors is the only claim either of them can make about agreement, and
this suite is where that claim is tested rather than published.

Both are invoked as subprocesses on purpose: a verifier that is imported here
could share a bug with this suite, and the whole point is to hold them apart.
An implementation that is not installed reports `unsupported`, which the report
prints as a gap rather than scoring it as agreement.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile

from .base import ACCEPT, REJECT, UNDECIDABLE, UNSUPPORTED, Adapter, Result

FORMAT = "nti-wimse-receipt"
def _repo_root(start):
    """Walk up to the checkout root, so an installed copy still finds the TS verifier."""
    path = start
    while True:
        if os.path.isdir(os.path.join(path, ".git")):
            return path
        parent = os.path.dirname(path)
        if parent == path:
            return start
        path = parent


REPO = _repo_root(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_TS = os.path.join(REPO, "packages", "nti-verify-ts", "src", "cli.ts")


ANSWERED = re.compile(r"^\s*(verdict:\s*)?(PASS|FAIL|INCONCLUSIVE)\b", re.IGNORECASE)


def _exit_to_result(code, stdout, stderr):
    """Map a verifier's exit code, but only when the verifier actually answered.

    A crashed verifier also exits 1, and a crash is not a rejection: counting it
    as one would let a broken installation accuse honest receipts. So the verdict
    has to be visible in the output before the exit code means anything.
    """
    first = (stdout.strip().splitlines() or [""])[0]
    if not ANSWERED.match(first):
        detail = (stderr.strip().splitlines() or [first or f"exited {code}"])[0]
        return Result(UNDECIDABLE, [f"the verifier did not report a verdict: {detail}"],
                      "ml-dsa-87", True)
    if code == 0:
        return Result(ACCEPT, [], "ml-dsa-87", True)
    if code == 1:
        return Result(REJECT, [first], "ml-dsa-87", True)
    return Result(UNDECIDABLE, [first], "ml-dsa-87", True)


def _write(document):
    handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
    with handle:
        json.dump(document["receipt"], handle)
    key = tempfile.NamedTemporaryFile("w", suffix=".pub", delete=False, encoding="utf-8")
    with key:
        key.write(document["public_key"])
    return handle.name, key.name


def _cleanup(*paths):
    for path in paths:
        try:
            os.unlink(path)
        except OSError:
            pass


class PythonVerifier(Adapter):
    format = FORMAT
    name = "python"

    def handles(self, document) -> bool:
        return isinstance(document, dict) and "receipt" in document and "public_key" in document

    def command(self):
        explicit = os.environ.get("NTI_PYTHON_VERIFIER")
        if explicit:
            return [explicit]
        local = os.path.join(REPO, ".venv", "bin", "nti-conformance")
        if os.path.exists(local):
            return [local]
        return ["nti-conformance"]

    def verify(self, document, context) -> Result:
        if not self.handles(document):
            return Result(UNSUPPORTED, ["not an NTI receipt"], "ml-dsa-87", True)
        receipt, key = _write(document)
        try:
            completed = subprocess.run(
                [*self.command(), "--receipt", receipt, "--public-key", key],
                capture_output=True,
                text=True,
                timeout=120,
            )
        except FileNotFoundError:
            return Result(UNSUPPORTED, ["the Python verifier is not installed"], "ml-dsa-87", True)
        except subprocess.SubprocessError as exc:
            return Result(UNDECIDABLE, [f"the Python verifier did not answer: {exc}"], "ml-dsa-87", True)
        finally:
            _cleanup(receipt, key)
        return _exit_to_result(completed.returncode, completed.stdout, completed.stderr)


class TypescriptVerifier(Adapter):
    format = FORMAT
    name = "typescript"

    def handles(self, document) -> bool:
        return isinstance(document, dict) and "receipt" in document and "public_key" in document

    def command(self):
        entry = os.environ.get("NTI_TS_VERIFIER", DEFAULT_TS)
        return ["node", entry]

    def verify(self, document, context) -> Result:
        if not self.handles(document):
            return Result(UNSUPPORTED, ["not an NTI receipt"], "ml-dsa-87", True)
        receipt, key = _write(document)
        try:
            completed = subprocess.run(
                [*self.command(), receipt, "--key", key],
                capture_output=True,
                text=True,
                timeout=180,
            )
        except FileNotFoundError:
            return Result(UNSUPPORTED, ["node is not installed"], "ml-dsa-87", True)
        except subprocess.SubprocessError as exc:
            return Result(UNDECIDABLE, [f"the TypeScript verifier did not answer: {exc}"], "ml-dsa-87", True)
        finally:
            _cleanup(receipt, key)
        return _exit_to_result(completed.returncode, completed.stdout, completed.stderr)
