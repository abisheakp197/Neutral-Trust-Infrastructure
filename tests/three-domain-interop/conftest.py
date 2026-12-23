"""Make the shared layer importable when the tests drive it in-process."""

import sys
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[2] / "packages" / "nti-three-domain"
if str(PACKAGE) not in sys.path:
    sys.path.insert(0, str(PACKAGE))
