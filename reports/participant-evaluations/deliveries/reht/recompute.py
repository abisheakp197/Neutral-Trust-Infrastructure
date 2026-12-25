#!/usr/bin/env python3
"""Entry point for the digest recomputation; the implementation lives one level up.

    .venv/bin/python reports/participant-evaluations/deliveries/reht/recompute.py
"""

import pathlib
import runpy

TARGET = pathlib.Path(__file__).resolve().parents[2] / "reht" / "recompute.py"

if __name__ == "__main__":
    runpy.run_path(str(TARGET), run_name="__main__")
