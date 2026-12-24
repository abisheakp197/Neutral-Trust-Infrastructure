"""RFC 8785 JSON Canonicalization Scheme, as a separate profile from NTI's own.

NTI's `canonical_bytes` is sorted keys, `(',', ':')`, UTF-8, `ensure_ascii=False`
with Python number formatting. That is not RFC 8785: JCS orders keys by UTF-16
code unit, and writes numbers the way ECMAScript does (`2.0` is `2`, `1e21` is
`1e+21`, `-0.0` is `0`). For documents of integers and short strings the two
agree; for anything else they do not, and a signature covers different bytes.

Both are needed. NTI's receipts are committed to the NTI form, and changing it
would invalidate every receipt and root already published, so it stays. This
module exists so that a profile which says "JCS" can mean it, and so that a
producer whose format is JCS (Creduent signs this way) has something to check
against.

The number rule is ECMAScript's `Number::toString`, which RFC 8785 section 3.2.2.3
adopts by reference. The oracle for the tests is the `jcs` package on PyPI, not
this file's reading of the RFC: `tests/test_jcs.py` compares against it when it
is installed and skips with a stated reason when it is not.
"""

from __future__ import annotations

import math

__all__ = ["canonicalize", "dumps", "NotJCS"]

# RFC 8785 section 3.2.2.3 adopts ECMAScript's formatting. The two boundaries
# are where a decimal point moves: at 1e21 digits run out and exponent form
# starts, below 1e-6 the leading zeros run out.
_EXP_UPPER = 21
_EXP_LOWER = -6


class NotJCS(ValueError):
    """The value cannot be canonicalised: a non-finite number, a lone surrogate."""


def _shortest_digits(value: float) -> tuple[bool, str, int]:
    """Return (negative, digits, n) with value = 0.digits * 10**n.

    `repr` on a Python float is the shortest string that round-trips, which is
    the same starting point ECMAScript's algorithm uses. Trailing zeros are then
    dropped: they change the written form (`100.0` is `100`) and not the value,
    and `n` is the decimal-point position measured before they are dropped.
    """
    text = repr(abs(value))
    negative = math.copysign(1.0, value) < 0
    if "e" in text or "E" in text:
        mantissa, exponent = text.lower().split("e")
        exponent = int(exponent)
    else:
        mantissa, exponent = text, 0
    whole, _, fraction = mantissa.partition(".")
    digits = (whole + fraction).lstrip("0")
    if not digits:
        return negative, "0", 1
    n = len(digits) + exponent - len(fraction)
    digits = digits.rstrip("0")
    return negative, digits, n


def format_number(value: float | int) -> str:
    """The ECMAScript number literal RFC 8785 requires."""
    if isinstance(value, bool):
        raise NotJCS("bool is not a number")
    if isinstance(value, int):
        if value == 0:
            return "0"
        try:
            as_float = float(value)
        except OverflowError:
            raise NotJCS(f"integer {value} is outside the IEEE-754 double range") from None
        if as_float != value:
            raise NotJCS(
                f"integer {value} is not exactly representable as an IEEE-754 double. RFC 8785 "
                "canonicalises the double, so this value cannot be written without changing it: "
                "a reader would parse back a different number. Use a string to keep the digits, "
                "or a float to accept the rounding."
            )
        if abs(value) >= 10 ** 21:
            return format_number(as_float)
        return str(value)
    if not math.isfinite(value):
        raise NotJCS(f"{value!r} is not a finite number")
    if value == 0:
        return "0"
    negative, digits, n = _shortest_digits(value)
    k = len(digits)
    sign = "-" if negative else ""
    if k <= n <= _EXP_UPPER:
        return sign + digits + "0" * (n - k)
    if 0 < n <= _EXP_UPPER:
        return sign + digits[:n] + "." + digits[n:]
    if _EXP_LOWER < n <= 0:
        return sign + "0." + "0" * (-n) + digits
    exponent = n - 1
    mantissa = digits[0] + ("." + digits[1:] if k > 1 else "")
    return f"{sign}{mantissa}e{'+' if exponent >= 0 else '-'}{abs(exponent)}"


def _utf16_key(text: str) -> bytes:
    """Sort key per RFC 8785 section 3.2.3: UTF-16 code units, not code points.

    The two orders agree for the Basic Multilingual Plane and disagree as soon
    as an astral character meets U+E000..U+FFFF, which is exactly the case a
    test has to contain.
    """
    try:
        return text.encode("utf-16-be")
    except UnicodeEncodeError as exc:
        raise NotJCS(f"key {text!r} is not encodable as UTF-16: {exc}") from exc


def _escape(text: str) -> str:
    """ECMAScript `JSON.stringify` string escaping, which RFC 8785 requires."""
    out = ['"']
    for char in text:
        code = ord(char)
        if char == '"':
            out.append('\\"')
        elif char == "\\":
            out.append("\\\\")
        elif char == "\b":
            out.append("\\b")
        elif char == "\f":
            out.append("\\f")
        elif char == "\n":
            out.append("\\n")
        elif char == "\r":
            out.append("\\r")
        elif char == "\t":
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        elif 0xD800 <= code <= 0xDFFF:
            raise NotJCS(f"lone surrogate U+{code:04X} in {text!r}: not valid Unicode")
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def dumps(value) -> str:
    """Canonical JSON text per RFC 8785."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _escape(value)
    if isinstance(value, (int, float)):
        return format_number(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(dumps(item) for item in value) + "]"
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise NotJCS(f"object key {key!r} is not a string")
        ordered = sorted(value, key=_utf16_key)
        return "{" + ",".join(f"{_escape(key)}:{dumps(value[key])}" for key in ordered) + "}"
    raise NotJCS(f"{type(value).__name__} has no JSON representation")


def canonicalize(value) -> bytes:
    """The bytes JCS commits to: the canonical text, UTF-8 encoded."""
    return dumps(value).encode("utf-8")
