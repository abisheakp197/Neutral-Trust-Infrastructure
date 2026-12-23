"""The reconciliation rule, without any of the machinery around it.

Three numbers and one digest decide a state:

    what the contract asked for
    what the provider says it delivered
    what an independent observer measured
    whether the delivered artifact is the one the receipt commits to

This module is deliberately free of files, keys and processes, so the rule can be
read, tested and published as vectors. The order of the checks matters: a broken
receipt outranks a disagreement about quantity, and a missing observation can
downgrade a match but never upgrade a mismatch.
"""

from __future__ import annotations

MATCHED = "MATCHED"
MISMATCH = "MISMATCH"
UNVERIFIED = "UNVERIFIED"
DISPUTED = "DISPUTED"

EXIT = {MATCHED: 0, MISMATCH: 1, UNVERIFIED: 2, DISPUTED: 1}

NO_EVIDENCE = "no_evidence_presented"
RECEIPT_INVALID = "receipt_does_not_verify"
OUTPUT_MISMATCH = "output_not_the_one_the_receipt_names"
NO_OBSERVATION = "no_independent_observation"
OBSERVATION_UNRELIABLE = "observation_could_not_be_relied_on"
QUANTITY_BELOW_CONTRACT = "quantity_below_contract"
QUANTITY_ABOVE_CONTRACT = "quantity_above_contract"
DISPUTE = "provider_claims_more_than_was_measured"
AGREEMENT = "claim_and_observation_agree_with_contract"


def compare(
    *,
    contracted: int,
    unit: str = "units",
    tolerance: int = 0,
    claimed: int | None = None,
    observed: int | None = None,
    observation_present: bool = True,
    observation_verified: bool = True,
    observation_why: str = "",
    output_matches: bool | None = None,
    receipt_verified: bool = True,
    receipt_note: str = "",
) -> dict:
    """Decide the state, and say which rule decided it."""
    reasons: list[str] = []
    codes: list[str] = []
    state = MATCHED

    if not receipt_verified:
        state = MISMATCH
        codes.append(RECEIPT_INVALID)
        reasons.append(f"the receipt does not verify ({receipt_note})")

    if output_matches is False:
        state = MISMATCH
        codes.append(OUTPUT_MISMATCH)
        reasons.append(
            "the output the provider delivered is not the output its receipt commits to"
        )

    if not observation_present:
        if state == MATCHED:
            state = UNVERIFIED
        codes.append(NO_OBSERVATION)
        reasons.append(
            "no independent observation was presented, so the delivered quantity rests on the "
            "provider's own account"
        )
    elif not observation_verified:
        if state == MATCHED:
            state = UNVERIFIED
        codes.append(OBSERVATION_UNRELIABLE)
        reasons.append(f"the observation could not be relied on: {observation_why}")
    else:
        if isinstance(observed, int) and observed < contracted - tolerance:
            if isinstance(claimed, int) and claimed > observed:
                state = DISPUTED
                codes.append(DISPUTE)
            else:
                state = MISMATCH
                codes.append(QUANTITY_BELOW_CONTRACT)
            reasons.append(
                f"the meter measured {observed} {unit}, the contract is for {contracted}, "
                f"and the provider claims {claimed}"
            )
        elif isinstance(observed, int) and observed > contracted:
            state = MISMATCH
            codes.append(QUANTITY_ABOVE_CONTRACT)
            reasons.append(
                f"the meter measured {observed} {unit}, more than the {contracted} contracted: "
                "the consumer is being asked to accept more than it asked for"
            )

    if not reasons:
        codes.append(AGREEMENT)
        reasons.append(
            "the verified claim and the verified observation agree with the contract"
        )

    return {
        "state": state,
        "exit_code": EXIT[state],
        "codes": codes,
        "reasons": reasons,
        "quantities": {"contracted": contracted, "claimed": claimed, "observed": observed, "unit": unit},
    }
