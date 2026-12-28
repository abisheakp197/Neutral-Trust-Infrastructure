#!/usr/bin/env python3
"""Contract for a future real Browserbase evidence adapter.

No live Browserbase implementation exists here. Browserbase API credentials and
a real account are not available in this repository, so this module defines the
boundary and refuses to pretend otherwise.

Confirmed public interfaces (official Browserbase documentation, checked
2026-12-28; see EVIDENCE-MAPPING.md for the citations):

    Auth header   X-BB-API-Key
    Base URL      https://api.browserbase.com
    POST  /v1/sessions                 create a session
    GET   /v1/sessions                 list sessions (status, q by userMetadata)
    GET   /v1/sessions/{id}            session metadata
    GET   /v1/sessions/{id}/logs       SessionLog[] (CDP events)
    Session fields: id, createdAt, updatedAt, projectId, status (PENDING,
      RUNNING, ERROR, TIMED_OUT, COMPLETED), size, proxyBytes, keepAlive,
      contextId, region, startedAt, endedAt, expiresAt, userMetadata
    SessionLog fields: method, pageId, sessionId, request{timestamp, params,
      rawBody}, response{timestamp, result, rawBody}, timestamp, frameId,
      loaderId
    userMetadata: flat JSON object with string values, at most 512 characters

A live adapter may use only interfaces confirmed against Browserbase's own
documentation. Anything not confirmed stays unimplemented and reported as an
unsupported capability. In particular, Browserbase does not sign NTI receipts:
a receipt produced by this adapter is still signed by the caller's key, and its
source authenticity remains a producer claim.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Protocol, runtime_checkable

DOCUMENTATION_CHECKED = "2026-12-28"
CONFIRMED_API_BASE = "https://api.browserbase.com"
CONFIRMED_AUTH_HEADER = "X-BB-API-Key"

# Fields required from a Browserbase Session object (Get a Session docs). Extra
# fields such as connectUrl, seleniumRemoteUrl, signingKey, labels are
# optional and must not be stored in evidence when they carry secrets.
REQUIRED_SESSION_METADATA_FIELDS = (
    "id",
    "createdAt",
    "updatedAt",
    "projectId",
    "status",
    "startedAt",
    "expiresAt",
    "region",
    "proxyBytes",
    "keepAlive",
)
SESSION_STATUSES = ("PENDING", "RUNNING", "ERROR", "TIMED_OUT", "COMPLETED")
REQUIRED_LOG_FIELDS = ("method", "pageId", "sessionId")

# Inputs a future adapter must be given before it may call anything.
REQUIRED_REQUEST_FIELDS = (
    "session_id",
    "task_id",
    "operation",
    "capability_id",
    "url",
    "effect",
    "agent_identity",
    "delegation_id",
)

# The normalized schema the adapter must produce. It is the same schema the
# synthetic producer and NTI adapter already use.
NORMALIZED_EVIDENCE_SCHEMA = "nti.browser-evidence/1"
REQUIRED_PROVENANCE_FIELDS = (
    "data_origin",
    "synthetic",
    "provider",
    "producer",
    "component",
    "acquisition_method",
    "source_authenticity",
    "provider_statement",
)
REQUIRED_BROWSERBASE_PROVENANCE = {
    "data_origin": "browserbase",
    "synthetic": False,
    "provider": "browserbase",
}

# Mapping from normalized evidence fields to established NTI receipt fields.
NTI_FIELD_MAPPING = {
    "evidence.task.effect": "action.payload_hash (via receipts.digest_of_effect)",
    "evidence.task.capability_id": "action.capability_id",
    "evidence.task.operation": "delegation.scope.operations and diagnostics.evidence",
    "identity.actor": "action.actor",
    "identity.operator": "action.signer_id",
    "delegation.delegation_id": "action.capability_token_ref",
    "evidence (whole normalized bundle)": "observed_status.response_digest (via receipts.observed_status)",
    "evidence.content": "digests.content_sha256 in evidence and diagnostics",
    "evidence.events": "digests.events_sha256 in evidence and diagnostics",
    "evidence.provenance": "diagnostics.evidence.provenance (inside the signature)",
    "evidence.session.session_id": "diagnostics.evidence.session_id",
    "evidence.evidence_id": "diagnostics.evidence.evidence_id",
    "evidence.provenance.data_origin": "observed_status.source_id prefix and diagnostics",
}

# Behaviour the contract requires of a future implementation.
EVIDENCE_ACQUISITION_BOUNDARY = (
    "The adapter runs on the producer side, after the browser task has ended. "
    "It calls Browserbase with the producer's own credentials, reads session "
    "metadata and logs, normalizes them into nti.browser-evidence/1, and commits "
    "the normalized bytes to an NTI receipt signed by the producer's key. The "
    "receiver never calls Browserbase and does not read producer state; it checks "
    "only the exported receipt, evidence, delegation and its own trust policy."
)
PROVENANCE_REQUIREMENTS = (
    "Every future Browserbase evidence bundle must declare data_origin='browserbase', "
    "synthetic=false, provider='browserbase', the API base and endpoint used, the "
    "session id returned by Browserbase, the acquisition time, whether the request "
    "was authenticated, and the session status observed. It must not claim that "
    "Browserbase signed the evidence or that a digest proves provider origin. "
    "Secrets (API keys, connectUrl, signingKey, cookies) must never enter evidence."
)
ERROR_HANDLING = {
    "missing_credentials": "Fail closed before any network call. Raise BrowserbaseLiveAccessUnavailable.",
    "http_401_403": "Report authentication/authorisation failure. Do not retry with other keys.",
    "http_404": "Report session not found. Do not synthesize a session or empty log list as success.",
    "http_429": "Report rate limit and acquisition time. Do not silently truncate evidence.",
    "http_5xx_or_timeout": "Report transport failure; produce no successful receipt for that attempt.",
    "malformed_json_or_schema_drift": "Report schema mismatch; do not guess field names.",
    "session_not_completed": "Include the observed status in provenance; a non-COMPLETED session is not a completed task.",
    "partial_logs": "Record the acquisition window and limits; do not claim completeness the API did not establish.",
}
UNSUPPORTED_CAPABILITIES = (
    "live Browserbase API calls (no credentials, account, or validated client in this repository)",
    "session creation and browser control",
    "session replay download or HLS playlist parsing",
    "extraction of page title/text from CDP logs (requires real log shapes to validate)",
    "provider-signed attestations (Browserbase does not sign NTI evidence)",
    "webhook or streaming event ingestion",
)
# Proposed only: none of these are exercised against a real Browserbase account.
PROPOSED_CAPABILITIES_AFTER_ACCESS = (
    "GET /v1/sessions/{id} -> session metadata evidence",
    "GET /v1/sessions/{id}/logs -> normalized browser events",
    "GET /v1/sessions -> session discovery by status or userMetadata",
    "Session Replay API -> supplementary observation, if parsed and labelled",
)


class BrowserbaseContractError(Exception):
    """Base error for the future Browserbase adapter contract."""


class BrowserbaseInputError(BrowserbaseContractError):
    """The caller did not supply a required input."""


class BrowserbaseLiveAccessUnavailable(BrowserbaseContractError):
    """No live Browserbase access exists in this build."""


class UnsupportedBrowserbaseCapability(BrowserbaseContractError):
    """The requested capability is not implemented or not confirmed."""


@dataclass(frozen=True)
class BrowserbaseEvidenceRequest:
    session_id: str
    task_id: str
    operation: str
    capability_id: str
    url: str
    effect: Mapping[str, Any]
    agent_identity: str
    delegation_id: str
    expected_project_id: str | None = None

    def validate(self) -> None:
        for name in REQUIRED_REQUEST_FIELDS:
            value = getattr(self, name)
            if value in (None, "", {}):
                raise BrowserbaseInputError(f"request field {name} is required")
        if self.effect.get("operation") != self.operation:
            raise BrowserbaseInputError("effect.operation must equal request.operation")


@runtime_checkable
class BrowserbaseEvidenceAdapter(Protocol):
    """What a future real Browserbase adapter must implement."""

    def supports(self, capability: str) -> bool:
        ...

    def acquire(self, request: BrowserbaseEvidenceRequest) -> dict:
        ...


class UnavailableBrowserbaseAdapter:
    """The current implementation of the contract: it refuses every live call.

    This is deliberate. No Browserbase API key, account, or session is
    available, and fabricating an API response or SDK call would be dishonest.
    """

    def supports(self, capability: str) -> bool:
        return False

    def acquire(self, request: BrowserbaseEvidenceRequest) -> dict:
        request.validate()
        raise BrowserbaseLiveAccessUnavailable(
            "Live Browserbase access is unavailable in this build: no Browserbase "
            "API credentials, account, or validated HTTP client are configured. "
            "Use synthetic_producer.py for the local synthetic example. A real "
            "adapter must be completed and validated only after credentials and "
            "official API responses are available."
        )


def validate_browserbase_evidence(document: Mapping[str, Any]) -> None:
    """Validate the extra provenance a real Browserbase adapter must record.

    This is a contract check, not an HTTP client. It exists so a future adapter
    cannot label evidence `browserbase` without the required provenance, and so
    synthetic evidence cannot be passed off as a real session.
    """
    if not isinstance(document, Mapping):
        raise BrowserbaseInputError("evidence must be an object")
    if document.get("schema") != NORMALIZED_EVIDENCE_SCHEMA:
        raise BrowserbaseInputError(f"schema must be {NORMALIZED_EVIDENCE_SCHEMA!r}")
    provenance = document.get("provenance")
    if not isinstance(provenance, Mapping):
        raise BrowserbaseInputError("provenance is required")
    absent = [name for name in REQUIRED_PROVENANCE_FIELDS if name not in provenance]
    if absent:
        raise BrowserbaseInputError(f"provenance is missing {', '.join(absent)}")
    if provenance.get("data_origin") != "browserbase":
        raise BrowserbaseInputError(
            "validate_browserbase_evidence accepts only data_origin='browserbase'; "
            "synthetic evidence is validated by adapter.validate_evidence"
        )
    if provenance.get("synthetic") is not False:
        raise BrowserbaseInputError("Browserbase provenance must set synthetic=false")
    if provenance.get("provider") != "browserbase":
        raise BrowserbaseInputError("Browserbase provenance must set provider='browserbase'")
    if not provenance.get("provider_statement"):
        raise BrowserbaseInputError(
            "provenance.provider_statement must state that Browserbase did not sign the evidence"
        )
    session = document.get("session")
    if not isinstance(session, Mapping):
        raise BrowserbaseInputError("session is required")
    missing = [name for name in REQUIRED_SESSION_METADATA_FIELDS if name not in session]
    if missing:
        raise BrowserbaseInputError(
            f"session metadata is missing confirmed Browserbase fields: {', '.join(missing)}"
        )
    if session.get("status") not in SESSION_STATUSES:
        raise BrowserbaseInputError(
            f"session.status is {session.get('status')!r}, expected one of {SESSION_STATUSES}"
        )
    events = document.get("events")
    if not isinstance(events, list) or not events:
        raise BrowserbaseInputError("events must be a non-empty list mapped from SessionLog records")
    for index, event in enumerate(events):
        if not isinstance(event, Mapping):
            raise BrowserbaseInputError(f"events[{index}] must be an object")
        absent = [name for name in REQUIRED_LOG_FIELDS if name not in event]
        if absent:
            raise BrowserbaseInputError(
                f"events[{index}] is missing SessionLog fields: {', '.join(absent)}"
            )
