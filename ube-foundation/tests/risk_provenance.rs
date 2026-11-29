//! Risk scores that arrive from outside the engine: untrusted, stale, replayed.
//!
//! `RiskBelow` reads `request.input["risk_score"]`, which is a number the caller
//! supplies. It catches a bad score from an honest caller and nothing more: a
//! caller that wants a lower score writes a lower score. `RiskAttestedBelow`
//! closes that by requiring a registered risk issuer's Ed25519 signature over
//! the score, the instant it was issued, and the hash of the request it was
//! issued for.
//!
//! These tests are the three questions asked of the integration — untrusted
//! source, stale score, score issued for a different request — plus the two that
//! come with them (an issuer nobody registered, and a score at the threshold).

use chrono::{DateTime, TimeZone, Utc};
use ed25519_dalek::{Signer, SigningKey};
use ube_foundation::{
    ActionRequest, CapabilityToken, Caveat, CaveatType, Decision, RiskAssertion, TrustEngine,
    TOKEN_VERSION_V2,
};

const ISSUER: &str = "principal";
const RISK_DESK: &str = "risk-desk";
const CAPABILITY: &str = "chw.set_supply_setpoint.v1";
const THRESHOLD_BPS: u32 = 6500;
const MAX_AGE_SECS: u64 = 300;

fn at(seconds_past_hour: i64) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 3, 1, 12, 0, 0)
        .unwrap()
        + chrono::Duration::seconds(seconds_past_hour)
}

fn token(key: &SigningKey) -> CapabilityToken {
    let mut token = CapabilityToken {
        id: "tok-risk".to_string(),
        root_actor: ISSUER.to_string(),
        capability: CAPABILITY.to_string(),
        caveats: vec![Caveat {
            location: None,
            condition: CaveatType::RiskAttestedBelow {
                threshold_bps: THRESHOLD_BPS,
                max_age_secs: MAX_AGE_SECS,
            },
        }],
        signature: Vec::new(),
        token_version: TOKEN_VERSION_V2,
        parent_id: None,
        parent_hash: None,
    };
    token.signature = key.sign(&token.message_to_sign()).to_bytes().to_vec();
    token
}

fn request(token: &CapabilityToken, setpoint: f64) -> ActionRequest {
    ActionRequest {
        id: "req-risk".to_string(),
        actor: "sub_agent".to_string(),
        capability: CAPABILITY.to_string(),
        action: "execute".to_string(),
        input: serde_json::json!({"setpoint_c": setpoint}),
        signature: None,
        pqc_signature: None,
        public_key: None,
        pqc_public_key: None,
        token: Some(token.clone()),
        risk_assertion: None,
        identity_claim: None,
        workload_measurement_hash: None,
    }
}

fn assertion(
    request: &ActionRequest,
    score_bps: u32,
    issued_at: &str,
    issuer: &str,
    key: &SigningKey,
) -> RiskAssertion {
    let mut assertion = RiskAssertion {
        score_bps,
        issued_at: issued_at.to_string(),
        request_hash: request.content_hash(),
        issuer: issuer.to_string(),
        signature: Vec::new(),
    };
    assertion.signature = key.sign(&assertion.message_to_sign()).to_bytes().to_vec();
    assertion
}

struct Fixture {
    engine: TrustEngine,
    token_key: SigningKey,
    risk_key: SigningKey,
}

impl Fixture {
    fn new() -> Self {
        let token_key = SigningKey::from_bytes(&[7u8; 32]);
        let risk_key = SigningKey::from_bytes(&[11u8; 32]);
        let mut engine = TrustEngine::new();
        engine.grant(ISSUER.to_string(), CAPABILITY.to_string());
        engine.register_issuer_key(ISSUER.to_string(), token_key.verifying_key().to_bytes().to_vec());
        engine.register_risk_issuer(
            RISK_DESK.to_string(),
            risk_key.verifying_key().to_bytes().to_vec(),
        );
        Self {
            engine,
            token_key,
            risk_key,
        }
    }

    fn decide(&self, request: &ActionRequest) -> (Decision, String) {
        let decision = self.engine.evaluate_at(request, at(0));
        (decision.decision, decision.reason)
    }
}

#[test]
fn fresh_attested_score_below_the_threshold_is_allowed() {
    let fixture = Fixture::new();
    let mut request = request(&token(&fixture.token_key), 18.5);
    request.risk_assertion = Some(assertion(&request, 3100, "2026-03-01T11:59:30Z", RISK_DESK, &fixture.risk_key));

    let (decision, reason) = fixture.decide(&request);
    assert_eq!(decision, Decision::Allow, "{reason}");
}

#[test]
fn a_request_with_no_assertion_is_refused() {
    let fixture = Fixture::new();
    let request = request(&token(&fixture.token_key), 18.5);

    let (decision, reason) = fixture.decide(&request);
    assert_eq!(decision, Decision::Deny);
    assert!(reason.contains("unattested"), "{reason}");
}

#[test]
fn a_score_raised_after_signing_is_refused() {
    let fixture = Fixture::new();
    let mut request = request(&token(&fixture.token_key), 18.5);
    let mut signed = assertion(&request, 3100, "2026-03-01T11:59:30Z", RISK_DESK, &fixture.risk_key);
    // The caller holds the assertion, not the key: it can rewrite the score.
    signed.score_bps = 100;
    request.risk_assertion = Some(signed);

    let (decision, reason) = fixture.decide(&request);
    assert_eq!(decision, Decision::Deny);
    assert!(reason.contains("signature"), "{reason}");
}

#[test]
fn an_assertion_issued_for_a_different_request_is_refused() {
    let fixture = Fixture::new();
    let token = token(&fixture.token_key);
    let quiet = request(&token, 18.5);
    let loud = request(&token, 27.0);
    let mut loud = loud;
    // A genuine assertion, for the quiet request, moved onto the loud one.
    loud.risk_assertion = Some(assertion(&quiet, 100, "2026-03-01T11:59:30Z", RISK_DESK, &fixture.risk_key));

    let (decision, reason) = fixture.decide(&loud);
    assert_eq!(decision, Decision::Deny);
    assert!(reason.contains("different request"), "{reason}");
}

#[test]
fn a_stale_assertion_is_refused() {
    let fixture = Fixture::new();
    let mut request = request(&token(&fixture.token_key), 18.5);
    let issued = at(0) - chrono::Duration::seconds(MAX_AGE_SECS as i64 + 1);
    request.risk_assertion = Some(assertion(&request, 3100, &issued.to_rfc3339(), RISK_DESK, &fixture.risk_key));

    let (decision, reason) = fixture.decide(&request);
    assert_eq!(decision, Decision::Deny);
    assert!(reason.contains("stale"), "{reason}");
}

#[test]
fn an_assertion_dated_in_the_future_is_refused() {
    let fixture = Fixture::new();
    let mut request = request(&token(&fixture.token_key), 18.5);
    let issued = at(0) + chrono::Duration::seconds(3600);
    request.risk_assertion = Some(assertion(&request, 3100, &issued.to_rfc3339(), RISK_DESK, &fixture.risk_key));

    let (decision, reason) = fixture.decide(&request);
    assert_eq!(decision, Decision::Deny);
    assert!(reason.contains("future"), "{reason}");
}

#[test]
fn an_assertion_from_an_unregistered_issuer_is_refused() {
    let fixture = Fixture::new();
    let stranger = SigningKey::from_bytes(&[13u8; 32]);
    let mut request = request(&token(&fixture.token_key), 18.5);
    request.risk_assertion = Some(assertion(&request, 3100, "2026-03-01T11:59:30Z", "stranger", &stranger));

    let (decision, reason) = fixture.decide(&request);
    assert_eq!(decision, Decision::Deny);
    assert!(reason.contains("not trusted"), "{reason}");
}

#[test]
fn an_attested_score_at_the_threshold_is_refused() {
    let fixture = Fixture::new();
    let mut request = request(&token(&fixture.token_key), 18.5);
    request.risk_assertion = Some(assertion(&request, THRESHOLD_BPS, "2026-03-01T11:59:30Z", RISK_DESK, &fixture.risk_key));

    let (decision, reason) = fixture.decide(&request);
    assert_eq!(decision, Decision::Deny);
    assert!(reason.contains("at or above threshold"), "{reason}");
}
