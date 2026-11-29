//! The shared ancestor-revocation scenarios, run against NTI.
//!
//! Scenarios come from Agent-Authority-Conformance PR #264
//! (`candidates/aeoess-ancestor-revocation-shared-cases/scenarios.json`,
//! revision 2): what a relying party decides about a delegation when its parent
//! is revoked, when the parent's status cannot be established, when it cannot be
//! obtained, and when it is fine.
//!
//! `control_disabling_the_check_fails_the_suite` is the harness control the
//! scenarios require: with the ancestor check disabled, the cases that depend on
//! it must fail. Without that, a passing suite would not show that a check
//! happened at all.

use ed25519_dalek::{Signer, SigningKey};
use ube_foundation::chain::{AuthorityStatus, ChainPolicy, LinkRole, RevocationStatus};
use ube_foundation::{
    ActionRequest, CapabilityToken, Caveat, CaveatType, Decision, TrustEngine, TOKEN_VERSION_V2,
};

const ISSUER: &str = "principal";
const CAPABILITY: &str = "payments:send";

fn caveat(condition: CaveatType) -> Caveat {
    Caveat {
        location: None,
        condition,
    }
}

fn make_token(
    id: &str,
    caveats: Vec<Caveat>,
    parent: Option<&CapabilityToken>,
    key: &SigningKey,
) -> CapabilityToken {
    let mut token = CapabilityToken {
        id: id.to_string(),
        root_actor: ISSUER.to_string(),
        capability: CAPABILITY.to_string(),
        caveats,
        signature: Vec::new(),
        token_version: TOKEN_VERSION_V2,
        parent_id: parent.map(|parent| parent.id.clone()),
        parent_hash: parent.map(CapabilityToken::content_hash),
    };
    token.signature = key.sign(&token.message_to_sign()).to_bytes().to_vec();
    token
}

fn request(token: &CapabilityToken) -> ActionRequest {
    ActionRequest {
        id: "req-1".to_string(),
        actor: "sub_agent".to_string(),
        capability: CAPABILITY.to_string(),
        action: "execute".to_string(),
        input: serde_json::json!({}),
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

struct Fixture {
    engine: TrustEngine,
    key: SigningKey,
}

impl Fixture {
    fn new() -> Self {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let mut engine = TrustEngine::new();
        engine.grant(ISSUER.to_string(), CAPABILITY.to_string());
        engine.register_issuer_key(
            ISSUER.to_string(),
            key.verifying_key().to_bytes().to_vec(),
        );
        Fixture { engine, key }
    }

    fn parent(&self, caveats: Vec<Caveat>) -> CapabilityToken {
        make_token("parent", caveats, None, &self.key)
    }

    fn child_of(&self, parent: &CapabilityToken) -> CapabilityToken {
        make_token("child", Vec::new(), Some(parent), &self.key)
    }

    /// Parent registered, child presented: the shape every scenario starts from.
    fn chain(&mut self, parent: CapabilityToken) -> (CapabilityToken, CapabilityToken) {
        self.engine.register_parent_token(parent.clone());
        let child = self.child_of(&parent);
        (parent, child)
    }

    fn decide(&self, child: &CapabilityToken) -> ube_foundation::PolicyDecision {
        self.engine.evaluate(&request(child))
    }
}

fn ancestor_status(decision: &ube_foundation::PolicyDecision) -> Option<RevocationStatus> {
    let report = decision.chain.as_ref().expect("a token request carries a chain report");
    report
        .links
        .iter()
        .find(|link| link.role == LinkRole::Ancestor)
        .and_then(|link| link.status)
}

fn ancestor_attempted(decision: &ube_foundation::PolicyDecision) -> Option<bool> {
    let report = decision.chain.as_ref().expect("a token request carries a chain report");
    report
        .links
        .iter()
        .find(|link| link.role == LinkRole::Ancestor)
        .map(|link| link.status_check_attempted)
}

// AR-1: parent revoked, and the relying party knows it.
#[test]
fn ar1_parent_revoked_is_denied() {
    let mut fixture = Fixture::new();
    let (parent, child) = fixture.chain(fixture.parent(vec![]));
    fixture.engine.revoke_token(parent.id.clone());

    let decision = fixture.decide(&child);
    assert_eq!(decision.decision, Decision::Deny);
    assert_eq!(decision.reason, "REVOKED@0");
    let report = decision.chain.unwrap();
    assert_eq!(report.authority_status, AuthorityStatus::Invalid);
    // The issuer's revocation has not reached the descendant.
    assert!(!report.cascade_complete);
}

// AR-2a: parent status cannot be established and the parent requires a check.
#[test]
fn ar2a_required_status_check_that_cannot_be_established_is_denied() {
    let mut fixture = Fixture::new();
    let (_, child) = fixture.chain(fixture.parent(vec![caveat(CaveatType::RequiresStatusCheck(
        true,
    ))]));

    let decision = fixture.decide(&child);
    assert_eq!(decision.decision, Decision::Deny);
    assert_eq!(decision.reason, "REVOCATION_UNVERIFIED@0");
    assert_eq!(decision.chain.as_ref().unwrap().authority_status, AuthorityStatus::Indeterminate);
    assert_eq!(ancestor_status(&decision), Some(RevocationStatus::Unknown));
    // A check was attempted and could not answer; that is not "unchecked".
    assert_eq!(ancestor_attempted(&decision), Some(true));
}

// AR-2b, declared: the parent explicitly states no status check is required.
// The product rule is fail-closed except on an explicit `false`.
#[test]
fn ar2b_parent_declaring_no_check_is_allowed_and_reported_as_unchecked() {
    let mut fixture = Fixture::new();
    fixture.engine.set_chain_policy(ChainPolicy::IfDeclared);
    let (_, child) = fixture.chain(fixture.parent(vec![caveat(CaveatType::RequiresStatusCheck(
        false,
    ))]));

    let decision = fixture.decide(&child);
    assert_eq!(decision.decision, Decision::Allow, "{}", decision.reason);
    assert_eq!(ancestor_status(&decision), None);
    assert_eq!(ancestor_attempted(&decision), Some(false));
}

// AR-2b, undeclared: silence is not a declaration, so the chain fails closed.
#[test]
fn ar2b_parent_declaring_nothing_fails_closed() {
    let mut fixture = Fixture::new();
    fixture.engine.set_chain_policy(ChainPolicy::IfDeclared);
    let (_, child) = fixture.chain(fixture.parent(vec![]));

    let decision = fixture.decide(&child);
    assert_eq!(decision.decision, Decision::Deny);
    assert_eq!(decision.reason, "REVOCATION_UNVERIFIED@0");
}

// AR-3: valid chain, action in scope.
#[test]
fn ar3_established_active_parent_is_allowed() {
    let mut fixture = Fixture::new();
    let (parent, child) = fixture.chain(fixture.parent(vec![]));
    fixture
        .engine
        .set_status_observation(parent.id.clone(), RevocationStatus::Active);

    let decision = fixture.decide(&child);
    assert_eq!(decision.decision, Decision::Allow);
    assert_eq!(decision.chain.as_ref().unwrap().authority_status, AuthorityStatus::Valid);
    assert_eq!(ancestor_status(&decision), Some(RevocationStatus::Active));
    assert!(decision.chain.as_ref().unwrap().cascade_complete);
}

// AR-4: the parent record cannot be obtained.
#[test]
fn ar4_unobtainable_parent_is_denied() {
    let mut fixture = Fixture::new();
    // The child names a parent the verifier does not hold.
    let ghost = make_token("ghost", Vec::new(), None, &fixture.key);
    let child = fixture.child_of(&ghost);

    let decision = fixture.decide(&child);
    assert_eq!(decision.decision, Decision::Deny);
    assert_eq!(decision.reason, "ANCESTOR_MISSING@0");
    assert_eq!(decision.chain.as_ref().unwrap().authority_status, AuthorityStatus::Invalid);
}

// A parent record that is present but is not the one the child names.
#[test]
fn a_parent_that_does_not_match_the_named_hash_is_malformed() {
    let mut fixture = Fixture::new();
    let (parent, _) = fixture.chain(fixture.parent(vec![]));
    let mut child = fixture.child_of(&parent);
    child.parent_hash = Some("00".repeat(32));
    child.signature = fixture
        .key
        .sign(&child.message_to_sign())
        .to_bytes()
        .to_vec();

    let decision = fixture.decide(&child);
    assert_eq!(decision.decision, Decision::Deny);
    assert_eq!(decision.reason, "ANCESTOR_MALFORMED@0");
}

// A leaf with no parent keeps the behaviour it had before chains existed.
#[test]
fn a_token_without_a_parent_is_unaffected() {
    let fixture = Fixture::new();
    let leaf = make_token("leaf", Vec::new(), None, &fixture.key);

    let decision = fixture.decide(&leaf);
    assert_eq!(decision.decision, Decision::Allow);
    let report = decision.chain.unwrap();
    assert_eq!(report.authority_status, AuthorityStatus::Valid);
    assert!(report.links.iter().all(|link| link.role == LinkRole::Leaf));
}

// The harness control. With the ancestor check disabled the scenarios that
// depend on it MUST fail, which is what makes the passing cases meaningful.
#[test]
fn control_disabling_the_check_fails_the_suite() {
    // AR-1 with the check disabled: the revoked parent is no longer noticed.
    let mut fixture = Fixture::new();
    let (parent, child) = fixture.chain(fixture.parent(vec![]));
    fixture.engine.revoke_token(parent.id.clone());
    fixture
        .engine
        .set_chain_policy(ChainPolicy::SkipAncestorStatus);
    let ar1 = fixture.decide(&child);
    assert_eq!(
        ar1.decision,
        Decision::Allow,
        "control failed: AR-1 still denies with the ancestor check disabled, \
         so the test is not exercising the check"
    );

    // AR-2a with the check disabled: no check is attempted, and nothing notices.
    let mut fixture = Fixture::new();
    let (_, child) = fixture.chain(fixture.parent(vec![caveat(CaveatType::RequiresStatusCheck(
        true,
    ))]));
    fixture
        .engine
        .set_chain_policy(ChainPolicy::SkipAncestorStatus);
    let ar2a = fixture.decide(&child);
    assert_eq!(
        ar2a.decision,
        Decision::Allow,
        "control failed: AR-2a still denies with the ancestor check disabled"
    );
}
