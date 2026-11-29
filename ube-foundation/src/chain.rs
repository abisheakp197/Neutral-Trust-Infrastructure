//! Ancestor revocation: what a relying party can know about a delegation's parent.
//!
//! A token set alone cannot answer the question these types exist for. A
//! `BTreeSet<String>` of revoked ids says "I hold a revocation for X" or
//! nothing, and "nothing" is not evidence that X is active: it is equally the
//! case that no source was consulted, that no source exists, or that the source
//! could not be reached. Reporting those as *active* is a fail-open, so status
//! is a value with provenance rather than a set membership test.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// What can be established about one token's revocation status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationStatus {
    /// A source answered that the token is not revoked.
    Active,
    /// A source answered that the token is revoked.
    Revoked,
    /// A check was required and no answer could be established.
    Unknown,
    /// An answer exists but is too old to rely on.
    Stale,
}

/// A source of revocation status.
///
/// A source that cannot reach its authority must answer [`RevocationStatus::Unknown`]
/// rather than `Active`. Answering `Active` when nothing was checked is the
/// defect this trait exists to make impossible to express by accident.
pub trait RevocationSource: std::fmt::Debug {
    /// Status of one token id.
    fn status(&self, token_id: &str) -> RevocationStatus;
}

/// The engine's own revocation list, as a source.
///
/// A local set can only answer `Revoked` or `Active`: membership is a fact the
/// engine holds, not a claim about the world.
#[derive(Debug)]
pub struct ListSource<'a> {
    /// Ids the engine itself has revoked.
    pub revoked: &'a BTreeSet<String>,
}

impl RevocationSource for ListSource<'_> {
    fn status(&self, token_id: &str) -> RevocationStatus {
        if self.revoked.contains(token_id) {
            RevocationStatus::Revoked
        } else {
            RevocationStatus::Active
        }
    }
}

/// Statuses an operator has supplied directly, for a deployment with no status service.
///
/// An id with no entry is `Unknown`, not `Active`: absence of an entry is
/// absence of an answer.
#[derive(Debug, Default, Clone)]
pub struct MapSource {
    /// Status per token id.
    pub statuses: BTreeMap<String, RevocationStatus>,
}

impl RevocationSource for MapSource {
    fn status(&self, token_id: &str) -> RevocationStatus {
        self.statuses
            .get(token_id)
            .copied()
            .unwrap_or(RevocationStatus::Unknown)
    }
}

/// How hard the engine tries to establish an ancestor's status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainPolicy {
    /// Every ancestor's status must be established. A source that cannot answer
    /// makes the chain indeterminate, and an indeterminate chain is denied.
    #[default]
    Required,
    /// Consult the ancestor's own declaration. A parent that declares
    /// `RequiresStatusCheck(false)` is not checked and is reported as unchecked;
    /// a parent that declares `true`, or declares nothing, is checked, so an
    /// undeclared parent fails closed.
    IfDeclared,
    /// Never consult a status source. Locally known revocations still apply,
    /// because those are the engine's own state and not a check. Every ancestor
    /// is reported as unchecked, so a relying party can see what it accepted.
    Never,
    /// Test-only. Skips ancestor resolution and status entirely, including
    /// locally known revocations, so the conformance control can show that the
    /// suite fails when the check is disabled. Never use this in a deployment.
    #[doc(hidden)]
    SkipAncestorStatus,
}

/// What the engine found when it looked up a parent token by id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParentResolution {
    /// No record for this id.
    Missing,
    /// A record exists but is not the one the child names, or does not verify.
    Malformed(String),
    /// The record the child names.
    Present(Box<crate::CapabilityToken>),
}

/// Where a link sits in the presented chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkRole {
    /// The token presented in the request.
    Leaf,
    /// A token reached by following `parent_id`.
    Ancestor,
}

/// One link of the chain, as the relying party saw it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LinkReport {
    /// Token id at this link.
    pub token_id: String,
    /// Leaf or ancestor.
    pub role: LinkRole,
    /// `None` for the leaf; `0` for the immediate parent, `1` for its parent, and so on.
    pub position: Option<usize>,
    /// `None` means no check was attempted, which is not the same as `Active`.
    pub status: Option<RevocationStatus>,
    /// Whether a status source was consulted for this link.
    pub status_check_attempted: bool,
    /// Whether the policy in force asked for a check on this link. False means
    /// the skip was permitted, which is different from a check that was tried
    /// and failed.
    pub status_check_required: bool,
}

impl LinkReport {
    /// The `@` suffix used in reason strings.
    pub fn at(&self) -> String {
        match self.position {
            Some(position) => position.to_string(),
            None => "leaf".to_string(),
        }
    }
}

/// The chain's standing, in the terms the shared scenarios use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityStatus {
    /// Every link was established and none is revoked.
    Valid,
    /// A link is definitely bad: revoked, missing, malformed or cyclic.
    Invalid,
    /// A link could not be established: unverified or unchecked.
    Indeterminate,
}

/// What the engine concluded about the chain, with per-link detail.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ChainReport {
    /// Overall standing.
    pub authority_status: AuthorityStatus,
    /// One entry per link, leaf first.
    pub links: Vec<LinkReport>,
    /// False when an ancestor is revoked while its descendant is still presented:
    /// the issuer's revocation has not reached the descendant. This is a
    /// diagnostic about the issuer's record, not a verdict of the relying party.
    pub cascade_complete: bool,
    /// The policy this chain was judged under.
    pub policy: ChainPolicy,
    /// Why the chain failed, with the link it came from; `None` when it did not.
    pub failure: Option<String>,
}

impl ChainReport {
    /// A report for a request that carried no token.
    pub fn not_applicable(policy: ChainPolicy) -> Self {
        ChainReport {
            authority_status: AuthorityStatus::Valid,
            links: Vec::new(),
            cascade_complete: true,
            policy,
            failure: None,
        }
    }

}

/// Why a chain failed, and what the report says about it.
///
/// The reason carries the link it came from: `REVOKED@0` is the immediate
/// parent, `REVOKED@leaf` the token in the request.
pub fn chain_failure(report: &ChainReport) -> Option<String> {
    report.failure.clone()
}

/// Reads the parent's own declaration from its signed caveats.
///
/// `None` means the parent declared nothing, which fails closed under
/// [`ChainPolicy::IfDeclared`]: silence is not a statement that no check is needed.
pub fn declares_status_check(caveats: &[crate::Caveat]) -> Option<bool> {
    caveats.iter().find_map(|caveat| match caveat.condition {
        crate::CaveatType::RequiresStatusCheck(required) => Some(required),
        _ => None,
    })
}
