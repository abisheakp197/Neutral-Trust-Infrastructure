#![allow(unsafe_op_in_unsafe_fn)]

use crate::{
    ActionRequest, CapabilityToken, Caveat, CaveatType, PqcKeyPair, PqcPublicKey, PqcSignature,
    TrustEngine,
};
use ed25519_dalek::Signer;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use sha2::{Digest, Sha256};

#[pyclass(name = "TrustEngine")]
pub struct PyTrustEngine {
    pub inner: TrustEngine,
}

impl Default for PyTrustEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[pymethods]
impl PyTrustEngine {
    #[new]
    pub fn new() -> Self {
        PyTrustEngine {
            inner: TrustEngine::new(),
        }
    }

    pub fn grant(&mut self, actor: String, capability: String) {
        self.inner.grant(&actor, &capability);
    }

    pub fn register_issuer_key(
        &mut self,
        issuer: String,
        public_key_bytes: Vec<u8>,
    ) -> PyResult<()> {
        self.inner
            .register_issuer_key(issuer, public_key_bytes)
            .map_err(pyo3::exceptions::PyValueError::new_err)
    }

    /// Registers a risk issuer whose signed assertions `RiskAttestedBelow` accepts.
    pub fn register_risk_issuer(
        &mut self,
        issuer: String,
        public_key_bytes: Vec<u8>,
    ) -> PyResult<()> {
        if public_key_bytes.len() != 32 {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "a risk issuer key is a raw 32-byte Ed25519 public key",
            ));
        }
        self.inner.register_risk_issuer(issuer, public_key_bytes);
        Ok(())
    }

    /// Pins the ML-DSA-87 public key that identifies `actor`.
    ///
    /// Required before a PQC-signed request from `actor` can be allowed: the
    /// engine only authorizes a signature made by the key pinned here, so a
    /// caller cannot self-sign with a key of its own choosing.
    #[pyo3(signature = (actor, public_key_bytes, workload_measurement_hash=None))]
    pub fn register_pqc_identity_key(
        &mut self,
        actor: String,
        public_key_bytes: Vec<u8>,
        workload_measurement_hash: Option<String>,
    ) -> PyResult<()> {
        self.inner
            .register_pqc_identity_key(actor, public_key_bytes, workload_measurement_hash)
            .map_err(pyo3::exceptions::PyValueError::new_err)
    }

    /// Binds an expected workload measurement to `actor` without changing its key.
    pub fn register_workload_measurement(
        &mut self,
        actor: String,
        measurement_hash: String,
    ) -> PyResult<()> {
        self.inner
            .register_workload_measurement(actor, measurement_hash)
            .map_err(pyo3::exceptions::PyValueError::new_err)
    }

    /// Removes the expected workload measurement for `actor`, if any.
    pub fn remove_workload_measurement(&mut self, actor: String) -> Option<String> {
        self.inner.remove_workload_measurement(&actor)
    }

    /// Removes the pinned ML-DSA-87 identity key for `actor`, returning the
    /// removed key bytes if one was pinned.
    pub fn remove_pqc_identity_key(&mut self, actor: String) -> Option<Vec<u8>> {
        self.inner.remove_pqc_identity_key(&actor)
    }

    /// Returns the pinned ML-DSA-87 public key for `actor`, if any.
    pub fn pqc_identity_key(&self, actor: String) -> Option<Vec<u8>> {
        self.inner.pqc_identity_keys.get(&actor).cloned()
    }

    pub fn revoke_token(&mut self, token_id: String) {
        self.inner.revoke_token(&token_id);
    }

    pub fn register_voter_key(&mut self, voter_id: String, public_key_bytes: Vec<u8>) {
        self.inner.register_voter_key(&voter_id, public_key_bytes);
    }

    pub fn evaluate(&self, req_json: String) -> PyResult<String> {
        let req: ActionRequest = serde_json::from_str(&req_json).map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!("Invalid ActionRequest JSON: {}", e))
        })?;
        let decision = self.inner.evaluate(&req);
        serde_json::to_string(&decision).map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!("Failed to serialize decision: {}", e))
        })
    }

    /// Evaluates a request with time-based caveats checked against `now_rfc3339`.
    ///
    /// Pinning the evaluation time keeps a decision consistent with the instant
    /// the request was received, instead of whatever the clock reads after the
    /// verification work finishes.
    ///
    /// `observed_measurement` is the digest the *caller* read from the runtime,
    /// not the value in the request. Actors bound to a workload are denied when
    /// it is omitted.
    #[pyo3(signature = (req_json, now_rfc3339, observed_measurement=None))]
    pub fn evaluate_at(
        &self,
        req_json: String,
        now_rfc3339: String,
        observed_measurement: Option<String>,
    ) -> PyResult<String> {
        let req: ActionRequest = serde_json::from_str(&req_json).map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!("Invalid ActionRequest JSON: {}", e))
        })?;
        let now = chrono::DateTime::parse_from_rfc3339(&now_rfc3339)
            .map_err(|e| {
                pyo3::exceptions::PyValueError::new_err(format!(
                    "Invalid RFC 3339 evaluation time: {}",
                    e
                ))
            })?
            .with_timezone(&chrono::Utc);
        let decision = self
            .inner
            .evaluate_with_measurement(&req, observed_measurement.as_deref(), now);
        serde_json::to_string(&decision).map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!("Failed to serialize decision: {}", e))
        })
    }

    /// Registers a parent token so a presented child can be checked against it.
    pub fn register_parent_token(&mut self, token_json: String) -> PyResult<()> {
        let token: CapabilityToken = serde_json::from_str(&token_json)
            .map_err(|e| PyValueError::new_err(format!("invalid parent token JSON: {}", e)))?;
        self.inner.register_parent_token(token);
        Ok(())
    }

    /// `required`, `if_declared` or `never`.
    ///
    /// `skip_ancestor_status` is the conformance control's bypass: it skips
    /// ancestor resolution and status entirely, including locally known
    /// revocations, so a suite can show that it fails when the check is off.
    /// It is not a policy to deploy.
    pub fn set_chain_policy(&mut self, policy: String) -> PyResult<()> {
        let parsed = match policy.as_str() {
            "required" => crate::chain::ChainPolicy::Required,
            "if_declared" => crate::chain::ChainPolicy::IfDeclared,
            "never" => crate::chain::ChainPolicy::Never,
            "skip_ancestor_status" => crate::chain::ChainPolicy::SkipAncestorStatus,
            other => {
                return Err(PyValueError::new_err(format!(
                    "unknown chain policy {:?}",
                    other
                )))
            }
        };
        self.inner.set_chain_policy(parsed);
        Ok(())
    }

    /// Records what the operator knows about one token's status: `active`,
    /// `revoked`, `unknown` or `stale`. An id with no observation is unknown.
    pub fn set_status_observation(&mut self, token_id: String, status: String) -> PyResult<()> {
        let parsed = match status.as_str() {
            "active" => crate::chain::RevocationStatus::Active,
            "revoked" => crate::chain::RevocationStatus::Revoked,
            "unknown" => crate::chain::RevocationStatus::Unknown,
            "stale" => crate::chain::RevocationStatus::Stale,
            other => {
                return Err(PyValueError::new_err(format!(
                    "unknown revocation status {:?}",
                    other
                )))
            }
        };
        self.inner.set_status_observation(token_id, parsed);
        Ok(())
    }

    /// RFC 6962 inclusion proof for one audit event: `(batch_root, siblings)`.
    ///
    /// Returns `None` when the batch or sequence is unknown, so callers cannot
    /// mistake a missing proof for a valid one.
    pub fn audit_inclusion_proof(
        &self,
        batch_index: usize,
        sequence: u64,
    ) -> Option<(String, Vec<(String, String)>)> {
        self.inner
            .audit_inclusion_proof(batch_index, sequence)
            .map(|(root, siblings)| {
                let proof = siblings
                    .into_iter()
                    .map(|sibling| {
                        let position = match sibling.position {
                            crate::merkle::MerkleSiblingPosition::Left => "left",
                            crate::merkle::MerkleSiblingPosition::Right => "right",
                            crate::merkle::MerkleSiblingPosition::Promoted => "promoted",
                        };
                        (position.to_string(), sibling.sha256)
                    })
                    .collect();
                (root, proof)
            })
    }
}

#[pyclass(name = "PqcKeyPair")]
pub struct PyPqcKeyPair {
    pub inner: PqcKeyPair,
}

impl Default for PyPqcKeyPair {
    fn default() -> Self {
        Self::generate()
    }
}

#[pymethods]
impl PyPqcKeyPair {
    #[new]
    pub fn generate() -> Self {
        PyPqcKeyPair {
            inner: PqcKeyPair::generate(),
        }
    }

    pub fn sign(&self, message: &[u8]) -> String {
        let sig = self.inner.sign(message);
        hex::encode(&sig.signature)
    }

    pub fn sign_bytes(&self, message: &[u8]) -> Vec<u8> {
        self.inner.sign(message).signature
    }

    pub fn verify(&self, message: &[u8], signature_hex: String) -> bool {
        if let Ok(sig_bytes) = hex::decode(&signature_hex) {
            let sig = crate::PqcSignature {
                algorithm: self.inner.algorithm.clone(),
                signature: sig_bytes,
            };
            self.inner.public_key.verify(message, &sig)
        } else {
            false
        }
    }

    pub fn encrypt(&self, plaintext: &[u8]) -> PyResult<(String, String, String)> {
        let container = self
            .inner
            .encrypt(&self.inner.public_key, plaintext)
            .map_err(|e| {
                pyo3::exceptions::PyValueError::new_err(format!("Encryption error: {}", e))
            })?;
        Ok((
            hex::encode(&container.ciphertext),
            hex::encode(&container.nonce),
            hex::encode(&container.ephemeral_pqc_pk),
        ))
    }

    pub fn encrypt_to_recipient(
        &self,
        recipient_key_bytes: &[u8],
        recipient_kyber_bytes: &[u8],
        plaintext: &[u8],
    ) -> PyResult<Vec<u8>> {
        let recipient_pk = crate::PqcPublicKey {
            algorithm: self.inner.algorithm.clone(),
            key_bytes: recipient_key_bytes.to_vec(),
            kyber_public_key_bytes: recipient_kyber_bytes.to_vec(),
        };
        let container = self.inner.encrypt(&recipient_pk, plaintext).map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!("Encryption error: {}", e))
        })?;
        serde_json::to_vec(&container).map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!("Serialization error: {}", e))
        })
    }

    pub fn decrypt(
        &self,
        ciphertext_hex: String,
        nonce_hex: String,
        ephemeral_pqc_pk_hex: String,
    ) -> PyResult<Vec<u8>> {
        let ciphertext = hex::decode(&ciphertext_hex).map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!("Hex decode error: {}", e))
        })?;
        let nonce = hex::decode(&nonce_hex).map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!("Hex decode error: {}", e))
        })?;
        let ephemeral_pqc_pk = hex::decode(&ephemeral_pqc_pk_hex).map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!("Hex decode error: {}", e))
        })?;
        let container = crate::PqcEncryptedContainer {
            algorithm: format!("{}-Kyber1024-ChaCha20Poly1305", self.inner.algorithm),
            ephemeral_pqc_pk,
            nonce,
            ciphertext,
        };
        self.inner.decrypt(&container).map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!("Decryption error: {}", e))
        })
    }

    pub fn decrypt_container(&self, encrypted_container_bytes: &[u8]) -> PyResult<Vec<u8>> {
        let container: crate::PqcEncryptedContainer =
            serde_json::from_slice(encrypted_container_bytes).map_err(|e| {
                pyo3::exceptions::PyValueError::new_err(format!("Deserialization error: {}", e))
            })?;
        self.inner.decrypt(&container).map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!("Decryption error: {}", e))
        })
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(&self.inner.public_key.key_bytes)
    }

    pub fn get_public_key_bytes(&self) -> Vec<u8> {
        self.inner.public_key.key_bytes.clone()
    }

    pub fn get_kyber_public_key_bytes(&self) -> Vec<u8> {
        self.inner.kyber_public_key_bytes.clone()
    }

    /// The whole keypair as JSON, secret included, for an operator to store.
    ///
    /// A receipt issuer whose key changes on every process start cannot be
    /// verified, so the key has to survive a restart.
    pub fn to_json(&self) -> PyResult<String> {
        serde_json::to_string(&self.inner)
            .map_err(|e| PyValueError::new_err(format!("keypair serialization failed: {}", e)))
    }

    #[staticmethod]
    pub fn from_json(json: String) -> PyResult<Self> {
        let inner: PqcKeyPair = serde_json::from_str(&json)
            .map_err(|e| PyValueError::new_err(format!("invalid keypair JSON: {}", e)))?;
        Ok(PyPqcKeyPair { inner })
    }
}


/// Ed25519 key pair used to issue and sign capability tokens.
///
/// The engine pins this public key with `register_issuer_key`, so a token is
/// only honoured when it is signed by the key the engine already trusts.
#[pyclass(name = "Ed25519KeyPair")]
pub struct PyEd25519KeyPair {
    signing_key: ed25519_dalek::SigningKey,
}

#[pymethods]
impl PyEd25519KeyPair {
    #[new]
    pub fn generate() -> Self {
        use rand::RngCore;
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        PyEd25519KeyPair {
            signing_key: ed25519_dalek::SigningKey::from_bytes(&seed),
        }
    }

    /// Rebuilds a key pair from the 32 raw bytes of an Ed25519 private key.
    #[staticmethod]
    pub fn from_private_key_bytes(private_key_bytes: Vec<u8>) -> PyResult<Self> {
        let bytes: [u8; 32] = private_key_bytes.as_slice().try_into().map_err(|_| {
            PyValueError::new_err("Ed25519 private key must be exactly 32 bytes")
        })?;
        Ok(PyEd25519KeyPair {
            signing_key: ed25519_dalek::SigningKey::from_bytes(&bytes),
        })
    }

    pub fn private_key_bytes(&self) -> Vec<u8> {
        self.signing_key.to_bytes().to_vec()
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.signing_key.verifying_key().to_bytes().to_vec()
    }

    pub fn sign(&self, message: Vec<u8>) -> Vec<u8> {
        self.signing_key.sign(&message).to_bytes().to_vec()
    }
}

/// Builds and signs a capability token that carries caveats.
///
/// The caveat set is what turns a grant into a bounded grant: a token without
/// caveats authorises everything the actor could do otherwise.
#[pyclass(name = "TokenBuilder")]
pub struct PyTokenBuilder {
    id: String,
    root_actor: String,
    capability: String,
    caveats: Vec<Caveat>,
    parent_id: Option<String>,
    parent_hash: Option<String>,
}

impl PyTokenBuilder {
    fn token(&self) -> CapabilityToken {
        CapabilityToken {
            id: self.id.clone(),
            root_actor: self.root_actor.clone(),
            capability: self.capability.clone(),
            caveats: self.caveats.clone(),
            signature: Vec::new(),
            token_version: if self.parent_id.is_some() {
                crate::TOKEN_VERSION_V2
            } else {
                crate::TOKEN_VERSION_V1
            },
            parent_id: self.parent_id.clone(),
            parent_hash: self.parent_hash.clone(),
        }
    }
}

#[pymethods]
impl PyTokenBuilder {
    #[new]
    pub fn new(id: String, root_actor: String, capability: String) -> Self {
        PyTokenBuilder {
            id,
            root_actor,
            capability,
            caveats: Vec::new(),
            parent_id: None,
            parent_hash: None,
        }
    }

    /// Denies when the request's `risk_score` is at or above `threshold_bps`
    /// (basis points: 6500 is 0.65).
    pub fn risk_below(&mut self, threshold_bps: u32) -> PyResult<()> {
        if threshold_bps > 10_000 {
            return Err(PyValueError::new_err(
                "threshold_bps must be 0..=10000 (basis points, 6500 is 0.65)",
            ));
        }
        self.caveats.push(Caveat {
            location: None,
            condition: CaveatType::RiskBelow(threshold_bps),
        });
        Ok(())
    }

    /// Requires an attested, request-bound, fresh risk score below `threshold_bps`.
    ///
    /// Unlike `risk_below`, which reads whatever number the request carries,
    /// this refuses unless a registered risk issuer signed the score for this
    /// exact request within `max_age_secs`.
    pub fn risk_attested_below(&mut self, threshold_bps: u32, max_age_secs: u64) -> PyResult<()> {
        if threshold_bps > 10_000 {
            return Err(PyValueError::new_err(
                "threshold_bps must be 0..=10000 (basis points, 6500 is 0.65)",
            ));
        }
        self.caveats.push(Caveat {
            location: None,
            condition: CaveatType::RiskAttestedBelow {
                threshold_bps,
                max_age_secs,
            },
        });
        Ok(())
    }

    pub fn expires(&mut self, timestamp_rfc3339: String) -> PyResult<()> {
        if chrono::DateTime::parse_from_rfc3339(&timestamp_rfc3339).is_err() {
            return Err(PyValueError::new_err(
                "timestamp must be RFC 3339, e.g. 2027-01-01T00:00:00Z",
            ));
        }
        self.caveats.push(Caveat {
            location: None,
            condition: CaveatType::Expires(timestamp_rfc3339),
        });
        Ok(())
    }

    pub fn max_executions(&mut self, max: u64) {
        self.caveats.push(Caveat {
            location: None,
            condition: CaveatType::MaxExecutions(max),
        });
    }

    pub fn value_limit(&mut self, max: u64, currency: String) {
        self.caveats.push(Caveat {
            location: None,
            condition: CaveatType::ValueLimit(max, currency),
        });
    }

    pub fn path_restricted(&mut self, prefix: String) {
        self.caveats.push(Caveat {
            location: None,
            condition: CaveatType::PathRestricted(prefix),
        });
    }

    /// Declares that this token was delegated from `parent_id`.
    ///
    /// `parent_hash` must be the parent's `content_hash()`, so the link commits
    /// to the parent's bytes and not merely to an id the issuer could point
    /// anywhere.
    pub fn parent(&mut self, parent_id: String, parent_hash: String) {
        self.parent_id = Some(parent_id);
        self.parent_hash = Some(parent_hash);
    }

    /// Declares the parent from its signed JSON, taking the hash from its bytes.
    pub fn parent_from_json(&mut self, parent_json: String) -> PyResult<()> {
        let parent: CapabilityToken = serde_json::from_str(&parent_json)
            .map_err(|e| PyValueError::new_err(format!("invalid parent token JSON: {}", e)))?;
        self.parent_id = Some(parent.id.clone());
        self.parent_hash = Some(parent.content_hash());
        Ok(())
    }

    /// States whether this token's status must be checked before it is honoured.
    ///
    /// `false` is the only declaration that lets a chain judged under
    /// `IfDeclared` proceed without a check, and it is recorded as unchecked.
    pub fn requires_status_check(&mut self, required: bool) {
        self.caveats.push(Caveat {
            location: None,
            condition: CaveatType::RequiresStatusCheck(required),
        });
    }

    /// The unsigned token as JSON, useful for inspection before signing.
    pub fn build_json(&self) -> PyResult<String> {
        serde_json::to_string(&self.token())
            .map_err(|e| PyValueError::new_err(format!("token serialization failed: {}", e)))
    }

    /// Signs the token with the issuer's 32-byte Ed25519 private key and
    /// returns it as JSON, ready to place in a request's `token` field.
    pub fn sign(&self, private_key_bytes: Vec<u8>) -> PyResult<String> {
        let key = PyEd25519KeyPair::from_private_key_bytes(private_key_bytes)?;
        let mut token = self.token();
        token.signature = key.sign(token.message_to_sign());
        serde_json::to_string(&token)
            .map_err(|e| PyValueError::new_err(format!("token serialization failed: {}", e)))
    }
}

/// Verifies ML-DSA-87 signatures with only a public key.
///
/// `PqcKeyPair` can verify, but it can only be built by generating a keypair,
/// so a party checking someone else's receipt would need that party's secret
/// key. This class holds the public half alone, which is what a verifier has.
#[pyclass(name = "PqcVerifier")]
pub struct PyPqcVerifier {
    inner: PqcPublicKey,
}

#[pymethods]
impl PyPqcVerifier {
    #[staticmethod]
    pub fn from_public_key_bytes(key_bytes: Vec<u8>) -> Self {
        PyPqcVerifier {
            inner: PqcPublicKey {
                algorithm: "ML-DSA-87".to_string(),
                key_bytes,
                kyber_public_key_bytes: Vec::new(),
            },
        }
    }

    #[staticmethod]
    pub fn from_public_key_hex(public_key_hex: String) -> PyResult<Self> {
        let key_bytes =
            hex::decode(&public_key_hex).map_err(|e| PyValueError::new_err(format!("not hex: {}", e)))?;
        Ok(Self::from_public_key_bytes(key_bytes))
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(&self.inner.key_bytes)
    }

    /// `sha256:` and the SHA-256 of the raw public key, the identifier used in
    /// receipts and in Agentic-Datacenter's signed readings.
    pub fn key_id(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(&self.inner.key_bytes);
        format!("sha256:{}", hex::encode(hasher.finalize()))
    }

    pub fn verify(&self, message: &[u8], signature_hex: String) -> bool {
        let Ok(sig_bytes) = hex::decode(&signature_hex) else {
            return false;
        };
        let sig = PqcSignature {
            algorithm: self.inner.algorithm.clone(),
            signature: sig_bytes,
        };
        self.inner.verify(message, &sig)
    }
}

/// Signs a risk assertion over one request, for a registered risk issuer.
///
/// `request_json` is the request as the engine will see it, without the
/// assertion; the returned JSON is that assertion, to be placed in the
/// request's `risk_assertion` field.
#[pyfunction]
#[pyo3(signature = (score_bps, issued_at, request_json, issuer, private_key))]
fn sign_risk_assertion(
    score_bps: u32,
    issued_at: String,
    request_json: String,
    issuer: String,
    private_key: Vec<u8>,
) -> PyResult<String> {
    if private_key.len() != 32 {
        return Err(PyValueError::new_err("private_key must be 32 bytes"));
    }
    let request: crate::ActionRequest = serde_json::from_str(&request_json)
        .map_err(|err| PyValueError::new_err(format!("request_json is not a request: {err}")))?;
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&{
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&private_key);
        seed
    });
    let mut assertion = crate::RiskAssertion {
        score_bps,
        issued_at,
        request_hash: request.content_hash(),
        issuer,
        signature: Vec::new(),
    };
    use ed25519_dalek::Signer;
    assertion.signature = signing_key.sign(&assertion.message_to_sign()).to_bytes().to_vec();
    serde_json::to_string(&assertion)
        .map_err(|err| PyValueError::new_err(format!("cannot serialize assertion: {err}")))
}

#[pymodule]
fn ube_foundation(_py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(sign_risk_assertion, m)?)?;
    m.add_class::<PyTrustEngine>()?;
    m.add_class::<PyPqcKeyPair>()?;
    m.add_class::<PyPqcVerifier>()?;
    m.add_class::<PyEd25519KeyPair>()?;
    m.add_class::<PyTokenBuilder>()?;
    Ok(())
}
