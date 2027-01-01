//! Test fixture: a did:plc audit log with really signed operations, and a directory serving it.
//! Apart from `test_support` because it needs `httpmock`, a dev-dependency.

use crate::oauth::Core;

/// A did:plc history to serve as a directory's audit log, with really signed operations.
pub struct PlcHistory {
    did: String,
    entries: Vec<serde_json::Value>,
}

/// A rotation key a [`PlcHistory`] lists and signs with.
pub struct PlcKey {
    pub id: String,
    scalar: [u8; 32],
}

impl PlcKey {
    pub fn generate() -> Self {
        let pair = crypto::generate_p256_keypair().expect("keygen");
        Self {
            id: pair.key_id.0,
            scalar: *pair.private_key_bytes,
        }
    }

    /// The device key `core` holds for `did`, registering the identity if needed.
    pub fn device(core: &Core, did: &str) -> Self {
        let _ = core.identities().add_identity(did);
        let id = core.identities().get_or_create_device_key(did);
        let scalar = core.keys().get_item(&format!("{did}:device-key"));
        Self {
            id: id.expect("device key").key_id,
            scalar: scalar.expect("scalar").try_into().expect("32 bytes"),
        }
    }

    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>, crypto::CryptoError> {
        use p256::ecdsa::{signature::Signer, Signature, SigningKey};
        let key = SigningKey::from_slice(&self.scalar).expect("scalar");
        let signature: Signature = key.sign(data);
        Ok(signature.normalize_s().to_bytes().to_vec())
    }
}

impl PlcHistory {
    pub fn new(did: &str) -> Self {
        Self {
            did: did.to_string(),
            entries: Vec::new(),
        }
    }

    /// Append an operation listing `keys` and `handle`, signed by `signer`. Returns its CID.
    pub fn push(&mut self, keys: &[&PlcKey], handle: &str, signer: &PlcKey) -> String {
        self.push_with(keys, keys[0], handle, "https://pds.test", signer)
    }

    /// [`Self::push`], choosing the signing key and the host address too.
    pub fn push_with(
        &mut self,
        keys: &[&PlcKey],
        signing_key: &PlcKey,
        handle: &str,
        endpoint: &str,
        signer: &PlcKey,
    ) -> String {
        let service = crypto::PlcService {
            service_type: "AtprotoPersonalDataServer".to_string(),
            endpoint: endpoint.to_string(),
        };
        let signed = crypto::build_did_plc_rotation_op(
            self.live_head().unwrap_or("bafy_before"),
            keys.iter().map(|k| k.id.clone()).collect(),
            [("atproto".to_string(), signing_key.id.clone())].into(),
            vec![format!("at://{handle}")],
            [("atproto_pds".to_string(), service)].into(),
            |data| signer.sign(data),
        )
        .expect("sign operation");
        self.record(signed)
    }

    /// Append an operation retiring the identity, signed by `signer`. Returns its CID.
    pub fn push_tombstone(&mut self, signer: &PlcKey) -> String {
        let prev = self.live_head().expect("an operation");
        let signed = crypto::build_did_plc_tombstone_op(prev, |data| signer.sign(data));
        self.record(signed.expect("sign tombstone"))
    }

    fn live_head(&self) -> Option<&str> {
        let live = self.entries.iter().rfind(|e| e["nullified"] == false)?;
        live["cid"].as_str()
    }

    fn record(&mut self, signed: crypto::SignedPlcOperation) -> String {
        let operation: serde_json::Value =
            serde_json::from_str(&signed.signed_op_json).expect("operation JSON");
        self.entries.push(serde_json::json!({
            "did": self.did, "cid": signed.cid, "createdAt": "2026-12-30T00:00:00Z",
            "nullified": false, "operation": operation,
        }));
        signed.cid
    }

    fn entry(&mut self, cid: &str) -> &mut serde_json::Value {
        let mut entries = self.entries.iter_mut();
        entries.find(|e| e["cid"] == cid).expect("an entry")
    }

    /// Mark an operation as one the directory no longer counts.
    pub fn nullify(&mut self, cid: &str) {
        self.entry(cid)["nullified"] = true.into();
    }

    pub fn set_created_at(&mut self, cid: &str, at: &str) {
        self.entry(cid)["createdAt"] = at.into();
    }

    /// Serve an operation under a CID that isn't its own.
    pub fn relabel(&mut self, cid: &str, other: &str) {
        self.entry(cid)["cid"] = other.into();
    }

    /// The latest operation, as signed.
    pub fn head(&self) -> serde_json::Value {
        self.entries.last().expect("an operation")["operation"].clone()
    }

    pub fn json(&self) -> String {
        serde_json::Value::from(self.entries.clone()).to_string()
    }

    /// A directory answering for this history (log, data document and submissions), and
    /// `core` pointed at it.
    pub fn serve(&self, core: &Core) -> (httpmock::MockServer, Core) {
        let server = httpmock::MockServer::start();
        let did = &self.did;
        server.mock(|when, then| {
            when.path(format!("/{did}/log/audit"));
            then.status(200).body(self.json());
        });
        server.mock(|when, then| {
            when.path(format!("/{did}/data"));
            then.status(200)
                .json_body(serde_json::json!({ "did": did }));
        });
        server.mock(|when, then| {
            when.method(httpmock::Method::POST).path(format!("/{did}"));
            then.status(200);
        });
        let core = core.with_pds_client(crate::pds_client::new_for_test(server.base_url()));
        (server, core)
    }
}
