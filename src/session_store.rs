use std::time::SystemTime;

use async_trait::async_trait;
use libsignal_core::DeviceId;
use libsignal_protocol::{
    ProtocolAddress, ServiceId, SessionStore, SessionUsabilityRequirements,
    SignalProtocolError,
};

use crate::{content::ServiceError, push_service::DEFAULT_DEVICE_ID};

/// This is additional functions required to handle
/// session deletion. It might be a candidate for inclusion into
/// the bigger `SessionStore` trait.
#[async_trait(?Send)]
pub trait SessionStoreExt: SessionStore {
    /// Get the IDs of all known sub devices with active sessions for a recipient.
    ///
    /// This should return every device except for the main device [DEFAULT_DEVICE_ID].
    async fn get_sub_device_sessions(
        &self,
        name: &ServiceId,
    ) -> Result<Vec<DeviceId>, SignalProtocolError>;

    /// Whether a message to `address` can be encrypted without a pre-key
    /// bundle first; see [`has_usable_session`].
    async fn has_usable_session(
        &self,
        address: &ProtocolAddress,
    ) -> Result<bool, SignalProtocolError> {
        has_usable_session(self, address).await
    }

    /// Remove a session record for a recipient ID + device ID tuple.
    async fn delete_session(
        &self,
        address: &ProtocolAddress,
    ) -> Result<(), SignalProtocolError>;

    /// Remove the session records corresponding to all devices of a recipient
    /// ID.
    ///
    /// Returns the number of deleted sessions.
    async fn delete_all_sessions(
        &self,
        address: &ServiceId,
    ) -> Result<usize, SignalProtocolError>;

    /// Remove a session record for a recipient ID + device ID tuple.
    async fn delete_service_addr_device_session(
        &self,
        address: &ProtocolAddress,
    ) -> Result<usize, SignalProtocolError> {
        let mut count = 0;
        match self.delete_session(address).await {
            Ok(()) => {
                count += 1;
            },
            Err(SignalProtocolError::SessionNotFound(_)) => (),
            Err(e) => return Err(e),
        }

        Ok(count)
    }

    async fn compute_safety_number(
        &self,
        local_address: &ServiceId,
        address: &ServiceId,
    ) -> Result<String, ServiceError>
    where
        Self: Sized + libsignal_protocol::IdentityKeyStore,
    {
        let addr = crate::cipher::get_preferred_protocol_address(
            self,
            address,
            *DEFAULT_DEVICE_ID,
        )
        .await?;
        let ident = self
            .get_identity(&addr)
            .await?
            .ok_or(SignalProtocolError::UntrustedIdentity(addr))?;
        let local = self
            .get_identity_key_pair()
            .await
            .expect("valid local identity");
        let fp = libsignal_protocol::Fingerprint::new(
            2,
            5200,
            local_address.raw_uuid().as_bytes(),
            local.identity_key(),
            address.raw_uuid().as_bytes(),
            &ident,
        )?;
        Ok(fp.display_string()?)
    }
}

/// Whether `address`'s session record has a current session to encrypt on, as
/// Signal's apps ask before fetching a pre-key bundle: one with a sender chain
/// that isn't stale. A record can exist without one. To break a deadlock of two
/// sessions started at once, libsignal archives the current session, and the
/// next message must start another, in the same record: the peer may still be
/// sending on an archived one.
pub(crate) async fn has_usable_session(
    store: &(impl SessionStore + ?Sized),
    address: &ProtocolAddress,
) -> Result<bool, SignalProtocolError> {
    match store.load_session(address).await? {
        Some(record) => record.has_usable_sender_chain(
            SystemTime::now(),
            SessionUsabilityRequirements::NotStale,
        ),
        None => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use libsignal_core::DeviceId;
    use libsignal_protocol::{
        kem, message_decrypt, message_encrypt, process_prekey_bundle,
        CiphertextMessage, GenericSignedPreKey, IdentityKeyPair,
        InMemSignalProtocolStore, KeyPair, KyberPreKeyRecord, KyberPreKeyStore,
        PreKeyBundle, ProtocolAddress, SessionStore, SignalProtocolError,
        SignedPreKeyRecord, SignedPreKeyStore, Timestamp,
    };
    use rand::rng;
    use uuid::Uuid;

    use super::has_usable_session;

    fn address(n: u128) -> ProtocolAddress {
        ProtocolAddress::new(
            Uuid::from_u128(n).to_string(),
            DeviceId::new(1).unwrap(),
        )
    }

    /// One side: its store, its address, and the bundle that starts a session
    /// with it.
    struct Side {
        store: InMemSignalProtocolStore,
        address: ProtocolAddress,
        bundle: PreKeyBundle,
    }

    async fn side(n: u32) -> Side {
        let mut rng = rng();
        let identity = IdentityKeyPair::generate(&mut rng);
        let mut store = InMemSignalProtocolStore::new(identity, n).unwrap();
        let signed = KeyPair::generate(&mut rng);
        let signed_signature = identity
            .private_key()
            .calculate_signature(&signed.public_key.serialize(), &mut rng)
            .unwrap();
        let kyber = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng);
        let kyber_signature = identity
            .private_key()
            .calculate_signature(&kyber.public_key.serialize(), &mut rng)
            .unwrap();
        let time = Timestamp::from_epoch_millis(1);
        store
            .save_signed_pre_key(
                1.into(),
                &SignedPreKeyRecord::new(
                    1.into(),
                    time,
                    &signed,
                    &signed_signature,
                ),
            )
            .await
            .unwrap();
        store
            .save_kyber_pre_key(
                1.into(),
                &KyberPreKeyRecord::new(
                    1.into(),
                    time,
                    &kyber,
                    &kyber_signature,
                ),
            )
            .await
            .unwrap();
        let bundle = PreKeyBundle::new(
            n,
            DeviceId::new(1).unwrap(),
            None,
            1.into(),
            signed.public_key,
            signed_signature.to_vec(),
            1.into(),
            kyber.public_key,
            kyber_signature.to_vec(),
            *identity.identity_key(),
        )
        .unwrap();
        Side {
            store,
            address: address(n.into()),
            bundle,
        }
    }

    /// `from` starts a session with `to`, as the sender does with a fetched
    /// bundle.
    async fn start(from: &mut Side, to: &Side) {
        process_prekey_bundle(
            &to.address,
            &from.address,
            &mut from.store.session_store,
            &mut from.store.identity_store,
            &to.bundle,
            SystemTime::now(),
            &mut rng(),
        )
        .await
        .unwrap();
    }

    async fn write(
        from: &mut Side,
        to: &Side,
    ) -> Result<CiphertextMessage, SignalProtocolError> {
        message_encrypt(
            b"hi",
            &to.address,
            &from.address,
            &mut from.store.session_store,
            &mut from.store.identity_store,
            SystemTime::now(),
            &mut rng(),
        )
        .await
    }

    async fn read(
        to: &mut Side,
        from: &Side,
        message: &CiphertextMessage,
    ) -> Result<Vec<u8>, SignalProtocolError> {
        message_decrypt(
            message,
            &from.address,
            &to.address,
            &mut to.store.session_store,
            &mut to.store.identity_store,
            &mut to.store.pre_key_store,
            &to.store.signed_pre_key_store,
            &mut to.store.kyber_pre_key_store,
            &mut rng(),
        )
        .await
    }

    async fn usable(of: &Side, with: &Side) -> bool {
        has_usable_session(&of.store.session_store, &with.address)
            .await
            .unwrap()
    }

    /// Alice starts a session with Bob and writes. Bob, who decided he needed
    /// a session before her message was stored (`create_encrypted_message`
    /// fetches the bundle first), takes her message and then processes her
    /// bundle, or doesn't if `recheck` (the sender's check under the lock).
    /// Then they write back and forth until one can't encrypt.
    async fn crossed(recheck: bool) -> (Side, Side, Option<usize>) {
        let (mut alice, mut bob) = (side(1).await, side(2).await);
        start(&mut alice, &bob).await;
        let first = write(&mut alice, &bob).await.unwrap();
        read(&mut bob, &alice, &first).await.unwrap();
        if !(recheck && usable(&bob, &alice).await) {
            start(&mut bob, &alice).await;
        }
        for round in 0..20 {
            let Ok(to_alice) = write(&mut bob, &alice).await else {
                return (alice, bob, Some(round));
            };
            read(&mut alice, &bob, &to_alice).await.unwrap();
            let Ok(to_bob) = write(&mut alice, &bob).await else {
                return (alice, bob, Some(round));
            };
            read(&mut bob, &alice, &to_bob).await.unwrap();
        }
        (alice, bob, None)
    }

    #[tokio::test]
    async fn no_record_is_no_usable_session() {
        let (alice, bob) = (side(1).await, side(2).await);
        assert!(!usable(&alice, &bob).await);
    }

    /// Their first message makes a session to answer on: the sender needs no
    /// bundle of theirs any more.
    #[tokio::test]
    async fn a_session_they_started_is_usable() {
        let (mut alice, mut bob) = (side(1).await, side(2).await);
        start(&mut alice, &bob).await;
        assert!(usable(&alice, &bob).await);
        let first = write(&mut alice, &bob).await.unwrap();
        read(&mut bob, &alice, &first).await.unwrap();
        assert!(usable(&bob, &alice).await);
    }

    /// A bundle processed after their session arrived can leave both sides
    /// sending on sessions the other has only archived, depending on
    /// libsignal's tie break, until libsignal archives the current session to
    /// break the deadlock: the record stays, with no session to encrypt on.
    /// Another started in that record lets the two go on, and what they sent
    /// on the archived one still decrypts.
    #[tokio::test]
    async fn after_a_deadlock_break_a_new_session_goes_into_the_record() {
        // The tie break goes this way about a third of the time.
        let mut deadlocked = None;
        for _ in 0..100 {
            if let (alice, bob, Some(_)) = crossed(false).await {
                deadlocked = Some((alice, bob));
                break;
            }
        }
        let (mut alice, mut bob) = deadlocked.expect("a deadlock in 100 tries");
        let (stuck, other) = if usable(&alice, &bob).await {
            (&mut bob, &mut alice)
        } else {
            (&mut alice, &mut bob)
        };
        assert!(!usable(stuck, other).await);
        assert!(stuck
            .store
            .session_store
            .load_session(&other.address)
            .await
            .unwrap()
            .is_some());
        // Sent on the session the stuck side has archived.
        let pending = write(other, stuck).await.unwrap();

        start(stuck, other).await;
        let fresh = write(stuck, other).await.unwrap();
        read(other, stuck, &fresh).await.unwrap();
        read(stuck, other, &pending).await.unwrap();
        let reply = write(other, stuck).await.unwrap();
        read(stuck, other, &reply).await.unwrap();
    }

    /// With the check under the lock, the late bundle isn't processed, and
    /// the two never deadlock.
    #[tokio::test]
    async fn a_late_bundle_is_left_when_their_session_came() {
        for _ in 0..20 {
            let (_, _, stuck) = crossed(true).await;
            assert_eq!(stuck, None);
        }
    }
}
