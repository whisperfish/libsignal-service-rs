use std::{fmt, sync::Arc};

use tokio::sync::{Mutex, MutexGuard};

/// Serialises session steps (load, ratchet, store); overlapping ones lose messages.
/// Share one per account, like Signal-Android's [SignalSessionLock](https://github.com/signalapp/Signal-Android/blob/main/lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/SignalSessionLock.java).
#[derive(Clone, Default)]
pub struct SessionLock(Arc<Mutex<()>>);

impl SessionLock {
    /// Don't hold the guard across network calls.
    pub async fn step(&self) -> MutexGuard<'_, ()> {
        self.0.lock().await
    }
}

impl fmt::Debug for SessionLock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionLock").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, rc::Rc};

    use async_trait::async_trait;
    use base64::Engine;
    use futures::FutureExt;
    use libsignal_core::DeviceId;
    use libsignal_protocol::{
        kem, Direction, GenericSignedPreKey, IdentityChange, IdentityKey,
        IdentityKeyPair, IdentityKeyStore, InMemSessionStore,
        InMemSignalProtocolStore, KeyPair, KyberPreKeyId, KyberPreKeyRecord,
        KyberPreKeyStore, PreKeyBundle, PreKeyId, PreKeyRecord, PreKeyStore,
        ProtocolAddress, ProtocolStore, PublicKey, SenderKeyRecord,
        SenderKeyStore, ServiceId, SessionRecord, SessionStore,
        SignalProtocolError, SignedPreKeyId, SignedPreKeyRecord,
        SignedPreKeyStore, Timestamp,
    };
    use prost::Message;
    use rand::rng;
    use uuid::Uuid;

    use super::SessionLock;
    use crate::{
        cipher::ServiceCipher,
        proto::{content, Content, Envelope, NullMessage},
        push_service::ServiceError,
        session_store::SessionStoreExt,
        utils::BASE64_RELAXED,
    };

    type Result<T> = std::result::Result<T, SignalProtocolError>;
    type Cipher = ServiceCipher<Yielding>;

    const ALICE: u32 = 1;
    const BOB: u32 = 2;

    /// Yields while loading a session, as a store on disk does.
    #[derive(Clone)]
    struct Yielding(Rc<RefCell<InMemSignalProtocolStore>>);

    macro_rules! now {
        ($call:expr) => {
            $call
                .now_or_never()
                .expect("the in-memory store never waits")
        };
    }

    #[async_trait(?Send)]
    impl SessionStore for Yielding {
        async fn load_session(
            &self,
            address: &ProtocolAddress,
        ) -> Result<Option<SessionRecord>> {
            let session = now!(self.0.borrow().load_session(address));
            tokio::task::yield_now().await;
            session
        }

        async fn store_session(
            &mut self,
            address: &ProtocolAddress,
            record: &SessionRecord,
        ) -> Result<()> {
            now!(self.0.borrow_mut().store_session(address, record))
        }
    }

    #[async_trait(?Send)]
    impl SessionStoreExt for Yielding {
        async fn get_sub_device_sessions(
            &self,
            _: &ServiceId,
        ) -> Result<Vec<DeviceId>> {
            unimplemented!()
        }

        // `InMemSessionStore` can't delete one session; these tests have only one.
        async fn delete_session(&self, _: &ProtocolAddress) -> Result<()> {
            self.0.borrow_mut().session_store = InMemSessionStore::new();
            Ok(())
        }

        async fn delete_all_sessions(&self, _: &ServiceId) -> Result<usize> {
            unimplemented!()
        }
    }

    #[async_trait(?Send)]
    impl IdentityKeyStore for Yielding {
        async fn get_identity_key_pair(&self) -> Result<IdentityKeyPair> {
            now!(self.0.borrow().get_identity_key_pair())
        }

        async fn get_local_registration_id(&self) -> Result<u32> {
            now!(self.0.borrow().get_local_registration_id())
        }

        async fn save_identity(
            &mut self,
            address: &ProtocolAddress,
            identity: &IdentityKey,
        ) -> Result<IdentityChange> {
            now!(self.0.borrow_mut().save_identity(address, identity))
        }

        async fn is_trusted_identity(
            &self,
            _: &ProtocolAddress,
            _: &IdentityKey,
            _: Direction,
        ) -> Result<bool> {
            Ok(true)
        }

        async fn get_identity(
            &self,
            _: &ProtocolAddress,
        ) -> Result<Option<IdentityKey>> {
            unimplemented!()
        }
    }

    #[async_trait(?Send)]
    impl PreKeyStore for Yielding {
        async fn get_pre_key(&self, _: PreKeyId) -> Result<PreKeyRecord> {
            unimplemented!()
        }

        async fn save_pre_key(
            &mut self,
            _: PreKeyId,
            _: &PreKeyRecord,
        ) -> Result<()> {
            unimplemented!()
        }

        async fn remove_pre_key(&mut self, _: PreKeyId) -> Result<()> {
            unimplemented!()
        }
    }

    #[async_trait(?Send)]
    impl SignedPreKeyStore for Yielding {
        async fn get_signed_pre_key(
            &self,
            id: SignedPreKeyId,
        ) -> Result<SignedPreKeyRecord> {
            now!(self.0.borrow().get_signed_pre_key(id))
        }

        async fn save_signed_pre_key(
            &mut self,
            id: SignedPreKeyId,
            record: &SignedPreKeyRecord,
        ) -> Result<()> {
            now!(self.0.borrow_mut().save_signed_pre_key(id, record))
        }
    }

    #[async_trait(?Send)]
    impl KyberPreKeyStore for Yielding {
        async fn get_kyber_pre_key(
            &self,
            id: KyberPreKeyId,
        ) -> Result<KyberPreKeyRecord> {
            now!(self.0.borrow().get_kyber_pre_key(id))
        }

        async fn save_kyber_pre_key(
            &mut self,
            id: KyberPreKeyId,
            record: &KyberPreKeyRecord,
        ) -> Result<()> {
            now!(self.0.borrow_mut().save_kyber_pre_key(id, record))
        }

        async fn mark_kyber_pre_key_used(
            &mut self,
            _: KyberPreKeyId,
            _: SignedPreKeyId,
            _: &PublicKey,
        ) -> Result<()> {
            Ok(())
        }
    }

    #[async_trait(?Send)]
    impl SenderKeyStore for Yielding {
        async fn store_sender_key(
            &mut self,
            _: &ProtocolAddress,
            _: Uuid,
            _: &SenderKeyRecord,
        ) -> Result<()> {
            unimplemented!()
        }

        async fn load_sender_key(
            &mut self,
            _: &ProtocolAddress,
            _: Uuid,
        ) -> Result<Option<SenderKeyRecord>> {
            unimplemented!()
        }
    }

    impl ProtocolStore for Yielding {}

    fn address(of: u32) -> ProtocolAddress {
        ProtocolAddress::new(
            Uuid::from_u128(of.into()).to_string(),
            DeviceId::new(1).unwrap(),
        )
    }

    fn store(of: u32) -> (Yielding, IdentityKeyPair) {
        let identity = IdentityKeyPair::generate(&mut rng());
        let store = InMemSignalProtocolStore::new(identity, of).unwrap();
        (Yielding(Rc::new(RefCell::new(store))), identity)
    }

    async fn bundle(
        store: &mut Yielding,
        identity: &IdentityKeyPair,
    ) -> PreKeyBundle {
        let mut rng = rng();
        let signed = KeyPair::generate(&mut rng);
        let signature = identity
            .private_key()
            .calculate_signature(&signed.public_key.serialize(), &mut rng)
            .unwrap();
        let signed = SignedPreKeyRecord::new(
            1.into(),
            Timestamp::from_epoch_millis(1),
            &signed,
            &signature,
        );
        let kyber = KyberPreKeyRecord::generate(
            kem::KeyType::Kyber1024,
            1.into(),
            identity.private_key(),
        )
        .unwrap();
        store.save_signed_pre_key(1.into(), &signed).await.unwrap();
        store.save_kyber_pre_key(1.into(), &kyber).await.unwrap();
        PreKeyBundle::new(
            BOB,
            DeviceId::new(1).unwrap(),
            None,
            1.into(),
            signed.public_key().unwrap(),
            signature.to_vec(),
            1.into(),
            kyber.public_key().unwrap(),
            kyber.signature().unwrap(),
            *identity.identity_key(),
        )
        .unwrap()
    }

    async fn alice_and_bob() -> (Yielding, Cipher, Cipher, PreKeyBundle) {
        let (alice, _) = store(ALICE);
        let (mut bob, identity) = store(BOB);
        let bundle = bundle(&mut bob, &identity).await;
        let mut cipher =
            ServiceCipher::new(alice.clone(), vec![], address(ALICE));
        cipher.start_session(&address(BOB), &bundle).await.unwrap();
        let bob = ServiceCipher::new(bob, vec![], address(BOB));
        (alice, cipher, bob, bundle)
    }

    fn another(cipher: &Cipher, one_lock: bool) -> Cipher {
        let lock = if one_lock {
            cipher.session_lock().clone()
        } else {
            SessionLock::default()
        };
        cipher.clone().with_session_lock(lock)
    }

    async fn write(cipher: &mut Cipher, from: u32, to: u32) -> Envelope {
        let content = Content {
            content: Some(
                content::Content::NullMessage(NullMessage::default()),
            ),
            ..Default::default()
        };
        let message = cipher
            .encrypt(&address(to), None, &content.encode_to_vec(), &mut rng())
            .await
            .unwrap();
        Envelope {
            r#type: Some(message.r#type as i32),
            source_service_id: Some(address(from).name().to_owned()),
            source_device_id: Some(1),
            destination_service_id: Some(address(to).name().to_owned()),
            content: Some(BASE64_RELAXED.decode(message.content).unwrap()),
            ..Default::default()
        }
    }

    async fn read(cipher: &mut Cipher, envelope: Envelope) -> Result<()> {
        match cipher.open_envelope(envelope, &mut rng()).await {
            Ok(_) => Ok(()),
            Err(ServiceError::SignalProtocolError(error)) => Err(error),
            Err(error) => panic!("{error}"),
        }
    }

    async fn two_at_once(one_lock: bool) -> [Result<()>; 2] {
        let (_, mut alice, mut bob, _) = alice_and_bob().await;
        let mut other = another(&alice, one_lock);
        let (one, two) = futures::join!(
            write(&mut alice, ALICE, BOB),
            write(&mut other, ALICE, BOB),
        );
        [read(&mut bob, one).await, read(&mut bob, two).await]
    }

    #[tokio::test]
    async fn two_sends_at_once_share_a_counter() {
        let read = two_at_once(false).await;
        assert!(
            matches!(
                read,
                [Ok(()), Err(SignalProtocolError::DuplicatedMessage(_, 0))]
            ),
            "{read:?}"
        );
    }

    #[tokio::test]
    async fn two_sends_under_one_lock_both_arrive() {
        let read = two_at_once(true).await;
        assert!(read.iter().all(Result::is_ok), "{read:?}");
    }

    async fn send_during_receive(
        one_lock: bool,
        head_start: usize,
    ) -> Result<()> {
        let (_, mut alice, mut bob, _) = alice_and_bob().await;
        // Leaves Bob's next message turning Alice's ratchet.
        read(&mut bob, write(&mut alice, ALICE, BOB).await).await?;
        read(&mut alice, write(&mut bob, BOB, ALICE).await).await?;
        read(&mut bob, write(&mut alice, ALICE, BOB).await).await?;

        let incoming = write(&mut bob, BOB, ALICE).await;
        let mut other = another(&alice, one_lock);
        let (during, received) =
            futures::join!(write(&mut alice, ALICE, BOB), async {
                for _ in 0..head_start {
                    tokio::task::yield_now().await;
                }
                read(&mut other, incoming).await
            });
        received.unwrap();
        read(&mut bob, during).await.unwrap();

        read(&mut bob, write(&mut alice, ALICE, BOB).await).await
    }

    #[tokio::test]
    async fn a_receive_during_a_send_can_lose_the_send_step() {
        let mut lost = false;
        for head_start in 0..4 {
            lost |= matches!(
                send_during_receive(false, head_start).await,
                Err(SignalProtocolError::InvalidMessage(..))
            );
        }
        assert!(lost);
    }

    #[tokio::test]
    async fn a_receive_and_a_send_under_one_lock_keep_both_steps() {
        for head_start in 0..4 {
            send_during_receive(true, head_start).await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_new_session_keeps_the_archived_one() {
        let (mut store, mut alice, mut bob, bundle) = alice_and_bob().await;
        let address = address(BOB);
        read(&mut bob, write(&mut alice, ALICE, BOB).await)
            .await
            .unwrap();
        let pending = write(&mut bob, BOB, ALICE).await;

        // As libsignal does to break a deadlock of two sessions started at once.
        let mut session = store.load_session(&address).await.unwrap().unwrap();
        session.archive_current_state().unwrap();
        store.store_session(&address, &session).await.unwrap();
        assert!(!alice.has_usable_session(&address).await.unwrap());

        alice.start_session(&address, &bundle).await.unwrap();
        assert!(alice.has_usable_session(&address).await.unwrap());
        read(&mut alice, pending).await.unwrap();
        read(&mut bob, write(&mut alice, ALICE, BOB).await)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_late_bundle_leaves_a_usable_session() {
        let (store, mut alice, _, bundle) = alice_and_bob().await;
        let address = address(BOB);
        let before = store.load_session(&address).await.unwrap().unwrap();
        alice.start_session(&address, &bundle).await.unwrap();
        let after = store.load_session(&address).await.unwrap().unwrap();
        assert_eq!(before.serialize().unwrap(), after.serialize().unwrap());
    }

    #[tokio::test]
    async fn only_the_registration_sent_to_is_deleted_as_stale() {
        let (store, cipher, ..) = alice_and_bob().await;
        let bob = address(BOB);
        for (sent_to, kept) in [(BOB + 1, true), (BOB, false)] {
            cipher
                .delete_stale_session(&bob, Some(sent_to))
                .await
                .unwrap();
            let session = store.load_session(&bob).await.unwrap();
            assert_eq!(session.is_some(), kept);
        }
    }
}
