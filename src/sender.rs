use std::{collections::HashSet, time::SystemTime};

use chrono::prelude::*;
use libsignal_core::{curve::CurveError, InvalidDeviceId};
use libsignal_protocol::{
    create_sender_key_distribution_message, group_encrypt,
    process_prekey_bundle, sealed_sender_multi_recipient_encrypt, Aci,
    CiphertextMessageType, ContentHint, DeviceId, IdentityKey, IdentityKeyPair,
    Pni, ProtocolAddress, ProtocolStore, SenderCertificate,
    SenderKeyDistributionMessage, SenderKeyStore, ServiceId, SessionNotFound,
    SessionRecord, SignalProtocolError, UnidentifiedSenderMessageContent,
};
use rand::{rng, CryptoRng, Rng};
use tracing::{debug, error, info, trace, warn};
use tracing_futures::Instrument;
use uuid::Uuid;
use zkgroup::GROUP_IDENTIFIER_LEN;

use crate::{
    cipher::{get_preferred_protocol_address, ServiceCipher},
    content::ContentBody,
    proto::{
        attachment_pointer::{
            AttachmentIdentifier, Flags as AttachmentPointerFlags,
        },
        sync_message::{
            self, message_request_response, MessageRequestResponse,
        },
        AttachmentPointer, SyncMessage,
    },
    push_service::*,
    service_address::ServiceIdExt,
    session_store::SessionStoreExt,
    unidentified_access::UnidentifiedAccess,
    utils::{serde_device_id, serde_service_id},
    websocket::{self, SignalWebSocket},
};

pub use crate::proto::ContactDetails;

#[derive(serde::Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct OutgoingPushMessage {
    pub r#type: u32,
    #[serde(with = "serde_device_id")]
    pub destination_device_id: DeviceId,
    pub destination_registration_id: u32,
    pub content: String,
}

#[derive(serde::Serialize, Debug)]
pub struct OutgoingPushMessages {
    #[serde(with = "serde_service_id")]
    pub destination: ServiceId,
    pub timestamp: u64,
    pub messages: Vec<OutgoingPushMessage>,
    pub online: bool,
    /// Whether offline devices are woken for it ([`ContentBody::urgent`]).
    pub urgent: bool,
    /// A story, sent as one (`MessagesAnonymous/SendStory`): the server
    /// stores it without its sender, and only devices that take stories get it.
    #[serde(skip)]
    pub story: bool,
}

#[derive(serde::Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SendMessageResponse {
    pub needs_sync: bool,
}

pub type SendMessageResult = Result<SentMessage, MessageSenderError>;

#[derive(Debug, Clone)]
pub struct SentMessage {
    pub recipient: ServiceId,
    /// The recipient's devices it went to, to answer retry requests only
    /// from them.
    pub devices: Vec<DeviceId>,
    pub used_identity_key: IdentityKey,
    pub unidentified: bool,
    pub needs_sync: bool,
}

/// Attachment specification to be used for uploading.
///
/// Loose equivalent of Java's `SignalServiceAttachmentStream`.
#[derive(Debug, Default)]
pub struct AttachmentSpec {
    pub content_type: String,
    pub length: usize,
    pub file_name: Option<String>,
    pub preview: Option<Vec<u8>>,
    pub voice_note: Option<bool>,
    pub borderless: Option<bool>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub caption: Option<String>,
    pub blur_hash: Option<String>,
}

#[derive(Clone)]
pub struct MessageSender<S> {
    identified_ws: SignalWebSocket<websocket::Identified>,
    unidentified_ws: SignalWebSocket<websocket::Unidentified>,
    service: PushService,
    cipher: ServiceCipher<S>,
    protocol_store: S,
    local_aci: Aci,
    local_pni: Pni,
    aci_identity: IdentityKeyPair,
    pni_identity: Option<IdentityKeyPair>,
    device_id: DeviceId,
}

#[derive(thiserror::Error, Debug)]
pub enum AttachmentUploadError {
    #[error("{0}")]
    ServiceError(#[from] ServiceError),

    #[error("Could not read attachment contents")]
    IoError(#[from] std::io::Error),
}

#[derive(thiserror::Error, Debug)]
pub enum MessageSenderError {
    #[error("service error: {0}")]
    ServiceError(#[from] ServiceError),

    #[error("protocol error: {0}")]
    ProtocolError(#[from] SignalProtocolError),

    #[error("invalid private key: {0}")]
    InvalidPrivateKey(#[from] CurveError),

    #[error("invalid device ID: {0}")]
    InvalidDeviceId(#[from] InvalidDeviceId),

    #[error("Failed to upload attachment {0}")]
    AttachmentUploadError(#[from] AttachmentUploadError),

    #[error("primary device can't send sync message {0:?}")]
    SendSyncMessageError(sync_message::request::Type),

    #[error("Untrusted identity key with {address:?}")]
    UntrustedIdentity { address: ServiceId },

    #[error("Exceeded maximum number of retries")]
    MaximumRetriesLimitExceeded,

    #[error("Proof of type {options:?} required using token {token}")]
    ProofRequired { token: String, options: Vec<String> },

    #[error("Recipient not found: {service_id:?}")]
    NotFound { service_id: ServiceId },

    #[error("no messages were encrypted: this should not really happen and most likely implies a logic error")]
    NoMessagesToSend,

    #[error("a story to {service_id:?} needs sealed sender: the server stores stories without their sender")]
    StoryWithoutSealedSender { service_id: ServiceId },

    #[error("a recipient's devices changed: distribute the sender key to the new ones and send again")]
    SenderKeyDevicesChanged,
}

pub type GroupV2Id = [u8; GROUP_IDENTIFIER_LEN];

#[derive(Debug)]
pub enum ThreadIdentifier {
    Aci(Uuid),
    Group(GroupV2Id),
}

#[derive(Debug)]
pub struct EncryptedMessages {
    messages: Vec<OutgoingPushMessage>,
    used_identity_key: IdentityKey,
}

impl<S> MessageSender<S>
where
    S: ProtocolStore + SenderKeyStore + SessionStoreExt + Sync + Clone,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        identified_ws: SignalWebSocket<websocket::Identified>,
        unidentified_ws: SignalWebSocket<websocket::Unidentified>,
        service: PushService,
        cipher: ServiceCipher<S>,
        protocol_store: S,
        local_aci: impl Into<Aci>,
        local_pni: impl Into<Pni>,
        aci_identity: IdentityKeyPair,
        pni_identity: Option<IdentityKeyPair>,
        device_id: DeviceId,
    ) -> Self {
        MessageSender {
            service,
            identified_ws,
            unidentified_ws,
            cipher,
            protocol_store,
            local_aci: local_aci.into(),
            local_pni: local_pni.into(),
            aci_identity,
            pni_identity,
            device_id,
        }
    }

    /// Encrypts and uploads an attachment
    ///
    /// Contents are accepted as an owned, plain text Vec, because encryption happens in-place.
    #[tracing::instrument(skip(self, contents, csprng), fields(size = contents.len()))]
    pub async fn upload_attachment<R: Rng + CryptoRng>(
        &mut self,
        spec: AttachmentSpec,
        mut contents: Vec<u8>,
        csprng: &mut R,
    ) -> Result<AttachmentPointer, AttachmentUploadError> {
        let len = contents.len();
        // Encrypt
        let (key, iv) = {
            let mut key = [0u8; 64];
            let mut iv = [0u8; 16];
            csprng.fill_bytes(&mut key);
            csprng.fill_bytes(&mut iv);
            (key, iv)
        };

        // Padded length uses an exponential bracketting thingy.
        // If you want to see how it looks:
        // https://www.wolframalpha.com/input/?i=plot+floor%281.05%5Eceil%28log_1.05%28x%29%29%29+for+x+from+0+to+5000000
        let padded_len: usize = {
            // Java:
            // return (int) Math.max(541, Math.floor(Math.pow(1.05, Math.ceil(Math.log(size) / Math.log(1.05)))))
            std::cmp::max(
                541,
                1.05f64.powf((len as f64).log(1.05).ceil()).floor() as usize,
            )
        };
        if padded_len < len {
            error!(
                "Padded len {} < len {}. Continuing with a privacy risk.",
                padded_len, len
            );
        } else {
            contents.resize(padded_len, 0);
        }

        tracing::trace_span!("encrypting attachment").in_scope(|| {
            crate::attachment_cipher::encrypt_in_place(iv, key, &mut contents)
        });

        // Request upload attributes
        // TODO: we can actually store the upload spec to be able to resume the upload later
        // if it fails or stalls (= we should at least split the API calls so clients can decide what to do)
        let attachment_upload_form = self
            .identified_ws
            .get_attachment_upload_form(contents.len() as u64)
            .instrument(tracing::trace_span!("requesting upload attributes"))
            .await?;

        let resumable_upload_url = self
            .service
            .get_attachment_resumable_upload_url(&attachment_upload_form)
            .await?;

        let attachment_digest = self
            .service
            .upload_attachment_v4(
                attachment_upload_form.cdn,
                &resumable_upload_url,
                contents.len() as u64,
                attachment_upload_form.headers,
                &mut std::io::Cursor::new(&contents),
            )
            .await?;

        Ok(AttachmentPointer {
            content_type: Some(spec.content_type),
            key: Some(key.to_vec()),
            size: Some(len as u32),
            // thumbnail: Option<Vec<u8>>,
            digest: Some(attachment_digest.digest),
            file_name: spec.file_name,
            flags: Some(
                if spec.voice_note == Some(true) {
                    AttachmentPointerFlags::VoiceMessage as u32
                } else {
                    0
                } | if spec.borderless == Some(true) {
                    AttachmentPointerFlags::Borderless as u32
                } else {
                    0
                },
            ),
            width: spec.width,
            height: spec.height,
            caption: spec.caption,
            blur_hash: spec.blur_hash,
            upload_timestamp: Some(
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .expect("unix epoch in the past")
                    .as_millis() as u64,
            ),
            cdn_number: Some(attachment_upload_form.cdn),
            attachment_identifier: Some(AttachmentIdentifier::CdnKey(
                attachment_upload_form.key,
            )),
            ..Default::default()
        })
    }

    /// Upload contact details to the CDN
    ///
    /// Returns attachment ID and the attachment digest
    #[tracing::instrument(skip(self, contacts))]
    async fn upload_contact_details<Contacts>(
        &mut self,
        contacts: Contacts,
    ) -> Result<AttachmentPointer, AttachmentUploadError>
    where
        Contacts: IntoIterator<Item = ContactDetails>,
    {
        use prost::Message;
        let mut out = Vec::new();
        for contact in contacts {
            contact
                .encode_length_delimited(&mut out)
                .expect("infallible encoding");
            // XXX add avatar here
        }

        let spec = AttachmentSpec {
            content_type: "application/octet-stream".into(),
            length: out.len(),
            file_name: None,
            preview: None,
            voice_note: None,
            borderless: None,
            width: None,
            height: None,
            caption: None,
            blur_hash: None,
        };
        self.upload_attachment(spec, out, &mut rng()).await
    }

    /// Return whether we have to prepare sync messages for other devices
    ///
    /// - If we are the main registered device, and there are established sub-device sessions (linked clients), return true
    /// - If we are a secondary linked device, return true
    async fn is_multi_device(&self) -> bool {
        if self.device_id == *DEFAULT_DEVICE_ID {
            self.protocol_store
                .get_sub_device_sessions(&self.local_aci.into())
                .await
                .is_ok_and(|s| !s.is_empty())
        } else {
            true
        }
    }

    /// Send a message `content` to a single `recipient`.
    #[tracing::instrument(
        skip(self, unidentified_access, message),
        fields(unidentified_access = unidentified_access.is_some(), recipient = recipient.service_id_string()),
    )]
    pub async fn send_message(
        &mut self,
        recipient: &ServiceId,
        mut unidentified_access: Option<&UnidentifiedAccess>,
        message: impl Into<ContentBody>,
        timestamp: u64,
        include_pni_signature: bool,
        online: bool,
    ) -> SendMessageResult {
        let content_body = message.into();
        let message_to_self = recipient == &self.local_aci;
        let sync_message =
            matches!(content_body, ContentBody::SynchronizeMessage(..));
        let is_multi_device = self.is_multi_device().await;

        // only send a sync message when sending to self and skip the rest of the process
        if message_to_self && is_multi_device && !sync_message {
            debug!("sending note to self");
            if let Some(sync_message) = self
                .create_multi_device_sent_transcript_content(
                    Some(recipient),
                    content_body,
                    timestamp,
                    None,
                )
            {
                return self
                    .try_send_message(
                        *recipient,
                        None,
                        &sync_message,
                        timestamp,
                        include_pni_signature,
                        online,
                    )
                    .await;
            } else {
                error!("could not create sync message from message to self");
                return SendMessageResult::Err(
                    MessageSenderError::NoMessagesToSend,
                );
            }
        }

        // sync messages are never sent as unidentified (reasons unclear), see: https://github.com/signalapp/Signal-Android/blob/main/libsignal-service/src/main/java/org/whispersystems/signalservice/api/SignalServiceMessageSender.java#L779
        if sync_message {
            unidentified_access.take();
        }

        // try to send the original message to all the recipient's devices
        let result = self
            .try_send_message(
                *recipient,
                unidentified_access,
                &content_body,
                timestamp,
                include_pni_signature,
                online,
            )
            .await;

        let needs_sync = match &result {
            Ok(SentMessage { needs_sync, .. }) => *needs_sync,
            _ => false,
        };

        if needs_sync || is_multi_device {
            let sync_body = if sync_message {
                Some(content_body)
            } else {
                // Only some ContentBody types are syncable to self,
                // not getting a content body to sync is not an error.
                self.create_multi_device_sent_transcript_content(
                    Some(recipient),
                    content_body,
                    timestamp,
                    Some(&result),
                )
            };
            if let Some(body) = sync_body {
                debug!("sending multi-device sync message");
                self.try_send_message(
                    self.local_aci.into(),
                    None,
                    &body,
                    timestamp,
                    false,
                    false,
                )
                .await?;
            }
        }

        result
    }

    /// Send a message to the recipients in a group.
    ///
    /// Recipients are a list of tuples, each containing:
    /// - The recipient's address
    /// - The recipient's unidentified access
    /// - Whether the recipient requires a PNI signature
    #[tracing::instrument(
        skip(self, recipients, message),
        fields(recipients = recipients.as_ref().len()),
    )]
    pub async fn send_message_to_group(
        &mut self,
        recipients: impl AsRef<[(ServiceId, Option<UnidentifiedAccess>, bool)]>,
        message: impl Into<ContentBody>,
        timestamp: u64,
        online: bool,
    ) -> Vec<SendMessageResult> {
        let content_body: ContentBody = message.into();
        let mut results = vec![];

        let mut needs_sync_in_results = false;

        for (recipient, unidentified_access, include_pni_signature) in
            recipients.as_ref()
        {
            let result = self
                .try_send_message(
                    *recipient,
                    unidentified_access.as_ref(),
                    &content_body,
                    timestamp,
                    *include_pni_signature,
                    online,
                )
                .await;

            match result {
                Ok(SentMessage { needs_sync, .. }) if needs_sync => {
                    needs_sync_in_results = true;
                },
                _ => (),
            };

            results.push(result);
        }

        // we only need to send a synchronization message once
        self.sync_group_send(
            &content_body,
            timestamp,
            &results,
            needs_sync_in_results,
        )
        .await;

        results
    }

    /// Tells our other devices of a group send, once, with the results of its
    /// sends ([`Self::send_message_to_group`]'s, or a caller's own, as with
    /// [`Self::send_with_sender_key`]). `needs_sync`: a result said the server
    /// wants one.
    pub async fn sync_group_send(
        &mut self,
        content_body: &ContentBody,
        timestamp: u64,
        results: &[SendMessageResult],
        needs_sync: bool,
    ) {
        if needs_sync || self.is_multi_device().await {
            if let Some(sync_message) = self
                .create_multi_device_sent_transcript_content(
                    None,
                    content_body.clone(),
                    timestamp,
                    results,
                )
            {
                // Note: the result of sending a sync message is not included in results
                // See Signal Android `SignalServiceMessageSender.java:2817`
                if let Err(error) = self
                    .try_send_message(
                        self.local_aci.into(),
                        None,
                        &sync_message,
                        timestamp,
                        false, // XXX: maybe the sync device does want a PNI signature?
                        false,
                    )
                    .await
                {
                    error!(%error, "failed to send a synchronization message");
                }
            }
        }
    }

    /// Send a sender-key retry receipt
    ///
    /// The receipt goes out as a regular encrypted (or sealed-sender encrypted,
    /// when `unidentified_access` is supplied) `Content`, so it rides the same
    /// fan-out, session repair, and retry machinery as any other message.
    ///
    /// Divergences from the official clients:
    /// - Official clients deliver retry receipts as unencrypted `PlaintextContent`;
    ///   receiving clients accept the DEM inside an encrypted `Content` too.
    /// - Under sealed sender they use `ContentHint::Implicit` and attach the
    ///   group id; our sealed path hardcodes `ContentHint::Default` without a
    ///   group id (see `sealed_sender_encrypt`).  Harmless in practice: the
    ///   receipt's original sender finds its send-log entry by timestamp.
    #[tracing::instrument(
        skip(self, unidentified_access),
        fields(recipient = recipient.service_id_string(), unidentified_send = unidentified_access.is_some(), failed_timestamp),
    )]
    pub async fn send_sender_key_decryption_error_message(
        &mut self,
        recipient: &ServiceId,
        unidentified_access: Option<&UnidentifiedAccess>,
        failed_timestamp: u64,
        failed_device: DeviceId,
    ) -> Result<(), MessageSenderError> {
        info!("sending retry receipt/decryption error");

        // The absent `ratchet_key` marks this as a sender-key failure.
        // This function assumes the 1:1 session is intact, and hence tries to
        // transmit the DME through the 1:1 encrypted (sealed, if available) channel.
        //
        // A DME for a 1:1 decrypt failure carries `ratchet_key`
        // and must be deliverable *without* depending on the session under
        // repair; upstream sends those as unencrypted `PlaintextContent`
        // (or sealed USMC) envelopes.  Implement that case as a sibling
        // function producing plaintext envelopes over this same fan-out.
        let content_body = ContentBody::DecryptionErrorMessage(
            crate::proto::DecryptionErrorMessage {
                ratchet_key: None,
                timestamp: Some(failed_timestamp),
                device_id: Some(failed_device.into()),
            },
        );

        self.try_send_message(
            *recipient,
            unidentified_access,
            &content_body,
            Utc::now().timestamp_millis() as u64,
            false,
            false,
        )
        .await?;

        Ok(())
    }

    /// Send a message (`content`) to an address (`recipient`).
    #[tracing::instrument(
        level = "trace",
        skip(self, unidentified_access, content_body, recipient),
        fields(unidentified_access = unidentified_access.is_some(), recipient = recipient.service_id_string()),
    )]
    async fn try_send_message(
        &mut self,
        recipient: ServiceId,
        unidentified_access: Option<&UnidentifiedAccess>,
        content_body: &ContentBody,
        timestamp: u64,
        include_pni_signature: bool,
        online: bool,
    ) -> SendMessageResult {
        let story = matches!(content_body, ContentBody::StoryMessage(_));
        self.try_send_content(
            recipient,
            unidentified_access,
            content_body.clone().into_proto(),
            story,
            timestamp,
            include_pni_signature,
            online,
            content_body.urgent(),
        )
        .await
    }

    /// [`Self::try_send_message`], for a content as it goes out.
    #[expect(clippy::too_many_arguments)]
    async fn try_send_content(
        &mut self,
        recipient: ServiceId,
        mut unidentified_access: Option<&UnidentifiedAccess>,
        mut content: crate::proto::Content,
        story: bool,
        timestamp: u64,
        include_pni_signature: bool,
        online: bool,
        urgent: bool,
    ) -> SendMessageResult {
        trace!("trying to send a message");

        // The server only accepts group send tokens for sealed sender to a PNI.
        if matches!(recipient, ServiceId::Pni(_))
            && unidentified_access.take().is_some()
        {
            tracing::warn!(
                "unidentified access given for a PNI recipient, sending unsealed"
            );
        }

        use prost::Message;

        if include_pni_signature {
            content.pni_signature_message = Some(self.create_pni_signature()?);
        }

        let content_bytes = content.encode_to_vec();

        // The server stores a story without its sender (Signal-Server
        // MessageController.java, `sendStoryMessage`): sent identified, it
        // couldn't be decrypted.
        if story && unidentified_access.is_none() {
            return Err(MessageSenderError::StoryWithoutSealedSender {
                service_id: recipient,
            });
        }

        for _ in 0..4u8 {
            let Some(EncryptedMessages {
                messages,
                used_identity_key,
            }) = self
                .create_encrypted_messages(
                    &recipient,
                    unidentified_access.map(|x| &x.certificate),
                    &content_bytes,
                )
                .await?
            else {
                // this can happen for example when a device is primary, without any secondaries
                // and we send a message to ourselves (which is only a SyncMessage { sent: ... })
                // addressed to self
                return Err(MessageSenderError::NoMessagesToSend);
            };

            let devices = messages
                .iter()
                .map(|message| message.destination_device_id)
                .collect();
            let messages = OutgoingPushMessages {
                destination: recipient,
                timestamp,
                messages,
                online,
                urgent,
                story,
            };

            let send = if recipient == self.local_aci {
                tracing::debug!("sending sync");
                self.identified_ws.send_sync_messages(messages).await
            } else if let Some(unidentified) = &unidentified_access {
                tracing::debug!("sending via unidentified");
                self.unidentified_ws
                    .send_messages_unidentified(messages, unidentified)
                    .await
            } else {
                tracing::debug!("sending identified");
                self.identified_ws.send_messages(messages).await
            };

            match send {
                Ok(SendMessageResponse { needs_sync }) => {
                    tracing::debug!("message sent!");
                    return Ok(SentMessage {
                        recipient,
                        devices,
                        used_identity_key,
                        unidentified: unidentified_access.is_some(),
                        needs_sync,
                    });
                },
                // The server checks no access key for a story: a story is
                // never sent identified.
                Err(ServiceError::Unauthorized)
                    if unidentified_access.is_some() && !story =>
                {
                    tracing::trace!("unauthorized error using unidentified; retry over identified");
                    unidentified_access = None;
                },
                Err(ServiceError::MismatchedDevicesException(ref m)) => {
                    tracing::debug!("{:?}", m);
                    self.mend_mismatched_devices(recipient, m).await?;
                },
                Err(ServiceError::StaleDevices(ref m)) => {
                    tracing::debug!("{:?}", m);
                    self.drop_stale_sessions(recipient, m).await?;
                },
                Err(ServiceError::ProofRequiredError(ref p)) => {
                    tracing::debug!("{:?}", p);
                    return Err(MessageSenderError::ProofRequired {
                        token: p.token.clone(),
                        options: p.options.clone(),
                    });
                },
                Err(ServiceError::UnregisteredRecipient) => {
                    tracing::debug!(?recipient, "recipient is not registered");
                    return Err(MessageSenderError::NotFound {
                        service_id: recipient,
                    });
                },
                Err(e) => {
                    tracing::debug!(
                        "Default error handler for ws.send_messages: {}",
                        e
                    );
                    return Err(MessageSenderError::ServiceError(e));
                },
            }
        }

        Err(MessageSenderError::MaximumRetriesLimitExceeded)
    }

    /// Our sender key's distribution message for `distribution_id`, the key
    /// made first if there is none: what a device needs to decrypt what we
    /// send with that key.
    pub async fn sender_key_distribution_message(
        &mut self,
        distribution_id: Uuid,
    ) -> Result<SenderKeyDistributionMessage, MessageSenderError> {
        let own = self.local_aci.to_protocol_address(self.device_id)?;
        let session_lock = self.cipher.session_lock().clone();
        let _step = session_lock.step().await;
        Ok(create_sender_key_distribution_message(
            &own,
            distribution_id,
            &mut self.protocol_store,
            &mut rng(),
        )
        .await?)
    }

    /// Sends `distribution` alone to every device of `recipient`'s, as
    /// Signal's apps do before a device's first message with our sender key.
    /// It is as `urgent` as the message it goes ahead of (Signal-Desktop
    /// `sendToGroupViaSenderKey`).
    pub async fn send_sender_key_distribution(
        &mut self,
        recipient: ServiceId,
        unidentified_access: Option<&UnidentifiedAccess>,
        distribution: &SenderKeyDistributionMessage,
        timestamp: u64,
        urgent: bool,
    ) -> SendMessageResult {
        let content = crate::proto::Content {
            sender_key_distribution_message: Some(
                distribution.serialized().to_vec(),
            ),
            ..Default::default()
        };
        self.try_send_content(
            recipient,
            unidentified_access,
            content,
            false,
            timestamp,
            false,
            false,
            urgent,
        )
        .await
    }

    /// The devices of `recipient`'s that a sender-key message goes to, with
    /// their registration ids: those we have sessions with, and its primary.
    /// A session is started with each that has none to encrypt on
    /// ([`SessionStoreExt::has_usable_session`]), as for a message to one
    /// recipient.
    pub async fn sender_key_devices(
        &mut self,
        recipient: ServiceId,
    ) -> Result<Vec<(DeviceId, u32)>, MessageSenderError> {
        let mut devices: Vec<DeviceId> = self
            .protocol_store
            .get_sub_device_sessions(&recipient)
            .await?;
        devices.push(*DEFAULT_DEVICE_ID);
        devices.sort();
        devices.dedup();
        let mut missing_devices = Vec::new();
        for device in &devices {
            let address = recipient.to_protocol_address(*device)?;
            if !self.protocol_store.has_usable_session(&address).await? {
                missing_devices.push(*device);
            }
        }
        if !missing_devices.is_empty() {
            let missing = MismatchedDevices {
                missing_devices,
                extra_devices: Vec::new(),
            };
            self.mend_mismatched_devices(recipient, &missing).await?;
        }
        let mut found = Vec::new();
        for device in devices {
            let address = recipient.to_protocol_address(device)?;
            if !self.protocol_store.has_usable_session(&address).await? {
                continue;
            }
            if let Some(session) =
                self.protocol_store.load_session(&address).await?
            {
                found.push((device, session.remote_registration_id()?));
            }
        }
        Ok(found)
    }

    /// Sends `content_body` to `recipients` with our sender key for
    /// `distribution_id`, as Signal's apps send to a group: encrypted once,
    /// sealed for each of their devices ([`Self::sender_key_devices`]), in
    /// one request (`PUT /v1/messages/multi_recipient`), authorized by their
    /// access keys combined. Each device must have our sender key already
    /// ([`Self::send_sender_key_distribution`]).
    ///
    /// When the server says a recipient's devices changed (409, 410), the
    /// sessions are mended and [`MessageSenderError::SenderKeyDevicesChanged`]
    /// says so: the caller distributes the key to the new devices and sends
    /// again. A recipient the server doesn't know comes back as
    /// [`MessageSenderError::NotFound`], the others as sent.
    #[expect(clippy::too_many_arguments)]
    #[tracing::instrument(
        skip(self, recipients, content_body),
        fields(recipients = recipients.len()),
    )]
    pub async fn send_with_sender_key(
        &mut self,
        distribution_id: Uuid,
        group_id: &[u8],
        recipients: &[(ServiceId, UnidentifiedAccess)],
        content_body: &ContentBody,
        timestamp: u64,
        online: bool,
        urgent: bool,
    ) -> Result<Vec<SendMessageResult>, MessageSenderError> {
        use prost::Message;

        let Some((_, first)) = recipients.first() else {
            return Ok(Vec::new());
        };
        let certificate = first.certificate.clone();
        let story = matches!(content_body, ContentBody::StoryMessage(_));
        let content = content_body.clone().into_proto().encode_to_vec();
        let padded = crate::cipher::add_padding(3, &content)?;

        let own = self.local_aci.to_protocol_address(self.device_id)?;
        let mut addresses = Vec::new();
        let mut sessions = Vec::new();
        for (recipient, _) in recipients {
            for (device, _) in self.sender_key_devices(*recipient).await? {
                let address = recipient.to_protocol_address(device);
                let session = self
                    .protocol_store
                    .load_session(&address)
                    .await?
                    .ok_or_else(|| {
                        SignalProtocolError::SessionNotFound(
                            SessionNotFound::new(
                                address.clone(),
                                "send_with_sender_key",
                            ),
                        )
                    })?;
                addresses.push(address);
                sessions.push(session);
            }
        }

        let session_lock = self.cipher.session_lock().clone();
        let step = session_lock.step().await;
        let message = group_encrypt(
            &mut self.protocol_store,
            &own,
            distribution_id,
            &padded,
            &mut rng(),
        )
        .await?;
        drop(step);
        let usmc = UnidentifiedSenderMessageContent::new(
            CiphertextMessageType::SenderKey,
            certificate,
            message.serialized().to_vec(),
            ContentHint::Resendable,
            Some(group_id.to_vec()),
        )?;
        let address_refs: Vec<&ProtocolAddress> = addresses.iter().collect();
        let session_refs: Vec<&SessionRecord> = sessions.iter().collect();
        let body = sealed_sender_multi_recipient_encrypt(
            &address_refs,
            &session_refs,
            std::iter::empty(),
            &usmc,
            &self.protocol_store,
            &mut rng(),
        )
        .await?;

        // A story goes without: the server checks no access key for one.
        let access_key = (!story).then(|| {
            recipients
                .iter()
                .fold([0u8; 16], |mut combined, (_, access)| {
                    for (byte, key) in combined.iter_mut().zip(&access.key) {
                        *byte ^= key;
                    }
                    combined
                })
        });
        let sent = self
            .unidentified_ws
            .send_multi_recipient(
                body, access_key, timestamp, online, urgent, story,
            )
            .await;
        match sent {
            Ok(response) => {
                let unknown: Vec<ServiceId> = response
                    .uuids404
                    .iter()
                    .filter_map(|id| {
                        ServiceId::parse_from_service_id_string(id)
                    })
                    .collect();
                let mut results = Vec::new();
                for (recipient, _) in recipients {
                    if unknown.contains(recipient) {
                        results.push(Err(MessageSenderError::NotFound {
                            service_id: *recipient,
                        }));
                        continue;
                    }
                    let used_identity_key = self
                        .protocol_store
                        .get_identity(
                            &recipient.to_protocol_address(*DEFAULT_DEVICE_ID),
                        )
                        .await?
                        .ok_or(MessageSenderError::UntrustedIdentity {
                            address: *recipient,
                        })?;
                    let devices = addresses
                        .iter()
                        .filter(|address| {
                            address.name() == recipient.service_id_string()
                        })
                        .map(ProtocolAddress::device_id)
                        .collect();
                    results.push(Ok(SentMessage {
                        recipient: *recipient,
                        devices,
                        used_identity_key,
                        unidentified: true,
                        needs_sync: false,
                    }));
                }
                Ok(results)
            },
            Err(ServiceError::MultiRecipientMismatchedDevices(accounts)) => {
                for account in &accounts {
                    debug!(?account, "a recipient's devices changed");
                    self.mend_mismatched_devices(
                        account.uuid,
                        &account.devices,
                    )
                    .await?;
                }
                Err(MessageSenderError::SenderKeyDevicesChanged)
            },
            Err(ServiceError::MultiRecipientStaleDevices(accounts)) => {
                for account in &accounts {
                    debug!(?account, "a recipient's devices were set up again");
                    self.drop_stale_sessions(account.uuid, &account.devices)
                        .await?;
                }
                Err(MessageSenderError::SenderKeyDevicesChanged)
            },
            Err(error) => Err(error.into()),
        }
    }

    /// What the server's 409 said of `recipient`'s devices, mended: sessions
    /// with devices it no longer has dropped, sessions made with its new ones.
    async fn mend_mismatched_devices(
        &mut self,
        recipient: ServiceId,
        m: &MismatchedDevices,
    ) -> Result<(), MessageSenderError> {
        let session_lock = self.cipher.session_lock().clone();
        let mut rng = rng();
        for extra_device_id in &m.extra_devices {
            tracing::debug!("dropping session with device {}", extra_device_id);
            let _step = session_lock.step().await;
            self.protocol_store
                .delete_service_addr_device_session(
                    &recipient.to_protocol_address(*extra_device_id)?,
                )
                .await?;
        }

        for missing_device_id in &m.missing_devices {
            tracing::debug!(
                "creating session with missing device {}",
                missing_device_id
            );
            let remote_address =
                recipient.to_protocol_address(*missing_device_id)?;
            let pre_key = self
                .identified_ws
                .get_pre_key(&recipient, *missing_device_id)
                .await?;

            let _step = session_lock.step().await;
            // As in `create_encrypted_message`: theirs may have
            // come meanwhile.
            if self
                .protocol_store
                .has_usable_session(&remote_address)
                .await?
            {
                continue;
            }
            process_prekey_bundle(
                &remote_address,
                &self
                    .local_aci
                    .to_protocol_address(self.device_id)
                    .expect("valid device id"),
                &mut self.protocol_store.clone(),
                &mut self.protocol_store,
                &pre_key,
                SystemTime::now(),
                &mut rng,
            )
            .await
            .map_err(|e| {
                error!("failed to create session: {}", e);
                MessageSenderError::UntrustedIdentity { address: recipient }
            })?;
        }
        Ok(())
    }

    /// What the server's 410 said of `recipient`'s devices, mended: sessions
    /// with devices set up again since dropped.
    async fn drop_stale_sessions(
        &mut self,
        recipient: ServiceId,
        m: &StaleDevices,
    ) -> Result<(), MessageSenderError> {
        let session_lock = self.cipher.session_lock().clone();
        for extra_device_id in &m.stale_devices {
            tracing::debug!("dropping session with device {}", extra_device_id);
            let _step = session_lock.step().await;
            self.protocol_store
                .delete_service_addr_device_session(
                    &recipient.to_protocol_address(*extra_device_id)?,
                )
                .await?;
        }
        Ok(())
    }

    /// Upload contact details to the CDN and send a sync message
    #[tracing::instrument(
        skip(self, unidentified_access, contacts, recipient),
        fields(unidentified_access = unidentified_access.is_some(), recipient = recipient.service_id_string()),
    )]
    pub async fn send_contact_details<Contacts>(
        &mut self,
        recipient: &ServiceId,
        unidentified_access: Option<UnidentifiedAccess>,
        // XXX It may be interesting to use an intermediary type,
        //     instead of ContactDetails directly,
        //     because it allows us to add the avatar content.
        contacts: Contacts,
        online: bool,
        complete: bool,
    ) -> Result<(), MessageSenderError>
    where
        Contacts: IntoIterator<Item = ContactDetails>,
    {
        let ptr = self.upload_contact_details(contacts).await?;

        let msg = SyncMessage {
            content: Some(crate::proto::sync_message::Content::Contacts(
                sync_message::Contacts {
                    blob: Some(ptr),
                    complete: Some(complete),
                },
            )),
            ..SyncMessage::with_padding(&mut rng())
        };

        self.send_sync_message(msg).await?;

        Ok(())
    }

    /// Send `MessageRequestResponse` synchronization message with either a recipient ACI or a GroupV2 ID
    #[tracing::instrument(skip(self), fields(recipient = recipient.service_id_string()))]
    pub async fn send_message_request_response(
        &mut self,
        recipient: &ServiceId,
        thread: &ThreadIdentifier,
        action: message_request_response::Type,
    ) -> Result<(), MessageSenderError> {
        let message_request_response = match thread {
            ThreadIdentifier::Aci(aci) => {
                tracing::debug!(
                    "sending message request response {:?} for recipient {:?}",
                    action,
                    aci
                );
                MessageRequestResponse {
                    thread_aci: Some(aci.to_string()),
                    thread_aci_binary: Some(aci.into_bytes().to_vec()),
                    group_id: None,
                    r#type: Some(action.into()),
                }
            },
            ThreadIdentifier::Group(id) => {
                tracing::debug!(
                    "sending message request response {:?} for group {:?}",
                    action,
                    id
                );
                MessageRequestResponse {
                    thread_aci: None,
                    thread_aci_binary: None,
                    group_id: Some(id.to_vec()),
                    r#type: Some(action.into()),
                }
            },
        };

        let msg = SyncMessage {
            content: Some(
                crate::proto::sync_message::Content::MessageRequestResponse(
                    message_request_response,
                ),
            ),
            ..SyncMessage::with_padding(&mut rng())
        };

        let ts = Utc::now().timestamp_millis() as u64;
        self.send_message(recipient, None, msg, ts, false, false)
            .await?;

        Ok(())
    }

    /// Send a `SyncMessage` to own devices, if any.
    pub async fn send_sync_message(
        &mut self,
        sync: impl Into<SyncMessage>,
    ) -> Result<(), MessageSenderError> {
        if self.is_multi_device().await {
            let content = sync.into().into();
            let timestamp = Utc::now().timestamp_millis() as u64;
            debug!(
                "sending multi-device sync message with content {content:?}"
            );
            self.try_send_message(
                self.local_aci.into(),
                None,
                &content,
                timestamp,
                false,
                false,
            )
            .await?;
        }
        Ok(())
    }

    /// Send a `SyncMessage` request message
    #[tracing::instrument(skip(self))]
    pub async fn send_sync_message_request(
        &mut self,
        recipient: &ServiceId,
        request_type: sync_message::request::Type,
    ) -> Result<(), MessageSenderError> {
        if self.device_id == *DEFAULT_DEVICE_ID {
            return Err(MessageSenderError::SendSyncMessageError(request_type));
        }

        let msg = SyncMessage {
            content: Some(crate::proto::sync_message::Content::Request(
                sync_message::Request {
                    r#type: Some(request_type.into()),
                },
            )),
            ..SyncMessage::with_padding(&mut rng())
        };
        self.send_sync_message(msg).await?;

        Ok(())
    }

    #[tracing::instrument(level = "trace", skip(self))]
    fn create_pni_signature(
        &mut self,
    ) -> Result<crate::proto::PniSignatureMessage, MessageSenderError> {
        let mut rng = rng();
        let signature = self
            .pni_identity
            .expect("PNI key set when PNI signature requested")
            .sign_alternate_identity(
                self.aci_identity.identity_key(),
                &mut rng,
            )?;
        Ok(crate::proto::PniSignatureMessage {
            pni: Some(self.local_pni.service_id_binary()),
            signature: Some(signature.into()),
        })
    }

    // Equivalent with `getEncryptedMessages`
    #[tracing::instrument(
        level = "trace",
        skip(self, unidentified_access, content),
        fields(unidentified_access = unidentified_access.is_some(), recipient = recipient.service_id_string()),
    )]
    async fn create_encrypted_messages(
        &mut self,
        recipient: &ServiceId,
        unidentified_access: Option<&SenderCertificate>,
        content: &[u8],
    ) -> Result<Option<EncryptedMessages>, MessageSenderError> {
        let mut messages = vec![];

        let mut devices: HashSet<DeviceId> = self
            .protocol_store
            .get_sub_device_sessions(recipient)
            .await?
            .into_iter()
            .collect();

        // always send to the primary device no matter what
        devices.insert(*DEFAULT_DEVICE_ID);

        // never try to send messages to the sender device
        match recipient {
            ServiceId::Aci(aci) => {
                if *aci == self.local_aci {
                    devices.remove(&self.device_id);
                }
            },
            ServiceId::Pni(pni) => {
                if *pni == self.local_pni {
                    devices.remove(&self.device_id);
                }
            },
        };

        for device_id in devices {
            trace!("sending message to device {}", device_id);
            // `create_encrypted_message` may fail with `SessionNotFound` if the session is corrupted;
            // see https://github.com/whisperfish/libsignal-client/commit/601454d20.
            // If this happens, delete the session and retry.
            for _attempt in 0..2 {
                match self
                    .create_encrypted_message(
                        recipient,
                        unidentified_access,
                        device_id,
                        content,
                    )
                    .await
                {
                    Ok(message) => {
                        messages.push(message);
                        break;
                    },
                    Err(MessageSenderError::ServiceError(
                        ServiceError::SignalProtocolError(
                            SignalProtocolError::SessionNotFound(
                                SessionNotFound {
                                    address: Some(addr),
                                    op,
                                },
                            ),
                        ),
                    )) => {
                        // SessionNotFound is returned on certain session corruption.
                        // Since delete_session *creates* a session if it doesn't exist,
                        // the NotFound error is an indicator of session corruption.
                        // Try to delete this session, if it gets succesfully deleted, retry.  Otherwise, fail.
                        tracing::warn!("Potential session corruption for {}, deleting session", addr);
                        let session_lock = self.cipher.session_lock().clone();
                        let step = session_lock.step().await;
                        let deleted =
                            self.protocol_store.delete_session(&addr).await;
                        drop(step);
                        match deleted {
                            Ok(()) => continue,
                            Err(error) => {
                                tracing::warn!(%error, %addr, "failed to delete session");
                                return Err(
                                    SignalProtocolError::SessionNotFound(
                                        SessionNotFound::new(addr, op),
                                    )
                                    .into(),
                                );
                            },
                        }
                    },
                    Err(e) => return Err(e),
                }
            }
        }

        if messages.is_empty() {
            Ok(None)
        } else {
            Ok(Some(EncryptedMessages {
                messages,
                used_identity_key: self
                    .protocol_store
                    .get_identity(
                        &recipient.to_protocol_address(*DEFAULT_DEVICE_ID),
                    )
                    .await?
                    .ok_or(MessageSenderError::UntrustedIdentity {
                        address: *recipient,
                    })?,
            }))
        }
    }

    /// Equivalent to `getEncryptedMessage`
    ///
    /// When no session with the recipient exists, we need to create one.
    #[tracing::instrument(
        level = "trace",
        skip(self, unidentified_access, content),
        fields(unidentified_access = unidentified_access.is_some(), recipient = recipient.service_id_string()),
    )]
    pub(crate) async fn create_encrypted_message(
        &mut self,
        recipient: &ServiceId,
        unidentified_access: Option<&SenderCertificate>,
        device_id: DeviceId,
        content: &[u8],
    ) -> Result<OutgoingPushMessage, MessageSenderError> {
        let recipient_protocol_address =
            recipient.to_protocol_address(device_id);

        tracing::trace!(
            "encrypting message for {}",
            recipient_protocol_address
        );

        // establish a session with the recipient/device if necessary: no record,
        // or one without a usable current session (`has_usable_session`)
        // no need to establish a session with ourselves (and our own current device)
        if !self
            .protocol_store
            .has_usable_session(&recipient_protocol_address)
            .await?
        {
            info!(
                "establishing new session with {}",
                recipient_protocol_address
            );
            let pre_keys = match self
                .identified_ws
                .get_pre_keys(recipient, device_id)
                .await
            {
                Ok(ok) => {
                    tracing::trace!("Get prekeys OK");
                    ok
                },
                Err(ServiceError::NotFoundError) => {
                    return Err(MessageSenderError::NotFound {
                        service_id: *recipient,
                    });
                },
                Err(e) => Err(e)?,
            };

            let mut rng = rng();
            // The bundles are fetched first: no step waits on the network.
            let session_lock = self.cipher.session_lock().clone();
            let _step = session_lock.step().await;

            for pre_key_bundle in pre_keys {
                if recipient == &self.local_aci
                    && self.device_id == pre_key_bundle.device_id()?
                {
                    trace!("not establishing a session with myself!");
                    continue;
                }

                let pre_key_address = get_preferred_protocol_address(
                    &self.protocol_store,
                    recipient,
                    pre_key_bundle.device_id()?,
                )
                .await?;

                // A message of theirs may have started a session while the
                // bundle was fetched. One of ours would archive it, and when
                // both sides do that, each sends on a session the other has
                // only archived: neither is acknowledged, until libsignal
                // breaks the deadlock.
                if self
                    .protocol_store
                    .has_usable_session(&pre_key_address)
                    .await?
                {
                    debug!(
                        "a session with {} started while its bundle was fetched",
                        pre_key_address
                    );
                    continue;
                }

                process_prekey_bundle(
                    &pre_key_address,
                    &self
                        .local_aci
                        .to_protocol_address(self.device_id)
                        .expect("valid device id"),
                    &mut self.protocol_store.clone(),
                    &mut self.protocol_store,
                    &pre_key_bundle,
                    SystemTime::now(),
                    &mut rng,
                )
                .await?;
            }
        }

        let message = self
            .cipher
            .encrypt(
                &recipient_protocol_address,
                unidentified_access,
                content,
                &mut rng(),
            )
            .instrument(tracing::trace_span!("encrypting message"))
            .await?;

        Ok(message)
    }

    fn create_multi_device_sent_transcript_content<'a>(
        &mut self,
        recipient: Option<&ServiceId>,
        content_body: ContentBody,
        timestamp: u64,
        send_message_results: impl IntoIterator<Item = &'a SendMessageResult>,
    ) -> Option<ContentBody> {
        use sync_message::sent::UnidentifiedDeliveryStatus;
        let (message, edit_message) = match content_body {
            ContentBody::DataMessage(m) => (Some(m), None),
            ContentBody::EditMessage(m) => (None, Some(m)),
            content_body => {
                tracing::trace!(?content_body, "not syncing to self");
                return None;
            },
        };
        let unidentified_status: Vec<UnidentifiedDeliveryStatus> =
            send_message_results
                .into_iter()
                .filter_map(|result| result.as_ref().ok())
                .map(|sent| {
                    let SentMessage {
                        recipient,
                        unidentified,
                        used_identity_key,
                        ..
                    } = sent;
                    UnidentifiedDeliveryStatus {
                        destination_service_id: Some(
                            recipient.service_id_string(),
                        ),
                        destination_service_id_binary: Some(
                            recipient.service_id_binary(),
                        ),
                        unidentified: Some(*unidentified),
                        destination_pni_identity_key: Some(
                            used_identity_key.serialize().into(),
                        ),
                    }
                })
                .collect();
        Some(ContentBody::SynchronizeMessage(SyncMessage {
            content: Some(sync_message::Content::Sent(sync_message::Sent {
                destination_service_id: recipient
                    .map(ServiceId::service_id_string),
                destination_service_id_binary: recipient
                    .map(ServiceId::service_id_binary),
                destination_e164: None,
                expiration_start_timestamp: message
                    .as_ref()
                    .and_then(|m| m.expire_timer)
                    .map(|_| timestamp),
                message,
                edit_message,
                timestamp: Some(timestamp),
                unidentified_status,
                ..Default::default()
            })),
            ..SyncMessage::with_padding(&mut rng())
        }))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_what_a_person_should_see_now_is_urgent() {
        use crate::content::ContentBody;
        use crate::proto::{
            data_message::Flags, sync_message, DataMessage, ReceiptMessage,
            SyncMessage, TypingMessage,
        };

        let text = DataMessage {
            body: Some("hello".into()),
            ..Default::default()
        };
        let timer = DataMessage {
            flags: Some(Flags::ExpirationTimerUpdate as u32),
            ..Default::default()
        };
        let read = SyncMessage {
            read: vec![sync_message::Read::default()],
            ..Default::default()
        };
        let keys = SyncMessage {
            content: Some(sync_message::Content::Request(
                sync_message::Request {
                    r#type: Some(sync_message::request::Type::Keys as i32),
                },
            )),
            ..Default::default()
        };
        let blocked = SyncMessage {
            content: Some(sync_message::Content::Request(
                sync_message::Request {
                    r#type: Some(sync_message::request::Type::Blocked as i32),
                },
            )),
            ..Default::default()
        };
        let sent = SyncMessage {
            content: Some(sync_message::Content::Sent(
                sync_message::Sent::default(),
            )),
            ..Default::default()
        };

        assert!(ContentBody::DataMessage(text).urgent());
        assert!(!ContentBody::DataMessage(timer).urgent());
        assert!(
            !ContentBody::ReceiptMessage(ReceiptMessage::default()).urgent()
        );
        assert!(!ContentBody::TypingMessage(TypingMessage::default()).urgent());
        assert!(ContentBody::SynchronizeMessage(read).urgent());
        assert!(ContentBody::SynchronizeMessage(keys).urgent());
        assert!(!ContentBody::SynchronizeMessage(blocked).urgent());
        assert!(!ContentBody::SynchronizeMessage(sent).urgent());
    }
}
