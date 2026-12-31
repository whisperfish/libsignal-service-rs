mod cipher;
mod pipe;

use std::array::TryFromSliceError;
use std::convert::TryInto;

use libsignal_account_keys::{AccountEntropyPool, InvalidAccountEntropyPool};

pub use cipher::ProvisioningCipher;

use base64::Engine;
use futures::StreamExt;
use futures::{channel::mpsc::Sender, pin_mut, SinkExt};
use libsignal_core::curve::CurveError;
use libsignal_core::E164;
use libsignal_protocol::{
    DeviceId, IdentityKey, IdentityKeyPair, PrivateKey, PublicKey,
};
use prost::Message;
use serde::Deserialize;
use url::Url;
use uuid::Uuid;
use zkgroup::profiles::ProfileKey;

use pipe::{ProvisioningPipe, ProvisioningStep};

use crate::messagepipe::ServiceCredentials;
use crate::pre_keys::{KyberPreKeyEntity, SignedPreKeyEntity};
use crate::prelude::ServiceError;
use crate::push_service::linking::{
    LinkAccountAttributes, LinkCapabilities, LinkRequest, LinkResponse,
};
use crate::utils::BASE64_RELAXED;
use crate::websocket::registration::DeviceActivationRequest;
use crate::{
    account_manager::encrypt_device_name,
    pre_keys::PreKeysStore,
    push_service::{HttpAuth, PushService, ServiceIds},
};

pub use crate::proto::{
    ProvisionEnvelope, ProvisionMessage, ProvisioningVersion,
};

pub struct ProvisioningSecrets {
    pub credentials: ServiceCredentials,
    pub ephemeral_backup_key: Option<[u8; 32]>,
    pub account_entropy_pool: AccountEntropyPool,
    pub media_root_backup_key: Option<[u8; 32]>,
    pub read_receipts: Option<bool>,
}

#[derive(thiserror::Error, Debug)]
pub enum ProvisioningError {
    #[error("no provisioning URL received")]
    MissingUrl,
    #[error("bad version number (unsupported)")]
    BadVersionNumber,
    #[error("missing public key")]
    MissingPublicKey,
    #[error("missing private key")]
    MissingPrivateKey,
    #[error("invalid public key")]
    InvalidPublicKey(InvalidKeyError),
    #[error("invalid privat key")]
    InvalidPrivateKey(InvalidKeyError),
    #[error("missing UUID")]
    MissingUuid,
    #[error("no provisioning message received")]
    MissingMessage,
    #[error("missing profile key")]
    MissingProfileKey,
    #[error("missing phone number")]
    MissingPhoneNumber,
    #[error("invalid phone number: {0}")]
    InvalidPhoneNumber(<E164 as std::str::FromStr>::Err),
    #[error("missing provisioning code")]
    MissingProvisioningCode,
    #[error("mismatched MAC")]
    MismatchedMac,
    #[error("AES CBC padding error: {0}")]
    AesPaddingError(aes::cipher::block_padding::Error),

    #[error("invalid provisioning step received")]
    InvalidStep,

    #[error("Protobuf decoding error: {0}")]
    DecodeError(#[from] prost::DecodeError),
    #[error("Websocket error: {reason}")]
    WsError { reason: String },
    #[error("Websocket closing")]
    WsClosing,
    #[error("Service error: {0}")]
    ServiceError(#[from] ServiceError),
    #[error("libsignal-protocol error: {0}")]
    ProtocolError(#[from] libsignal_protocol::SignalProtocolError),
    #[error("invalid device ID: {0}")]
    InvalidDeviceId(#[from] libsignal_core::InvalidDeviceId),
    #[error("ProvisioningCipher in encrypt-only mode")]
    EncryptOnlyProvisioningCipher,
    #[error("invalid profile key bytes")]
    InvalidProfileKey(TryFromSliceError),
    #[error("invalid account entropy pool: {0}")]
    InvalidAccountEntropyPool(#[from] InvalidAccountEntropyPool),
    #[error("invalid ephemeral backup key length: expected 32 bytes, got {0}")]
    InvalidEphemeralBackupKey(usize),
}

impl ProvisioningError {
    pub fn invalid_public_key(e: impl Into<InvalidKeyError>) -> Self {
        ProvisioningError::InvalidPublicKey(e.into())
    }

    pub fn invalid_private_key(e: impl Into<InvalidKeyError>) -> Self {
        ProvisioningError::InvalidPrivateKey(e.into())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum InvalidKeyError {
    #[error("curve error: {0}")]
    Curve(#[from] CurveError),
    #[error("base64 decoding error: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("protocol error: {0}")]
    Protocol(#[from] libsignal_protocol::SignalProtocolError),
}

pub fn generate_registration_id<R: rand::Rng + rand::CryptoRng>(
    csprng: &mut R,
) -> u32 {
    csprng.random_range(1..16380)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfirmCodeResponse {
    pub uuid: Uuid,
    pub storage_capable: bool,
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum SecondaryDeviceProvisioning {
    Url(Url),
    NewDeviceRegistration(NewDeviceRegistration),
}

#[derive(derive_more::Debug)]
pub struct NewDeviceRegistration {
    /// None for an account without a phone number, which has no PNI either.
    pub phone_number: Option<libsignal_core::E164>,
    pub device_id: DeviceId,
    pub registration_id: u32,
    pub pni_registration_id: Option<u32>,
    pub service_ids: ServiceIds,
    #[debug(ignore)]
    pub aci_private_key: PrivateKey,
    pub aci_public_key: IdentityKey,
    #[debug(ignore)]
    pub pni_private_key: Option<PrivateKey>,
    pub pni_public_key: Option<IdentityKey>,
    #[debug(ignore)]
    pub profile_key: ProfileKey,
    /// Account Entropy Pool — the modern `accountEntropyPool` field 15.
    /// 64-character alphanumeric string from which the canonical master
    /// key is derived (`AccountEntropyPool::derive_svr_key`). When present,
    /// it should be preferred over the deprecated `master_key` field.
    #[debug(ignore)]
    pub account_entropy_pool: Option<AccountEntropyPool>,
    /// One-time key for an initial linked-device message-history transfer.
    #[debug(ignore)]
    pub ephemeral_backup_key: Option<[u8; 32]>,
    pub read_receipts: Option<bool>,
}

pub async fn link_device<
    R: rand::Rng + rand::CryptoRng,
    Aci: PreKeysStore,
    Pni: PreKeysStore,
>(
    aci_store: &mut Aci,
    pni_store: &mut Pni,
    csprng: &mut R,
    mut push_service: PushService,
    password: &str,
    device_name: &str,
    mut tx: Sender<SecondaryDeviceProvisioning>,
) -> Result<(), ProvisioningError> {
    // open a websocket without authentication, to receive a tsurl://
    let ws = push_service
        .ws(
            "/v1/websocket/provisioning/",
            "/v1/keepalive/provisioning",
            &[],
            None,
        )
        .await?;

    let registration_id = generate_registration_id(csprng);

    let provisioning_pipe = ProvisioningPipe::from_socket(ws, csprng);
    let provision_stream = provisioning_pipe.stream();
    pin_mut!(provision_stream);

    if let ProvisioningStep::Url(url) = provision_stream
        .next()
        .await
        .ok_or(ProvisioningError::MissingUrl)??
    {
        tx.send(SecondaryDeviceProvisioning::Url(url))
            .await
            .expect("failed to send provisioning Url in channel");
    } else {
        return Err(ProvisioningError::InvalidStep);
    }

    if let ProvisioningStep::Message(message) =
        provision_stream
            .next()
            .await
            .ok_or(ProvisioningError::MissingMessage)??
    {
        let aci_public_key = PublicKey::deserialize(
            &message
                .aci_identity_key_public
                .ok_or(ProvisioningError::MissingPublicKey)?,
        )
        .map_err(ProvisioningError::invalid_public_key)?;
        let aci_public_key = IdentityKey::new(aci_public_key);

        let aci_private_key = PrivateKey::deserialize(
            &message
                .aci_identity_key_private
                .ok_or(ProvisioningError::MissingPrivateKey)?,
        )
        .map_err(ProvisioningError::invalid_private_key)?;

        // An account without a phone number sends neither PNI key.
        let pni_key_pair = match (
            message.pni_identity_key_public,
            message.pni_identity_key_private,
        ) {
            (Some(public), Some(private)) => Some(IdentityKeyPair::new(
                IdentityKey::new(
                    PublicKey::deserialize(&public)
                        .map_err(ProvisioningError::invalid_public_key)?,
                ),
                PrivateKey::deserialize(&private)
                    .map_err(ProvisioningError::invalid_private_key)?,
            )),
            (None, None) => None,
            (None, Some(_)) => return Err(ProvisioningError::MissingPublicKey),
            (Some(_), None) => {
                return Err(ProvisioningError::MissingPrivateKey)
            },
        };

        let profile_key = message
            .profile_key
            .ok_or(ProvisioningError::MissingProfileKey)?;

        // Optional in the proto (field 13 deprecated, field 15 modern).
        // Moved out — partial move, the remaining field accesses below are
        // independent. presage prefers AEP if both are present.
        let account_entropy_pool = message
            .account_entropy_pool
            .map(|s| s.parse())
            .transpose()?;
        let ephemeral_backup_key = message
            .ephemeral_backup_key
            .map(|key| {
                key.try_into().map_err(|key: Vec<u8>| {
                    ProvisioningError::InvalidEphemeralBackupKey(key.len())
                })
            })
            .transpose()?;

        let read_receipts = message.read_receipts;

        let phone_number = message
            .number
            .map(|number| number.parse::<E164>())
            .transpose()
            .map_err(ProvisioningError::InvalidPhoneNumber)?;

        // Signal-Server reads only the password; Signal-Desktop sends the ACI.
        let username = match &phone_number {
            Some(number) => number.to_string(),
            None => message.aci.ok_or(ProvisioningError::MissingUuid)?,
        };

        let provisioning_code = message
            .provisioning_code
            .ok_or(ProvisioningError::MissingProvisioningCode)?;

        let aci_key_pair =
            IdentityKeyPair::new(aci_public_key, aci_private_key);

        // Signed + last-resort keys only; the one-time pools are filled by the
        // first pre-key refresh once the device is linked and authenticated.
        let (aci_signed_pre_key, aci_pq_last_resort_pre_key) =
            crate::pre_keys::generate_signed_pre_keys(
                aci_store,
                csprng,
                &aci_key_pair,
            )
            .await?;
        aci_store
            .store_signed_pre_key_bundle(
                &aci_signed_pre_key,
                &aci_pq_last_resort_pre_key,
            )
            .await?;

        let pni_pre_keys = match &pni_key_pair {
            Some(pni_key_pair) => {
                let (signed, kyber) =
                    crate::pre_keys::generate_signed_pre_keys(
                        pni_store,
                        csprng,
                        pni_key_pair,
                    )
                    .await?;
                pni_store
                    .store_signed_pre_key_bundle(&signed, &kyber)
                    .await?;
                Some((signed, kyber))
            },
            None => None,
        };
        let pni_registration_id = pni_key_pair
            .as_ref()
            .map(|_| generate_registration_id(csprng));

        let encrypted_device_name = BASE64_RELAXED.encode(
            encrypt_device_name(csprng, device_name, &aci_public_key)?
                .encode_to_vec(),
        );

        let profile_key = ProfileKey::create(
            profile_key
                .as_slice()
                .try_into()
                .map_err(ProvisioningError::InvalidProfileKey)?,
        );

        let request = LinkRequest {
            verification_code: provisioning_code,
            account_attributes: LinkAccountAttributes {
                registration_id,
                pni_registration_id,
                fetches_messages: true,
                capabilities: LinkCapabilities {
                    optional_phone_number: phone_number.is_none(),
                    ..Default::default()
                },
                name: encrypted_device_name,
            },
            device_activation_request: DeviceActivationRequest {
                aci_signed_pre_key: SignedPreKeyEntity::try_from(
                    &aci_signed_pre_key,
                )?,
                pni_signed_pre_key: pni_pre_keys
                    .as_ref()
                    .map(|(signed, _)| SignedPreKeyEntity::try_from(signed))
                    .transpose()?,
                aci_pq_last_resort_pre_key: KyberPreKeyEntity::try_from(
                    &aci_pq_last_resort_pre_key,
                )?,
                pni_pq_last_resort_pre_key: pni_pre_keys
                    .as_ref()
                    .map(|(_, kyber)| KyberPreKeyEntity::try_from(kyber))
                    .transpose()?,
            },
        };

        let LinkResponse {
            aci,
            pni,
            device_id,
        } = push_service
            .link_device(
                &request,
                HttpAuth {
                    username,
                    password: password.to_owned(),
                },
            )
            .await?;

        // The server accepted these keys; record them as the live ones.
        aci_store
            .mark_signed_pre_keys_active(
                &aci_signed_pre_key,
                &aci_pq_last_resort_pre_key,
            )
            .await?;
        if let Some((signed, kyber)) = &pni_pre_keys {
            pni_store.mark_signed_pre_keys_active(signed, kyber).await?;
        }

        tx.send(SecondaryDeviceProvisioning::NewDeviceRegistration(
            NewDeviceRegistration {
                phone_number,
                service_ids: ServiceIds {
                    aci,
                    pni: pni.unwrap_or_default(),
                },
                device_id,
                registration_id,
                pni_registration_id,
                aci_private_key,
                aci_public_key,
                pni_private_key: pni_key_pair
                    .as_ref()
                    .map(|pair| *pair.private_key()),
                pni_public_key: pni_key_pair.map(|pair| *pair.identity_key()),
                profile_key,
                account_entropy_pool,
                ephemeral_backup_key,
                read_receipts,
            },
        ))
        .await
        .expect("failed to send provisioning message in rx channel");
    } else {
        return Err(ProvisioningError::InvalidStep);
    }

    Ok(())
}
