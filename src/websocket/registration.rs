use libsignal_protocol::IdentityKeyStore;
use rand::{CryptoRng, Rng};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use tracing::Instrument;
use uuid::Uuid;

use super::ServiceError;
use crate::{
    pre_keys::{KyberPreKeyEntity, PreKeysStore, SignedPreKeyEntity},
    provisioning::ProvisioningError,
    push_service::response::{
        error_mapper, optional_json_or_unhandled, parse_retry_after,
        SignalServiceResponse,
    },
    utils::{serde_base64, TryIntoE164},
    websocket::{self, account::AccountAttributes, SignalWebSocket},
};

/// This type is used in registration lock handling.
/// It's identical with HttpAuth, but used to avoid type confusion.
#[derive(derive_more::Debug, Clone, Serialize, Deserialize)]
pub struct AuthCredentials {
    pub username: String,
    #[debug(ignore)]
    pub password: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationLockFailure {
    pub length: Option<u32>,
    pub time_remaining: Option<u64>,
    #[serde(rename = "backup_credentials")]
    pub svr1_credentials: Option<AuthCredentials>,
    pub svr2_credentials: Option<AuthCredentials>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyAccountResponse {
    #[serde(rename = "uuid")]
    pub aci: Uuid,
    pub pni: Uuid,
    pub storage_capable: bool,
    #[serde(default)]
    pub number: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationTransport {
    Sms,
    Voice,
}

#[derive(Clone, Debug)]
pub enum RegistrationMethod<'a> {
    SessionId(&'a str),
    RecoveryPassword(&'a str),
}

impl<'a> RegistrationMethod<'a> {
    pub fn session_id(&'a self) -> Option<&'a str> {
        match self {
            Self::SessionId(x) => Some(x),
            _ => None,
        }
    }

    pub fn recovery_password(&'a self) -> Option<&'a str> {
        match self {
            Self::RecoveryPassword(x) => Some(x),
            _ => None,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationKeyPackage {
    pub aci_identity_key: Vec<u8>,
    pub pni_identity_key: Vec<u8>,
    pub aci_signed_pre_key: SignedPreKeyEntity,
    pub pni_signed_pre_key: SignedPreKeyEntity,
    pub aci_pq_last_resort_pre_key: KyberPreKeyEntity,
    pub pni_pq_last_resort_pre_key: KyberPreKeyEntity,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceActivationRequest {
    pub aci_signed_pre_key: SignedPreKeyEntity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pni_signed_pre_key: Option<SignedPreKeyEntity>,
    pub aci_pq_last_resort_pre_key: KyberPreKeyEntity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pni_pq_last_resort_pre_key: Option<KyberPreKeyEntity>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GcmRegistrationId<'a> {
    pub gcm_registration_id: &'a str,
    pub web_socket_channel: bool,
}

#[derive(Debug, Serialize)]
pub struct CaptchaAttributes<'a> {
    #[serde(rename = "type")]
    pub challenge_type: &'a str,
    pub token: &'a str,
    pub captcha: &'a str,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationSessionMetadataResponse {
    pub id: String,
    #[serde(default)]
    pub next_sms: Option<i32>,
    #[serde(default)]
    pub next_call: Option<i32>,
    #[serde(default)]
    pub next_verification_attempt: Option<i32>,
    pub allowed_to_request_code: bool,
    #[serde(default)]
    pub requested_information: Vec<String>,
    pub verified: bool,
}

impl RegistrationSessionMetadataResponse {
    pub fn push_challenge_required(&self) -> bool {
        // .contains() requires &String ...
        self.requested_information
            .iter()
            .any(|x| x.as_str() == "pushChallenge")
    }

    pub fn captcha_required(&self) -> bool {
        // .contains() requires &String ...
        self.requested_information
            .iter()
            .any(|x| x.as_str() == "captcha")
    }
}

// 429: specialised through the response's `retry-after` header plus the
// session metadata body; see VerificationSessionRateLimited.
async fn session_rate_limited<R>(response: R) -> ServiceError
where
    R: SignalServiceResponse,
    ServiceError: From<<R as SignalServiceResponse>::Error>,
{
    let retry_after =
        response.header("retry-after").and_then(parse_retry_after);
    match optional_json_or_unhandled::<R, RegistrationSessionMetadataResponse>(
        response,
    )
    .await
    {
        Ok(Some(session)) => ServiceError::VerificationSessionRateLimited {
            session,
            retry_after,
        },
        // The server's generic rate limiter replies without a session body.
        Ok(None) => ServiceError::RateLimitExceeded { retry_after },
        Err(error) => error,
    }
}

// Signal-Server: controllers/VerificationController.java:196
// (POST /v1/verification/session)
error_mapper! {
    create_verification_session_errors:
        // 429: session rate limited, VerificationController.java:795
        TOO_MANY_REQUESTS => fn session_rate_limited,
}

// Signal-Server: controllers/VerificationController.java:275
// (PATCH /v1/verification/session/{sessionId})
error_mapper! {
    patch_verification_session_errors:
        // 403: token not accepted, VerificationController.java:315
        FORBIDDEN => TokenNotAccepted(RegistrationSessionMetadataResponse),
        // 404: no such session, VerificationController.java:820
        NOT_FOUND => NoSuchSession,
        // 422: invalid session id, VerificationController.java:815
        UNPROCESSABLE_ENTITY => InvalidVerificationSessionId,
        // 429: session rate limited, VerificationController.java:309
        TOO_MANY_REQUESTS => fn session_rate_limited,
}

// Signal-Server: controllers/VerificationController.java:576
// (POST /v1/verification/session/{sessionId}/code)
error_mapper! {
    request_verification_code_errors:
        // 404: no such session, VerificationController.java:654
        NOT_FOUND => NoSuchSession,
        // 409: session conflict, VerificationController.java:598
        CONFLICT => RegistrationSessionConflict(RegistrationSessionMetadataResponse),
        // 418: transport not allowed, VerificationController.java:649
        IM_A_TEAPOT => InvalidTransportMode(RegistrationSessionMetadataResponse),
        // 422: invalid session id, VerificationController.java:815
        UNPROCESSABLE_ENTITY => InvalidVerificationSessionId,
        // 429: session rate limited, VerificationController.java:641
        TOO_MANY_REQUESTS => fn session_rate_limited,
        // 440: remote service rejected code delivery, VerificationController.java:568
        // (RegistrationServiceSenderExceptionMapper.java:15)
        440 => VerificationDeliveryFailed(crate::push_service::VerificationDeliveryFailure),
}

// Signal-Server: controllers/VerificationController.java:714
// (PUT /v1/verification/session/{sessionId}/code)
error_mapper! {
    submit_verification_code_errors:
        // 404: no such session, VerificationController.java:743
        NOT_FOUND => NoSuchSession,
        // 409: session conflict, VerificationController.java:726
        CONFLICT => RegistrationSessionConflict(RegistrationSessionMetadataResponse),
        // 422: invalid session id, VerificationController.java:815
        UNPROCESSABLE_ENTITY => InvalidVerificationSessionId,
        // 429: session rate limited, VerificationController.java:735
        TOO_MANY_REQUESTS => fn session_rate_limited,
}

// Signal-Server: controllers/RegistrationController.java:114
// (PUT /v1/registration)
error_mapper! {
    post_registration_errors:
        // 409: device transfer available, RegistrationController.java:161
        CONFLICT => DeviceTransferAvailable,
}

impl SignalWebSocket<websocket::Unidentified> {
    // Equivalent of Java's
    // RegistrationSessionMetadataResponse createVerificationSession(@Nullable String pushToken, @Nullable String mcc, @Nullable String mnc)
    pub async fn create_verification_session<'a>(
        &mut self,
        number: &'a str,
        push_token: Option<&'a str>,
        mcc: Option<&'a str>,
        mnc: Option<&'a str>,
    ) -> Result<RegistrationSessionMetadataResponse, ServiceError> {
        #[derive(serde::Serialize, Debug)]
        #[serde(rename_all = "camelCase")]
        struct VerificationSessionMetadataRequestBody<'a> {
            number: &'a str,
            push_token: Option<&'a str>,
            mcc: Option<&'a str>,
            mnc: Option<&'a str>,
            push_token_type: Option<&'a str>,
        }

        self.http_request(Method::POST, "/v1/verification/session")?
            .send_json(&VerificationSessionMetadataRequestBody {
                number,
                push_token_type: push_token.as_ref().map(|_| "fcm"),
                push_token,
                mcc,
                mnc,
            })
            .await?
            .service_error_for_status_with(create_verification_session_errors)
            .await?
            .json()
            .await
    }

    pub async fn patch_verification_session<'a>(
        &mut self,
        session_id: &'a str,
        push_token: Option<&'a str>,
        mcc: Option<&'a str>,
        mnc: Option<&'a str>,
        captcha: Option<&'a str>,
        push_challenge: Option<&'a str>,
    ) -> Result<RegistrationSessionMetadataResponse, ServiceError> {
        #[derive(serde::Serialize, Debug)]
        #[serde(rename_all = "camelCase")]
        struct UpdateVerificationSessionRequestBody<'a> {
            captcha: Option<&'a str>,
            push_token: Option<&'a str>,
            push_challenge: Option<&'a str>,
            mcc: Option<&'a str>,
            mnc: Option<&'a str>,
            push_token_type: Option<&'a str>,
        }

        self.http_request(
            Method::PATCH,
            format!("/v1/verification/session/{}", session_id),
        )?
        .send_json(&UpdateVerificationSessionRequestBody {
            captcha,
            push_token_type: push_token.as_ref().map(|_| "fcm"),
            push_token,
            mcc,
            mnc,
            push_challenge,
        })
        .await?
        .service_error_for_status_with(patch_verification_session_errors)
        .await?
        .json()
        .await
    }

    // Equivalent of Java's
    // RegistrationSessionMetadataResponse requestVerificationCode(String sessionId, Locale locale, boolean androidSmsRetriever, VerificationCodeTransport transport)
    /// Request a verification code.
    ///
    /// Signal requires a client type, and they use these three strings internally:
    ///   - "android-2021-03"
    ///   - "android"
    ///   - "ios"
    ///
    /// "android-2021-03" allegedly implies FCM support, whereas the other strings don't. In
    /// principle, they will consider any string as "unknown", so other strings may work too.
    pub async fn request_verification_code(
        &mut self,
        session_id: &str,
        client: &str,
        // XXX: We currently don't support this, because we need to set some headers in the
        //      post_json() call
        // locale: Option<String>,
        transport: VerificationTransport,
    ) -> Result<RegistrationSessionMetadataResponse, ServiceError> {
        #[derive(Debug, Serialize)]
        struct VerificationCodeRequest<'a> {
            transport: VerificationTransport,
            client: &'a str,
        }

        self.http_request(
            Method::POST,
            format!("/v1/verification/session/{}/code", session_id),
        )?
        .send_json(&VerificationCodeRequest { transport, client })
        .await?
        .service_error_for_status_with(request_verification_code_errors)
        .await?
        .json()
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn submit_registration_request(
        &mut self,
        registration_method: RegistrationMethod<'_>,
        gcm_token: Option<GcmRegistrationId<'_>>,
        phonenumber: impl TryIntoE164,
        password: &str,
        account_attributes: AccountAttributes,
        skip_device_transfer: bool,
        keys: RegistrationKeyPackage,
    ) -> Result<VerifyAccountResponse, ServiceError> {
        #[derive(serde::Serialize, Debug)]
        #[serde(rename_all = "camelCase")]
        /// https://github.com/signalapp/Signal-Android/blob/main/lib/libsignal-service/src/main/java/org/whispersystems/signalservice/internal/push/RegistrationSessionRequestBody.kt
        struct RegistrationSessionRequestBody<'a> {
            session_id: Option<&'a str>,
            recovery_password: Option<&'a str>,
            account_attributes: AccountAttributes,
            skip_device_transfer: bool,
            #[serde(default, with = "serde_base64")]
            pni_identity_key: Vec<u8>,
            #[serde(default, with = "serde_base64")]
            aci_identity_key: Vec<u8>,
            aci_signed_pre_key: SignedPreKeyEntity,
            pni_signed_pre_key: SignedPreKeyEntity,
            aci_pq_last_resort_pre_key: KyberPreKeyEntity,
            pni_pq_last_resort_pre_key: KyberPreKeyEntity,
            gcm_token: Option<GcmRegistrationId<'a>>,
            require_atomic: bool,
        }

        let phonenumber = phonenumber
            .try_into_e164()
            .map_err(|_| ServiceError::InvalidPhoneNumber)?;

        self.http_request(Method::POST, "/v1/registration")?
            .registration_auth_header(phonenumber, password)
            .send_json(&RegistrationSessionRequestBody {
                session_id: registration_method.session_id(),
                recovery_password: registration_method.recovery_password(),
                account_attributes,
                skip_device_transfer,
                aci_identity_key: keys.aci_identity_key,
                pni_identity_key: keys.pni_identity_key,
                aci_signed_pre_key: keys.aci_signed_pre_key,
                pni_signed_pre_key: keys.pni_signed_pre_key,
                aci_pq_last_resort_pre_key: keys.aci_pq_last_resort_pre_key,
                pni_pq_last_resort_pre_key: keys.pni_pq_last_resort_pre_key,
                gcm_token,
                require_atomic: true, // XXX default = true but what does this signify?
            })
            .await?
            .service_error_for_status_with(post_registration_errors)
            .await?
            .json()
            .await
    }

    pub async fn submit_verification_code(
        &mut self,
        session_id: &str,
        verification_code: &str,
    ) -> Result<RegistrationSessionMetadataResponse, ServiceError> {
        #[derive(Debug, Serialize)]
        struct VerificationCode<'a> {
            code: &'a str,
        }

        self.http_request(
            Method::PUT,
            format!("/v1/verification/session/{}/code", session_id),
        )?
        .send_json(&VerificationCode {
            code: verification_code,
        })
        .await?
        .service_error_for_status_with(submit_verification_code_errors)
        .await?
        .json()
        .await
    }

    /// Register a new account with the service.
    ///
    /// Generates the ACI and PNI signed pre-keys and last-resort Kyber
    /// pre-keys, persists them, and submits them with the registration
    /// request. The active ids are recorded only after the server accepts the
    /// request, so a failed registration leaves the store's notion of the live
    /// keys untouched.
    ///
    /// No one-time pre-keys are generated here: the registration request
    /// carries none, and the account starts with an empty one-time pool on the
    /// server. Callers should run
    /// [`replenish_one_time_pre_keys`](AccountManager::replenish_one_time_pre_keys)
    /// for both identities once they hold authenticated credentials; it will
    /// find the server empty and upload the first batch. Until then the
    /// account is reachable via the last-resort Kyber key alone.
    #[allow(clippy::too_many_arguments)]
    pub async fn register_account<
        R: Rng + CryptoRng,
        Aci: PreKeysStore + IdentityKeyStore,
        Pni: PreKeysStore + IdentityKeyStore,
    >(
        &mut self,
        csprng: &mut R,
        registration_method: RegistrationMethod<'_>,
        gcm_token: Option<GcmRegistrationId<'_>>,
        account_attributes: AccountAttributes,
        aci_store: &mut Aci,
        pni_store: &mut Pni,
        skip_device_transfer: bool,
        phonenumber: impl TryIntoE164,
        password: &str,
    ) -> Result<VerifyAccountResponse, ProvisioningError> {
        let aci_identity_key_pair = aci_store
            .get_identity_key_pair()
            .instrument(tracing::trace_span!("get ACI identity key pair"))
            .await?;
        let pni_identity_key_pair = pni_store
            .get_identity_key_pair()
            .instrument(tracing::trace_span!("get PNI identity key pair"))
            .await?;

        let (aci_signed_pre_key, aci_last_resort_kyber_prekey) =
            crate::pre_keys::generate_signed_pre_keys(
                aci_store,
                csprng,
                &aci_identity_key_pair,
            )
            .await?;

        aci_store
            .store_signed_pre_key_bundle(
                &aci_signed_pre_key,
                &aci_last_resort_kyber_prekey,
            )
            .await?;

        let (pni_signed_pre_key, pni_last_resort_kyber_prekey) =
            crate::pre_keys::generate_signed_pre_keys(
                pni_store,
                csprng,
                &pni_identity_key_pair,
            )
            .await?;

        pni_store
            .store_signed_pre_key_bundle(
                &pni_signed_pre_key,
                &pni_last_resort_kyber_prekey,
            )
            .await?;

        let aci_identity_key = aci_identity_key_pair.identity_key();
        let pni_identity_key = pni_identity_key_pair.identity_key();

        let keys = RegistrationKeyPackage {
            aci_identity_key: aci_identity_key.serialize().into(),
            pni_identity_key: pni_identity_key.serialize().into(),
            aci_signed_pre_key: SignedPreKeyEntity::try_from(
                &aci_signed_pre_key,
            )?,
            pni_signed_pre_key: SignedPreKeyEntity::try_from(
                &pni_signed_pre_key,
            )?,
            aci_pq_last_resort_pre_key: KyberPreKeyEntity::try_from(
                &aci_last_resort_kyber_prekey,
            )?,
            pni_pq_last_resort_pre_key: KyberPreKeyEntity::try_from(
                &pni_last_resort_kyber_prekey,
            )?,
        };

        let result = self
            .submit_registration_request(
                registration_method,
                gcm_token,
                phonenumber,
                password,
                account_attributes,
                skip_device_transfer,
                keys,
            )
            .await?;

        // The server accepted these keys; record them as the live ones.
        aci_store
            .mark_signed_pre_keys_active(
                &aci_signed_pre_key,
                &aci_last_resort_kyber_prekey,
            )
            .await?;
        pni_store
            .mark_signed_pre_keys_active(
                &pni_signed_pre_key,
                &pni_last_resort_kyber_prekey,
            )
            .await?;

        Ok(result)
    }
}
