use libsignal_core::DeviceId;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    configuration::Endpoint, utils::serde_device_id,
    websocket::registration::DeviceActivationRequest,
};

use super::response::{
    device_limit_reached, error_mapper, SignalServiceResponse,
};
use super::{HttpAuth, HttpAuthOverride, PushService, ServiceError};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkAccountAttributes {
    pub fetches_messages: bool,
    pub name: String,
    pub registration_id: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pni_registration_id: Option<u32>,
    pub capabilities: LinkCapabilities,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
// Keep in sync with https://github.com/signalapp/Signal-Desktop/blob/main/ts/types/Capabilities.d.ts.
pub struct LinkCapabilities {
    pub attachment_backfill: bool,
    /// Sparse Post-Quantum Ratchet (`SPARSE_POST_QUANTUM_RATCHET` on Signal Server).
    ///
    /// Required for all devices; the server returns 409 if a linking device omits this capability
    /// while the account already has it on any existing device.
    pub spqr: bool,
    pub username_change_sync_message: bool,
    /// Required by Signal-Server to link a device to an account without a phone number.
    pub optional_phone_number: bool,
}

// https://github.com/signalapp/Signal-Desktop/blob/1e57db6aa4786dcddc944349e4894333ac2ffc9e/ts/textsecure/WebAPI.ts#L1287
impl Default for LinkCapabilities {
    fn default() -> Self {
        Self {
            attachment_backfill: false,
            spqr: true,
            username_change_sync_message: true,
            optional_phone_number: false,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkResponse {
    #[serde(rename = "uuid")]
    pub aci: Uuid,
    #[serde(default)]
    pub pni: Option<Uuid>,
    #[serde(with = "serde_device_id")]
    pub device_id: DeviceId,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkRequest {
    pub verification_code: String,
    pub account_attributes: LinkAccountAttributes,
    #[serde(flatten)]
    pub device_activation_request: DeviceActivationRequest,
}

// Signal-Server: controllers/DeviceController.java:231
// (PUT /v1/devices/link)
error_mapper! {
    link_device_errors:
        // 403: invalid device verification code, DeviceController.java:238
        FORBIDDEN => InvalidDeviceVerificationCode,
        // 409: device capability downgrade, DeviceController.java:267
        CONFLICT => DeviceCapabilityDowngrade,
        // 411: device limit reached, DeviceController.java:260
        LENGTH_REQUIRED => fn device_limit_reached,
}

impl PushService {
    pub async fn link_device(
        &mut self,
        link_request: &LinkRequest,
        http_auth: HttpAuth,
    ) -> Result<LinkResponse, ServiceError> {
        self.request(
            Method::PUT,
            Endpoint::service("/v1/devices/link"),
            HttpAuthOverride::Identified(http_auth),
        )?
        .json(&link_request)
        .send()
        .await?
        .service_error_for_status_with(link_device_errors)
        .await?
        .json()
        .await
        .map_err(Into::into)
    }
}
