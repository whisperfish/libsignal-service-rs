use base64::prelude::*;
use std::{sync::LazyLock, time::Duration};

use crate::{
    configuration::{Endpoint, ServiceCredentials, SignalServers},
    grpc::GrpcChannels,
    prelude::ServiceConfiguration,
    websocket::{SignalWebSocket, WebSocketType},
};

use libsignal_core::DeviceId;
use protobuf::ProtobufResponseExt;
use reqwest::{Method, RequestBuilder};
use reqwest_websocket::Upgrade;
use serde::{Deserialize, Serialize};
use tracing::{debug_span, Instrument};

/// See `WS_KEEP_ALIVE_INTERVAL` in libsignal-net
pub const KEEPALIVE_TIMEOUT_SECONDS: Duration = Duration::from_secs(30);
pub static DEFAULT_DEVICE_ID: LazyLock<libsignal_core::DeviceId> =
    LazyLock::new(|| libsignal_core::DeviceId::try_from(1).unwrap());

mod account;
mod cdn;
mod error;
pub mod linking;
pub(crate) mod response;

pub use account::*;
pub use cdn::*;
pub use error::*;
pub(crate) use response::SignalServiceResponse;

#[derive(Debug, Serialize, Deserialize)]
pub struct ProofRequired {
    pub token: String,
    pub options: Vec<String>,
}

#[derive(derive_more::Debug, Clone, Serialize, Deserialize)]
pub struct HttpAuth {
    pub username: String,
    #[debug(ignore)]
    pub password: String,
}

#[derive(Debug, Clone)]
pub enum HttpAuthOverride {
    NoOverride,
    Unidentified,
    Identified(HttpAuth),
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum AvatarWrite<C> {
    NewAvatar(C),
    RetainAvatar,
    NoAvatar,
}

#[derive(Debug)]
pub struct MismatchedDevices {
    pub missing_devices: Vec<DeviceId>,
    pub extra_devices: Vec<DeviceId>,
}

#[derive(Debug)]
pub struct StaleDevices {
    pub stale_devices: Vec<DeviceId>,
}

#[derive(Clone)]
pub struct PushService {
    pub(crate) servers: SignalServers,
    cfg: ServiceConfiguration,
    credentials: Option<HttpAuth>,
    client: reqwest::Client,
    user_agent: String,
}

impl PushService {
    pub fn new(
        env: SignalServers,
        credentials: Option<ServiceCredentials>,
        user_agent: impl AsRef<str>,
    ) -> Self {
        let cfg: ServiceConfiguration = env.into();

        // Use the aws-lc-rs provider except if the application already installed one.
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ =
                rustls::crypto::aws_lc_rs::default_provider().install_default();
        }

        let client = reqwest::ClientBuilder::new()
            .tls_certs_only(cfg.certificate_authorities.iter().map(|ca| {
                reqwest::Certificate::from_pem(ca.as_bytes()).unwrap()
            }))
            .connect_timeout(Duration::from_secs(10))
            // Not a total timeout: attachments take as long as they take to transfer.
            .read_timeout(Duration::from_secs(65))
            .user_agent(user_agent.as_ref())
            .http1_only()
            .build()
            .unwrap();

        Self {
            servers: env,
            cfg,
            credentials: credentials.and_then(|c| c.authorization()),
            client,
            user_agent: user_agent.as_ref().to_owned(),
        }
    }

    #[tracing::instrument(skip(self), fields(endpoint = %endpoint))]
    pub fn request(
        &self,
        method: Method,
        endpoint: Endpoint,
        auth_override: HttpAuthOverride,
    ) -> Result<RequestBuilder, ServiceError> {
        let url = endpoint.into_url(&self.cfg)?;
        let mut builder = self.client.request(method, url);

        builder = match auth_override {
            HttpAuthOverride::NoOverride => {
                if let Some(HttpAuth { username, password }) =
                    self.credentials.as_ref()
                {
                    builder.basic_auth(username, Some(password))
                } else {
                    builder
                }
            },
            HttpAuthOverride::Identified(HttpAuth { username, password }) => {
                builder.basic_auth(username, Some(password))
            },
            HttpAuthOverride::Unidentified => builder,
        };

        Ok(builder)
    }

    pub async fn ws<C: WebSocketType>(
        &mut self,
        path: &str,
        keepalive_path: &str,
        additional_headers: &[(&'static str, &str)],
        credentials: Option<ServiceCredentials>,
    ) -> Result<SignalWebSocket<C>, ServiceError> {
        let span = debug_span!("websocket");

        let mut url = Endpoint::service(path).into_url(&self.cfg)?;
        url.set_scheme("wss").expect("valid https base url");

        let mut builder = self.client.get(url);
        for (key, value) in additional_headers {
            builder = builder.header(*key, *value);
        }

        if let Some(credentials) = &credentials {
            builder = builder
                .basic_auth(credentials.login(), credentials.password.clone());
        }

        let ws = builder
            .upgrade()
            .send()
            .await?
            .into_websocket()
            .instrument(span.clone())
            .await?;

        let grpc = GrpcChannels::new(
            &self.cfg,
            credentials.and_then(|c| c.authorization()).as_ref(),
            &self.user_agent,
        )?;
        let unidentified_push_service = PushService {
            servers: self.servers,
            cfg: self.cfg.clone(),
            credentials: None,
            client: self.client.clone(),
            user_agent: self.user_agent.clone(),
        };
        let (ws, task) = SignalWebSocket::new(
            ws,
            grpc,
            keepalive_path.to_owned(),
            unidentified_push_service,
        );
        let task = task.instrument(span);
        tokio::task::spawn(task);
        Ok(ws)
    }

    /// v2: under v1 the server answers with an empty body.
    pub(crate) async fn put_group(
        &mut self,
        credentials: HttpAuth,
        group: crate::proto::Group,
    ) -> Result<crate::proto::GroupResponse, ServiceError> {
        use protobuf::ProtobufRequestBuilderExt;
        self.request(
            Method::PUT,
            Endpoint::storage("/v2/groups/"),
            HttpAuthOverride::Identified(credentials),
        )?
        .protobuf(group)
        .map_err(|_| ServiceError::GroupsV2Error)?
        .send()
        .await?
        .service_error_for_status()
        .await?
        .protobuf()
        .await
    }

    /// The invite link's password lets a non-member in, or ask in. v2: under
    /// v1 the server answers with the bare `GroupChange`.
    pub(crate) async fn patch_group(
        &mut self,
        credentials: HttpAuth,
        actions: crate::proto::group_change::Actions,
        invite_link_password: Option<&[u8]>,
    ) -> Result<crate::proto::GroupChangeResponse, ServiceError> {
        use protobuf::ProtobufRequestBuilderExt;
        let path = match invite_link_password {
            Some(password) => format!(
                "/v2/groups/?inviteLinkPassword={}",
                BASE64_URL_SAFE_NO_PAD.encode(password)
            ),
            None => "/v2/groups/".into(),
        };
        self.request(
            Method::PATCH,
            Endpoint::storage(path),
            HttpAuthOverride::Identified(credentials),
        )?
        .protobuf(actions)
        .map_err(|_| ServiceError::GroupsV2Error)?
        .send()
        .await?
        .service_error_for_status()
        .await?
        .protobuf()
        .await
    }

    pub(crate) async fn get_group(
        &mut self,
        credentials: HttpAuth,
    ) -> Result<crate::proto::Group, ServiceError> {
        self.request(
            Method::GET,
            Endpoint::storage("/v1/groups/"),
            HttpAuthOverride::Identified(credentials),
        )?
        .send()
        .await?
        .service_error_for_status()
        .await?
        .protobuf()
        .await
    }

    pub(crate) async fn get_group_join_info(
        &mut self,
        credentials: HttpAuth,
        invite_link_password: &[u8],
    ) -> Result<crate::proto::GroupJoinInfo, ServiceError> {
        self.request(
            Method::GET,
            Endpoint::storage(format!(
                "/v1/groups/join/{}",
                BASE64_URL_SAFE_NO_PAD.encode(invite_link_password)
            )),
            HttpAuthOverride::Identified(credentials),
        )?
        .send()
        .await?
        .service_error_for_status()
        .await?
        .protobuf()
        .await
    }

    pub(crate) async fn get_group_avatar_upload_form(
        &mut self,
        credentials: HttpAuth,
    ) -> Result<crate::proto::AvatarUploadAttributes, ServiceError> {
        self.request(
            Method::GET,
            Endpoint::storage("/v1/groups/avatar/form"),
            HttpAuthOverride::Identified(credentials),
        )?
        .send()
        .await?
        .service_error_for_status()
        .await?
        .protobuf()
        .await
    }

    /// The group's changes from `from_version` on, up to as many as the server gives at once
    /// (64), and the version to read on from if there are more.
    pub(crate) async fn get_group_logs(
        &mut self,
        credentials: HttpAuth,
        from_version: u32,
        include_first_state: bool,
    ) -> Result<GroupLogPage, ServiceError> {
        // Every change with the group's state after it if the change's epoch is above this,
        // the last change's always.
        let path = format!(
            "/v2/groups/logs/{from_version}?includeFirstState={include_first_state}\
             &includeLastState=true\
             &maxSupportedChangeEpoch={HIGHEST_KNOWN_CHANGE_EPOCH}"
        );
        let response = self
            .request(
                Method::GET,
                Endpoint::storage(path),
                HttpAuthOverride::Identified(credentials),
            )?
            // Required on /v2: when the send endorsements we hold expire, here none.
            .header("Cached-Send-Endorsements", "0")
            .send()
            .await?;
        let (response, next_version) =
            if response.status() == reqwest::StatusCode::PARTIAL_CONTENT {
                let range = response
                    .headers()
                    .get(reqwest::header::CONTENT_RANGE)
                    .and_then(|range| range.to_str().ok())
                    .and_then(next_log_version)
                    .ok_or(ServiceError::GroupsV2Error)?;
                (response, Some(range))
            } else {
                (response.service_error_for_status().await?, None)
            };
        Ok(GroupLogPage {
            changes: response.protobuf().await?,
            next_version,
        })
    }

    /// The version of the group at which we joined it: its log is ours to read from there on.
    pub(crate) async fn get_group_joined_at_version(
        &mut self,
        credentials: HttpAuth,
    ) -> Result<u32, ServiceError> {
        let member: crate::proto::Member = self
            .request(
                Method::GET,
                Endpoint::storage("/v2/groups/joined_at_version"),
                HttpAuthOverride::Identified(credentials),
            )?
            .send()
            .await?
            .service_error_for_status()
            .await?
            .protobuf()
            .await?;
        Ok(member.joined_at_version)
    }
}

/// The newest group change epoch whose actions [`GroupOperations`] decrypts, as the server's
/// `maxSupportedChangeEpoch`.
///
/// [`GroupOperations`]: crate::groups_v2::GroupOperations
pub const HIGHEST_KNOWN_CHANGE_EPOCH: u32 = 7;

/// One page of a group's change log.
pub(crate) struct GroupLogPage {
    pub(crate) changes: crate::proto::GroupChanges,
    /// Where the next page starts, if the server has more.
    pub(crate) next_version: Option<u32>,
}

/// The version after a page's last, from its `Content-Range: versions <first>-<last>/<latest>`.
fn next_log_version(range: &str) -> Option<u32> {
    let (_, last) = range
        .strip_prefix("versions ")?
        .split_once('/')?
        .0
        .split_once('-')?;
    last.trim().parse::<u32>().ok()?.checked_add(1)
}

pub(crate) mod protobuf {
    use async_trait::async_trait;
    use prost::{EncodeError, Message};
    use reqwest::{header, RequestBuilder, Response};

    use super::ServiceError;

    pub(crate) trait ProtobufRequestBuilderExt
    where
        Self: Sized,
    {
        /// Set the request payload encoded as protobuf.
        /// Sets the `Content-Type` header to `application/x-protobuf`
        #[allow(dead_code)]
        fn protobuf<T: Message + Default>(
            self,
            value: T,
        ) -> Result<Self, EncodeError>;
    }

    #[async_trait::async_trait]
    pub(crate) trait ProtobufResponseExt {
        /// Get the response body decoded from Protobuf
        async fn protobuf<T>(self) -> Result<T, ServiceError>
        where
            T: prost::Message + Default;
    }

    impl ProtobufRequestBuilderExt for RequestBuilder {
        fn protobuf<T: Message + Default>(
            self,
            value: T,
        ) -> Result<Self, EncodeError> {
            let mut buf = Vec::new();
            value.encode(&mut buf)?;
            let this =
                self.header(header::CONTENT_TYPE, "application/x-protobuf");
            Ok(this.body(buf))
        }
    }

    #[async_trait]
    impl ProtobufResponseExt for Response {
        async fn protobuf<T>(self) -> Result<T, ServiceError>
        where
            T: Message + Default,
        {
            let body = self.bytes().await?;
            let decoded = T::decode(body)?;
            Ok(decoded)
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::configuration::SignalServers;
    use bytes::{Buf, Bytes};

    #[test]
    fn create_clients() {
        let environments = &[SignalServers::Staging, SignalServers::Production];

        for env in environments {
            let _ =
                super::PushService::new(*env, None, "libsignal-service test");
        }
    }

    #[test]
    fn a_log_page_says_where_the_next_starts() {
        assert_eq!(super::next_log_version("versions 3-66/90"), Some(67));
        assert_eq!(super::next_log_version("versions 3-66"), None);
        assert_eq!(super::next_log_version("bytes 3-66/90"), None);
    }

    #[test]
    fn serde_json_from_empty_reader() {
        // This fails, so we have handle empty response body separately in HyperPushService::json()
        let bytes: Bytes = "".into();
        assert!(
            serde_json::from_reader::<bytes::buf::Reader<Bytes>, String>(
                bytes.reader()
            )
            .is_err()
        );
    }

    #[test]
    fn serde_json_form_empty_vec() {
        // If we're trying to send and empty payload, serde_json must be able to make a Vec out of it
        assert!(serde_json::to_vec(b"").is_ok());
    }
}
