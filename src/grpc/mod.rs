use std::time::Duration;

use base64::prelude::*;
use prost::Message;
use tonic::{
    codegen::GrpcMethod,
    metadata::{Ascii, MetadataValue},
    service::{interceptor::InterceptedService, Interceptor},
    transport::{Certificate, Channel, ClientTlsConfig, Endpoint},
    Code, Request, Status,
};

use url::Url;

use crate::{
    configuration::{self, ServiceConfiguration},
    push_service::{self, HttpAuth, ServiceError},
};

pub use libsignal_net_grpc::proto;

pub type ChatChannel = InterceptedService<Channel, ChatInterceptor>;

/// Adds Basic auth on the authenticated channel and logs every call.
#[derive(Clone)]
pub struct ChatInterceptor {
    authorization: Option<MetadataValue<Ascii>>,
}

impl Interceptor for ChatInterceptor {
    fn call(
        &mut self,
        mut request: Request<()>,
    ) -> Result<Request<()>, Status> {
        if let Some(method) = request.extensions().get::<GrpcMethod>() {
            tracing::debug!(
                service = method.service(),
                method = method.method(),
                authenticated = self.authorization.is_some(),
                "gRPC call"
            );
        }
        if let Some(authorization) = &self.authorization {
            request
                .metadata_mut()
                .insert("authorization", authorization.clone());
        }
        Ok(request)
    }
}

impl ChatInterceptor {
    fn unauthenticated() -> Self {
        Self {
            authorization: None,
        }
    }

    fn authenticated(auth: &HttpAuth) -> Result<Self, ServiceError> {
        let token = BASE64_STANDARD
            .encode(format!("{}:{}", auth.username, auth.password));
        let value = format!("Basic {token}").parse().map_err(|_| {
            ServiceError::InvalidFrame {
                reason: "credentials are not valid header characters",
            }
        })?;
        Ok(Self {
            authorization: Some(value),
        })
    }
}

/// Lazily-connected HTTP/2 channels to the chat server's gRPC endpoint.
///
/// Authenticated and unauthenticated calls use separate connections, as libsignal does.
#[derive(Clone)]
pub struct GrpcChannels {
    authenticated: Option<ChatChannel>,
    unauthenticated: ChatChannel,
}

impl GrpcChannels {
    pub fn new(
        cfg: &ServiceConfiguration,
        credentials: Option<&HttpAuth>,
        user_agent: &str,
    ) -> Result<Self, ServiceError> {
        let endpoint = endpoint(cfg, user_agent)?;
        let unauthenticated = InterceptedService::new(
            endpoint.connect_lazy(),
            ChatInterceptor::unauthenticated(),
        );
        let authenticated = credentials
            .map(|auth| {
                Ok::<_, ServiceError>(InterceptedService::new(
                    endpoint.connect_lazy(),
                    ChatInterceptor::authenticated(auth)?,
                ))
            })
            .transpose()?;

        Ok(Self {
            authenticated,
            unauthenticated,
        })
    }

    pub fn authenticated(&self) -> Result<ChatChannel, ServiceError> {
        self.authenticated.clone().ok_or(ServiceError::Unauthorized)
    }

    pub fn unauthenticated(&self) -> ChatChannel {
        self.unauthenticated.clone()
    }
}

/// Bounds connecting: TCP and the TLS handshake each, as the websocket's connect is bounded.
///
/// tonic connects in `poll_ready`, which no request timeout covers, and without a handshake
/// timeout a server that takes the TCP connection but never answers stalls every call on the
/// channel.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Bounds each call, for a server that keeps the connection alive but doesn't answer.
const REQUEST_TIMEOUT: Duration = push_service::KEEPALIVE_TIMEOUT_SECONDS;

/// How often to ping the server, and how long to wait for its answer before dropping the
/// connection.
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(20);

fn endpoint(
    cfg: &ServiceConfiguration,
    user_agent: &str,
) -> Result<Endpoint, ServiceError> {
    let url = configuration::Endpoint::Grpc.into_url(cfg)?;
    endpoint_at(&url, &cfg.certificate_authorities, user_agent)
}

fn endpoint_at(
    url: &Url,
    certificate_authorities: &[String],
    user_agent: &str,
) -> Result<Endpoint, ServiceError> {
    let host = url.host_str().ok_or(ServiceError::InvalidFrame {
        reason: "gRPC URL has no host",
    })?;
    let tls = ClientTlsConfig::new()
        .ca_certificates(
            certificate_authorities.iter().map(Certificate::from_pem),
        )
        .domain_name(host)
        .timeout(CONNECT_TIMEOUT);
    Ok(Endpoint::from_shared(url.to_string())?
        .tls_config(tls)?
        .user_agent(user_agent)?
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .http2_keep_alive_interval(KEEP_ALIVE_INTERVAL)
        .keep_alive_timeout(KEEP_ALIVE_TIMEOUT)
        .keep_alive_while_idle(true))
}

const RETRY_INFO_TYPE_URL: &str = "type.googleapis.com/google.rpc.RetryInfo";

impl From<Status> for ServiceError {
    fn from(status: Status) -> Self {
        tracing::debug!(code = ?status.code(), message = status.message(), "gRPC call failed");
        match status.code() {
            Code::Unauthenticated | Code::PermissionDenied => {
                ServiceError::Unauthorized
            },
            Code::NotFound => ServiceError::NotFoundError,
            Code::ResourceExhausted => ServiceError::RateLimitExceeded {
                retry_after: retry_after(&status),
            },
            _ => ServiceError::Grpc(Box::new(status)),
        }
    }
}

fn retry_after(status: &Status) -> Option<chrono::Duration> {
    let details = proto::google::rpc::Status::decode(status.details()).ok()?;
    let info = details
        .details
        .iter()
        .find(|any| any.type_url == RETRY_INFO_TYPE_URL)?;
    let delay = proto::google::rpc::RetryInfo::decode(info.value.as_slice())
        .ok()?
        .retry_delay?;
    Some(
        chrono::Duration::seconds(delay.seconds)
            + chrono::Duration::nanoseconds(delay.nanos.into()),
    )
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
        time::Duration,
    };

    use libsignal_net_grpc::proto::chat::account::{
        accounts_anonymous_client::AccountsAnonymousClient,
        LookupUsernameHashRequest,
    };
    use tokio::{net::TcpListener, time::Instant};
    use tonic::service::interceptor::InterceptedService;

    use super::{endpoint_at, ChatInterceptor, CONNECT_TIMEOUT};
    use crate::push_service::ServiceError;

    /// A server that takes the TCP connection but never answers the TLS handshake (a paused
    /// or overloaded one) fails the call once the handshake timeout passes, instead of
    /// stalling it and every call after it on the channel.
    #[tokio::test(start_paused = true)]
    async fn silent_server_fails_the_call() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let accepted = Arc::new(AtomicBool::new(false));
        let flag = accepted.clone();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            flag.store(true, Ordering::Relaxed);
            // Holds the connection open, answering nothing.
            std::future::pending::<()>().await;
            drop(socket);
        });

        let channel = endpoint_at(&url, &[], "test").unwrap().connect_lazy();
        let started = Instant::now();
        let result = AccountsAnonymousClient::new(InterceptedService::new(
            channel,
            ChatInterceptor::unauthenticated(),
        ))
        .lookup_username_hash(LookupUsernameHashRequest {
            username_hash: vec![0; 32],
        })
        .await;

        let error = ServiceError::from(result.unwrap_err());
        assert!(
            matches!(&error, ServiceError::Grpc(status) if status.code() == tonic::Code::Unavailable),
            "{error:?}"
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed >= CONNECT_TIMEOUT
                && elapsed < CONNECT_TIMEOUT + Duration::from_secs(1),
            "failed after {elapsed:?}"
        );
        assert!(
            accepted.load(Ordering::Relaxed),
            "the stall was after TCP, in the handshake"
        );
    }
}
