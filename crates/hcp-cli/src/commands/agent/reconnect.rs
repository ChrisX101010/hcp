//! Bounded retries of idempotent requests on a single private authority.

use super::{transport, Reply, Request, TlsFiles};
use anyhow::{Context, Result};
use quinn::{ConnectionError, TransportErrorCode};
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::time::{sleep_until, timeout_at, Instant};

const FIRST_BACKOFF: Duration = Duration::from_millis(100);
const MAX_BACKOFF: Duration = Duration::from_secs(1);

#[derive(Debug, thiserror::Error)]
#[error("HCP request retry deadline elapsed")]
struct RetryDeadlineElapsed;

pub(super) struct ReconnectingClient<'a> {
    address: SocketAddr,
    server_name: &'a str,
    credentials: transport::ClientCredentials,
    client: Option<transport::Client>,
}

impl<'a> ReconnectingClient<'a> {
    pub(super) fn new(address: SocketAddr, server_name: &'a str, tls: &TlsFiles) -> Result<Self> {
        transport::validate_destination(address)?;
        rustls::pki_types::ServerName::try_from(server_name).context("invalid receiver name")?;
        // Keep the same CA and client fingerprint even if provisioning changes the files.
        let credentials = transport::ClientCredentials::load(tls)?;
        Ok(Self {
            address,
            server_name,
            credentials,
            client: None,
        })
    }

    pub(super) async fn request(&mut self, request: &Request, deadline: Instant) -> Result<Reply> {
        let mut backoff = FIRST_BACKOFF;
        loop {
            if Instant::now() >= deadline {
                return Err(RetryDeadlineElapsed.into());
            }

            let error = match timeout_at(deadline, self.exchange(request)).await {
                Ok(Ok(reply)) => return Ok(reply),
                Ok(Err(error)) => error,
                Err(elapsed) => elapsed.into(),
            };
            // Recreate the UDP endpoint so a dead interface or connection is not reused.
            self.client = None;
            if !retryable(&error) {
                return Err(error);
            }

            let next_attempt = Instant::now() + backoff;
            if next_attempt >= deadline {
                return Err(error).context("HCP request retry deadline reached");
            }
            sleep_until(next_attempt).await;
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    }

    async fn exchange(&mut self, request: &Request) -> Result<Reply> {
        if self.client.is_none() {
            let client = transport::Client::connect_prepared(
                self.address,
                self.server_name,
                &self.credentials,
            )
            .await?;
            self.client = Some(client);
        }

        self.client
            .as_ref()
            .context("HCP connection was not established")?
            .request(request)
            .await
    }

    pub(super) async fn close(self) {
        if let Some(client) = self.client {
            client.close().await;
        }
    }
}

pub(super) fn retryable(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        if let Some(error) = cause.downcast_ref::<ConnectionError>() {
            return match error {
                ConnectionError::ApplicationClosed(close) => close.error_code == 0u32.into(),
                ConnectionError::ConnectionClosed(close) => matches!(
                    close.error_code,
                    TransportErrorCode::NO_ERROR | TransportErrorCode::CONNECTION_REFUSED
                ),
                ConnectionError::Reset
                | ConnectionError::TimedOut
                | ConnectionError::LocallyClosed => true,
                _ => false,
            };
        }
        if let Some(error) = cause.downcast_ref::<std::io::Error>() {
            return matches!(
                error.kind(),
                ErrorKind::TimedOut
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::NetworkDown
                    | ErrorKind::NetworkUnreachable
                    | ErrorKind::HostUnreachable
                    | ErrorKind::AddrNotAvailable
            );
        }
        cause.is::<quinn::ClosedStream>()
            || cause.is::<tokio::time::error::Elapsed>()
            || cause.is::<RetryDeadlineElapsed>()
    })
}
