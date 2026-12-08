//! Pinned TLS 1.3 connector for authenticated `.internal` local services.

use crate::error::{NetError, NetResult};
use crate::policy::parse_service_certificate_der;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::{FromDer, X509Certificate};

/// Expected SNI hostname presented to authenticated `.internal` service loopback listeners.
pub const SERVICE_TLS_SERVER_NAME: &str = "local-sandbox-service.internal";

/// Authenticates an already-connected loopback stream against the base64-encoded DER
/// `server_certificate` using TLS 1.3 and exact DER equality BEFORE any HTTP bytes are sent.
pub async fn authenticate_service<S>(stream: S, encoded_cert: &str) -> NetResult<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let expected_der = parse_service_certificate_der(encoded_cert)?;
    let verifier = Arc::new(PinnedServiceCertVerifier::new(expected_der));

    let cfg = rustls::ClientConfig::builder_with_provider(Arc::clone(&verifier.provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| NetError::Backend(format!("service TLS version config failed: {err}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    let server_name = ServerName::try_from(SERVICE_TLS_SERVER_NAME.to_owned())
        .map_err(|err| NetError::Backend(format!("invalid service SNI: {err}")))?;

    TlsConnector::from(Arc::new(cfg))
        .connect(server_name, stream)
        .await
        .map_err(|err| NetError::Backend(format!("service TLS handshake failed: {err}")))
}

#[derive(Debug)]
struct PinnedServiceCertVerifier {
    expected_der: Vec<u8>,
    provider: Arc<CryptoProvider>,
}

impl PinnedServiceCertVerifier {
    fn new(expected_der: Vec<u8>) -> Self {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        Self {
            expected_der,
            provider,
        }
    }
}

impl ServerCertVerifier for PinnedServiceCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        if !intermediates.is_empty() || end_entity.as_ref() != self.expected_der.as_slice() {
            return Err(RustlsError::General(
                "service listener certificate changed".to_string(),
            ));
        }
        match server_name {
            ServerName::DnsName(name) if name.as_ref() == SERVICE_TLS_SERVER_NAME => {}
            _ => {
                return Err(RustlsError::General(
                    "unexpected service server name".to_string(),
                ));
            }
        }
        let (rem, parsed) = X509Certificate::from_der(end_entity.as_ref())
            .map_err(|_| RustlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        if !rem.is_empty() {
            return Err(RustlsError::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        let now_secs = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        if now_secs < parsed.validity().not_before.timestamp()
            || now_secs > parsed.validity().not_after.timestamp()
        {
            return Err(RustlsError::InvalidCertificate(
                rustls::CertificateError::Expired,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::InappropriateHandshakeMessage {
            expect_types: vec![],
            got_type: rustls::HandshakeType::ServerHello,
        })
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
