#[cfg(not(feature = "acme"))]
use arc_swap::ArcSwap;
use async_trait::async_trait;
#[cfg(not(feature = "acme"))]
use base64::prelude::{BASE64_STANDARD, Engine as _};
#[cfg(not(feature = "acme"))]
use der::Decode;
#[cfg(not(feature = "acme"))]
use opentelemetry::{global, metrics::ObservableGauge};
#[cfg(not(feature = "acme"))]
use pkcs8::ObjectIdentifier;
use std::sync::Arc;
#[cfg(not(feature = "acme"))]
use std::sync::atomic::{AtomicI64, Ordering};
#[cfg(not(feature = "acme"))]
use x509_parser::oid_registry::OID_X509_EXT_EXTENDED_KEY_USAGE;

use crate::domain::{
    models::status_list::StatusListError,
    ports::{CertificateProvider, SigningMaterial},
};
use crate::utils::crypto::SigningKey;
#[cfg(not(feature = "acme"))]
use crate::utils::metrics::CERT_TIME_TO_EXPIRY_METRIC;

#[cfg(feature = "acme")]
#[derive(Clone)]
pub struct AcmeCertificateProvider {
    manager: std::sync::Arc<crate::cert_manager::CertManager>,
}

#[cfg(feature = "acme")]
impl AcmeCertificateProvider {
    pub fn new(manager: std::sync::Arc<crate::cert_manager::CertManager>) -> Self {
        Self { manager }
    }
}

#[cfg(feature = "acme")]
#[async_trait]
impl CertificateProvider for AcmeCertificateProvider {
    async fn signing_material(&self) -> Result<Arc<SigningMaterial>, StatusListError> {
        self.manager
            .signing_material()
            .await
            .map_err(|e| StatusListError::Backend(Box::new(e)))
    }
}

/// Accepts PKCS#8, SEC1 or PKCS#1 keys.
#[cfg(not(feature = "acme"))]
#[derive(Clone)]
pub struct ReloadingCertificateProvider {
    active: Arc<ArcSwap<SigningMaterial>>,
    expires_at: Arc<AtomicI64>,
    required_eku: ObjectIdentifier,
    _expiry_gauge: ObservableGauge<i64>,
}

#[cfg(not(feature = "acme"))]
impl ReloadingCertificateProvider {
    /// `eku` is the Extended Key Usage OID, as its arcs, that every loaded leaf
    /// certificate must carry.
    pub async fn from_files(
        cert_path: String,
        key_path: String,
        eku: &[u64],
    ) -> Result<Self, StatusListError> {
        let required_eku = parse_required_eku(eku)?;
        let (material, expires_at) =
            load_and_validate_signing_material(&cert_path, &key_path, &required_eku).await?;
        let expires_at = Arc::new(AtomicI64::new(expires_at));
        let observed = Arc::downgrade(&expires_at);
        let expiry_gauge = global::meter("status-list-server")
            .i64_observable_gauge(CERT_TIME_TO_EXPIRY_METRIC)
            .with_description("Time remaining until the current certificate expires")
            .with_callback(move |observer| {
                if let Some(expires_at) = observed.upgrade() {
                    let now = time::OffsetDateTime::now_utc().unix_timestamp();
                    observer.observe(expires_at.load(Ordering::Relaxed).saturating_sub(now), &[]);
                }
            })
            .build();
        Ok(Self {
            active: Arc::new(ArcSwap::from_pointee(material)),
            expires_at,
            required_eku,
            _expiry_gauge: expiry_gauge,
        })
    }

    /// Atomically reload material from disk; retains previous material on failure.
    pub async fn reload_from_files(
        &self,
        cert_path: &str,
        key_path: &str,
    ) -> Result<(), StatusListError> {
        let (material, expires_at) =
            load_and_validate_signing_material(cert_path, key_path, &self.required_eku).await?;
        self.active.store(Arc::new(material));
        self.expires_at.store(expires_at, Ordering::Relaxed);
        Ok(())
    }
}

#[cfg(not(feature = "acme"))]
#[async_trait]
impl CertificateProvider for ReloadingCertificateProvider {
    async fn signing_material(&self) -> Result<Arc<SigningMaterial>, StatusListError> {
        ensure_not_expired(self.expires_at.load(Ordering::Relaxed))?;
        Ok(self.active.load_full())
    }
}

#[cfg(not(feature = "acme"))]
#[derive(Clone)]
pub struct InlineCertificateProvider {
    material: Arc<SigningMaterial>,
}

#[cfg(not(feature = "acme"))]
impl InlineCertificateProvider {
    /// `eku` is the Extended Key Usage OID, as its arcs, that the leaf
    /// certificate must carry.
    pub fn new(
        cert_pem: String,
        signing_key_pem: String,
        eku: &[u64],
    ) -> Result<Self, StatusListError> {
        let required_eku = parse_required_eku(eku)?;
        let signing_key = validate_signing_material(&cert_pem, &signing_key_pem)?;
        ensure_extended_key_usage(&cert_pem, &required_eku)?;
        let certificate_chain = pem_chain_to_base64_der(&cert_pem)?;
        Ok(Self {
            material: Arc::new(SigningMaterial::new(
                Some(certificate_chain),
                Arc::new(signing_key),
            )?),
        })
    }
}

#[cfg(not(feature = "acme"))]
#[async_trait]
impl CertificateProvider for InlineCertificateProvider {
    async fn signing_material(&self) -> Result<Arc<SigningMaterial>, StatusListError> {
        Ok(self.material.clone())
    }
}

#[cfg(not(feature = "acme"))]
async fn load_and_validate_signing_material(
    cert_path: &str,
    key_path: &str,
    required_eku: &ObjectIdentifier,
) -> Result<(SigningMaterial, i64), StatusListError> {
    let cert_pem = tokio::fs::read_to_string(cert_path)
        .await
        .map_err(|err| StatusListError::Backend(Box::new(err)))?;
    let signing_key_pem = tokio::fs::read_to_string(key_path)
        .await
        .map_err(|err| StatusListError::Backend(Box::new(err)))?;
    let (signing_key, expires_at) =
        validate_signing_material_with_expiry(&cert_pem, &signing_key_pem)?;
    ensure_extended_key_usage(&cert_pem, required_eku)?;
    ensure_not_expired(expires_at)?;
    let certificate_chain = pem_chain_to_base64_der(&cert_pem)?;
    Ok((
        SigningMaterial::new(Some(certificate_chain), Arc::new(signing_key))?,
        expires_at,
    ))
}

fn invalid_data(err: impl std::fmt::Display) -> StatusListError {
    StatusListError::Backend(Box::new(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        err.to_string(),
    )))
}

#[cfg(not(feature = "acme"))]
pub(crate) fn ensure_not_expired(expires_at: i64) -> Result<(), StatusListError> {
    if expires_at <= time::OffsetDateTime::now_utc().unix_timestamp() {
        let when = time::OffsetDateTime::from_unix_timestamp(expires_at).map_err(invalid_data)?;
        return Err(invalid_data(format!(
            "signing certificate expired at {when}"
        )));
    }
    Ok(())
}

#[cfg(not(feature = "acme"))]
fn parse_required_eku(arcs: &[u64]) -> Result<ObjectIdentifier, StatusListError> {
    let dotted = arcs
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".");
    let oid = ObjectIdentifier::new(&dotted).map_err(|_| {
        invalid_data(format!(
            "server.cert.eku '{dotted}' is not a valid object identifier"
        ))
    })?;
    if oid == ObjectIdentifier::new_unwrap("2.5.29.37.0") {
        return Err(invalid_data("server.cert.eku must name a specific purpose"));
    }
    Ok(oid)
}

/// Checks the leaf, the first certificate in the PEM. The leaf must list the
/// purpose itself: anyExtendedKeyUsage does not count, because the Status
/// List draft delegates signing authority through this KeyPurposeId. ACME
/// builds skip the check since public ACME CAs cannot issue it.
#[cfg(not(feature = "acme"))]
fn ensure_extended_key_usage(
    cert_pem: &str,
    required: &ObjectIdentifier,
) -> Result<(), StatusListError> {
    let (_, cert_pem_block) =
        x509_parser::pem::parse_x509_pem(cert_pem.as_bytes()).map_err(invalid_data)?;
    let (_, certificate) = x509_parser::parse_x509_certificate(cert_pem_block.contents.as_ref())
        .map_err(invalid_data)?;
    let purposes = certificate
        .get_extension_unique(&OID_X509_EXT_EXTENDED_KEY_USAGE)
        .map_err(invalid_data)?
        .map(|extension| Vec::<ObjectIdentifier>::from_der(extension.value))
        .transpose()
        .map_err(invalid_data)?;
    let carries_purpose = purposes.is_some_and(|purposes| purposes.contains(required));
    if !carries_purpose {
        return Err(invalid_data(format!(
            "signing certificate lacks extended key usage {required}"
        )));
    }
    Ok(())
}

#[cfg(not(feature = "acme"))]
pub(crate) fn pem_chain_to_base64_der(cert_pem: &str) -> Result<Vec<String>, StatusListError> {
    let certs = x509_parser::pem::Pem::iter_from_buffer(cert_pem.as_bytes())
        .map(|cert| {
            let pem = cert.map_err(invalid_data)?;
            if pem.label != "CERTIFICATE" {
                return Err(invalid_data(
                    "certificate chain contains a non-certificate PEM block",
                ));
            }
            let (remaining, _) =
                x509_parser::parse_x509_certificate(&pem.contents).map_err(invalid_data)?;
            if !remaining.is_empty() {
                return Err(invalid_data(
                    "certificate chain entry has trailing DER data",
                ));
            }
            Ok(BASE64_STANDARD.encode(&pem.contents))
        })
        .collect::<Result<Vec<_>, StatusListError>>()?;
    if certs.is_empty() {
        return Err(StatusListError::Backend(Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "certificate chain is empty",
        ))));
    }
    Ok(certs)
}

pub(crate) fn validate_signing_material(
    cert_pem: &str,
    signing_key_pem: &str,
) -> Result<SigningKey, StatusListError> {
    validate_signing_material_with_expiry(cert_pem, signing_key_pem).map(|(key, _)| key)
}

fn validate_signing_material_with_expiry(
    cert_pem: &str,
    signing_key_pem: &str,
) -> Result<(SigningKey, i64), StatusListError> {
    let signing_key = SigningKey::from_pem(signing_key_pem)
        .map_err(|err| StatusListError::Backend(Box::new(err)))?;
    let (_, cert_pem_block) =
        x509_parser::pem::parse_x509_pem(cert_pem.as_bytes()).map_err(invalid_data)?;
    let (_, certificate) = x509_parser::parse_x509_certificate(cert_pem_block.contents.as_ref())
        .map_err(invalid_data)?;
    // Both sides are the raw key bits, not SPKI DER, so they compare directly.
    let cert_public_key = certificate.public_key().subject_public_key.data.as_ref();
    let key_public_key = signing_key.public_key_bytes();
    if cert_public_key != key_public_key {
        return Err(StatusListError::Backend(Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "certificate public key does not match signing key",
        ))));
    }
    Ok((signing_key, certificate.validity().not_after.timestamp()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(feature = "acme"))]
    use std::path::{Path, PathBuf};
    #[cfg(not(feature = "acme"))]
    use std::sync::atomic::AtomicU64;

    #[cfg(not(feature = "acme"))]
    static NEXT_TEMP_DIR: AtomicU64 = AtomicU64::new(0);

    #[cfg(not(feature = "acme"))]
    struct TempDir {
        path: PathBuf,
    }

    #[cfg(not(feature = "acme"))]
    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "status-list-cert-test-{}-{}-{}",
                std::process::id(),
                time::OffsetDateTime::now_utc().unix_timestamp_nanos(),
                NEXT_TEMP_DIR.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            ));
            std::fs::create_dir(&path).expect("create temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    #[cfg(not(feature = "acme"))]
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    const STATUS_SIGNING_EKU: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 3, 45];

    fn status_signing_params() -> rcgen::CertificateParams {
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .expect("certificate parameters");
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::Other(
            STATUS_SIGNING_EKU.to_vec(),
        )];
        params
    }

    fn matching_cert_and_key() -> (String, String) {
        let key = rcgen::KeyPair::generate().expect("generate key");
        let cert = status_signing_params()
            .self_signed(&key)
            .expect("self-sign certificate")
            .pem();
        (cert, key.serialize_pem())
    }

    #[test]
    fn validates_matching_ec_certificate_and_key() {
        let (cert, key) = matching_cert_and_key();
        validate_signing_material(&cert, &key).expect("fixture cert/key should validate");
    }

    #[test]
    fn validates_matching_p384_certificate_and_key() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)
            .expect("generate P-384 signing key");
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .expect("certificate parameters");
        let cert = params
            .self_signed(&key)
            .expect("self-sign certificate")
            .pem();

        validate_signing_material(&cert, &key.serialize_pem())
            .expect("matching P-384 cert/key should validate");
    }

    #[test]
    fn validates_matching_ed25519_certificate_and_key() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
            .expect("generate Ed25519 signing key");
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .expect("certificate parameters");
        let cert = params
            .self_signed(&key)
            .expect("self-sign certificate")
            .pem();
        validate_signing_material(&cert, &key.serialize_pem())
            .expect("matching Ed25519 cert/key should validate");
    }

    #[test]
    fn validates_matching_rsa_certificate_and_key() {
        validate_signing_material(
            include_str!("../../test_data/gcloud_test_cert.dummy.pem"),
            include_str!("../../test_data/gcloud_test_key.dummy.pem"),
        )
        .expect("matching RSA cert/key should validate");
    }

    #[test]
    fn rejects_mismatched_certificate_and_key() {
        let err = validate_signing_material(
            include_str!("../../test_data/certs/emulator.crt"),
            include_str!("../../test_data/ec-private.pem"),
        )
        .expect_err("mismatched cert/key should fail");
        assert!(!err.to_string().contains("PRIVATE KEY"));
    }

    #[cfg(not(feature = "acme"))]
    #[test]
    fn ensure_not_expired_rejects_past_and_accepts_future() {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        ensure_not_expired(now - 1).expect_err("a past expiry must be rejected");
        ensure_not_expired(now + 3600).expect("a future expiry must be accepted");
    }

    #[cfg(not(feature = "acme"))]
    #[tokio::test]
    async fn malformed_reload_keeps_last_known_good_material() {
        let _metrics_guard = crate::utils::metrics::metrics_test_lock();
        let dir = TempDir::new();
        let cert_path = dir.path().join("tls.crt");
        let key_path = dir.path().join("tls.key");
        let (cert, key) = matching_cert_and_key();
        tokio::fs::write(&cert_path, cert)
            .await
            .expect("write cert");
        tokio::fs::write(&key_path, key).await.expect("write key");

        let provider = ReloadingCertificateProvider::from_files(
            cert_path.to_string_lossy().to_string(),
            key_path.to_string_lossy().to_string(),
            STATUS_SIGNING_EKU,
        )
        .await
        .expect("provider");
        let original_public_key = provider
            .signing_material()
            .await
            .expect("original material")
            .signing_key
            .public_key_bytes()
            .to_vec();

        tokio::fs::write(&key_path, "not a private key")
            .await
            .expect("write malformed key");
        assert!(
            provider
                .reload_from_files(
                    cert_path.to_str().expect("cert path"),
                    key_path.to_str().expect("key path")
                )
                .await
                .is_err()
        );
        assert_eq!(
            provider
                .signing_material()
                .await
                .expect("retained material")
                .signing_key
                .public_key_bytes(),
            original_public_key
        );
    }

    #[cfg(not(feature = "acme"))]
    #[tokio::test]
    async fn expired_reload_keeps_last_known_good_material() {
        let _metrics_guard = crate::utils::metrics::metrics_test_lock();
        let dir = TempDir::new();
        let cert_path = dir.path().join("statuslist.crt");
        let key_path = dir.path().join("statuslist.key");
        let (cert, key) = matching_cert_and_key();
        tokio::fs::write(&cert_path, cert)
            .await
            .expect("write cert");
        tokio::fs::write(&key_path, &key).await.expect("write key");
        let provider = ReloadingCertificateProvider::from_files(
            cert_path.to_string_lossy().to_string(),
            key_path.to_string_lossy().to_string(),
            STATUS_SIGNING_EKU,
        )
        .await
        .expect("provider");
        let original_key = provider
            .signing_material()
            .await
            .expect("material")
            .signing_key
            .public_key_bytes()
            .to_vec();
        let original_chain = provider
            .signing_material()
            .await
            .expect("material")
            .certificate_chain()
            .expect("certificate chain")
            .to_vec();

        let signing_key = rcgen::KeyPair::from_pem(&key).expect("parse key");
        let mut params = status_signing_params();
        params.not_before = time::OffsetDateTime::UNIX_EPOCH;
        params.not_after = time::OffsetDateTime::UNIX_EPOCH + time::Duration::days(1);
        let expired = params
            .self_signed(&signing_key)
            .expect("expired certificate")
            .pem();
        tokio::fs::write(&cert_path, expired)
            .await
            .expect("write expired cert");
        assert!(
            provider
                .reload_from_files(
                    cert_path.to_str().expect("cert path"),
                    key_path.to_str().expect("key path"),
                )
                .await
                .is_err()
        );
        assert_eq!(
            provider
                .signing_material()
                .await
                .expect("retained material")
                .signing_key
                .public_key_bytes(),
            original_key
        );
        assert_eq!(
            provider
                .signing_material()
                .await
                .expect("retained material")
                .certificate_chain()
                .expect("certificate chain"),
            original_chain
        );
    }

    #[cfg(not(feature = "acme"))]
    #[tokio::test]
    async fn expired_certificate_is_rejected_on_startup() {
        let _metrics_guard = crate::utils::metrics::metrics_test_lock();
        let dir = TempDir::new();
        let cert_path = dir.path().join("statuslist.crt");
        let key_path = dir.path().join("statuslist.key");
        let key = rcgen::KeyPair::generate().expect("generate key");
        let mut params = status_signing_params();
        params.not_before = time::OffsetDateTime::UNIX_EPOCH;
        params.not_after = time::OffsetDateTime::UNIX_EPOCH + time::Duration::days(1);
        let cert = params.self_signed(&key).expect("expired certificate").pem();
        tokio::fs::write(&cert_path, cert)
            .await
            .expect("write cert");
        tokio::fs::write(&key_path, key.serialize_pem())
            .await
            .expect("write key");
        assert!(
            ReloadingCertificateProvider::from_files(
                cert_path.to_string_lossy().to_string(),
                key_path.to_string_lossy().to_string(),
                STATUS_SIGNING_EKU,
            )
            .await
            .is_err()
        );
    }

    #[cfg(not(feature = "acme"))]
    #[test]
    fn filesystem_provider_updates_expiry_metric_on_reload() {
        use crate::config::{TelemetryConfig, TelemetryEnvironment};
        use crate::utils::metrics::{metrics_test_lock, setup_metrics};
        use opentelemetry_sdk::Resource;

        let _metrics_guard = metrics_test_lock();
        let registry = prometheus::Registry::new();
        let config = TelemetryConfig {
            environment: TelemetryEnvironment::Development,
            otlp_endpoint: "http://localhost:4317".to_string(),
            sampler_ratio: 1.0,
            enabled: false,
        };
        let _meter_provider = setup_metrics(
            &registry,
            &config,
            Resource::builder()
                .with_service_name("cert-file-test")
                .build(),
        )
        .expect("metrics setup");
        let gauge_value = || {
            registry
                .gather()
                .into_iter()
                .find(|family| family.name() == CERT_TIME_TO_EXPIRY_METRIC)
                .and_then(|family| {
                    family
                        .get_metric()
                        .iter()
                        .find(|metric| {
                            metric.get_label().iter().any(|label| {
                                label.name() == "otel_scope_name"
                                    && label.value() == "status-list-server"
                            })
                        })
                        .map(|metric| metric.get_gauge().value())
                })
                .expect("expiry gauge")
        };

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        runtime.block_on(async {
            let dir = TempDir::new();
            let cert_path = dir.path().join("statuslist.crt");
            let key_path = dir.path().join("statuslist.key");
            let key = rcgen::KeyPair::generate().expect("generate key");
            let now = time::OffsetDateTime::now_utc();
            let certificate = |days| {
                let mut params = status_signing_params();
                params.not_before = now - time::Duration::days(1);
                params.not_after = now + time::Duration::days(days);
                params.self_signed(&key).expect("sign certificate").pem()
            };
            tokio::fs::write(&cert_path, certificate(30))
                .await
                .expect("write certificate");
            tokio::fs::write(&key_path, key.serialize_pem())
                .await
                .expect("write key");
            let provider = ReloadingCertificateProvider::from_files(
                cert_path.to_string_lossy().to_string(),
                key_path.to_string_lossy().to_string(),
                STATUS_SIGNING_EKU,
            )
            .await
            .expect("provider");
            let first = gauge_value();
            assert!(first > 29.0 * 86_400.0);

            provider.expires_at.store(
                (now + time::Duration::days(90)).unix_timestamp(),
                Ordering::Relaxed,
            );
            let observed = gauge_value();
            assert!(observed > first + 50.0 * 86_400.0);

            tokio::fs::write(&cert_path, certificate(60))
                .await
                .expect("write renewed certificate");
            provider
                .reload_from_files(
                    cert_path.to_str().expect("cert path"),
                    key_path.to_str().expect("key path"),
                )
                .await
                .expect("reload");
            assert!(gauge_value() < observed - 20.0 * 86_400.0);
        });
    }

    #[cfg(not(feature = "acme"))]
    #[tokio::test]
    async fn filesystem_provider_stops_signing_when_active_certificate_expires() {
        let _metrics_guard = crate::utils::metrics::metrics_test_lock();
        let dir = TempDir::new();
        let cert_path = dir.path().join("tls.crt");
        let key_path = dir.path().join("tls.key");
        let (cert, key) = matching_cert_and_key();
        tokio::fs::write(&cert_path, cert)
            .await
            .expect("write cert");
        tokio::fs::write(&key_path, key).await.expect("write key");
        let provider = ReloadingCertificateProvider::from_files(
            cert_path.to_string_lossy().into_owned(),
            key_path.to_string_lossy().into_owned(),
            STATUS_SIGNING_EKU,
        )
        .await
        .expect("provider");
        provider.expires_at.store(0, Ordering::Relaxed);
        assert!(provider.signing_material().await.is_err());
    }

    #[cfg(not(feature = "acme"))]
    #[tokio::test]
    async fn successful_reload_swaps_certificate_and_key_atomically() {
        let _metrics_guard = crate::utils::metrics::metrics_test_lock();
        let dir = TempDir::new();
        let cert_path = dir.path().join("tls.crt");
        let key_path = dir.path().join("tls.key");
        let (first_cert, first_key) = matching_cert_and_key();
        let (second_cert, second_key) = matching_cert_and_key();
        tokio::fs::write(&cert_path, first_cert)
            .await
            .expect("write cert");
        tokio::fs::write(&key_path, first_key)
            .await
            .expect("write key");

        let provider = ReloadingCertificateProvider::from_files(
            cert_path.to_string_lossy().to_string(),
            key_path.to_string_lossy().to_string(),
            STATUS_SIGNING_EKU,
        )
        .await
        .expect("provider");

        tokio::fs::write(&cert_path, second_cert.clone())
            .await
            .expect("write rotated cert");
        tokio::fs::write(&key_path, second_key.clone())
            .await
            .expect("write rotated key");
        provider
            .reload_from_files(
                cert_path.to_str().expect("cert path"),
                key_path.to_str().expect("key path"),
            )
            .await
            .expect("reload");

        let material = provider.signing_material().await.expect("material");
        let expected_key = SigningKey::from_pem(&second_key).expect("second signing key");
        assert_eq!(
            material.signing_key.public_key_bytes(),
            expected_key.public_key_bytes()
        );
        assert_eq!(
            material.certificate_chain(),
            Some(
                pem_chain_to_base64_der(&second_cert)
                    .expect("chain")
                    .as_slice()
            )
        );
    }

    #[cfg(not(feature = "acme"))]
    #[tokio::test]
    async fn filesystem_provider_exports_base64_der_chain_parts() {
        let _metrics_guard = crate::utils::metrics::metrics_test_lock();
        let dir = TempDir::new();
        let cert_path = dir.path().join("tls.crt");
        let key_path = dir.path().join("tls.key");
        let (cert, key) = matching_cert_and_key();
        tokio::fs::write(&cert_path, cert.clone())
            .await
            .expect("write cert");
        tokio::fs::write(&key_path, key).await.expect("write key");

        let provider = ReloadingCertificateProvider::from_files(
            cert_path.to_string_lossy().to_string(),
            key_path.to_string_lossy().to_string(),
            STATUS_SIGNING_EKU,
        )
        .await
        .expect("provider");
        let material = provider.signing_material().await.expect("material");
        let chain = material.certificate_chain().expect("chain");
        assert_eq!(
            chain,
            pem_chain_to_base64_der(&cert).expect("b64 der").as_slice()
        );
        assert!(!chain[0].contains("BEGIN CERTIFICATE"));
    }

    #[cfg(not(feature = "acme"))]
    #[test]
    fn inline_provider_validates_at_construction() {
        let (cert, key) = matching_cert_and_key();
        assert!(InlineCertificateProvider::new(cert, key, STATUS_SIGNING_EKU).is_ok());
    }

    #[cfg(not(feature = "acme"))]
    #[test]
    fn inline_provider_rejects_mismatched_cert_and_key() {
        let (cert, _) = matching_cert_and_key();
        let (_, other_key) = matching_cert_and_key();
        assert!(InlineCertificateProvider::new(cert, other_key, STATUS_SIGNING_EKU).is_err());
    }

    #[cfg(not(feature = "acme"))]
    #[tokio::test]
    async fn inline_provider_returns_base64_der_chain() {
        let (cert, key) = matching_cert_and_key();
        let provider = InlineCertificateProvider::new(cert.clone(), key, STATUS_SIGNING_EKU)
            .expect("provider");
        let material = provider.signing_material().await.expect("material");
        let chain = material.certificate_chain().expect("chain");
        assert_eq!(
            chain,
            pem_chain_to_base64_der(&cert).expect("b64 der").as_slice()
        );
    }

    #[cfg(not(feature = "acme"))]
    fn cert_and_key_with_usages(usages: Vec<rcgen::ExtendedKeyUsagePurpose>) -> (String, String) {
        let key = rcgen::KeyPair::generate().expect("generate key");
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .expect("certificate parameters");
        params.extended_key_usages = usages;
        let cert = params
            .self_signed(&key)
            .expect("self-sign certificate")
            .pem();
        (cert, key.serialize_pem())
    }

    #[cfg(not(feature = "acme"))]
    async fn load_from_files(
        dir: &TempDir,
        cert: &str,
        key: &str,
        eku: &[u64],
    ) -> Result<ReloadingCertificateProvider, StatusListError> {
        let cert_path = dir.path().join("tls.crt");
        let key_path = dir.path().join("tls.key");
        tokio::fs::write(&cert_path, cert)
            .await
            .expect("write cert");
        tokio::fs::write(&key_path, key).await.expect("write key");
        ReloadingCertificateProvider::from_files(
            cert_path.to_string_lossy().into_owned(),
            key_path.to_string_lossy().into_owned(),
            eku,
        )
        .await
    }

    #[cfg(not(feature = "acme"))]
    #[tokio::test]
    async fn filesystem_provider_rejects_certificate_without_extended_key_usage() {
        let _metrics_guard = crate::utils::metrics::metrics_test_lock();
        let dir = TempDir::new();
        let (cert, key) = cert_and_key_with_usages(Vec::new());

        let err = load_from_files(&dir, &cert, &key, STATUS_SIGNING_EKU)
            .await
            .err()
            .expect("a leaf without the EKU must be rejected");
        let message = err.to_string();
        assert!(message.contains("lacks extended key usage 1.3.6.1.5.5.7.3.45"));
        assert!(!message.contains("BEGIN"));
    }

    #[cfg(not(feature = "acme"))]
    #[tokio::test]
    async fn filesystem_provider_rejects_certificate_with_only_other_usages() {
        use rcgen::ExtendedKeyUsagePurpose::{Any, ServerAuth};
        let _metrics_guard = crate::utils::metrics::metrics_test_lock();

        for usages in [vec![ServerAuth], vec![Any]] {
            let dir = TempDir::new();
            let (cert, key) = cert_and_key_with_usages(usages.clone());
            assert!(
                load_from_files(&dir, &cert, &key, STATUS_SIGNING_EKU)
                    .await
                    .is_err(),
                "a leaf with only {usages:?} must be rejected"
            );
        }
    }

    #[cfg(not(feature = "acme"))]
    #[tokio::test]
    async fn filesystem_provider_accepts_status_signing_among_other_usages() {
        let _metrics_guard = crate::utils::metrics::metrics_test_lock();
        let dir = TempDir::new();
        let (cert, key) = cert_and_key_with_usages(vec![
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            rcgen::ExtendedKeyUsagePurpose::Other(STATUS_SIGNING_EKU.to_vec()),
        ]);

        load_from_files(&dir, &cert, &key, STATUS_SIGNING_EKU)
            .await
            .expect("a leaf listing the EKU must be accepted");
    }

    #[cfg(not(feature = "acme"))]
    #[test]
    fn inline_provider_accepts_an_explicit_standard_eku_override() {
        let (cert, key) =
            cert_and_key_with_usages(vec![rcgen::ExtendedKeyUsagePurpose::CodeSigning]);
        assert!(InlineCertificateProvider::new(cert, key, &[1, 3, 6, 1, 5, 5, 7, 3, 3]).is_ok());
    }

    #[cfg(not(feature = "acme"))]
    #[test]
    fn inline_provider_rejects_non_certificate_chain_entries() {
        let (cert, key) = matching_cert_and_key();
        let bundle = format!("{cert}-----BEGIN OTHER-----\nAA==\n-----END OTHER-----\n");
        let error = InlineCertificateProvider::new(bundle, key, STATUS_SIGNING_EKU)
            .err()
            .expect("reject non-certificate entry");
        assert!(error.to_string().contains("non-certificate PEM block"));
    }

    #[cfg(not(feature = "acme"))]
    #[tokio::test]
    async fn filesystem_provider_checks_the_leaf_not_the_intermediate() {
        let _metrics_guard = crate::utils::metrics::metrics_test_lock();
        let dir = TempDir::new();
        let ca_key = rcgen::KeyPair::generate().expect("generate CA key");
        let mut ca_params = status_signing_params();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        let ca_cert = ca_params.self_signed(&ca_key).expect("CA certificate");
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let leaf_key = rcgen::KeyPair::generate().expect("generate leaf key");
        let leaf_params = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .expect("certificate parameters");
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &issuer)
            .expect("leaf certificate");
        let chain = format!("{}{}", leaf_cert.pem(), ca_cert.pem());

        assert!(
            load_from_files(&dir, &chain, &leaf_key.serialize_pem(), STATUS_SIGNING_EKU)
                .await
                .is_err()
        );
    }

    #[cfg(not(feature = "acme"))]
    #[tokio::test]
    async fn reload_without_extended_key_usage_keeps_last_known_good_material() {
        let _metrics_guard = crate::utils::metrics::metrics_test_lock();
        let dir = TempDir::new();
        let (cert, key) = matching_cert_and_key();
        let provider = load_from_files(&dir, &cert, &key, STATUS_SIGNING_EKU)
            .await
            .expect("provider");
        let original_chain = provider
            .signing_material()
            .await
            .expect("material")
            .certificate_chain()
            .expect("certificate chain")
            .to_vec();

        let (rotated_cert, rotated_key) = cert_and_key_with_usages(Vec::new());
        let cert_path = dir.path().join("tls.crt");
        let key_path = dir.path().join("tls.key");
        tokio::fs::write(&cert_path, rotated_cert)
            .await
            .expect("write rotated cert");
        tokio::fs::write(&key_path, rotated_key)
            .await
            .expect("write rotated key");
        assert!(
            provider
                .reload_from_files(
                    cert_path.to_str().expect("cert path"),
                    key_path.to_str().expect("key path"),
                )
                .await
                .is_err()
        );
        assert_eq!(
            provider
                .signing_material()
                .await
                .expect("retained material")
                .certificate_chain()
                .expect("certificate chain"),
            original_chain
        );
    }

    #[cfg(not(feature = "acme"))]
    #[tokio::test]
    async fn filesystem_provider_rejects_invalid_configured_eku() {
        let _metrics_guard = crate::utils::metrics::metrics_test_lock();
        let (cert, key) = matching_cert_and_key();

        for eku in [&[][..], &[9, 1][..]] {
            let dir = TempDir::new();
            assert!(
                load_from_files(&dir, &cert, &key, eku).await.is_err(),
                "configured EKU {eku:?} must be rejected"
            );
        }
    }

    #[cfg(not(feature = "acme"))]
    #[test]
    fn inline_provider_rejects_certificate_without_extended_key_usage() {
        let (cert, key) =
            cert_and_key_with_usages(vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth]);
        assert!(InlineCertificateProvider::new(cert, key, STATUS_SIGNING_EKU).is_err());
    }
}
