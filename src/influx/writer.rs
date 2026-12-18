use crate::config::InfluxConfig;
use crate::parser::ParsedReading;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::time::{sleep, Duration};
use tracing::{debug, error, info, warn};

pub fn build_influx_client(ca_cert: Option<&Path>) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder();
    if let Some(path) = ca_cert {
        let pem = std::fs::read(path).map_err(|e| {
            format!(
                "failed to read CONDUIT_INFLUX_CA_CERT {}: {e}",
                path.display()
            )
        })?;
        let certs = reqwest::Certificate::from_pem_bundle(&pem).map_err(|e| {
            format!(
                "invalid PEM certificate in CONDUIT_INFLUX_CA_CERT {}: {e}",
                path.display()
            )
        })?;
        if certs.is_empty() {
            return Err(format!(
                "no PEM certificates found in CONDUIT_INFLUX_CA_CERT {}",
                path.display()
            ));
        }
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    } else {
        builder = builder.danger_accept_invalid_certs(true);
    }
    builder
        .build()
        .map_err(|e| format!("failed to build InfluxDB HTTP client: {e}"))
}

pub struct InfluxWriter {
    tx: mpsc::Sender<ParsedReading>,
    flushed: Arc<std::sync::atomic::AtomicUsize>,
    failed: Arc<std::sync::atomic::AtomicUsize>,
}

impl InfluxWriter {
    pub fn new(config: InfluxConfig) -> Self {
        Self::try_new(config).expect("failed to initialize InfluxWriter")
    }

    pub fn try_new(config: InfluxConfig) -> Result<Self, String> {
        let client = build_influx_client(config.ca_cert.as_deref())?;
        let (tx, rx) = mpsc::channel(100_000);
        let flushed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let failed = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let f1 = flushed.clone();
        let f2 = failed.clone();

        tokio::spawn(async move {
            let mut buffer: Vec<ParsedReading> = Vec::with_capacity(config.batch_size);
            let write_url = format!(
                "{}/api/v2/write?org={}&bucket={}&precision=ns",
                config.url.trim_end_matches('/'),
                config.org,
                config.bucket,
            );
            let mut ticker = tokio::time::interval(Duration::from_millis(config.flush_interval_ms));
            let mut rx = rx;

            loop {
                tokio::select! {
                    biased;
                    reading = rx.recv() => {
                        match reading {
                            Some(r) => {
                                buffer.push(r);
                                if buffer.len() >= config.batch_size {
                                    flush(&mut buffer, &client, &write_url, &config.token, &f1, &f2).await;
                                }
                            }
                            None => {
                                if !buffer.is_empty() {
                                    flush(&mut buffer, &client, &write_url, &config.token, &f1, &f2).await;
                                }
                                break;
                            }
                        }
                    }
                    _ = ticker.tick() => {
                        if !buffer.is_empty() {
                            if buffer.len() > config.max_queue_points {
                                let excess = buffer.len() - config.max_queue_points;
                                buffer.drain(0..excess);
                                warn!("dropped {excess} oldest points (queue overflow)");
                                f2.fetch_add(excess, std::sync::atomic::Ordering::Relaxed);
                            }
                            flush(&mut buffer, &client, &write_url, &config.token, &f1, &f2).await;
                        }
                    }
                }
            }

            info!("InfluxDB writer stopped");
        });

        Ok(Self {
            tx,
            flushed,
            failed,
        })
    }

    pub fn sender(&self) -> mpsc::Sender<ParsedReading> {
        self.tx.clone()
    }

    pub fn flushed_counter(&self) -> Arc<std::sync::atomic::AtomicUsize> {
        self.flushed.clone()
    }

    pub fn failed_counter(&self) -> Arc<std::sync::atomic::AtomicUsize> {
        self.failed.clone()
    }
}

async fn flush(
    buffer: &mut Vec<ParsedReading>,
    client: &reqwest::Client,
    url: &str,
    token: &str,
    flushed: &Arc<std::sync::atomic::AtomicUsize>,
    failed: &Arc<std::sync::atomic::AtomicUsize>,
) {
    if buffer.is_empty() {
        return;
    }

    let mut body = String::with_capacity(buffer.len() * 128);
    for r in buffer.iter() {
        body.push_str(&r.to_line_protocol("p1_dongles"));
        body.push('\n');
    }

    let count = buffer.len();
    buffer.clear();

    let mut backoff = 100u64;
    let max_retries = 5;

    for retry in 0..max_retries {
        match client
            .post(url)
            .header("Authorization", format!("Token {token}"))
            .body(body.clone())
            .send()
            .await
        {
            Ok(resp) => {
                if resp.status().is_success() {
                    flushed.fetch_add(count, std::sync::atomic::Ordering::Relaxed);
                    debug!("flushed {count} points");
                    return;
                }
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                error!("InfluxDB HTTP {status}: {text}");
            }
            Err(e) => {
                error!("InfluxDB request error: {e}");
            }
        }

        if retry + 1 < max_retries {
            sleep(Duration::from_millis(backoff)).await;
            backoff = (backoff * 2).min(30_000);
        }
    }

    failed.fetch_add(count, std::sync::atomic::Ordering::Relaxed);
    error!("dropped {count} points after {max_retries} retries");
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SELF_SIGNED_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIDHzCCAgegAwIBAgIUV2ocNTsPz4Mw1j7/kMu1yDfIYmAwDQYJKoZIhvcNAQEL\n\
BQAwHzEdMBsGA1UEAwwUY29uZHVpdC11bml0LXRlc3QtY2EwHhcNMjYxMjE4MTY1\n\
MTQyWhcNMzYxMjE1MTY1MTQyWjAfMR0wGwYDVQQDDBRjb25kdWl0LXVuaXQtdGVz\n\
dC1jYTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJ/pYZxwJBRFuGTk\n\
yrd4h2E6PbPkFQNA5YGW/138wOdDTajwqkVKaj4ROqQ5ZGPBCjlt9nAC3WMripPv\n\
hqTW4iLShZp3yaYS6oyA6qgjVuPJwxQNbZ+5vaKjlcL1HX3i2xpXFT4pmBnWVHeU\n\
GzjdxTadDgqhupztgEj9/DzY/YywhCvz9iEGctGBoBdqOSCgnWjgS60/U+Tp0Fv/\n\
A7RQNTlUIF1WqQQJES2JEJiWgvDnoBN3dGl3fELr4AEsA4dslSOWPHV+dCw9dyPN\n\
k5VyVYWmmTikRQB3IIfQS3Y1mq6SOibHsgtsNbrBunC4gd5TMfAWCLYDLAZv1Lya\n\
d5CVF8UCAwEAAaNTMFEwHQYDVR0OBBYEFOE0YgcLSAt9tlpKHwdRu4oTHGmBMB8G\n\
A1UdIwQYMBaAFOE0YgcLSAt9tlpKHwdRu4oTHGmBMA8GA1UdEwEB/wQFMAMBAf8w\n\
DQYJKoZIhvcNAQELBQADggEBACBDBHXK+Bl9B0+hxfT9P7JxXpaZvbETIwhxocuK\n\
KP1+xsuQtzgntds8xowwstF34OMPgRW0RGP+cwKk1LQ7xkLjptYaSjb7dhkORwgU\n\
XlqTmzvI3SE2/w6GJb/e3kFH3kco+RTv9JsBnfrEyJs0HOJDnwlUl4zjpb86iuRa\n\
MPgXSNqPFiMA2rIHRMGSwcABOrQ3NjymGS+W5OpGTZrOl/ckgTePZj6EjzK/906o\n\
8Nor8RgLT8QEWKqiQeSXHcMBIjr1tUcL0uWY7V4rToHFxIGgPKXC6Msqr26aXRcr\n\
g861qmmpwUzYMf0tNZ0s9UvhzTWZOYadKoz6Fwwun1Hzd6Q=\n\
-----END CERTIFICATE-----\n";

    #[test]
    fn test_build_influx_client_without_ca_cert_succeeds() {
        assert!(build_influx_client(None).is_ok());
    }

    #[test]
    fn test_build_influx_client_missing_file_fails_closed() {
        let err = build_influx_client(Some(Path::new("/nonexistent/influx-ca.pem"))).unwrap_err();
        assert!(err.contains("CONDUIT_INFLUX_CA_CERT"));
    }

    #[test]
    fn test_build_influx_client_invalid_pem_fails_closed() {
        let path =
            std::env::temp_dir().join(format!("conduit-invalid-ca-{}.pem", std::process::id()));
        std::fs::write(&path, b"not-a-pem-cert").unwrap();
        let res = build_influx_client(Some(&path));
        let _ = std::fs::remove_file(&path);
        assert!(res.is_err());
    }

    #[test]
    fn test_build_influx_client_valid_pem_succeeds() {
        let path =
            std::env::temp_dir().join(format!("conduit-valid-ca-{}.pem", std::process::id()));
        std::fs::write(&path, TEST_SELF_SIGNED_CERT_PEM).unwrap();
        let res = build_influx_client(Some(&path));
        let _ = std::fs::remove_file(&path);
        assert!(res.is_ok());
    }
}
