use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct Config {
    pub tls_listener: ListenerConfig,
    pub plain_listener: Option<ListenerConfig>,
    pub auth: AuthConfig,
    pub influx: InfluxConfig,
    pub api: ApiConfig,
    pub registry: RegistryConfig,
    pub ocpp: OcppConfig,
    pub limits: LimitsConfig,
}

#[derive(Clone, Debug)]
pub struct ListenerConfig {
    pub addr: SocketAddr,
    pub cert_chain: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    pub ca_bundle: Option<PathBuf>,
    pub require_client_cert: bool,
}

#[derive(Clone, Debug)]
pub struct AuthConfig {
    pub salt: String,
    pub legacy_salt: Option<String>,
    pub allow_unregistered_fallback: bool,
}

#[derive(Clone, Debug)]
pub struct InfluxConfig {
    pub url: String,
    pub token: String,
    pub org: String,
    pub bucket: String,
    pub ca_cert: Option<PathBuf>,
    pub batch_size: usize,
    pub flush_interval_ms: u64,
    pub max_queue_points: usize,
}

#[derive(Clone, Debug)]
pub struct ApiConfig {
    pub addr: SocketAddr,
    pub admin_token: String,
    pub read_token: String,
}

#[derive(Clone, Debug)]
pub struct RegistryConfig {
    pub url: String,
    pub api_key: String,
    pub reload_interval_secs: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct OcppConfig {
    pub enabled: bool,
    pub addr: SocketAddr,
    /// Static charge point identity allowlist (`<identity>` or `<identity>:<40-hex-key>`).
    pub identities: Vec<crate::ocpp::StaticOcppIdentity>,
    pub idle_timeout_secs: u64,
    pub command_timeout_secs: u64,
    pub default_id_tag: String,
    pub firmware_probe: bool,
    pub strict_firmware_floor: bool,
    pub ignore_firmware_floor: bool,
}

#[derive(Clone, Debug)]
pub struct LimitsConfig {
    pub max_connections: usize,
    pub max_payload_bytes: usize,
    pub max_topic_depth: usize,
    pub keep_alive_grace_secs: u64,
    pub connection_timeout_secs: u64,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let tls_addr: SocketAddr = env_str("CONDUIT_TLS_ADDR", "0.0.0.0:8883")
            .parse()
            .map_err(|e| format!("CONDUIT_TLS_ADDR: {e}"))?;

        let tls_listener = ListenerConfig {
            addr: tls_addr,
            cert_chain: env_opt("CONDUIT_TLS_CERT_CHAIN").map(PathBuf::from),
            key_file: env_opt("CONDUIT_TLS_KEY_FILE").map(PathBuf::from),
            ca_bundle: env_opt("CONDUIT_TLS_CA_BUNDLE").map(PathBuf::from),
            require_client_cert: env_bool("CONDUIT_TLS_REQUIRE_CLIENT_CERT", false),
        };

        let plain_listener = if env_bool("CONDUIT_PLAIN_ENABLED", false) {
            let addr: SocketAddr = env_str("CONDUIT_PLAIN_ADDR", "0.0.0.0:1883")
                .parse()
                .map_err(|e| format!("CONDUIT_PLAIN_ADDR: {e}"))?;
            Some(ListenerConfig {
                addr,
                cert_chain: None,
                key_file: None,
                ca_bundle: None,
                require_client_cert: false,
            })
        } else {
            None
        };

        let api_addr: SocketAddr = env_str("CONDUIT_API_ADDR", "0.0.0.0:9090")
            .parse()
            .map_err(|e| format!("CONDUIT_API_ADDR: {e}"))?;

        Ok(Self {
            tls_listener,
            plain_listener,
            auth: AuthConfig {
                salt: env_str("CONDUIT_AUTH_SALT", ""),
                legacy_salt: env_opt("CONDUIT_AUTH_SALT_LEGACY"),
                allow_unregistered_fallback: env_bool("CONDUIT_ALLOW_UNREGISTERED_FALLBACK", true),
            },
            influx: InfluxConfig {
                url: env_str("CONDUIT_INFLUX_URL", ""),
                token: env_str("CONDUIT_INFLUX_TOKEN", ""),
                org: env_str("CONDUIT_INFLUX_ORG", ""),
                bucket: env_str("CONDUIT_INFLUX_BUCKET", "openwatt_test"),
                ca_cert: env_opt("CONDUIT_INFLUX_CA_CERT").map(PathBuf::from),
                batch_size: env_usize("CONDUIT_INFLUX_BATCH_SIZE", 5000),
                flush_interval_ms: env_u64("CONDUIT_INFLUX_FLUSH_MS", 500),
                max_queue_points: env_usize("CONDUIT_INFLUX_MAX_QUEUE", 500_000),
            },
            api: ApiConfig {
                addr: api_addr,
                admin_token: normalize_token(&env_str("CONDUIT_API_ADMIN_TOKEN", "")),
                read_token: normalize_token(&env_str("CONDUIT_API_READ_TOKEN", "")),
            },
            registry: RegistryConfig {
                url: env_str("CONDUIT_REGISTRY_URL", ""),
                api_key: env_str("CONDUIT_REGISTRY_API_KEY", ""),
                reload_interval_secs: env_opt("CONDUIT_REGISTRY_RELOAD_SECS")
                    .map(|s| s.parse().unwrap_or(300)),
            },
            ocpp: OcppConfig {
                enabled: env_bool("CONDUIT_OCPP_ENABLED", false),
                addr: env_str("CONDUIT_OCPP_ADDR", "127.0.0.1:8087")
                    .parse()
                    .map_err(|e| format!("CONDUIT_OCPP_ADDR: {e}"))?,
                identities: parse_ocpp_identities(&env_str("CONDUIT_OCPP_IDENTITIES", ""))?,
                idle_timeout_secs: env_u64("CONDUIT_OCPP_IDLE_TIMEOUT_SECS", 300),
                command_timeout_secs: env_u64(
                    "CONDUIT_OCPP_COMMAND_TIMEOUT_SECS",
                    crate::ocpp::commands::DEFAULT_COMMAND_TIMEOUT_SECS,
                )
                .max(1),
                default_id_tag: parse_ocpp_default_id_tag(&env_str(
                    "CONDUIT_OCPP_DEFAULT_ID_TAG",
                    crate::ocpp::commands::DEFAULT_ID_TAG,
                ))?,
                firmware_probe: env_bool("CONDUIT_OCPP_FIRMWARE_PROBE", false),
                strict_firmware_floor: env_bool("CONDUIT_OCPP_STRICT_FIRMWARE_FLOOR", false),
                ignore_firmware_floor: env_bool("CONDUIT_OCPP_IGNORE_FIRMWARE_FLOOR", false),
            },
            limits: LimitsConfig {
                max_connections: env_usize("CONDUIT_MAX_CONNECTIONS", 50_000),
                max_payload_bytes: env_usize("CONDUIT_MAX_PAYLOAD_BYTES", 65536),
                max_topic_depth: env_usize("CONDUIT_MAX_TOPIC_DEPTH", 8),
                keep_alive_grace_secs: env_u64("CONDUIT_KEEPALIVE_GRACE_SECS", 30),
                connection_timeout_secs: env_u64("CONDUIT_CONN_TIMEOUT_SECS", 10),
            },
        })
    }
}

pub(crate) fn parse_ocpp_identities(
    raw: &str,
) -> Result<Vec<crate::ocpp::StaticOcppIdentity>, String> {
    let mut out = Vec::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let entry = crate::ocpp::StaticOcppIdentity::parse_env_entry(item)
            .map_err(|e| format!("CONDUIT_OCPP_IDENTITIES: {e}"))?;
        out.push(entry);
    }
    Ok(out)
}

pub(crate) fn parse_ocpp_default_id_tag(raw: &str) -> Result<String, String> {
    if crate::ocpp::commands::is_valid_id_tag(raw) {
        Ok(raw.to_string())
    } else {
        Err(
            "CONDUIT_OCPP_DEFAULT_ID_TAG: invalid id_tag: must be 1..=20 printable ASCII chars"
                .into(),
        )
    }
}

pub(crate) fn normalize_token(raw: &str) -> String {
    raw.trim().to_string()
}

fn env_str(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn env_opt(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.is_empty())
}

fn env_bool(key: &str, default: bool) -> bool {
    match std::env::var(key) {
        Ok(v) => {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                default
            } else {
                trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
            }
        }
        Err(_) => default,
    }
}

fn env_usize(key: &str, default: usize) -> usize {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_token_trims_and_handles_whitespace_only() {
        assert_eq!(normalize_token(""), "");
        assert_eq!(normalize_token("   "), "");
        assert_eq!(normalize_token("\t\r\n "), "");
        assert_eq!(normalize_token("secret\n"), "secret");
        assert_eq!(normalize_token("  read-tok\r\n"), "read-tok");
        assert_eq!(normalize_token("mid space"), "mid space");
    }

    #[test]
    fn test_config_from_env_trims_api_tokens() {
        let prev_admin = std::env::var("CONDUIT_API_ADMIN_TOKEN").ok();
        let prev_read = std::env::var("CONDUIT_API_READ_TOKEN").ok();

        std::env::set_var("CONDUIT_API_ADMIN_TOKEN", "  admin-secret\r\n");
        std::env::set_var("CONDUIT_API_READ_TOKEN", "\tread-secret\n");
        let cfg = Config::from_env().expect("Config::from_env should succeed");
        assert_eq!(cfg.api.admin_token, "admin-secret");
        assert_eq!(cfg.api.read_token, "read-secret");

        std::env::set_var("CONDUIT_API_ADMIN_TOKEN", "   \n");
        std::env::set_var("CONDUIT_API_READ_TOKEN", "\t\r\n");
        let cfg_ws = Config::from_env().expect("Config::from_env should succeed");
        assert!(cfg_ws.api.admin_token.is_empty());
        assert!(cfg_ws.api.read_token.is_empty());

        std::env::remove_var("CONDUIT_API_ADMIN_TOKEN");
        std::env::remove_var("CONDUIT_API_READ_TOKEN");
        let cfg_unset = Config::from_env().expect("Config::from_env should succeed");
        assert!(cfg_unset.api.admin_token.is_empty());
        assert!(cfg_unset.api.read_token.is_empty());

        match prev_admin {
            Some(v) => std::env::set_var("CONDUIT_API_ADMIN_TOKEN", v),
            None => std::env::remove_var("CONDUIT_API_ADMIN_TOKEN"),
        }
        match prev_read {
            Some(v) => std::env::set_var("CONDUIT_API_READ_TOKEN", v),
            None => std::env::remove_var("CONDUIT_API_READ_TOKEN"),
        }
    }

    #[test]
    fn test_config_from_env_dual_salt_fallback_and_ca_cert() {
        let prev_legacy = std::env::var_os("CONDUIT_AUTH_SALT_LEGACY");
        let prev_fallback = std::env::var_os("CONDUIT_ALLOW_UNREGISTERED_FALLBACK");
        let prev_ca = std::env::var_os("CONDUIT_INFLUX_CA_CERT");

        std::env::remove_var("CONDUIT_AUTH_SALT_LEGACY");
        std::env::remove_var("CONDUIT_ALLOW_UNREGISTERED_FALLBACK");
        std::env::remove_var("CONDUIT_INFLUX_CA_CERT");
        let cfg_default = Config::from_env().expect("Config::from_env default");
        assert!(cfg_default.auth.legacy_salt.is_none());
        assert!(cfg_default.auth.allow_unregistered_fallback);
        assert!(cfg_default.influx.ca_cert.is_none());

        std::env::set_var("CONDUIT_AUTH_SALT_LEGACY", "old-salt");
        std::env::set_var("CONDUIT_ALLOW_UNREGISTERED_FALLBACK", "false");
        std::env::set_var("CONDUIT_INFLUX_CA_CERT", "/etc/conduit/influx-ca.pem");
        let cfg_set = Config::from_env().expect("Config::from_env set");
        assert_eq!(cfg_set.auth.legacy_salt.as_deref(), Some("old-salt"));
        assert!(!cfg_set.auth.allow_unregistered_fallback);
        assert_eq!(
            cfg_set.influx.ca_cert,
            Some(PathBuf::from("/etc/conduit/influx-ca.pem"))
        );

        std::env::set_var("CONDUIT_AUTH_SALT_LEGACY", "");
        std::env::set_var("CONDUIT_ALLOW_UNREGISTERED_FALLBACK", "0");
        let cfg_zero = Config::from_env().expect("Config::from_env zero");
        assert!(cfg_zero.auth.legacy_salt.is_none());
        assert!(!cfg_zero.auth.allow_unregistered_fallback);

        std::env::set_var("CONDUIT_ALLOW_UNREGISTERED_FALLBACK", "");
        let cfg_empty_fb = Config::from_env().expect("Config::from_env empty fallback");
        assert!(cfg_empty_fb.auth.allow_unregistered_fallback);

        match prev_legacy {
            Some(v) => std::env::set_var("CONDUIT_AUTH_SALT_LEGACY", v),
            None => std::env::remove_var("CONDUIT_AUTH_SALT_LEGACY"),
        }
        match prev_fallback {
            Some(v) => std::env::set_var("CONDUIT_ALLOW_UNREGISTERED_FALLBACK", v),
            None => std::env::remove_var("CONDUIT_ALLOW_UNREGISTERED_FALLBACK"),
        }
        match prev_ca {
            Some(v) => std::env::set_var("CONDUIT_INFLUX_CA_CERT", v),
            None => std::env::remove_var("CONDUIT_INFLUX_CA_CERT"),
        }
    }

    #[test]
    fn test_parse_ocpp_identities_and_defaults() {
        let key40 = "0123456789abcdef0123456789abcdef01234567";
        let parsed = parse_ocpp_identities(&format!("SN1, SN2:{key40} ,")).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].identity, "SN1");
        assert!(parsed[0].auth_key.is_none());
        assert_eq!(parsed[1].identity, "SN2");
        assert_eq!(
            parsed[1].auth_key.as_ref().map(|k| k.as_slice()),
            Some(key40.as_bytes())
        );

        // Invalid key length fails closed.
        assert!(parse_ocpp_identities("SN2:short").is_err());
        // Invalid identity fails closed.
        assert!(parse_ocpp_identities("bad/id").is_err());

        // Verify loopback-only default and disabled-by-default.
        let cfg = Config::from_env().expect("Config::from_env");
        assert!(!cfg.ocpp.enabled);
        assert_eq!(cfg.ocpp.addr.to_string(), "127.0.0.1:8087");
        assert_eq!(cfg.ocpp.command_timeout_secs, 10);
        assert_eq!(cfg.ocpp.default_id_tag, "openwatt");
        assert!(!cfg.ocpp.firmware_probe);
        assert!(!cfg.ocpp.strict_firmware_floor);
        assert!(!cfg.ocpp.ignore_firmware_floor);
    }

    #[test]
    fn test_parse_ocpp_default_id_tag_validation() {
        assert_eq!(parse_ocpp_default_id_tag("openwatt").unwrap(), "openwatt");
        assert_eq!(
            parse_ocpp_default_id_tag("OW-RFID-012345678901").unwrap(),
            "OW-RFID-012345678901"
        );
        for bad in [
            "",
            "123456789012345678901",
            "bad\ntag",
            "bad\x00tag",
            "café",
        ] {
            assert!(
                parse_ocpp_default_id_tag(bad).is_err(),
                "expected invalid id_tag: {bad:?}"
            );
        }
    }
}
