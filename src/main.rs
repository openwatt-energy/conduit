use conduitd::api;
use conduitd::auth;
use conduitd::config;
use conduitd::influx;
use conduitd::mqtt;
use std::sync::Arc;
use tracing::info;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "conduitd=info".into()))
        .init();

    let config = config::Config::from_env()?;
    info!("ow-mqtt v{} starting", env!("CARGO_PKG_VERSION"));

    let auth = match auth::CompositeAuth::from_config(&config.auth) {
        Ok(auth) => Arc::new(auth),
        Err(e) => {
            tracing::error!("failed to load static device credentials: {e}");
            return Err(e.into());
        }
    };
    if config.auth.legacy_salt.is_some() {
        info!("dual-SALT authentication enabled (CONDUIT_AUTH_SALT_LEGACY configured)");
    }
    if !config.auth.allow_unregistered_fallback {
        info!("unregistered P1 fallback disabled (CONDUIT_ALLOW_UNREGISTERED_FALLBACK=false)");
    }

    // Load initial registry from openwatt.eu if URL is configured
    if !config.registry.url.is_empty() {
        load_registry(&config.registry, &auth).await;
        if let Some(interval) = config.registry.reload_interval_secs {
            let auth = auth.clone();
            let reg_config = config.registry.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(tokio::time::Duration::from_secs(interval));
                loop {
                    tick.tick().await;
                    load_registry(&reg_config, &auth).await;
                }
            });
        }
    }

    if let Some(ref ca_cert) = config.influx.ca_cert {
        info!("InfluxDB TLS CA pinning enabled ({})", ca_cert.display());
    }
    let influx = match influx::writer::InfluxWriter::try_new(config.influx.clone()) {
        Ok(writer) => writer,
        Err(e) => {
            tracing::error!("failed to initialize InfluxDB writer: {e}");
            return Err(e.into());
        }
    };

    let command_subscribers: Arc<
        tokio::sync::RwLock<
            std::collections::HashMap<
                String,
                tokio::sync::mpsc::UnboundedSender<mqtt::protocol::Packet>,
            >,
        >,
    > = Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new()));

    let stats = mqtt::server::ServerStats::new();

    // Spawn MQTT TLS listener
    {
        let auth = auth.clone();
        let influx_tx = influx.sender();
        let cmd_subs = command_subscribers.clone();
        let stats = stats.clone();
        let limits = config.limits.clone();
        let addr = config.tls_listener.addr;

        tokio::spawn(async move {
            if let Err(e) =
                mqtt::server::run_tcp_listener(addr, auth, influx_tx, cmd_subs, stats, limits).await
            {
                tracing::error!("MQTT listener error: {e}");
            }
        });
    }

    // Spawn plain MQTT listener if enabled
    if let Some(ref plain) = config.plain_listener {
        let auth = auth.clone();
        let influx_tx = influx.sender();
        let cmd_subs = command_subscribers.clone();
        let stats = stats.clone();
        let limits = config.limits.clone();
        let addr = plain.addr;

        tokio::spawn(async move {
            if let Err(e) =
                mqtt::server::run_tcp_listener(addr, auth, influx_tx, cmd_subs, stats, limits).await
            {
                tracing::error!("plain MQTT listener error: {e}");
            }
        });
    }

    let ocpp_identities = Arc::new(conduitd::ocpp::IdentityRegistry::with_static_entries(
        Some(auth.clone()),
        config.ocpp.identities.clone(),
    ));
    let ocpp_sessions = conduitd::ocpp::commands::OcppSessionRegistry::new(
        std::time::Duration::from_secs(config.ocpp.command_timeout_secs),
        Some(ocpp_identities.clone()),
    );

    // Spawn OCPP 1.6-J Central System listener if enabled
    if config.ocpp.enabled {
        let registry = (*ocpp_identities).clone();
        let sessions = ocpp_sessions.clone();
        let influx_tx = influx.sender();
        let addr = config.ocpp.addr;
        let options = conduitd::ocpp::listener::OcppListenerOptions {
            idle_timeout_secs: config.ocpp.idle_timeout_secs,
            firmware_probe: config.ocpp.firmware_probe,
            firmware_floor_policy: conduitd::ocpp::autel::FirmwareFloorPolicy {
                strict: config.ocpp.strict_firmware_floor,
                ignore_floor: config.ocpp.ignore_firmware_floor,
            },
            default_id_tag: config.ocpp.default_id_tag,
        };

        tokio::spawn(async move {
            if let Err(e) = conduitd::ocpp::listener::run_ocpp_listener(
                addr, registry, sessions, influx_tx, options,
            )
            .await
            {
                tracing::error!("OCPP listener error: {e}");
            }
        });
    }

    // HTTP API token diagnostics (never log token values or prefixes)
    if config.api.admin_token.is_empty() {
        tracing::warn!(
            "CONDUIT_API_ADMIN_TOKEN is unset or empty; admin/write endpoints will fail closed (401)"
        );
    }
    if !config.api.admin_token.is_empty()
        && auth::constant_time_eq(
            config.api.admin_token.as_bytes(),
            config.api.read_token.as_bytes(),
        )
    {
        tracing::warn!(
            "CONDUIT_API_READ_TOKEN equals CONDUIT_API_ADMIN_TOKEN; read/write separation is disabled"
        );
    }
    if !config.api.read_token.is_empty() {
        info!("API read-only token configured");
    }

    // HTTP API
    let api_state = api::AppState {
        stats: stats.clone(),
        influx_flushed: influx.flushed_counter(),
        influx_failed: influx.failed_counter(),
        auth,
        command_subs: command_subscribers,
        ocpp_sessions,
        registry_config: config.registry,
        admin_token: config.api.admin_token,
        read_token: config.api.read_token,
        limits: config.limits,
        uptime: std::time::Instant::now(),
        tls_enabled: true,
        plain_enabled: config.plain_listener.is_some(),
    };

    let app = api::router(api_state);
    let listener = tokio::net::TcpListener::bind(config.api.addr).await?;
    info!("API listening on {}", config.api.addr);
    axum::serve(listener, app).await?;

    Ok(())
}

async fn load_registry(config: &config::RegistryConfig, auth: &auth::CompositeAuth) {
    let client = reqwest::Client::new();
    match client
        .get(&config.url)
        .header("Authorization", format!("Bearer {}", config.api_key))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            if let Ok(json) = resp.json::<serde_json::Value>().await {
                match auth::registry::parse_registry_json(&json) {
                    Ok(entries) => {
                        info!("loaded {} devices from registry", entries.len());
                        auth.update_registry(entries);
                    }
                    Err(e) => {
                        tracing::warn!("registry JSON invalid: {e}");
                    }
                }
            }
        }
        Ok(resp) => {
            tracing::warn!("registry fetch HTTP {}", resp.status());
        }
        Err(e) => {
            tracing::warn!("registry fetch failed: {e}");
        }
    }
}
