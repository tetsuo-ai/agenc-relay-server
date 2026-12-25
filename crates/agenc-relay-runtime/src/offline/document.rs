//! The configuration of a new relay.

use agenc_relay_config::{
    Config, InitValues, NodeRole, OperatorTemplate, PathResolver, PublicListener, ValidationDepth,
    render_template,
};

use super::OfflineError;
use super::init::{InitRequest, InitRole, NewIdentity};
use super::keys::{NewKeys, tls_pin};

/// Writes the document, and reads it back as the relay will.
pub(super) fn render_document(
    request: &InitRequest,
    identity: &NewIdentity,
    keys: &NewKeys,
) -> Result<(String, Config), OfflineError> {
    let values = values(request, identity, keys)?;
    render_template(&values)
        .and_then(|document| {
            Config::parse_text(&document, &PathResolver::none(), ValidationDepth::Document)
                .map(|config| (document, config))
        })
        .map_err(|report| OfflineError::configuration(&request.config_file, &report))
}

fn values(
    request: &InitRequest,
    identity: &NewIdentity,
    keys: &NewKeys,
) -> Result<InitValues, OfflineError> {
    let public = match (&request.public, &keys.client_tls) {
        (Some(endpoint), Some(key)) => Some(PublicListener {
            dns_name: endpoint.dns_name.clone(),
            bind: endpoint.listen,
            tls_spki_sha256: tls_pin(key)?,
        }),
        _ => None,
    };
    Ok(InitValues {
        network_id: identity.network_id,
        server_id: identity.server_id,
        role: match request.role {
            InitRole::Coordinator => NodeRole::Coordinator,
            InitRole::Edge { .. } => NodeRole::Edge,
        },
        coordinator_server_id: identity.coordinator_server_id,
        server_name: request.server_name.clone(),
        display_name: request.display_name.clone(),
        data_dir: request.data_dir.clone(),
        runtime_dir: request.runtime_dir.clone(),
        public,
        onion_tls_spki_sha256: keys.onion_tls.as_deref().map(tls_pin).transpose()?,
        account_service_public_key: identity.account_service.clone(),
        operator: OperatorTemplate {
            // Whoever makes the relay is its first operator.
            local_uid: rustix::process::geteuid().as_raw(),
            operator_id: identity.operator_id,
            signing_key_fingerprint: keys.operator_signing.public_key().fingerprint(),
        },
    })
}
