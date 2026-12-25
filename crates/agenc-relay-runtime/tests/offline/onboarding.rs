//! What a relay hands to its users: `arcd print-onboarding` and `arcd account-invite create`.

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agenc_relay_auth::AccountCreationInvite;
use agenc_relay_config::{DnsName, OnboardingDescriptor};
use agenc_relay_crypto::InvitationKey;
use agenc_relay_runtime::offline::{
    InitRequest, MAX_INVITATION_LIFETIME, PublicEndpoint, check_relay, create_invitation,
    describe_relay, initialize_node, render_onboarding,
};
use agenc_relay_types::{ServerName, UtcSecond};

use crate::support::{
    TestResult, TestRoot, config, coordinator, edge, edit, new_coordinator, refusal, run_database,
};

const HOUR: Duration = Duration::from_hours(1);

fn now() -> TestResult<UtcSecond> {
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    Ok(UtcSecond::from_unix_seconds(seconds))
}

#[test]
fn the_descriptor_has_all_that_a_client_needs_and_no_secret() -> TestResult {
    let root = TestRoot::create()?;
    let config_file = new_coordinator(&root, "relay")?;
    // The relay may run, and nobody needs its keys for this.
    let relay = run_database(&config_file)?;
    let config = config(&config_file)?;
    fs::rename(root.path("relay/data/keys"), root.path("keys"))?;
    let text = render_onboarding(&config_file)?;
    fs::rename(root.path("keys"), root.path("relay/data/keys"))?;
    relay.shutdown()?;

    let descriptor = OnboardingDescriptor::parse(&text)?;
    assert_eq!(descriptor.network_id, config.network.network_id);
    assert_eq!(descriptor.server_name, config.server.name);
    assert_eq!(
        descriptor.account_service_public_key,
        config.accounts.account_service_public_key
    );
    let endpoint = descriptor.dns.ok_or("no address")?;
    assert_eq!(
        (endpoint.name.as_str(), endpoint.port),
        ("relay.example", 6697)
    );
    let pin = endpoint.tls_spki_sha256.ok_or("no pin")?;
    let identity = describe_relay(&config_file)?.to_string();
    let pin = agenc_relay_config::encode_base64url(&pin);
    assert!(identity.contains(&format!("listener.public-tls.tls-pin={pin}\n")));
    Ok(())
}

#[test]
fn a_relay_without_a_domain_is_reached_at_its_address() -> TestResult {
    let root = TestRoot::create()?;
    let address = ServerName::parse("192.0.2.7")?;
    let request = InitRequest {
        public: Some(PublicEndpoint {
            dns_name: DnsName::from(&address),
            listen: (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 7001).into(),
        }),
        server_name: address,
        ..coordinator(&root, "relay")?
    };
    initialize_node(&request)?;
    let text = render_onboarding(&request.config_file)?;
    assert!(text.contains("\ndns-endpoint=192.0.2.7:7001\n"), "{text}");
    OnboardingDescriptor::parse(&text)?;
    Ok(())
}

#[test]
fn a_relay_without_an_address_has_no_descriptor() -> TestResult {
    let root = TestRoot::create()?;
    let request = InitRequest {
        public: None,
        onion: true,
        ..coordinator(&root, "relay")?
    };
    initialize_node(&request)?;
    let message = refusal(render_onboarding(&request.config_file))?;
    assert!(message.contains("onion_address"), "{message}");
    let message = refusal(create_invitation(&request.config_file, HOUR).map(drop))?;
    assert!(message.contains("onion_address"), "{message}");

    // It has one as soon as the address of the onion service is filled in.
    let onion = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion";
    for (old, new) in [
        (
            "# onion_address = \"<56 characters>.onion\"",
            format!("onion_address = \"{onion}\""),
        ),
        ("# onion_port", "onion_port".to_owned()),
        ("# onion_tls_spki", "onion_tls_spki".to_owned()),
    ] {
        edit(&request.config_file, old, &new)?;
    }
    check_relay(&request.config_file)?;
    let descriptor = OnboardingDescriptor::parse(&render_onboarding(&request.config_file)?)?;
    let endpoint = descriptor.onion.ok_or("no address")?;
    assert_eq!((endpoint.address.as_str(), endpoint.port), (onion, 6697));
    create_invitation(&request.config_file, HOUR)?;
    Ok(())
}

#[test]
fn an_invitation_is_one_text_with_everything_in_it() -> TestResult {
    let root = TestRoot::create()?;
    let config_file = new_coordinator(&root, "relay")?;
    let before = now()?;
    let text = create_invitation(&config_file, HOUR)?;
    let (invitation, descriptor) = AccountCreationInvite::from_text(&text)?;
    assert_eq!(descriptor, render_onboarding(&config_file)?);

    let key: [u8; 32] = fs::read(root.path("relay/data/keys/invitation.key"))?
        .as_slice()
        .try_into()?;
    let network = config(&config_file)?.network.network_id;
    invitation.verify(&InvitationKey::from_bytes(key), network, now()?)?;
    let lifetime = invitation.expires_at().get() - invitation.not_before().get();
    assert_eq!(lifetime, HOUR.as_secs());
    assert!((before..=now()?).contains(&invitation.not_before()));

    let another = create_invitation(&config_file, HOUR)?;
    let (another, _) = AccountCreationInvite::from_text(&another)?;
    assert_ne!(another.invite_id(), invitation.invite_id());
    Ok(())
}

#[test]
fn an_invitation_lasts_a_second_to_thirty_days() -> TestResult {
    let root = TestRoot::create()?;
    let config_file = new_coordinator(&root, "relay")?;
    for lifetime in [Duration::from_secs(1), MAX_INVITATION_LIFETIME] {
        create_invitation(&config_file, lifetime)?;
    }
    for lifetime in [
        Duration::ZERO,
        MAX_INVITATION_LIFETIME + Duration::from_secs(1),
        Duration::MAX,
    ] {
        let message = refusal(create_invitation(&config_file, lifetime).map(drop))?;
        assert!(message.starts_with("--expires-in: "), "{message}");
    }
    Ok(())
}

#[test]
fn only_a_coordinator_that_takes_new_accounts_invites() -> TestResult {
    let root = TestRoot::create()?;
    let config_file = new_coordinator(&root, "coordinator")?;
    let request = edge(&root, "edge", &config_file)?;
    initialize_node(&request)?;
    let message = refusal(create_invitation(&request.config_file, HOUR).map(drop))?;
    assert!(message.contains("on the coordinator"), "{message}");

    edit(
        &config_file,
        "registration = \"invite\"",
        "registration = \"closed\"",
    )?;
    let message = refusal(create_invitation(&config_file, HOUR).map(drop))?;
    assert!(message.contains("accounts.registration"), "{message}");
    Ok(())
}

#[test]
fn a_missing_invitation_key_is_named() -> TestResult {
    let root = TestRoot::create()?;
    let config_file = new_coordinator(&root, "relay")?;
    fs::remove_file(root.path("relay/data/keys/invitation.key"))?;
    let message = refusal(create_invitation(&config_file, HOUR).map(drop))?;
    assert!(
        message.contains("accounts.invitation_key_file"),
        "{message}"
    );
    assert!(message.contains("does not exist"), "{message}");
    Ok(())
}
