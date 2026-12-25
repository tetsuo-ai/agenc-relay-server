//! A network made with the commands that an operator runs, and changed only
//! where they say so.

use std::ffi::OsString;
use std::path::Path;

use agenc_relay_auth::{AccountAnswer, AccountCreationInvite, CreationRefusal};
use agenc_relay_types::ServerId;

use super::{line_value, printed};
use crate::support::{
    ArcClient, Member, Network, NewAccount, NodeFixture, TestResult, TestRoot, arcd,
    create_directory, failure, login_session, login_when_available, peer_record,
    protected_path_text, reserve_loopback_address, run_network_on, write_private,
};

/// Runs one `arcd` command and returns its standard output.
fn run(arguments: &[&str]) -> TestResult<String> {
    printed(arcd().args(arguments).output()?)
}

/// The output of `arcd <command> --config <file>` for a node.
fn describe(command: &[&str], node: &NodeFixture) -> TestResult<String> {
    let config = protected_path_text(&node.config_path)?;
    run(&[command, &["--config", config]].concat())
}

/// What an edge needs of its coordinator.
struct Coordinator<'a> {
    /// The output of `arcd print-onboarding`.
    descriptor: &'a str,
    server_id: ServerId,
}

/// Makes a node with `arcd init`.
fn initialize(
    name: &'static str,
    coordinator: Option<&Coordinator<'_>>,
) -> TestResult<NodeFixture> {
    let root = TestRoot::create()?;
    let etc = root.path().join("etc");
    create_directory(&etc, 0o700)?;
    let config = etc.join("config.toml");
    let operator_key = etc.join("operator.key");
    let listen = reserve_loopback_address()?.to_string();
    let dns_name = format!("{name}.client");
    let data = root.path().join("data");
    let runtime = root.path().join("run");
    let options: [(&str, &Path); 9] = [
        ("--config", &config),
        ("--profile", Path::new("public")),
        ("--listen", Path::new(&listen)),
        ("--server-name", Path::new(name)),
        ("--dns-name", Path::new(&dns_name)),
        ("--display-name", Path::new("FixtureNode")),
        ("--data-dir", &data),
        ("--runtime-dir", &runtime),
        ("--operator-signing-key-file", &operator_key),
    ];
    let mut command = arcd();
    command.arg("init");
    for (option, value) in options {
        command.arg(option).arg(value);
    }
    if let Some(coordinator) = coordinator {
        let descriptor = etc.join("coordinator.txt");
        write_private(&descriptor, coordinator.descriptor.as_bytes())?;
        command
            .arg("--coordinator-descriptor")
            .arg(descriptor)
            .arg("--coordinator-server-id")
            .arg(OsString::from(coordinator.server_id.to_base64url()));
    }
    printed(command.output()?)?;
    NodeFixture::open(root, name, &config, &operator_key)
}

/// A coordinator with two edges, joined as the receipts of the edges say.
fn provision() -> TestResult<Network> {
    let coordinator = initialize("core.test", None)?;
    let descriptor = describe(&["print-onboarding"], &coordinator)?;
    let identity = describe(&["identity"], &coordinator)?;
    let source = Coordinator {
        descriptor: &descriptor,
        server_id: ServerId::parse(line_value(&identity, "server-id")?)?,
    };
    let edge_a = initialize("edge-a.test", Some(&source))?;
    let edge_b = initialize("edge-b.test", Some(&source))?;
    for edge in [&edge_a, &edge_b] {
        coordinator.add_peer(&peer_record(&describe(&["identity"], edge)?)?)?;
    }
    let address = reserve_loopback_address()?;
    coordinator.accept_edges(address)?;
    let record = peer_record(&describe(&["identity"], &coordinator)?)?;
    for edge in [&edge_a, &edge_b] {
        edge.join_coordinator(&record)?;
    }
    Ok(Network {
        coordinator,
        edge_a,
        edge_b,
    })
}

/// Asks for a new account on a new connection.
fn request_account(
    fixture: &NodeFixture,
    login: &str,
    invitation: Option<AccountCreationInvite>,
) -> TestResult<AccountAnswer> {
    let mut client = ArcClient::connect(fixture)?;
    client.negotiate_sasl()?;
    let account = NewAccount {
        login,
        root: [0; 32],
        invitation,
    };
    client.request_account(fixture, account)
}

/// An invitation of the coordinator makes one account, on an edge too, and
/// the account logs in on every node, also after a crash.
#[test]
fn a_network_made_with_arcd_links_and_takes_invited_accounts() -> TestResult {
    const INVITED: &str = "invited-account";
    run_network_on(&provision()?, |network, nodes| {
        let text = describe(&["account-invite", "create"], &network.coordinator)?;
        let descriptor = describe(&["print-onboarding"], &network.coordinator)?;
        assert!(text.ends_with(&descriptor), "{text}");
        let invitation =
            || -> TestResult<_> { Ok(Some(AccountCreationInvite::from_text(&text)?.0)) };
        let edge = &network.edge_a;
        assert!(matches!(
            request_account(edge, INVITED, None)?,
            AccountAnswer::CreationRefused(CreationRefusal::Invitation)
        ));
        let AccountAnswer::Created(account) = request_account(edge, INVITED, invitation()?)? else {
            return Err(failure("the invitation made no account"));
        };
        assert!(matches!(
            request_account(&network.edge_b, "second-account", invitation()?)?,
            AccountAnswer::CreationRefused(CreationRefusal::Invitation)
        ));
        for member in Member::ALL {
            login_session(network.node(member), "invited", INVITED, account)?.quit("seen")?;
        }
        nodes.daemon(Member::EdgeA).kill()?;
        nodes.start_member(network, Member::EdgeA)?;
        login_when_available(edge, account, "returning", INVITED)?.quit("seen")
    })
}
