//! What an account reads about itself with `ACCT SETTINGS`, the same on
//! every node its sessions are on.

use agenc_relay_types::{AccountId, AccountRandomId};

use super::{
    ArcClient, NodeFixture, TestResult, account_session, failure, login_session, negotiated,
    provision_account,
};

const LOGIN: &str = "settings-account";
/// More contacts than one page of a reply has lines.
const MANY_CONTACTS: u32 = 600;
/// What one session adds, within the burst of its command rate.
const CONTACTS_PER_SESSION: usize = 150;
/// How many commands wait for their receipts at once.
const PIPELINED: usize = 16;

/// The ID of a contact; higher numbers do not have higher IDs.
fn contact(number: u32) -> String {
    let scattered = number.wrapping_mul(0x9e37_79b1).to_be_bytes();
    let mut random = [0; 16];
    random.as_chunks_mut().0.fill(scattered);
    AccountId::from_random(AccountRandomId::from_bytes(random)).to_text()
}

impl ArcClient {
    fn change_account(&mut self, command: &str) -> TestResult {
        self.send(command)?;
        self.expect_account_updated(command)
    }

    fn expect_account_updated(&mut self, command: &str) -> TestResult {
        let receipt = self.read_reply("account setting receipt")?;
        if receipt.ends_with(" NOTE ACCT UPDATED :Account setting updated") {
            Ok(())
        } else {
            Err(failure(format!("{command} was refused: {receipt}")))
        }
    }

    /// Reads the one labeled answer to `ACCT SETTINGS`, a line that carries
    /// the label or a batch that does, and returns what follows `NOTE ACCT`.
    fn labeled_settings(&mut self, node: &NodeFixture, label: &str) -> TestResult<Vec<String>> {
        self.send(&format!("@label={label} ACCT SETTINGS"))?;
        let first = self.read_reply("labeled settings")?;
        let first = first
            .strip_prefix(&format!("@label={label} "))
            .ok_or_else(|| failure(format!("not the labeled answer: {first}")))?;
        let batch = first
            .strip_prefix(&format!(":{} BATCH +", node.name))
            .and_then(|opening| opening.strip_suffix(" labeled-response"));
        let Some(batch) = batch else {
            return Ok(vec![account_note(node, first)?]);
        };
        let tag = format!("@batch={batch} ");
        let closing = format!(":{} BATCH -{batch}", node.name);
        let mut notes = Vec::new();
        loop {
            let line = self.read_reply("line of the batch")?;
            if line == closing {
                return Ok(notes);
            }
            let line = line
                .strip_prefix(&tag)
                .ok_or_else(|| failure(format!("not in the batch: {line}")))?;
            notes.push(account_note(node, line)?);
        }
    }

    /// Requires `expected` as the only answer to one labeled request.
    fn expect_settings(
        &mut self,
        node: &NodeFixture,
        label: &str,
        expected: &[&str],
    ) -> TestResult {
        assert_eq!(self.labeled_settings(node, label)?, expected, "{label}");
        assert_eq!(self.drain()?, Vec::<String>::new(), "{label}");
        Ok(())
    }
}

fn account_note(node: &NodeFixture, line: &str) -> TestResult<String> {
    line.strip_prefix(&format!(":{} NOTE ACCT ", node.name))
        .map(str::to_owned)
        .ok_or_else(|| failure(format!("not a note about the account: {line}")))
}

/// A new account reads its settings, changes each of them and reads them
/// again after every change; another of its sessions reads the same.
pub(crate) fn exercise_account_settings(node: &NodeFixture) -> TestResult {
    let (mut client, account) = account_session(node, "Keeper", LOGIN)?;
    client.expect_settings(
        node,
        "fresh",
        &["SETTINGS * PRIVATE DENY ALLOW :Account settings"],
    )?;
    for (label, command, settings) in [
        ("label", "ACCT LABEL Kestrel", "Kestrel PRIVATE DENY ALLOW"),
        (
            "presence",
            "ACCT PRESENCE PUBLIC",
            "Kestrel PUBLIC DENY ALLOW",
        ),
        (
            "repeated",
            "ACCT PRESENCE PUBLIC",
            "Kestrel PUBLIC DENY ALLOW",
        ),
        (
            "guests",
            "ACCT GUEST-DM ALLOW",
            "Kestrel PUBLIC ALLOW ALLOW",
        ),
        (
            "senders",
            "ACCT DIRECT-MESSAGES CONTACTS",
            "Kestrel PUBLIC ALLOW CONTACTS",
        ),
    ] {
        client.change_account(command)?;
        client.expect_settings(
            node,
            label,
            &[&format!("SETTINGS {settings} :Account settings")],
        )?;
    }

    let mut contacts = [contact(1), contact(2)];
    contacts.sort();
    let [first, second] = contacts;
    for command in [
        "ACCT NICK RESERVE Zeta",
        "ACCT NICK RESERVE alpha",
        &format!("ACCT CONTACT ADD {second}"),
        &format!("ACCT CONTACT ADD {first}"),
    ] {
        client.change_account(command)?;
    }
    let listed = [
        "SETTINGS Kestrel PUBLIC ALLOW CONTACTS :Account settings",
        "NICKNAME alpha :Reserved nickname",
        "NICKNAME Zeta :Reserved nickname",
        &format!("CONTACT {first} :Contact"),
        &format!("CONTACT {second} :Contact"),
    ];
    client.expect_settings(node, "lists", &listed)?;
    client.send("ACCT SETTINGS")?;
    for expected in listed {
        let line = client.read_reply("unlabeled settings")?;
        assert_eq!(account_note(node, &line)?, expected);
    }
    assert_eq!(client.drain()?, Vec::<String>::new());

    for command in [
        "ACCT LABEL *",
        "ACCT NICK RELEASE Zeta",
        &format!("ACCT CONTACT REMOVE {first}"),
    ] {
        client.change_account(command)?;
    }
    let mut other = login_session(node, "Keeper2", LOGIN, account)?;
    for session in [&mut client, &mut other] {
        session.expect_settings(
            node,
            "removed",
            &[
                "SETTINGS * PUBLIC ALLOW CONTACTS :Account settings",
                "NICKNAME alpha :Reserved nickname",
                &format!("CONTACT {second} :Contact"),
            ],
        )?;
    }
    Ok(())
}

/// An account with more contacts than a page of a reply holds adds them on
/// `owner`, which owns the accounts, and reads every one of them on `node`,
/// in order, in one labeled batch.
pub(crate) fn exercise_many_contacts(owner: &NodeFixture, node: &NodeFixture) -> TestResult {
    let account = provision_account(owner, LOGIN)?;
    let contacts: Vec<String> = (1..=MANY_CONTACTS).map(contact).collect();
    for (index, added) in contacts.chunks(CONTACTS_PER_SESSION).enumerate() {
        let mut session = login_session(owner, &format!("Adder{index}"), LOGIN, account)?;
        for contacts in added.chunks(PIPELINED) {
            for contact in contacts {
                session.send(&format!("ACCT CONTACT ADD {contact}"))?;
            }
            for contact in contacts {
                session.expect_account_updated(contact)?;
            }
        }
    }
    let mut expected: Vec<String> = contacts
        .iter()
        .map(|contact| format!("CONTACT {contact} :Contact"))
        .collect();
    expected.sort();
    expected.insert(
        0,
        "SETTINGS * PRIVATE DENY ALLOW :Account settings".to_owned(),
    );
    let expected: Vec<&str> = expected.iter().map(String::as_str).collect();
    let mut reader = login_session(node, "Reader", LOGIN, account)?;
    reader.expect_settings(node, "many", &expected)
}

/// A guest has no settings: it is refused as for any other `ACCT` command.
pub(crate) fn exercise_guest_settings(node: &NodeFixture) -> TestResult {
    let mut guest = negotiated(
        node,
        "message-tags batch labeled-response standard-replies agenc.ag/account-controls",
    )?;
    guest.complete_registration("Visitor")?;
    for command in ["ACCT SETTINGS", "ACCT PRESENCE PUBLIC"] {
        guest.send(&format!("@label=guest {command}"))?;
        assert_eq!(
            guest.read_reply("refusal")?,
            format!(
                "@label=guest :{} FAIL * REGISTRATION_REQUIRED :An account is required",
                node.name
            ),
            "{command}"
        );
        assert_eq!(guest.drain()?, Vec::<String>::new(), "{command}");
    }
    Ok(())
}
