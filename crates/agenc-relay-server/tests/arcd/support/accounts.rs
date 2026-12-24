//! Account creation, login and credential replacement over the client
//! carriers.

use std::sync::atomic::{AtomicU64, Ordering};

use agenc_relay_auth::client::{
    OpaqueClientError, OpaqueClientLogin, OpaqueClientRegistration, login_finish, login_start,
    registration_finish, registration_start,
};
use agenc_relay_auth::profile::FallibleOpaqueRng;
use agenc_relay_auth::{
    ACCOUNT_SERVICE_ENVELOPE_BYTES, ACCOUNT_SERVICE_RESPONSE_BYTES, AccountRequestPayload,
    AccountServiceEnvelope, AccountServiceResponse, AccountServiceResponsePayload,
    AuthenticationFinish, AuthenticationStart, Completion, CreationFinish, CreationStart,
    CredentialChangeFinish, CredentialChangeStart, OpaqueKe1, OpaqueKe3, OpaqueRegistrationRecord,
    OpaqueRegistrationRequest, OpaqueRegistrationResponse, encode_request_plaintext,
    finish_registration, open_and_parse_response,
};
use agenc_relay_config::{NodeRole, ValidationDepth, load_config};
use agenc_relay_crypto::{
    AccountHpkePrivateKey, AccountRequestBinding, AccountResponseOpenToken, OsEntropy,
    seal_account_request,
};
use agenc_relay_types::{
    AccountId, AccountServiceCompletionStatus, NormalizedLogin, OpaqueCredentialId, RecoveryEpoch,
    RequestId, TransactionId,
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

use super::{ArcClient, NodeFixture, TestResult, failure};

pub(crate) const ACCOUNT_LOGIN: &str = "live-account";
pub(crate) const ACCOUNT_PASSWORD: &str = "live account password";
pub(crate) const REPLACEMENT_PASSWORD: &str = "replacement password";
/// The capabilities an account session that uses its controls negotiates.
pub(crate) const ACCOUNT_CAPS: &str = "sasl agenc.ag/account-create message-tags echo-message batch labeled-response standard-replies agenc.ag/account-controls agenc.ag/channel-controls account-tag";

const AUTH_CHUNK_CHARACTERS: usize = 400;
const ACCOUNT_REQUEST_CHARACTERS: usize = 6_302;
const ACCOUNT_RESPONSE_CHARACTERS: usize = 5_790;
const SASL_REQUEST_CHARACTERS: usize = 6_304;
const SASL_RESPONSE_CHARACTERS: usize = 5_792;

type AccountEnvelope = [u8; ACCOUNT_SERVICE_ENVELOPE_BYTES];

static NEXT_REQUEST: AtomicU64 = AtomicU64::new(1);

/// A request identity no other exchange of this process uses.
fn fresh_request() -> RequestId {
    let request = u128::from(NEXT_REQUEST.fetch_add(1, Ordering::Relaxed));
    RequestId::from_bytes(request.to_be_bytes())
}

/// The recovery epoch account envelopes of this node's clients bind to: the
/// coordinator's own, or the one an edge's configuration pins for it.
fn account_recovery_epoch(fixture: &NodeFixture) -> TestResult<RecoveryEpoch> {
    let config = load_config(&fixture.config_path, ValidationDepth::Document)?;
    if fixture.server_id == config.network.coordinator_server_id {
        return Ok(fixture.recovery_epoch);
    }
    config
        .federation
        .peers
        .iter()
        .find(|peer| {
            peer.enabled
                && peer.role == NodeRole::Coordinator
                && peer.server_id == config.network.coordinator_server_id
        })
        .map(|peer| peer.recovery_epoch)
        .ok_or_else(|| failure("fixture lacks an enabled coordinator epoch pin"))
}

pub(crate) fn seal_account_payload(
    fixture: &NodeFixture,
    payload: AccountRequestPayload,
) -> TestResult<(AccountEnvelope, AccountResponseOpenToken)> {
    let public_key = AccountHpkePrivateKey::from_bytes(fixture.account_hpke)?.public_key()?;
    let binding = AccountRequestBinding::new(
        fixture.network_id,
        account_recovery_epoch(fixture)?,
        public_key.key_id(),
        fresh_request(),
        payload.message_kind(),
    );
    let plaintext = encode_request_plaintext(&payload)?;
    let (sealed, token) = seal_account_request(public_key, binding, plaintext.expose_for_hpke())?;
    let envelope = AccountServiceEnvelope::from_sealed(sealed)?;
    Ok((*envelope.as_bytes(), token))
}

fn open_account_payload(
    token: AccountResponseOpenToken,
    bytes: Vec<u8>,
) -> TestResult<AccountServiceResponsePayload> {
    let encoded: [u8; ACCOUNT_SERVICE_RESPONSE_BYTES] = bytes
        .try_into()
        .map_err(|_| failure("account response had the wrong exact length"))?;
    let response = AccountServiceResponse::parse(encoded)?;
    Ok(open_and_parse_response(token, &response)?)
}

#[derive(Clone, Copy)]
pub(crate) enum AccountCarrier {
    Create,
    Credentials,
}

impl AccountCarrier {
    pub(crate) const fn command(self) -> &'static str {
        match self {
            Self::Create => "ACCTCREATE",
            Self::Credentials => "ACCTCRED",
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum AccountPhase {
    Start,
    Finish,
}

impl AccountPhase {
    pub(crate) const fn command(self) -> &'static str {
        match self {
            Self::Start => "START",
            Self::Finish => "FINISH",
        }
    }

    const fn response(self) -> &'static str {
        match self {
            Self::Start => "CHALLENGE",
            Self::Finish => "COMPLETE",
        }
    }
}

impl ArcClient {
    pub(crate) fn account_exchange(
        &mut self,
        carrier: AccountCarrier,
        phase: AccountPhase,
        envelope: &AccountEnvelope,
        token: AccountResponseOpenToken,
    ) -> TestResult<AccountServiceResponsePayload> {
        let command = carrier.command();
        let start = format!(
            "{command} {} {ACCOUNT_SERVICE_ENVELOPE_BYTES}",
            phase.command()
        );
        self.send(&start)?;
        let ready = self.read_reply("account carrier READY")?;
        if !ready.contains(&format!(
            " {command} READY {} {ACCOUNT_SERVICE_ENVELOPE_BYTES}",
            phase.command()
        )) {
            return Err(failure(format!(
                "account carrier did not enter the requested phase: {ready}"
            )));
        }
        self.send_carrier_data(carrier, envelope)?;

        let header = self.read_reply(&format!("{start} response header"))?;
        if !header.contains(&format!(
            " {command} {} {ACCOUNT_SERVICE_RESPONSE_BYTES}",
            phase.response()
        )) {
            return Err(failure(format!(
                "account carrier response header was invalid: {header}"
            )));
        }
        let mut encoded = String::with_capacity(ACCOUNT_RESPONSE_CHARACTERS);
        let mut ended = false;
        for _ in 0..16 {
            let line = self.read_reply("account carrier response body")?;
            let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
            match fields.as_slice() {
                [prefix, verb, "DATA", chunk]
                    if prefix.starts_with(':')
                        && *verb == command
                        && encoded.len().saturating_add(chunk.len())
                            <= ACCOUNT_RESPONSE_CHARACTERS =>
                {
                    encoded.push_str(chunk);
                }
                [prefix, verb, "END"] if prefix.starts_with(':') && *verb == command => {
                    ended = true;
                    break;
                }
                _ => return Err(failure("account response framing was invalid")),
            }
        }
        if !ended || encoded.len() != ACCOUNT_RESPONSE_CHARACTERS {
            return Err(failure(
                "account response did not have its exact bounded shape",
            ));
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(encoded.as_bytes())
            .map_err(|_| failure("account response Base64url was invalid"))?;
        if URL_SAFE_NO_PAD.encode(&decoded) != encoded {
            return Err(failure("account response was not canonical Base64url"));
        }
        open_account_payload(token, decoded)
    }

    /// Sends one envelope as the carrier's DATA lines and END.
    pub(crate) fn send_carrier_data(
        &mut self,
        carrier: AccountCarrier,
        envelope: &AccountEnvelope,
    ) -> TestResult {
        let command = carrier.command();
        let encoded = URL_SAFE_NO_PAD.encode(envelope);
        assert_eq!(encoded.len(), ACCOUNT_REQUEST_CHARACTERS);
        for chunk in encoded.as_bytes().chunks(AUTH_CHUNK_CHARACTERS) {
            self.send(&format!("{command} DATA {}", std::str::from_utf8(chunk)?))?;
        }
        self.send(&format!("{command} END"))
    }

    pub(crate) fn begin_sasl(&mut self) -> TestResult {
        self.send("AUTHENTICATE AGENC-OPAQUE")?;
        let line = self.read_reply("SASL mechanism acknowledgement")?;
        if line.ends_with(" AUTHENTICATE +") {
            Ok(())
        } else {
            Err(failure(format!(
                "SASL carrier did not accept AGENC-OPAQUE: {line}"
            )))
        }
    }

    fn send_sasl_request(&mut self, envelope: &AccountEnvelope) -> TestResult {
        let encoded = STANDARD.encode(envelope);
        assert_eq!(encoded.len(), SASL_REQUEST_CHARACTERS);
        for chunk in encoded.as_bytes().chunks(AUTH_CHUNK_CHARACTERS) {
            self.send(&format!("AUTHENTICATE {}", std::str::from_utf8(chunk)?))?;
        }
        Ok(())
    }

    pub(crate) fn sasl_exchange(
        &mut self,
        envelope: &AccountEnvelope,
        token: AccountResponseOpenToken,
    ) -> TestResult<AccountServiceResponsePayload> {
        self.send_sasl_request(envelope)?;
        let mut encoded = String::with_capacity(SASL_RESPONSE_CHARACTERS);
        for chunk_index in 0..15 {
            let line = self.read_reply(&format!("SASL response after {chunk_index} chunks"))?;
            let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
            match fields.as_slice() {
                [prefix, "AUTHENTICATE", chunk]
                    if prefix.starts_with(':')
                        && encoded.len().saturating_add(chunk.len())
                            <= SASL_RESPONSE_CHARACTERS =>
                {
                    encoded.push_str(chunk);
                }
                _ => {
                    return Err(failure(format!(
                        "SASL response framing was invalid: {line}"
                    )));
                }
            }
            if encoded.len() == SASL_RESPONSE_CHARACTERS {
                break;
            }
        }
        if encoded.len() != SASL_RESPONSE_CHARACTERS {
            return Err(failure("SASL response had the wrong encoded length"));
        }
        let decoded = STANDARD
            .decode(encoded.as_bytes())
            .map_err(|_| failure("SASL response Base64 was invalid"))?;
        if STANDARD.encode(&decoded) != encoded {
            return Err(failure("SASL response was not canonical Base64"));
        }
        open_account_payload(token, decoded)
    }

    /// Sends one SASL request envelope and returns the replies up to a
    /// complete sealed response, the first SASL numeric, or the transport
    /// close.
    pub(crate) fn sasl_exchange_lines(
        &mut self,
        envelope: &AccountEnvelope,
    ) -> TestResult<Vec<String>> {
        self.send_sasl_request(envelope)?;
        let mut received = 0;
        Ok(self.read_leniently(|line| {
            let mut fields = line.split_ascii_whitespace().skip(1);
            if fields.next() == Some("AUTHENTICATE") {
                received += fields.next().map_or(0, str::len);
                return received >= SASL_RESPONSE_CHARACTERS;
            }
            [" 903 ", " 904 ", " 905 ", " 906 ", " 907 "]
                .iter()
                .any(|numeric| line.contains(numeric))
        }))
    }
}

/// An OPAQUE registration between its two messages.
pub(crate) struct PendingRegistration<'a> {
    password: &'a str,
    state: OpaqueClientRegistration,
}

impl<'a> PendingRegistration<'a> {
    pub(crate) fn start(password: &'a str) -> TestResult<(Self, OpaqueRegistrationRequest)> {
        let started = registration_start(&mut FallibleOpaqueRng::new(OsEntropy), password)?;
        let pending = Self {
            password,
            state: started.state,
        };
        Ok((
            pending,
            OpaqueRegistrationRequest::from_bytes(started.request)?,
        ))
    }

    fn finish(
        self,
        fixture: &NodeFixture,
        credential_id: &OpaqueCredentialId,
        response: &OpaqueRegistrationResponse,
    ) -> TestResult<OpaqueRegistrationRecord> {
        let finished = registration_finish(
            &mut FallibleOpaqueRng::new(OsEntropy),
            self.state,
            self.password,
            response.expose_for_account_response(),
            &fixture.network_id,
            credential_id,
        )?;
        Ok(finish_registration(*finished.record)?)
    }
}

/// An OPAQUE login between its two messages.
pub(crate) struct PendingLogin<'a> {
    pub(crate) envelope: AccountEnvelope,
    token: AccountResponseOpenToken,
    password: &'a str,
    state: OpaqueClientLogin,
}

/// The transaction the server opened for a login, and the client's answer to
/// its challenge or why it has none.
pub(crate) struct AnsweredChallenge {
    pub(crate) transaction_id: TransactionId,
    pub(crate) ke3: Result<OpaqueKe3, OpaqueClientError>,
}

impl<'a> PendingLogin<'a> {
    pub(crate) fn start(fixture: &NodeFixture, login: &str, password: &'a str) -> TestResult<Self> {
        let started = login_start(&mut FallibleOpaqueRng::new(OsEntropy), password)?;
        let (envelope, token) = seal_account_payload(
            fixture,
            AccountRequestPayload::AuthenticationStart(AuthenticationStart {
                network_id: fixture.network_id,
                login: NormalizedLogin::prepare(login)?,
                ke1: OpaqueKe1::from_bytes(started.ke1)?,
            }),
        )?;
        Ok(Self {
            envelope,
            token,
            password,
            state: started.state,
        })
    }

    /// Exchanges the first message and derives the second.
    pub(crate) fn exchange(
        self,
        client: &mut ArcClient,
        fixture: &NodeFixture,
    ) -> TestResult<AnsweredChallenge> {
        client.begin_sasl()?;
        let AccountServiceResponsePayload::AuthenticationChallenge {
            transaction_id,
            credential_id,
            ke2,
        } = client.sasl_exchange(&self.envelope, self.token)?
        else {
            return Err(failure("authentication returned the wrong challenge"));
        };
        let finished = login_finish(
            &mut FallibleOpaqueRng::new(OsEntropy),
            self.state,
            self.password,
            ke2.expose_for_account_response(),
            &fixture.network_id,
            &credential_id,
        );
        let ke3 = match finished {
            Ok(finished) => Ok(OpaqueKe3::from_bytes(finished.ke3)?),
            Err(error) => Err(error),
        };
        Ok(AnsweredChallenge {
            transaction_id,
            ke3,
        })
    }
}

pub(crate) fn committed_account(
    completion: Completion,
    expected: Option<AccountId>,
) -> TestResult<AccountId> {
    if completion.status() != AccountServiceCompletionStatus::Committed {
        return Err(failure("account-service operation was rejected"));
    }
    let account_id = completion
        .account_id()
        .ok_or_else(|| failure("committed account-service operation omitted its account"))?;
    if expected.is_some_and(|expected| expected != account_id) {
        return Err(failure(
            "account-service completion named an unexpected account",
        ));
    }
    Ok(account_id)
}

/// Creates `login` with `ACCOUNT_PASSWORD` on a connection that negotiated
/// the account capabilities.
pub(crate) fn create_account(
    client: &mut ArcClient,
    fixture: &NodeFixture,
    login: &str,
) -> TestResult<AccountId> {
    let (pending, registration_request) = PendingRegistration::start(ACCOUNT_PASSWORD)?;
    let (envelope, token) = seal_account_payload(
        fixture,
        AccountRequestPayload::CreationStart(CreationStart {
            network_id: fixture.network_id,
            login: NormalizedLogin::prepare(login)?,
            registration_request,
            invitation: None,
        }),
    )?;
    let AccountServiceResponsePayload::CreationChallenge {
        transaction_id,
        credential_id,
        response,
    } = client.account_exchange(
        AccountCarrier::Create,
        AccountPhase::Start,
        &envelope,
        token,
    )?
    else {
        return Err(failure("account creation returned the wrong challenge"));
    };
    let registration_record = pending.finish(fixture, &credential_id, &response)?;
    let (envelope, token) = seal_account_payload(
        fixture,
        AccountRequestPayload::CreationFinish(CreationFinish {
            network_id: fixture.network_id,
            transaction_id,
            registration_record,
        }),
    )?;
    let AccountServiceResponsePayload::CreationCompletion(completion) = client.account_exchange(
        AccountCarrier::Create,
        AccountPhase::Finish,
        &envelope,
        token,
    )?
    else {
        return Err(failure("account creation returned the wrong completion"));
    };
    let account_id = committed_account(completion, None)?;
    let note = client.read_reply("account creation receipt")?;
    if !note.contains(&format!(
        " NOTE ACCTCREATE CREATED {} :Account created",
        account_id.to_text()
    )) {
        return Err(failure("account creation omitted its committed receipt"));
    }
    Ok(account_id)
}

/// Creates `login` on a connection of its own.
pub(crate) fn provision_account(fixture: &NodeFixture, login: &str) -> TestResult<AccountId> {
    let mut client = ArcClient::connect(fixture)?;
    client.negotiate_sasl()?;
    create_account(&mut client, fixture, login)
}

/// Logs `client` in as `expected_account` and, on a registered connection,
/// reads the `900` that follows the `903`.
pub(crate) fn authenticate(
    client: &mut ArcClient,
    fixture: &NodeFixture,
    login: &str,
    password: &str,
    expected_account: AccountId,
) -> TestResult {
    let challenge = PendingLogin::start(fixture, login, password)?.exchange(client, fixture)?;
    let (envelope, token) = seal_account_payload(
        fixture,
        AccountRequestPayload::AuthenticationFinish(AuthenticationFinish {
            network_id: fixture.network_id,
            transaction_id: challenge.transaction_id,
            ke3: challenge.ke3?,
        }),
    )?;
    let AccountServiceResponsePayload::AuthenticationCompletion(completion) =
        client.sasl_exchange(&envelope, token)?
    else {
        return Err(failure("authentication returned the wrong completion"));
    };
    let _account = committed_account(completion, Some(expected_account))?;
    let numeric = client.read_reply("SASL completion numeric")?;
    if !numeric.contains(" 903 ") {
        return Err(failure("successful authentication omitted numeric 903"));
    }
    client.logged_in = true;
    if let Some(nickname) = client.registered.clone() {
        client.account_state = Some(read_account_state(client, &nickname)?);
    }
    Ok(())
}

/// The `900` that ends an authenticated registration's welcome burst: the
/// session's own mask and its account's public label, or `*`.
pub(crate) fn read_account_state(client: &mut ArcClient, nickname: &str) -> TestResult<String> {
    let line = client.read_reply("authenticated account state")?;
    if !line.contains(&format!(" 900 {nickname} {nickname}!"))
        || !line.ends_with(" :You are now logged in")
    {
        return Err(failure(format!(
            "an authenticated welcome did not end with its account state: {line}"
        )));
    }
    Ok(line)
}

/// Replaces the account's password with `REPLACEMENT_PASSWORD`, up to the
/// committed receipt; the server closes the connection afterwards.
pub(crate) fn replace_credential(
    client: &mut ArcClient,
    fixture: &NodeFixture,
    account_id: AccountId,
) -> TestResult {
    let (pending, registration_request) = PendingRegistration::start(REPLACEMENT_PASSWORD)?;
    let (envelope, token) = seal_account_payload(
        fixture,
        AccountRequestPayload::CredentialChangeStart(CredentialChangeStart {
            network_id: fixture.network_id,
            account_id,
            registration_request,
        }),
    )?;
    let AccountServiceResponsePayload::CredentialChangeChallenge {
        transaction_id,
        credential_id,
        response,
    } = client.account_exchange(
        AccountCarrier::Credentials,
        AccountPhase::Start,
        &envelope,
        token,
    )?
    else {
        return Err(failure("credential change returned the wrong challenge"));
    };
    let registration_record = pending.finish(fixture, &credential_id, &response)?;
    let (envelope, token) = seal_account_payload(
        fixture,
        AccountRequestPayload::CredentialChangeFinish(CredentialChangeFinish {
            network_id: fixture.network_id,
            transaction_id,
            registration_record,
        }),
    )?;
    let AccountServiceResponsePayload::CredentialChangeCompletion(completion) = client
        .account_exchange(
            AccountCarrier::Credentials,
            AccountPhase::Finish,
            &envelope,
            token,
        )?
    else {
        return Err(failure("credential change returned the wrong completion"));
    };
    let _account = committed_account(completion, Some(account_id))?;
    let note = client.read_reply("credential replacement receipt")?;
    if !note.contains(" NOTE ACCTCRED CHANGED :Account credential changed; reconnect required") {
        return Err(failure("credential change omitted its committed receipt"));
    }
    Ok(())
}

/// Logs in on a new connection with the account capabilities and registers
/// it as `nickname`.
pub(crate) fn login_session(
    fixture: &NodeFixture,
    nickname: &str,
    login: &str,
    account_id: AccountId,
) -> TestResult<ArcClient> {
    let mut client = ArcClient::connect(fixture)?;
    client.capabilities()?;
    client.request_capabilities(ACCOUNT_CAPS)?;
    authenticate(&mut client, fixture, login, ACCOUNT_PASSWORD, account_id)?;
    client.complete_registration(nickname)?;
    Ok(client)
}

/// Creates `login` and opens a session of it as `nickname`.
pub(crate) fn account_session(
    fixture: &NodeFixture,
    nickname: &str,
    login: &str,
) -> TestResult<(ArcClient, AccountId)> {
    let account_id = provision_account(fixture, login)?;
    let client = login_session(fixture, nickname, login, account_id)?;
    Ok((client, account_id))
}
