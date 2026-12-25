//! The algorithms, parameters and names that clients and coordinator use with OPAQUE.
//!
//! The oblivious function is ristretto255 with SHA-512, the key exchange triple Diffie-Hellman over
//! ristretto255, and Argon2id stretches passwords on the client.

use agenc_relay_crypto::OsEntropy;
use agenc_relay_types::{NetworkId, OpaqueCredentialId};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20::ChaCha20Rng;
use chacha20::rand_core::{Rng as _, SeedableRng as _};
use opaque_ke::errors::InternalError;
use opaque_ke::generic_array::{ArrayLength, GenericArray};
use opaque_ke::ksf::Ksf;
use opaque_ke::rand::{CryptoRng, Error as RandError, RngCore};
use opaque_ke::{CipherSuite, Identifiers, Ristretto255, TripleDh};
use zeroize::Zeroizing;

use crate::AuthError;

const CONTEXT: &[u8] = b"agenc-chat account authentication v1";
/// Argon2id with 64 MiB, three passes and four lanes.
const ARGON2_KIB: u32 = 64 * 1024;
const ARGON2_PASSES: u32 = 3;
const ARGON2_LANES: u32 = 4;

/// The cipher suite.
pub(super) struct Suite;

impl CipherSuite for Suite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, opaque_sha2::Sha512>;
    type Ksf = Stretch;
}

/// Argon2id with a salt of zeros, as RFC 9807 (section 7) has it: every record has its own input.
#[derive(Default)]
pub(super) struct Stretch;

impl Ksf for Stretch {
    fn hash<L: ArrayLength<u8>>(
        &self,
        input: GenericArray<u8, L>,
    ) -> Result<GenericArray<u8, L>, InternalError> {
        let input = Zeroizing::new(input);
        let mut output = GenericArray::default();
        Params::new(ARGON2_KIB, ARGON2_PASSES, ARGON2_LANES, Some(output.len()))
            .map(|parameters| Argon2::new(Algorithm::Argon2id, Version::V0x13, parameters))
            .and_then(|argon2| argon2.hash_password_into(&input, &[0; 16], &mut output))
            .map_err(|_| InternalError::KsfError)?;
        Ok(output)
    }
}

/// Names the network that both sides mean.
pub(super) fn context(network: &NetworkId) -> Vec<u8> {
    [CONTEXT, network.as_bytes()].concat()
}

/// Names both sides: the password record and the network.
pub(super) fn identifiers<'a>(
    network: &'a NetworkId,
    credential_id: &'a OpaqueCredentialId,
) -> Identifiers<'a> {
    Identifiers {
        client: Some(credential_id.expose_for_account_service()),
        server: Some(network.as_bytes()),
    }
}

/// Random numbers for the library, which cannot handle a generator that fails.
///
/// The seed comes from the operating system before the library runs, and may fail there.
pub(super) struct Generator(ChaCha20Rng);

impl Generator {
    pub(super) fn new() -> Result<Self, AuthError> {
        let mut seed = Zeroizing::new([0; 32]);
        OsEntropy::fill(seed.as_mut())?;
        Ok(Self::from_seed(*seed))
    }

    pub(super) fn from_seed(seed: [u8; 32]) -> Self {
        Self(ChaCha20Rng::from_seed(seed))
    }
}

impl RngCore for Generator {
    fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }

    fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }

    fn fill_bytes(&mut self, destination: &mut [u8]) {
        self.0.fill_bytes(destination);
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), RandError> {
        self.0.fill_bytes(destination);
        Ok(())
    }
}

impl CryptoRng for Generator {}
