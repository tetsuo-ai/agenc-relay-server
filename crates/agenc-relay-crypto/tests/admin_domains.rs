#![forbid(unsafe_code)]

//! The hashes of the administration.

use agenc_relay_crypto::{
    CryptoError, admin_audit_checkpoint_hash, admin_audit_event_hash,
    admin_confirmation_token_hash, maintenance_audit_event_hash,
};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn the_hashes_of_the_administration_have_these_values() -> Result<(), CryptoError> {
    let mut token = [0_u8; 16];
    for (index, byte) in token.iter_mut().enumerate() {
        *byte = u8::try_from(index).map_err(|_| CryptoError::Overflow)?;
    }
    assert_eq!(
        hex(admin_confirmation_token_hash(&token)?.as_bytes()),
        "337a34731bd18d13a357709c0a2588a423eda51e9f8665fc497160b058eaab3e"
    );
    assert_eq!(
        hex(admin_audit_event_hash(&[1, 2, 3])?.as_bytes()),
        "21b4bb16f2005db045f284faa4596359e9886851e14a9fc3830d6ee8f9f90933"
    );
    assert_eq!(
        hex(admin_audit_checkpoint_hash(&[9_u8; 194])?.as_bytes()),
        "e08bc34790c9e5144cdefa067ad28040b054430505b174053cb8452ea231a1c3"
    );
    Ok(())
}

#[test]
fn what_has_an_impossible_length_has_no_hash() {
    assert_eq!(admin_audit_event_hash(&[]), Err(CryptoError::LimitExceeded));
    assert!(admin_audit_event_hash(&[0_u8; 4_217]).is_ok());
    assert_eq!(
        admin_audit_event_hash(&[0_u8; 4_218]),
        Err(CryptoError::LimitExceeded)
    );
    for length in [193, 195] {
        assert_eq!(
            admin_audit_checkpoint_hash(&vec![0_u8; length]),
            Err(CryptoError::InvalidEncoding)
        );
    }
    assert!(maintenance_audit_event_hash(&[0_u8; 358]).is_ok());
    for length in [357, 359] {
        assert_eq!(
            maintenance_audit_event_hash(&vec![0_u8; length]),
            Err(CryptoError::InvalidEncoding)
        );
    }
}
