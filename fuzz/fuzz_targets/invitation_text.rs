#![forbid(unsafe_code)]
#![no_main]

//! What a person gets before the first connection: an invitation, a relay descriptor, or a text
//! with both. Each has one form, so what is accepted is written again byte for byte.

use agenc_relay_auth::AccountCreationInvite;
use agenc_relay_client_support::onboarding::OnboardingDescriptor;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(invitation) = AccountCreationInvite::parse(data) {
        assert_eq!(invitation.expose().as_slice(), data);
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match AccountCreationInvite::from_text(text) {
        Ok((invitation, descriptor)) => {
            assert_eq!(*invitation.to_text(descriptor), text);
            check_descriptor(descriptor);
        }
        Err(_) => check_descriptor(text),
    }
});

fn check_descriptor(text: &str) {
    if let Ok(descriptor) = OnboardingDescriptor::parse(text) {
        assert_eq!(descriptor.render().as_deref(), Ok(text));
    }
}
