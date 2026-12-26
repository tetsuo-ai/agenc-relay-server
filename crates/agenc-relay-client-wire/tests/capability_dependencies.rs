#![forbid(unsafe_code)]

//! Which capabilities need others.

use agenc_relay_client_wire::{
    CapError, CapRequestReply, CapabilityProfile, CapabilitySpec, CapabilityState,
};
use agenc_relay_types::CAPABILITIES;

const NEEDS: [(&str, &[&str]); 2] = [
    ("labeled-response", &["batch"]),
    (
        "draft/chathistory",
        &["batch", "server-time", "message-ids"],
    ),
];

#[test]
fn every_other_capability_can_be_enabled_alone() -> Result<(), CapError> {
    let needs_none = |name: &&&str| NEEDS.iter().all(|(needing, _)| needing != *name);
    for name in CAPABILITIES.iter().filter(needs_none) {
        let offer = offer(&[name])?;
        let mut client = CapabilityState::default();
        let reply = client.request(name, &offer);
        assert_eq!(reply, CapRequestReply::Ack(vec![(*name).to_owned()]));
        assert_eq!(client.enabled_names(), [*name]);
    }
    Ok(())
}

#[test]
fn a_capability_is_offered_and_enabled_with_everything_that_it_needs() -> Result<(), CapError> {
    for (name, needed) in NEEDS {
        let mut complete = needed.to_vec();
        complete.push(name);
        let offer_of_all = offer(&complete)?;
        for missing in needed {
            let incomplete: Vec<_> = complete.iter().filter(|name| *name != missing).collect();
            let incomplete: Vec<_> = incomplete.into_iter().copied().collect();
            assert_eq!(
                offer(&incomplete).err(),
                Some(CapError::InvalidAdvertisement),
                "{name} without {missing}"
            );
            let reply = CapabilityState::default().request(&incomplete.join(" "), &offer_of_all);
            assert!(
                matches!(reply, CapRequestReply::Nak(_)),
                "{name} without {missing}"
            );
        }
        let reply = CapabilityState::default().request(&complete.join(" "), &offer_of_all);
        assert!(matches!(reply, CapRequestReply::Ack(_)), "{name}");
    }
    Ok(())
}

fn offer(names: &[&str]) -> Result<CapabilityProfile, CapError> {
    let capabilities = names.iter().map(|name| {
        let value = match *name {
            "agenc.ag/privacy" | "agenc.ag/account-controls" | "agenc.ag/channel-controls" => {
                Some("v1")
            }
            "agenc.ag/e2ee" => Some("1"),
            "sasl" => Some("AGENC-PASSWORD,AGENC-DEVICE"),
            "sts" => Some("duration=31536000"),
            _ => None,
        };
        CapabilitySpec::new(name, value)
    });
    CapabilityProfile::new(capabilities.collect::<Result<_, _>>()?)
}
