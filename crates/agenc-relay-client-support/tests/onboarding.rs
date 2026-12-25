//! The relay descriptor: one text for each content, and nothing else is accepted.
#![forbid(unsafe_code)]

use std::error::Error;

use agenc_relay_client_support::ClientSupportError;
use agenc_relay_client_support::endpoint::{DnsEndpoint, DnsName, OnionAddress, OnionEndpoint};
use agenc_relay_client_support::onboarding::{
    MAX_ONBOARDING_DESCRIPTOR_BYTES, OnboardingDescriptor,
};
use agenc_relay_crypto::{SEALING_PUBLIC_KEY_BYTES, SealingKey, SealingPublicKey};
use agenc_relay_types::{NetworkId, ServerName};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

type TestResult = Result<(), Box<dyn Error>>;

/// A descriptor with every line.
fn complete() -> Result<OnboardingDescriptor, Box<dyn Error>> {
    Ok(OnboardingDescriptor {
        network_id: NetworkId::from_bytes([1; 32]),
        server_name: ServerName::parse("hub.example")?,
        dns: Some(DnsEndpoint {
            name: DnsName::parse("chat.example")?,
            port: 6697,
            tls_spki_sha256: Some([2; 32]),
        }),
        onion: Some(OnionEndpoint {
            address: OnionAddress::parse(&format!("{}.onion", "a".repeat(56)))?,
            port: 443,
            tls_spki_sha256: [3; 32],
        }),
        account_service_public_key: SealingKey::from_bytes([4; 32]).public_key()?,
    })
}

fn without_line(text: &str, key: &str) -> String {
    text.lines()
        .filter(|line| !line.starts_with(&format!("{key}=")))
        .map(|line| format!("{line}\n"))
        .collect()
}

#[test]
fn the_text_has_these_lines_in_this_order() -> TestResult {
    let descriptor = complete()?;
    let expected = format!(
        "AGENC-CHAT-CONNECT/1\n\
         network-id=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE\n\
         server-name=hub.example\n\
         dns-endpoint=chat.example:6697\n\
         dns-tls-spki-sha256=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI\n\
         onion-endpoint=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:443\n\
         onion-tls-spki-sha256=AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM\n\
         account-service-public-key={}\n",
        URL_SAFE_NO_PAD.encode(descriptor.account_service_public_key.as_bytes())
    );
    assert_eq!(descriptor.render()?, expected);
    Ok(())
}

#[test]
fn every_combination_of_endpoints_reads_back() -> TestResult {
    let complete = complete()?;
    let unpinned = complete.dns.clone().map(|dns| DnsEndpoint {
        tls_spki_sha256: None,
        ..dns
    });
    for (dns, onion, lines) in [
        (complete.dns.clone(), complete.onion.clone(), 8),
        (complete.dns.clone(), None, 6),
        (unpinned.clone(), complete.onion.clone(), 7),
        (unpinned, None, 5),
        (None, complete.onion.clone(), 6),
    ] {
        let descriptor = OnboardingDescriptor {
            dns,
            onion,
            ..complete.clone()
        };
        let text = descriptor.render()?;
        assert_eq!(text.lines().count(), lines, "{text}");
        assert_eq!(OnboardingDescriptor::parse(&text)?, descriptor);
    }
    Ok(())
}

#[test]
fn a_descriptor_names_an_endpoint() -> TestResult {
    let nowhere = OnboardingDescriptor {
        dns: None,
        onion: None,
        ..complete()?
    };
    assert_eq!(nowhere.render(), Err(ClientSupportError::MissingValue));
    let mut text = complete()?.render()?;
    for key in [
        "dns-endpoint",
        "dns-tls-spki-sha256",
        "onion-endpoint",
        "onion-tls-spki-sha256",
    ] {
        text = without_line(&text, key);
    }
    assert_eq!(
        OnboardingDescriptor::parse(&text),
        Err(ClientSupportError::MissingValue)
    );
    Ok(())
}

#[test]
fn a_missing_line_is_refused_unless_it_is_optional() -> TestResult {
    let text = complete()?.render()?;
    for key in [
        "network-id",
        "server-name",
        "dns-endpoint",
        "onion-endpoint",
        "onion-tls-spki-sha256",
        "account-service-public-key",
    ] {
        assert_eq!(
            OnboardingDescriptor::parse(&without_line(&text, key)),
            Err(ClientSupportError::MissingValue),
            "without {key}"
        );
    }
    let unpinned = OnboardingDescriptor::parse(&without_line(&text, "dns-tls-spki-sha256"))?;
    assert_eq!(unpinned.dns.and_then(|dns| dns.tls_spki_sha256), None);
    Ok(())
}

#[test]
fn every_line_comes_once_and_at_its_place() -> TestResult {
    let text = complete()?.render()?;
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    for index in 0..lines.len() {
        let mut twice = lines.clone();
        twice.insert(index, lines[index]);
        assert!(
            OnboardingDescriptor::parse(&twice.concat()).is_err(),
            "line {index} twice"
        );
        let mut swapped = lines.clone();
        swapped.swap(index, (index + 1) % lines.len());
        assert!(
            OnboardingDescriptor::parse(&swapped.concat()).is_err(),
            "line {index} after its successor"
        );
        let mut unknown = lines.clone();
        unknown.insert(index, "motd=hello\n");
        assert!(
            OnboardingDescriptor::parse(&unknown.concat()).is_err(),
            "an unknown line before line {index}"
        );
    }
    Ok(())
}

#[test]
fn text_around_the_lines_is_refused() -> TestResult {
    let text = complete()?.render()?;
    for wrong in [
        String::new(),
        "\n".to_owned(),
        text.trim_end().to_owned(),
        text.replace('\n', "\r\n"),
        format!("\n{text}"),
        format!("{text}\n"),
        format!(" {text}"),
        format!("{text}motd=hello\n"),
        text.replacen("CONNECT/1", "CONNECT/2", 1),
        format!("{text}{}\n", "x".repeat(MAX_ONBOARDING_DESCRIPTOR_BYTES)),
    ] {
        assert_eq!(
            OnboardingDescriptor::parse(&wrong),
            Err(ClientSupportError::InvalidDocument),
            "{wrong:?}"
        );
    }
    Ok(())
}

#[test]
fn a_value_has_one_form() -> TestResult {
    let text = complete()?.render()?;
    let key_line = text
        .lines()
        .last()
        .ok_or("the descriptor has a last line")?;
    let out_of_range = URL_SAFE_NO_PAD.encode([0xff; SEALING_PUBLIC_KEY_BYTES]);
    for (old, new) in [
        ("AQEBAQE\n", "AQEBAQF\n"),
        ("AQEBAQE\n", "AQEBAQE=\n"),
        ("AQEBAQE\n", "AQEBAQE \n"),
        ("network-id=A", "network-id="),
        ("server-name=hub.example", "server-name="),
        ("server-name=hub.example", "server-name=Hub.example"),
        ("chat.example:6697", "chat.example"),
        ("chat.example:6697", ":6697"),
        ("chat.example:6697", "chat.example:"),
        ("chat.example:6697", "chat.example:0"),
        ("chat.example:6697", "chat.example:06697"),
        ("chat.example:6697", "chat.example:+6697"),
        ("chat.example:6697", "chat.example:65536"),
        ("chat.example:6697", "chat.example:6697 "),
        ("chat.example:6697", "[::1]:6697"),
        ("dns-tls-spki-sha256=A", "dns-tls-spki-sha256="),
        ("aaa.onion:443", "aa.onion:443"),
        ("aaa.onion:443", "aaa.onion:0"),
        ("onion-tls-spki-sha256=A", "onion-tls-spki-sha256="),
        (key_line, "account-service-public-key="),
        (key_line, &key_line[..key_line.len() - 1]),
        (key_line, &format!("{key_line}A")),
        (
            key_line,
            &format!("account-service-public-key={out_of_range}"),
        ),
    ] {
        let wrong = text.replacen(old, new, 1);
        assert_ne!(wrong, text, "{old:?} is not in the descriptor");
        assert_eq!(
            OnboardingDescriptor::parse(&wrong),
            Err(ClientSupportError::InvalidValue),
            "{new:?}"
        );
    }
    assert!(SealingPublicKey::from_slice(&[0xff; SEALING_PUBLIC_KEY_BYTES]).is_err());
    Ok(())
}

#[test]
fn port_zero_is_not_written() -> TestResult {
    let complete = complete()?;
    let dns = complete
        .dns
        .clone()
        .map(|dns| DnsEndpoint { port: 0, ..dns });
    let onion = complete
        .onion
        .clone()
        .map(|onion| OnionEndpoint { port: 0, ..onion });
    for wrong in [
        OnboardingDescriptor {
            dns,
            ..complete.clone()
        },
        OnboardingDescriptor {
            onion,
            ..complete.clone()
        },
    ] {
        assert_eq!(wrong.render(), Err(ClientSupportError::InvalidValue));
    }
    Ok(())
}

#[test]
fn the_longest_descriptor_is_within_the_limit() -> TestResult {
    let label = "a".repeat(63);
    let server_name = format!("{label}.{label}");
    assert!(ServerName::parse(&format!("{server_name}.a")).is_err());
    let host = format!("{server_name}.{label}.{}", "a".repeat(61));
    assert!(DnsName::parse(&format!("{host}a")).is_err());
    let complete = complete()?;
    let name = DnsName::parse(&host)?;
    let descriptor = OnboardingDescriptor {
        server_name: ServerName::parse(&server_name)?,
        dns: complete.dns.clone().map(|dns| DnsEndpoint {
            name,
            port: u16::MAX,
            ..dns
        }),
        onion: complete.onion.clone().map(|onion| OnionEndpoint {
            port: u16::MAX,
            ..onion
        }),
        ..complete
    };
    let text = descriptor.render()?;
    assert!(
        text.len() <= MAX_ONBOARDING_DESCRIPTOR_BYTES,
        "{} bytes",
        text.len()
    );
    assert_eq!(OnboardingDescriptor::parse(&text)?, descriptor);
    Ok(())
}
