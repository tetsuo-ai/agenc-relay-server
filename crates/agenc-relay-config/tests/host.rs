#![forbid(unsafe_code)]

//! Host control probes against fixture procfs text and the live process.

use agenc_relay_config::{
    ConfigError, ControlState, HostControl, HostLimit, HostReader, HostSource, SystemHostReader,
    apply_process_hardening, check_ports, privileged_ports, probe_host_controls,
};

mod support;

use support::{PUBLIC, mutate, parse};

/// The memory that the relay of these tests may map.
const NEEDED: u64 = 4_294_967_296;

struct Fixture {
    status: Option<String>,
    mounts: Option<String>,
    first_free_port: Option<&'static str>,
    euid: u32,
    core: Option<(Option<u64>, Option<u64>)>,
    memlock: Option<(Option<u64>, Option<u64>)>,
}

impl HostReader for Fixture {
    fn read(&self, source: HostSource) -> Option<String> {
        match source {
            HostSource::ProcStatus => self.status.clone(),
            HostSource::MountInfo => self.mounts.clone(),
            HostSource::FirstFreePort => self.first_free_port.map(str::to_owned),
        }
    }

    fn euid(&self) -> u32 {
        self.euid
    }

    fn rlimit(&self, limit: HostLimit) -> Option<(Option<u64>, Option<u64>)> {
        match limit {
            HostLimit::Core => self.core,
            HostLimit::Memlock => self.memlock,
        }
    }
}

const HARDENED_STATUS: &str =
    "Name:\tarcd\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\nCapBnd:\t0000000000000000\n";
const LAX_STATUS: &str = "Name:\tarcd\nNoNewPrivs:\t0\nSeccomp:\t0\nCapBnd:\t000001ffffffffff\n";
const HARDENED_MOUNTS: &str = "22 1 8:1 / / ro,relatime - ext4 /dev/sda1 ro\n\
23 22 0:5 / /dev rw,nosuid - tmpfs tmpfs rw\n\
24 22 8:2 /tmp/systemd-private-abc-arcd.service-XYZ/tmp /tmp rw,relatime - ext4 /dev/sda2 rw\n";
const LAX_MOUNTS: &str = "22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n\
23 22 0:5 / /dev rw,nosuid - devtmpfs devtmpfs rw\n\
24 22 8:2 / /tmp rw,relatime - ext4 /dev/sda2 rw\n";

#[test]
fn hardened_fixture_reports_every_observable_control_present() {
    let fixture = Fixture {
        status: Some(HARDENED_STATUS.to_owned()),
        mounts: Some(HARDENED_MOUNTS.to_owned()),
        first_free_port: None,
        euid: 1000,
        core: Some((Some(0), Some(0))),
        memlock: Some((None, None)),
    };
    let report = probe_host_controls(&fixture, NEEDED);
    for (control, state) in report.iter() {
        let expected = if control == HostControl::AddressFamilies {
            ControlState::Unknown
        } else {
            ControlState::Present
        };
        assert_eq!(state, expected, "{}", control.as_str());
    }
    assert!(report.absent().is_empty());
    let rendered = report.to_string();
    assert_eq!(rendered.lines().count(), 12);
    assert!(rendered.contains("control=core-dumps-disabled state=present"));
    assert!(rendered.contains("control=address-families state=unknown"));
}

#[test]
fn lax_fixture_reports_every_observable_control_absent() {
    let fixture = Fixture {
        status: Some(LAX_STATUS.to_owned()),
        mounts: Some(LAX_MOUNTS.to_owned()),
        first_free_port: None,
        euid: 0,
        core: Some((None, None)),
        memlock: Some((Some(65_536), Some(65_536))),
    };
    let report = probe_host_controls(&fixture, NEEDED);
    let absent = report.absent();
    assert_eq!(absent.len(), 11);
    assert!(!absent.contains(&HostControl::AddressFamilies));
    assert_eq!(
        report.state(HostControl::SecretLocking),
        ControlState::Absent
    );
    let bounded = Fixture {
        memlock: Some((Some(NEEDED), None)),
        ..lax()
    };
    assert_eq!(
        probe_host_controls(&bounded, NEEDED).state(HostControl::SecretLocking),
        ControlState::Present
    );
}

fn lax() -> Fixture {
    Fixture {
        status: Some(LAX_STATUS.to_owned()),
        mounts: Some(LAX_MOUNTS.to_owned()),
        first_free_port: None,
        euid: 0,
        core: Some((None, None)),
        memlock: Some((Some(65_536), Some(65_536))),
    }
}

#[test]
fn unreadable_sources_are_unknown_never_present() {
    let fixture = Fixture {
        status: None,
        mounts: None,
        first_free_port: None,
        euid: 1000,
        core: None,
        memlock: None,
    };
    let report = probe_host_controls(&fixture, 1);
    for (control, state) in report.iter() {
        let expected = if control == HostControl::UnprivilegedAccount {
            ControlState::Present
        } else {
            ControlState::Unknown
        };
        assert_eq!(state, expected, "{}", control.as_str());
    }
    let malformed = Fixture {
        status: Some("CapBnd:\tnothex\nSeccomp:\tmaybe\n".to_owned()),
        mounts: Some("garbage line without separator\n".to_owned()),
        ..lax()
    };
    let report = probe_host_controls(&malformed, 1);
    assert_eq!(
        report.state(HostControl::PtraceDenied),
        ControlState::Unknown
    );
    assert_eq!(
        report.state(HostControl::SyscallFilter),
        ControlState::Absent
    );
    assert_eq!(
        report.state(HostControl::ReadOnlyImage),
        ControlState::Absent
    );
    assert_eq!(
        report.state(HostControl::NoNewPrivileges),
        ControlState::Unknown
    );
}

#[test]
fn live_probe_and_hardening_run_without_claiming_more_than_observed() {
    let outcome = apply_process_hardening(NEEDED);
    let report = probe_host_controls(&SystemHostReader, NEEDED);
    assert_eq!(report.iter().count(), 12);
    assert_eq!(
        report.state(HostControl::AddressFamilies),
        ControlState::Unknown
    );
    for (applied, control) in [
        (outcome.core_limit_zero, HostControl::CoreDumpsDisabled),
        (outcome.secrets_locked, HostControl::SecretLocking),
    ] {
        let present = report.state(control) == ControlState::Present;
        assert_eq!(applied, present, "{}", control.as_str());
    }
}

#[test]
fn a_low_port_needs_the_capability_for_it() -> Result<(), Box<dyn std::error::Error>> {
    let with = |capabilities: &str, first_free_port| Fixture {
        status: Some(format!("Name:\tarcd\nCapEff:\t{capabilities}\n")),
        first_free_port,
        ..lax()
    };
    // Bit 10 is CAP_NET_BIND_SERVICE.
    let (without, alone, all_others) = ("0000000000000000", "0000000000000400", "000001fffffffbff");
    let port = |port: &str| {
        parse(&mutate(
            PUBLIC,
            "203.0.113.1:6697",
            &format!("203.0.113.1:{port}"),
        ))
        .map_err(|report| report.to_string())
    };
    let (low, free) = (port("443")?, port("1024")?);
    let disabled = "[[listeners.endpoint]]\nname = \"off\"\nenabled = false\n\
         purpose = \"client_tls\"\nbind = \"203.0.113.1:80\"\nmax_connections = 1\n\
         tls_private_key_file = \"/etc/arcd/keys/off.key\"\n\n";
    let without_it = parse(&mutate(
        PUBLIC,
        "[federation]\n",
        &format!("{disabled}[federation]\n"),
    ))
    .map_err(|report| report.to_string())?;
    for (capabilities, first_free_port, may_open) in [
        (without, None, false),
        (without, Some("1024\n"), false),
        (without, Some("444\n"), false),
        (without, Some("443\n"), true),
        (without, Some("0\n"), true),
        (alone, None, true),
        (all_others, None, false),
    ] {
        let fixture = with(capabilities, first_free_port);
        let refused = check_ports(&low, &fixture).err();
        assert_eq!(
            refused.is_none(),
            may_open,
            "{capabilities} {first_free_port:?}"
        );
        for issue in refused.iter().flat_map(|report| report.issues()) {
            assert_eq!(issue.key.to_string(), "listeners.endpoint[0].bind");
            assert!(matches!(issue.error, ConfigError::Conflict(text)
                if text.contains("CAP_NET_BIND_SERVICE")));
        }
        assert!(check_ports(&free, &fixture).is_ok());
    }
    // Nobody can tell without the file, so nothing is refused.
    let unknown = Fixture {
        status: None,
        ..lax()
    };
    assert!(check_ports(&low, &unknown).is_ok());

    let ports = |config| {
        let ports = privileged_ports(config, &with(alone, None));
        ports.into_iter().map(|(_, port)| port).collect::<Vec<_>>()
    };
    assert_eq!((ports(&low), ports(&free)), (vec![443], vec![]));
    assert_eq!(ports(&without_it), []);
    Ok(())
}
