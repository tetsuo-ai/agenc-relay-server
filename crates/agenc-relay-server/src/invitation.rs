//! `arcd account-invite create`: a text with which one person can create one account.

use std::time::Duration;

use agenc_relay_runtime::offline::{MAX_INVITATION_LIFETIME, create_invitation};

use crate::failure::{Failure, print};
use crate::options::{Command, Options, SERVICE_USER, Spec};

const CONFIG: &str = "--config";
const EXPIRES_IN: &str = "--expires-in";

const DEFAULT_LIFETIME: Duration = Duration::from_hours(7 * 24);

pub(crate) const COMMAND: Command = Command {
    name: "account-invite create",
    summary: "make an invitation with which one person can create an account",
    usage: "\
usage: arcd account-invite create --config <file> [--expires-in <duration>]
                                  [--service-user <account>]
  --config <file>           the configuration file of the coordinator
  --expires-in <duration>   such as 90m, 12h or 7d, at most 30d [7d]
  --service-user <account>  the account of the relay, if root runs the command",
    options: &[
        Spec::Value(CONFIG),
        Spec::Value(EXPIRES_IN),
        Spec::Value(SERVICE_USER),
    ],
    takes_words: false,
    run,
};

fn run(options: Options) -> Result<(), Failure> {
    let config_file = options.required_path(CONFIG)?;
    let expected = "give a time such as 90m, 12h or 7d, at most 30d";
    let lifetime = options
        .parsed(EXPIRES_IN, expected, |text| parse_lifetime(text).ok_or(()))?
        .unwrap_or(DEFAULT_LIFETIME);
    options.trust_service_user()?;
    print(&create_invitation(&config_file, lifetime)?)
}

/// Reads a whole number of minutes, hours or days.
fn parse_lifetime(text: &str) -> Option<Duration> {
    let (unit, seconds) = [("m", 60), ("h", 3_600), ("d", 86_400)]
        .into_iter()
        .find(|(unit, _)| text.ends_with(unit))?;
    let number = text.strip_suffix(unit)?;
    if !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let lifetime = Duration::from_secs(number.parse::<u64>().ok()?.checked_mul(seconds)?);
    (!lifetime.is_zero() && lifetime <= MAX_INVITATION_LIFETIME).then_some(lifetime)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lifetime_is_a_number_of_minutes_hours_or_days() {
        for (text, seconds) in [
            ("1m", 60),
            ("90m", 5_400),
            ("12h", 43_200),
            ("7d", 604_800),
            ("30d", 2_592_000),
            ("720h", 2_592_000),
        ] {
            assert_eq!(parse_lifetime(text), Some(Duration::from_secs(seconds)));
        }
        for text in [
            "",
            "d",
            "7",
            "0d",
            "31d",
            "43201m",
            "-1d",
            "+1d",
            "1.5h",
            " 1d",
            "1 d",
            "1D",
            "7dd",
            "1w",
            "18446744073709551616m",
            "18446744073709551615d",
        ] {
            assert_eq!(parse_lifetime(text), None, "{text}");
        }
    }
}
