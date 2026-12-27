//! What the words of a line look like.

use super::*;

const HASH: FederationHash32 = FederationHash32::from_bytes([7; 32]);

/// The value of the tag for one part of an object with the hash above.
fn tag(part: &str, count: &str, total: &str, segment: &str) -> String {
    format!("v1.{}.{part}.{count}.{total}.{segment}", HASH.to_text())
}

fn refusal(value: &str) -> Option<FederationTextError> {
    FederationFragment::parse(value).err()
}

#[test]
fn an_id_or_a_hash_has_one_text() {
    let text = HASH.to_text();
    assert_eq!(text.len(), 43);
    assert_eq!(FederationHash32::parse(&text), Ok(HASH));
    assert_eq!(parse_fixed::<16>(&"A".repeat(22)), Ok([0; 16]));

    let zeros = "A".repeat(42);
    for wrong in [
        String::new(),
        zeros.clone(),
        // Bits at the end that mean nothing.
        format!("{zeros}B"),
        format!("{zeros}="),
        format!("{zeros}+"),
        format!("{zeros}A="),
        format!("{zeros}AA"),
    ] {
        let hash = FederationHash32::parse(&wrong);
        assert_eq!(hash, Err(FederationTextError::NonCanonical), "{wrong}");
    }
}

#[test]
fn a_number_has_one_text() {
    assert_eq!(parse_number::<u32>("0"), Ok(0));
    assert_eq!(parse_number::<u32>("10"), Ok(10));
    assert_eq!(parse_number::<u32>("4294967295"), Ok(u32::MAX));
    assert_eq!(parse_number::<u64>("18446744073709551615"), Ok(u64::MAX));

    for wrong in [
        "",
        "00",
        "01",
        "+1",
        "-1",
        " 1",
        "1 ",
        "1x",
        "*",
        "4294967296",
    ] {
        let number = parse_number::<u32>(wrong);
        assert_eq!(number, Err(FederationTextError::NonCanonical), "{wrong}");
    }
}

#[test]
fn a_command_has_its_parameters_and_its_part_of_an_object() {
    for form in FEDERATION_COMMAND_FORMS {
        let mut parameters: Vec<&str> = form.subcommand.into_iter().collect();
        parameters.extend(std::iter::repeat_n("x", form.parameter_count));
        let has_fragment = form.fragment_tag == FragmentTagPolicy::Required;
        let find = |parameters: &[&str], has_fragment| {
            command_form(form.command, parameters, has_fragment).map(|form| form.form)
        };
        assert_eq!(find(&parameters, has_fragment), Ok(form.form));
        assert_eq!(
            find(&parameters, !has_fragment),
            Err(FederationTextError::WrongTagPolicy)
        );
        parameters.push("x");
        assert_eq!(
            find(&parameters, has_fragment),
            Err(FederationTextError::WrongArity)
        );
        parameters.truncate(parameters.len() - 2);
        assert!(find(&parameters, has_fragment).is_err(), "{}", form.form);
    }
    for (command, parameter) in [("fping", "x"), ("NEW", "x"), ("", "x"), ("FORIGIN", "NEW")] {
        let form = command_form(command, &[parameter], false);
        assert_eq!(form, Err(FederationTextError::UnknownCommandForm));
    }
}

#[test]
fn a_part_of_an_object_is_read_as_it_was_written() -> Result<(), FederationTextError> {
    let full = vec![0xa5; 2_940];
    // The parts of an object with one byte more than fits into the first one, and the last part of
    // the longest object.
    for (part, count, total, segment) in [
        (0, 2, 2_941, &full[..]),
        (1, 2, 2_941, &[6]),
        (89, 90, 262_144, &full[..484]),
    ] {
        let written = FederationFragment::new(HASH, part, count, total, segment)?.to_text();
        let read = FederationFragment::parse(&written)?;
        assert_eq!(read.object_id(), HASH);
        assert_eq!(
            (read.part(), read.count(), read.total(), read.segment()),
            (part, count, total, segment)
        );
        assert_eq!(read.to_text(), written);
    }
    assert_eq!(
        FederationFragment::new(HASH, 0, 1, 3, b"abc")?
            .to_text()
            .as_str(),
        tag("0", "1", "3", "YWJj")
    );
    Ok(())
}

#[test]
fn a_tag_has_six_fields_of_version_1() {
    let good = tag("0", "1", "1", "AA");
    assert_eq!(refusal(&good), None);
    for wrong in [
        String::new(),
        "v1".to_owned(),
        good.replace("v1", "v2"),
        good.trim_end_matches(".AA").to_owned(),
    ] {
        let refused = refusal(&wrong);
        assert_eq!(
            refused,
            Some(FederationTextError::InvalidFragment),
            "{wrong}"
        );
    }
    for wrong in [
        format!("{good}."),
        format!("{good}.AA"),
        good.replace(".0.", ".00."),
    ] {
        assert!(refusal(&wrong).is_some(), "{wrong}");
    }
    let hash = good.replace(&HASH.to_text(), "AA");
    assert_eq!(refusal(&hash), Some(FederationTextError::NonCanonical));
}

/// The parts are as large as they can be, so the length of the object says how many there are and
/// how long each is.
#[test]
fn the_numbers_of_a_tag_fit_together() {
    let full = "A".repeat(3_920);
    let is_refused = |part: &str, count: &str, total: &str, segment: &str| {
        refusal(&tag(part, count, total, segment)) == Some(FederationTextError::FragmentRange)
    };
    assert_eq!(refusal(&tag("0", "2", "2941", &full)), None);
    assert_eq!(refusal(&tag("1", "2", "2941", "AA")), None);

    assert!(is_refused("2", "2", "2941", "AA"), "no such part");
    assert!(is_refused("0", "1", "2941", &full), "too few parts");
    assert!(is_refused("0", "3", "2941", &full), "too many parts");
    assert!(is_refused("0", "0", "0", ""), "an empty object");
    assert!(is_refused("0", "1", "1", ""), "an empty part");
    assert!(
        is_refused("0", "2", "2941", "AA"),
        "a part that is not full"
    );
    assert!(
        is_refused("1", "2", "2941", "AAA"),
        "a last part that is too long"
    );
    assert!(
        is_refused("0", "90", "262145", &full),
        "an object that is too long"
    );
    // Four characters more than fit, and one that is not part of any byte.
    assert!(is_refused("0", "1", "2940", &format!("{full}AAAA")));
    assert!(is_refused("0", "1", "2940", &format!("{full}A")));
}

#[test]
fn a_segment_has_one_text() {
    for wrong in ["AB", "A=", "A+"] {
        let refused = refusal(&tag("0", "1", "1", wrong));
        assert_eq!(refused, Some(FederationTextError::NonCanonical), "{wrong}");
    }
}
