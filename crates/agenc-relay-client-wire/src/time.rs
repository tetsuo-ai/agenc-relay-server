//! The times that clients name in history commands.

use std::ops::Range;

/// Where digits stand in a time, and what stands between them.
const FORM: &[u8] = b"0000-00-00T00:00:00.000Z";

/// Reads a time such as `2026-12-25T08:58:08.093Z` and returns the milliseconds since 1970.
#[must_use]
pub fn parse_time(text: &str) -> Option<u64> {
    let fits = |(byte, form): (&u8, &u8)| match form {
        b'0' => byte.is_ascii_digit(),
        form => byte == form,
    };
    if text.len() != FORM.len() || !text.as_bytes().iter().zip(FORM).all(fits) {
        return None;
    }
    let number = |digits: Range<usize>| text.get(digits)?.parse::<u64>().ok();
    let days = days_since_1970(number(0..4)?, number(5..7)?, number(8..10)?)?;
    let (hours, minutes, seconds) = (number(11..13)?, number(14..16)?, number(17..19)?);
    if hours > 23 || minutes > 59 || seconds > 59 {
        return None;
    }
    let seconds = ((days * 24 + hours) * 60 + minutes) * 60 + seconds;
    Some(seconds * 1_000 + number(20..23)?)
}

fn days_since_1970(year: u64, month: u64, day: u64) -> Option<u64> {
    let is_leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let february = if is_leap { 29 } else { 28 };
    let months = [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let earlier_months = usize::try_from(month).ok()?.checked_sub(1)?;
    if year < 1970 || !(1..=*months.get(earlier_months)?).contains(&day) {
        return None;
    }
    let last_year = year - 1;
    let leap_days = last_year / 4 - last_year / 100 + last_year / 400 - 477;
    let days: u64 = months.iter().take(earlier_months).sum();
    Some((year - 1970) * 365 + leap_days + days + day - 1)
}

#[cfg(test)]
mod tests {
    use super::parse_time;

    #[test]
    fn a_time_is_counted_in_milliseconds_since_1970() {
        for (text, milliseconds) in [
            ("1970-01-01T00:00:00.000Z", 0),
            ("1970-01-01T00:00:00.001Z", 1),
            ("2000-02-29T12:34:56.789Z", 951_827_696_789),
            ("2026-12-25T08:58:08.093Z", 1_798_189_088_093),
            ("2100-03-01T00:00:00.000Z", 4_107_542_400_000),
            ("9999-12-31T23:59:59.999Z", 253_402_300_799_999),
        ] {
            assert_eq!(parse_time(text), Some(milliseconds), "{text}");
        }
    }

    #[test]
    fn a_time_that_does_not_exist_or_has_another_form_is_refused() {
        for text in [
            "1969-12-31T23:59:59.999Z",
            "2023-02-29T00:00:00.000Z",
            "2100-02-29T00:00:00.000Z",
            "2024-04-31T00:00:00.000Z",
            "2024-00-01T00:00:00.000Z",
            "2024-13-01T00:00:00.000Z",
            "2024-01-00T00:00:00.000Z",
            "2024-01-32T00:00:00.000Z",
            "2024-01-01T24:00:00.000Z",
            "2024-01-01T00:60:00.000Z",
            "2016-12-31T23:59:60.000Z",
            "2024-01-01t00:00:00.000Z",
            "2024-01-01T00:00:00.000z",
            "2024-01-01T00:00:00.000+00:00",
            "2024-01-01T00:00:00.0000Z",
            "2024-01-01T00:00:00.00AZ",
            "2024-01-01T00:00:00Z",
            "+024-01-01T00:00:00.000Z",
            "",
        ] {
            assert_eq!(parse_time(text), None, "{text}");
        }
    }
}
