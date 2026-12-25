//! An entry is found by its key and by its second key until it is removed.
#![forbid(unsafe_code)]

use super::*;

#[derive(Debug, Eq, PartialEq)]
struct Named(&'static str, u8);

impl Entry for Named {
    type Second = u8;

    fn second(&self) -> u8 {
        self.1
    }
}

fn names(entries: &Indexed<u32, Named>, second: u8) -> Vec<&'static str> {
    entries.with(second).map(|(_, entry)| entry.0).collect()
}

#[test]
fn entries_are_found_by_the_second_key_until_they_are_removed() {
    let mut entries = Indexed::default();
    entries.insert(1, Named("one", 7));
    entries.insert(2, Named("two", 8));
    entries.insert(3, Named("three", 7));
    assert_eq!(names(&entries, 7), ["one", "three"]);
    assert_eq!(names(&entries, 8), ["two"]);
    assert_eq!(names(&entries, 9), [""; 0]);

    assert_eq!(entries.remove(&1), Some(Named("one", 7)));
    assert_eq!(entries.remove(&1), None);
    assert_eq!(names(&entries, 7), ["three"]);
    assert_eq!(entries.remove(&3), Some(Named("three", 7)));
    assert_eq!(entries.keys_with(7).count(), 0);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries.by_second.len(), 1, "nothing is left of the others");
}

#[test]
fn an_entry_in_the_place_of_another_has_its_own_second_key() {
    let mut entries = Indexed::default();
    entries.insert(1, Named("one", 7));
    entries.insert(1, Named("other", 8));
    assert_eq!(names(&entries, 7), [""; 0]);
    assert_eq!(names(&entries, 8), ["other"]);
    assert_eq!(entries.len(), 1);
}
