//! How the parts of objects are put together.

use super::*;

const PART: usize = 2_940;

fn key() -> FragmentDescriptorKey {
    FragmentDescriptorKey::derive("FREQUEST", &["a", "b"])
}

/// The parts of an object with this many times the same byte.
fn parts(fill: u8, length: usize) -> Vec<FederationFragment> {
    let object = vec![fill; length];
    split_fragments(federation_object_id(&object), &object).unwrap()
}

/// Hands over a part at this time and says which object it completes, if any.
fn admit(
    assembler: &mut FragmentAssembler,
    fragment: &FederationFragment,
    now_millis: u64,
) -> Result<Option<Vec<u8>>, AssemblyError> {
    match assembler.admit(key(), fragment, now_millis)? {
        AssemblyProgress::Incomplete => Ok(None),
        AssemblyProgress::Complete(object) => {
            assert_eq!(object.object_id(), fragment.object_id());
            Ok(Some(object.as_slice().to_vec()))
        }
    }
}

#[test]
fn the_key_of_a_line_tells_its_words_apart() {
    let same = FragmentDescriptorKey::derive("FREQUEST", &["a", "b"]);
    assert_eq!(key(), same);
    for (form, parameters) in [
        ("FREQUEST", &["ab"][..]),
        ("FREQUEST", &["a", "b", ""]),
        ("FREQUEST", &["b", "a"]),
        ("FRESULT", &["a", "b"]),
    ] {
        let other = FragmentDescriptorKey::derive(form, parameters);
        assert_ne!(key(), other, "{form} {parameters:?}");
    }
}

#[test]
fn an_object_is_cut_into_full_parts_and_a_last_one() {
    let lengths = |length| -> Vec<usize> {
        let parts = parts(1, length);
        parts.iter().map(|part| part.segment().len()).collect()
    };
    assert_eq!(lengths(1), [1]);
    assert_eq!(lengths(PART), [PART]);
    assert_eq!(lengths(2 * PART + 17), [PART, PART, 17]);
    assert_eq!(lengths(262_144).len(), 90);

    let too_long = split_fragments(FederationHash32::from_bytes([1; 32]), &[0; 262_145]);
    assert_eq!(too_long.err(), Some(FederationTextError::FragmentRange));
}

#[test]
fn the_parts_of_several_objects_can_come_in_turn() {
    let mut assembler = FragmentAssembler::new();
    let (first, second, small) = (parts(1, 2 * PART + 17), parts(2, PART + 1), parts(3, 100));
    assert_eq!(admit(&mut assembler, &first[0], 0), Ok(None));
    assert_eq!(admit(&mut assembler, &second[0], 0), Ok(None));
    assert_eq!(admit(&mut assembler, &first[1], 0), Ok(None));
    assert_eq!(admit(&mut assembler, &small[0], 0), Ok(Some(vec![3; 100])));
    assert_eq!(
        admit(&mut assembler, &second[1], 0),
        Ok(Some(vec![2; PART + 1]))
    );
    assert_eq!(
        admit(&mut assembler, &first[2], 0),
        Ok(Some(vec![1; 2 * PART + 17]))
    );
    assert!(assembler.incomplete.is_empty());
}

#[test]
fn a_part_that_is_not_the_next_one_ends_the_object() {
    let parts = parts(3, 3 * PART);
    let mut assembler = FragmentAssembler::new();
    let mut refusal = |before: &[usize], key, part: &FederationFragment| {
        for index in before {
            assert_eq!(admit(&mut assembler, &parts[*index], 0), Ok(None));
        }
        let refusal = assembler.admit(key, part, 0).err();
        assert!(assembler.incomplete.is_empty(), "{refusal:?}");
        refusal
    };
    let key = key();
    assert_eq!(
        refusal(&[], key, &parts[1]),
        Some(AssemblyError::OutOfOrder)
    );
    assert_eq!(
        refusal(&[0], key, &parts[2]),
        Some(AssemblyError::OutOfOrder)
    );
    assert_eq!(
        refusal(&[0, 1], key, &parts[1]),
        Some(AssemblyError::DuplicatePart)
    );
    assert_eq!(
        refusal(&[0, 1], key, &parts[0]),
        Some(AssemblyError::DuplicatePart)
    );

    let other_line = FragmentDescriptorKey::derive("FREQUEST", &["a", "c"]);
    assert_eq!(
        refusal(&[0], other_line, &parts[1]),
        Some(AssemblyError::DescriptorMismatch)
    );
    // The same number of parts, and another number.
    let (object_id, segment) = (parts[1].object_id(), parts[1].segment());
    for (count, total) in [(3, 3 * PART - 1), (2, 2 * PART)] {
        let total = u32::try_from(total).unwrap();
        let part = FederationFragment::new(object_id, 1, count, total, segment).unwrap();
        assert_eq!(
            refusal(&[0], key, &part),
            Some(AssemblyError::HeaderMismatch)
        );
    }
}

#[test]
fn an_object_has_the_id_of_its_lines() {
    let mut assembler = FragmentAssembler::new();
    let wrong_id = federation_object_id(b"something else");
    let parts = split_fragments(wrong_id, &[4; PART + 1]).unwrap();
    assert_eq!(admit(&mut assembler, &parts[0], 0), Ok(None));
    assert_eq!(
        admit(&mut assembler, &parts[1], 0),
        Err(AssemblyError::ObjectIdMismatch)
    );
    assert!(assembler.incomplete.is_empty());
}

#[test]
fn a_link_has_at_most_32_unfinished_objects() {
    let mut assembler = FragmentAssembler::new();
    for fill in 0..32 {
        assert_eq!(
            admit(&mut assembler, &parts(fill, PART + 1)[0], 0),
            Ok(None)
        );
    }
    let one_more = parts(32, PART + 1);
    assert_eq!(
        admit(&mut assembler, &one_more[0], 0),
        Err(AssemblyError::TooManyIncomplete)
    );
    // One of them is finished, so there is room for another.
    let object = vec![0; PART + 1];
    assert_eq!(
        admit(&mut assembler, &parts(0, PART + 1)[1], 0),
        Ok(Some(object))
    );
    assert_eq!(admit(&mut assembler, &one_more[0], 0), Ok(None));
}

#[test]
fn the_next_part_comes_within_15_seconds() {
    let (late, later) = (parts(5, 3 * PART), parts(6, 3 * PART));
    let mut assembler = FragmentAssembler::new();
    assert_eq!(admit(&mut assembler, &late[0], 0), Ok(None));
    assert_eq!(admit(&mut assembler, &late[1], 14_999), Ok(None));
    assert_eq!(
        admit(&mut assembler, &late[2], 29_999),
        Err(AssemblyError::Timeout)
    );

    assert_eq!(admit(&mut assembler, &late[0], 0), Ok(None));
    assert_eq!(admit(&mut assembler, &later[0], 5_000), Ok(None));
    assert_eq!(assembler.expire(14_999), 0);
    assert_eq!(assembler.expire(15_000), 1);
    assert_eq!(assembler.expire(19_999), 0);
    assert_eq!(assembler.expire(20_000), 1);
    assert!(assembler.incomplete.is_empty());
}

#[test]
fn the_last_part_comes_within_120_seconds() {
    let parts = parts(5, 14 * PART);
    let mut assembler = FragmentAssembler::new();
    for (part, now) in parts.iter().take(12).zip((0..).step_by(10_000)) {
        assert_eq!(admit(&mut assembler, part, now), Ok(None));
    }
    assert_eq!(admit(&mut assembler, &parts[12], 119_999), Ok(None));
    assert_eq!(
        admit(&mut assembler, &parts[13], 120_000),
        Err(AssemblyError::Timeout)
    );
}
