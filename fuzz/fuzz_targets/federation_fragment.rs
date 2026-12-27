#![no_main]
#![forbid(unsafe_code)]

//! The lines between relays, and objects that are cut into parts for them. The first byte selects:
//! the rest is a line, or an object to cut and put together, which is also read as the tag of a
//! line.

use agenc_relay_federation_wire::{
    AssemblyProgress, FEDERATION_FRAGMENT_TAG_NAME, FederationFragment, FederationFrame,
    FederationLine, FragmentAssembler, FragmentDescriptorKey, federation_object_id,
    split_fragments,
};
use libfuzzer_sys::fuzz_target;

const PEER: &str = "core.example";

fn read_line(text: &str) -> Option<FederationFrame> {
    let mut words = text.split(' ');
    let mut first = words.next()?;
    let mut fragment = None;
    if let Some(tag) = first.strip_prefix('@') {
        let (name, value) = tag.split_once('=')?;
        if name != FEDERATION_FRAGMENT_TAG_NAME {
            return None;
        }
        fragment = Some(value);
        first = words.next()?;
    }
    let sender = first.strip_prefix(':')?;
    let command = words.next()?;
    let parameters: Vec<&str> = words.collect();
    let line = FederationLine {
        sender,
        fragment,
        command,
        parameters: &parameters,
    };
    FederationFrame::parse(line, PEER).ok()
}

/// There is only one way to write a frame, so a line that can be read comes out again.
fn fuzz_line(text: &str) {
    if let Some(frame) = read_line(text) {
        let written = frame.render(PEER).expect("what was read can be written");
        assert_eq!(written.as_str().strip_suffix("\r\n"), Some(text));
    }
}

/// The parts of an object give the same object again. Any other part is refused, or its object
/// stays unfinished until its time is over.
fn fuzz_assembly(data: &[u8]) {
    let key = FragmentDescriptorKey::derive("FREQUEST", &["x"]);
    if !data.is_empty() && data.len() <= 262_144 {
        let mut assembler = FragmentAssembler::new();
        let parts = split_fragments(federation_object_id(data), data).expect("it is not too long");
        let mut whole = None;
        for part in &parts {
            assert!(whole.is_none());
            match assembler.admit(key, part, 0) {
                Ok(AssemblyProgress::Complete(object)) => whole = Some(object),
                Ok(AssemblyProgress::Incomplete) => {}
                Err(error) => panic!("a part of the object was refused: {error}"),
            }
        }
        assert_eq!(whole.expect("all parts were there").as_slice(), data);
    }
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(fragment) = FederationFragment::parse(text)
    {
        let mut assembler = FragmentAssembler::new();
        let progress = assembler.admit(key, &fragment, 0);
        let is_unfinished = matches!(progress, Ok(AssemblyProgress::Incomplete));
        assert_eq!(assembler.expire(u64::MAX), usize::from(is_unfinished));
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, input)) = data.split_first() else {
        return;
    };
    if selector % 2 == 0 {
        if let Ok(text) = std::str::from_utf8(input) {
            fuzz_line(text);
        }
    } else {
        fuzz_assembly(input);
    }
});
