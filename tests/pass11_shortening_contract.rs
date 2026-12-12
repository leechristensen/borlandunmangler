use borlandunmangler::{shorten_bcc32, shorten_bcc32_bytes};

#[test]
fn checked_string_helper_rejects_inputs_outside_source_identifier_domain() {
    assert!(shorten_bcc32("extended_é", 8).is_err());
    assert!(shorten_bcc32("prefix\0tail", 255).is_err());
}

#[test]
fn byte_helper_uses_c_string_termination_and_hashes_arbitrary_nonzero_bytes() {
    assert_eq!(shorten_bcc32_bytes(b"prefix\0discarded", 255), b"prefix");

    let arbitrary = [0xff; 9];
    assert_eq!(
        shorten_bcc32_bytes(&arbitrary, 8),
        [0xff, 0xff, 0xff, 0xff, b'z', b'z', b'f', b'k']
    );
}

#[test]
fn byte_and_checked_string_helpers_agree_on_the_compiler_source_domain() {
    let full = format!("@{}$qi", "A".repeat(250));
    assert_eq!(
        shorten_bcc32(&full, 255).unwrap().into_bytes(),
        shorten_bcc32_bytes(full.as_bytes(), 255)
    );
}
