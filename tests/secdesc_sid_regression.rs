use rusthound_ce::enums::constants::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_OBJECT_ACE_TYPE, ACCESS_DENIED_ACE_TYPE,
    ACCESS_DENIED_OBJECT_ACE_TYPE, INHERITED_ACE, INHERIT_ONLY_ACE,
};
use rusthound_ce::enums::secdesc::{
    AccessAllowedAce, AccessAllowedObjectAce, Ace, AceFormat, Acl, LdapSid,
    LdapSidIdentifiedAuthority, ObjectAceFlags, SecurityDescriptor,
};
use rusthound_ce::enums::sid::{
    _decode_guid, bin_to_string, decode_guid_le, guess_object_type_from_str, hex_push, is_sid,
    objectsid_to_vec8, sid_maker,
};

fn build_sid_bytes(revision: u8, authority: [u8; 6], sub_authorities: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + sub_authorities.len() * 4);
    out.push(revision);
    out.push(sub_authorities.len() as u8);
    out.extend_from_slice(&authority);
    for sub in sub_authorities {
        out.extend_from_slice(&sub.to_le_bytes());
    }
    out
}

fn build_standard_ace(
    ace_type: u8,
    ace_flags: u8,
    mask: u32,
    sid: &[u8],
    pad_bytes: usize,
) -> Vec<u8> {
    let body_len = 4 + sid.len() + pad_bytes;
    let ace_size = (4 + body_len) as u16;
    let mut out = Vec::with_capacity(ace_size as usize);
    out.push(ace_type);
    out.push(ace_flags);
    out.extend_from_slice(&ace_size.to_le_bytes());
    out.extend_from_slice(&mask.to_le_bytes());
    out.extend_from_slice(sid);
    out.resize(ace_size as usize, 0x00);
    out
}

fn build_object_ace(
    ace_type: u8,
    ace_flags: u8,
    mask: u32,
    obj_flags: u32,
    object_type: Option<&[u8; 16]>,
    inherited_object_type: Option<&[u8; 16]>,
    sid: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&mask.to_le_bytes());
    body.extend_from_slice(&obj_flags.to_le_bytes());
    if let Some(guid) = object_type {
        body.extend_from_slice(guid);
    }
    if let Some(guid) = inherited_object_type {
        body.extend_from_slice(guid);
    }
    body.extend_from_slice(sid);

    let ace_size = (4 + body.len()) as u16;
    let mut out = Vec::with_capacity(ace_size as usize);
    out.push(ace_type);
    out.push(ace_flags);
    out.extend_from_slice(&ace_size.to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn build_acl(revision: u8, aces: &[&[u8]]) -> Vec<u8> {
    let body_len: usize = aces.iter().map(|ace| ace.len()).sum();
    let acl_size = (8 + body_len) as u16;
    let mut out = Vec::with_capacity(acl_size as usize);
    out.push(revision);
    out.push(0x00); // sbz1
    out.extend_from_slice(&acl_size.to_le_bytes());
    out.extend_from_slice(&(aces.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // sbz2
    for ace in aces {
        out.extend_from_slice(ace);
    }
    out
}

// ---------------------------------------------------------------------------
// SecurityDescriptor tests
// ---------------------------------------------------------------------------

#[test]
fn security_descriptor_parses_self_relative_header_and_preserves_remainder() {
    let mut bytes = Vec::new();
    bytes.push(1); // revision
    bytes.push(0); // sbz1
    bytes.extend_from_slice(&0x9004u16.to_le_bytes()); // SE_SELF_RELATIVE | SE_DACL_PROTECTED | SE_DACL_PRESENT
    bytes.extend_from_slice(&120u32.to_le_bytes()); // offset_owner
    bytes.extend_from_slice(&148u32.to_le_bytes()); // offset_group
    bytes.extend_from_slice(&20u32.to_le_bytes()); // offset_sacl
    bytes.extend_from_slice(&64u32.to_le_bytes()); // offset_dacl
    bytes.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

    let (rem, sd) = SecurityDescriptor::parse(&bytes).expect("valid 20-byte header");
    assert_eq!(rem, &[0xDE, 0xAD, 0xBE, 0xEF]);
    assert_eq!(sd.revision, 1);
    assert_eq!(sd.sbz1, 0);
    assert_eq!(sd.control, 0x9004);
    assert_eq!(sd.offset_owner, 120);
    assert_eq!(sd.offset_group, 148);
    assert_eq!(sd.offset_sacl, 20);
    assert_eq!(sd.offset_dacl, 64);
}

#[test]
fn security_descriptor_parses_null_optional_offsets() {
    let mut bytes = [0u8; 20];
    bytes[0] = 1; // revision
    bytes[2..4].copy_from_slice(&0x8000u16.to_le_bytes()); // SE_SELF_RELATIVE only

    let (rem, sd) = SecurityDescriptor::parse(&bytes).expect("valid header with zero offsets");
    assert!(rem.is_empty());
    assert_eq!(sd.offset_owner, 0);
    assert_eq!(sd.offset_group, 0);
    assert_eq!(sd.offset_sacl, 0);
    assert_eq!(sd.offset_dacl, 0);
}

#[test]
fn security_descriptor_rejects_all_truncated_lengths_without_panicking() {
    let full = [0x01u8; 20];
    for len in 0..20 {
        assert!(
            SecurityDescriptor::parse(&full[..len]).is_err(),
            "expected Err for {len}-byte SecurityDescriptor header"
        );
    }
}

// ---------------------------------------------------------------------------
// LdapSid & LdapSidIdentifiedAuthority tests
// ---------------------------------------------------------------------------

#[test]
fn ldap_sid_parses_well_known_and_domain_sids() {
    // S-1-1-0 (Everyone)
    let everyone = build_sid_bytes(1, [0, 0, 0, 0, 0, 1], &[0]);
    let (rem, parsed) = LdapSid::parse(&everyone).expect("Everyone SID");
    assert!(rem.is_empty());
    assert_eq!(parsed.revision, 1);
    assert_eq!(parsed.sub_authority_count, 1);
    assert_eq!(parsed.identifier_authority.value, [0, 0, 0, 0, 0, 1]);
    assert_eq!(parsed.sub_authority, [0]);
    assert_eq!(sid_maker(parsed, "essos.local"), "ESSOS.LOCAL-S-1-1-0");

    // S-1-5-32-544 (BUILTIN\Administrators)
    let admins = build_sid_bytes(1, [0, 0, 0, 0, 0, 5], &[32, 544]);
    let (_, parsed) = LdapSid::parse(&admins).expect("Administrators SID");
    assert_eq!(sid_maker(parsed, "essos.local"), "ESSOS.LOCAL-S-1-5-32-544");

    // Full domain admin SID: S-1-5-21-1107894465-4120007728-1603665553-512
    let mut domain_admin = build_sid_bytes(
        1,
        [0, 0, 0, 0, 0, 5],
        &[21, 1107894465, 4120007728, 1603665553, 512],
    );
    domain_admin.extend_from_slice(&[0xAA, 0xBB]);
    let (rem, parsed) = LdapSid::parse(&domain_admin).expect("Domain Admins SID");
    assert_eq!(rem, &[0xAA, 0xBB]);
    assert_eq!(
        sid_maker(parsed, "essos.local"),
        "S-1-5-21-1107894465-4120007728-1603665553-512"
    );
}

#[test]
fn ldap_sid_handles_zero_sub_authorities_cleanly() {
    let raw = build_sid_bytes(1, [0, 0, 0, 0, 0, 5], &[]);
    let (rem, parsed) = LdapSid::parse(&raw).expect("SID with 0 sub-authorities");
    assert!(rem.is_empty());
    assert_eq!(parsed.sub_authority_count, 0);
    assert!(parsed.sub_authority.is_empty());
    assert_eq!(sid_maker(parsed, "corp.local"), "CORP.LOCAL-S-1-5");
}

#[test]
fn ldap_sid_and_authority_reject_truncated_inputs_without_panicking() {
    let zeros = [0u8; 6];
    for len in 0..6 {
        assert!(LdapSidIdentifiedAuthority::parse(&zeros[..len]).is_err());
    }

    // Truncated header and payload (0..12 bytes)
    let valid_one_sub = build_sid_bytes(1, [0, 0, 0, 0, 0, 5], &[18]);
    for len in 0..valid_one_sub.len() {
        assert!(
            LdapSid::parse(&valid_one_sub[..len]).is_err(),
            "expected Err for {len}-byte truncated SID"
        );
    }

    // Declared sub_authority_count = 255 with no sub-authority payload bytes
    let inflated = [1u8, 255, 0, 0, 0, 0, 0, 5];
    assert!(LdapSid::parse(&inflated).is_err());
}

// ---------------------------------------------------------------------------
// Ace, AceFormat, ObjectAceFlags tests & panic regressions
// ---------------------------------------------------------------------------

#[test]
fn ace_parses_all_four_supported_types_and_accessors() {
    let sid_bytes = build_sid_bytes(1, [0, 0, 0, 0, 0, 5], &[32, 544]);
    let obj_guid: [u8; 16] = [
        0xc0, 0x79, 0x96, 0xbf, 0xe6, 0x0d, 0xd0, 0x11, 0xa2, 0x85, 0x00, 0xaa, 0x00, 0x30, 0x49,
        0xe2,
    ];
    let inh_guid: [u8; 16] = [
        0xba, 0x7a, 0x96, 0xbf, 0xe6, 0x0d, 0xd0, 0x11, 0xa2, 0x85, 0x00, 0xaa, 0x00, 0x30, 0x49,
        0xe2,
    ];

    for ace_type in [ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE] {
        let raw = build_standard_ace(ace_type, INHERITED_ACE, 0x000F_01FF, &sid_bytes, 0);
        let (rem, ace) = Ace::parse(&raw).expect("standard ACE");
        assert!(rem.is_empty());
        assert_eq!(ace.ace_type, ace_type);
        assert_eq!(ace.ace_flags, INHERITED_ACE);
        assert_eq!(AceFormat::get_mask(&ace.data), Some(0x000F_01FF));
        assert!(AceFormat::get_flags(&ace.data).is_none());
        assert_eq!(AceFormat::get_object_type(&ace.data), None);
        assert_eq!(AceFormat::get_inherited_object_type(&ace.data), None);
        let sid = AceFormat::get_sid(ace.data).expect("SID present");
        assert_eq!(sid.sub_authority, [32, 544]);
    }

    // Object ACEs across all 4 valid flag combinations (0x00, 0x01, 0x02, 0x03)
    let cases = [
        (0x0000u32, None, None),
        (0x0001u32, Some(&obj_guid), None),
        (0x0002u32, None, Some(&inh_guid)),
        (0x0003u32, Some(&obj_guid), Some(&inh_guid)),
    ];

    for ace_type in [ACCESS_ALLOWED_OBJECT_ACE_TYPE, ACCESS_DENIED_OBJECT_ACE_TYPE] {
        for (flags_bits, obj, inh) in cases {
            let raw = build_object_ace(
                ace_type,
                INHERITED_ACE | INHERIT_ONLY_ACE,
                0x0000_0100,
                flags_bits,
                obj,
                inh,
                &sid_bytes,
            );
            let (rem, ace) = Ace::parse(&raw).expect("object ACE");
            assert!(rem.is_empty());
            assert_eq!(ace.ace_type, ace_type);
            assert_eq!(AceFormat::get_mask(&ace.data), Some(0x0000_0100));
            assert_eq!(
                AceFormat::get_flags(&ace.data).map(|f| f.bits()),
                Some(flags_bits)
            );
            assert_eq!(
                AceFormat::get_object_type(&ace.data),
                obj.map(|g| u128::from_le_bytes(*g))
            );
            assert_eq!(
                AceFormat::get_inherited_object_type(&ace.data),
                inh.map(|g| u128::from_le_bytes(*g))
            );
            let sid = AceFormat::get_sid(ace.data).expect("object ACE SID");
            assert_eq!(sid.sub_authority, [32, 544]);
        }
    }
}

#[test]
fn ace_format_empty_accessors_return_none() {
    assert_eq!(AceFormat::get_mask(&AceFormat::Empty), None);
    assert!(AceFormat::get_flags(&AceFormat::Empty).is_none());
    assert_eq!(AceFormat::get_object_type(&AceFormat::Empty), None);
    assert_eq!(AceFormat::get_inherited_object_type(&AceFormat::Empty), None);
    assert!(AceFormat::get_sid(AceFormat::Empty).is_none());
}

#[test]
fn ace_rejects_ace_size_smaller_than_header_without_underflow_panic() {
    for bad_size in 0u16..4 {
        let mut raw = vec![ACCESS_ALLOWED_ACE_TYPE, 0x00];
        raw.extend_from_slice(&bad_size.to_le_bytes());
        raw.extend_from_slice(&[0u8; 32]);
        assert!(
            Ace::parse(&raw).is_err(),
            "expected Err for ace_size={bad_size}"
        );
    }
}

#[test]
fn ace_rejects_truncated_headers_and_oversized_length_without_panicking() {
    // Truncated ACE header (0..4 bytes)
    let zeros = [0u8; 4];
    for len in 0..4 {
        assert!(Ace::parse(&zeros[..len]).is_err());
    }

    // ace_size claims 64 bytes when only 16 bytes exist in buffer
    let mut oversized = vec![ACCESS_ALLOWED_ACE_TYPE, 0x00];
    oversized.extend_from_slice(&64u16.to_le_bytes());
    oversized.extend_from_slice(&[0u8; 12]);
    assert!(Ace::parse(&oversized).is_err());

    // ace_size == 4 (empty body) cannot contain AccessAllowedAce
    let empty_body = [ACCESS_ALLOWED_ACE_TYPE, 0x00, 0x04, 0x00];
    assert!(Ace::parse(&empty_body).is_err());

    // Direct truncated AccessAllowedAce / AccessAllowedObjectAce buffers
    assert!(AccessAllowedAce::parse(&[0u8; 7]).is_err());
    assert!(AccessAllowedObjectAce::parse(&[0u8; 7]).is_err());
}

#[test]
fn ace_format_rejects_unknown_ace_types_without_panicking() {
    let sid_bytes = build_sid_bytes(1, [0, 0, 0, 0, 0, 5], &[18]);

    // SYSTEM_AUDIT_ACE_TYPE (0x02), ACCESS_ALLOWED_CALLBACK_ACE_TYPE (0x09), and arbitrary 0xFF
    for unknown_type in [0x02u8, 0x03, 0x04, 0x09, 0x0A, 0x11, 0xFF] {
        let raw = build_standard_ace(unknown_type, 0x00, 0x0001_0000, &sid_bytes, 0);
        assert!(
            Ace::parse(&raw).is_err(),
            "expected Err for unknown ace_type=0x{unknown_type:02X}"
        );
        assert!(AceFormat::parse(&raw[4..], unknown_type).is_err());
    }
}

#[test]
fn object_ace_flags_rejects_reserved_bits_and_short_buffers_without_panicking() {
    let zeros = [0u8; 4];
    for len in 0..4 {
        assert!(ObjectAceFlags::parse(&zeros[..len]).is_err());
    }

    for invalid_bits in [0x0004u32, 0x0008, 0x00FF, 0x8000_0000, u32::MAX] {
        assert!(
            ObjectAceFlags::parse(&invalid_bits.to_le_bytes()).is_err(),
            "expected Err for invalid ObjectAceFlags 0x{invalid_bits:08X}"
        );

        // Also exercise through Ace::parse
        let sid_bytes = build_sid_bytes(1, [0, 0, 0, 0, 0, 5], &[18]);
        let raw = build_object_ace(
            ACCESS_ALLOWED_OBJECT_ACE_TYPE,
            0x00,
            0x0000_0010,
            invalid_bits,
            None,
            None,
            &sid_bytes,
        );
        assert!(Ace::parse(&raw).is_err());
    }
}

// ---------------------------------------------------------------------------
// Acl tests
// ---------------------------------------------------------------------------

#[test]
fn acl_parses_empty_dacl() {
    let raw = build_acl(2, &[]);
    let (rem, acl) = Acl::parse(&raw).expect("empty DACL");
    assert!(rem.is_empty());
    assert_eq!(acl.acl_revision, 2);
    assert_eq!(acl.acl_size, 8);
    assert_eq!(acl.ace_count, 0);
    assert!(acl.data.is_empty());
}

#[test]
fn acl_parses_mixed_aces_with_padded_ace_size() {
    let sid_a = build_sid_bytes(1, [0, 0, 0, 0, 0, 5], &[18]);
    let sid_b = build_sid_bytes(1, [0, 0, 0, 0, 0, 5], &[32, 544]);
    let obj_guid = [0x11u8; 16];

    // First ACE carries 8 trailing padding bytes inside ace_size; parser must skip them cleanly
    let ace1 = build_standard_ace(ACCESS_ALLOWED_ACE_TYPE, 0x00, 0x000F_01FF, &sid_a, 8);
    let ace2 = build_object_ace(
        ACCESS_ALLOWED_OBJECT_ACE_TYPE,
        INHERITED_ACE,
        0x0000_0100,
        0x0001,
        Some(&obj_guid),
        None,
        &sid_b,
    );
    let ace3 = build_standard_ace(ACCESS_DENIED_ACE_TYPE, 0x00, 0x0001_0000, &sid_b, 0);

    let raw = build_acl(4, &[&ace1, &ace2, &ace3]);
    let (rem, acl) = Acl::parse(&raw).expect("mixed ACL");
    assert!(rem.is_empty());
    assert_eq!(acl.acl_revision, 4);
    assert_eq!(acl.ace_count, 3);
    assert_eq!(acl.data.len(), 3);
    assert_eq!(acl.data[0].ace_type, ACCESS_ALLOWED_ACE_TYPE);
    assert_eq!(acl.data[1].ace_type, ACCESS_ALLOWED_OBJECT_ACE_TYPE);
    assert_eq!(acl.data[2].ace_type, ACCESS_DENIED_ACE_TYPE);
}

#[test]
fn acl_rejects_truncated_headers_inflated_ace_count_and_bad_inner_aces() {
    // Truncated header (0..8 bytes)
    let zeros = [0u8; 8];
    for len in 0..8 {
        assert!(Acl::parse(&zeros[..len]).is_err());
    }

    // Header claims 1, 10, or u16::MAX ACEs but contains zero ACE bytes
    for count in [1u16, 10, u16::MAX] {
        let mut raw = vec![4, 0, 8, 0];
        raw.extend_from_slice(&count.to_le_bytes());
        raw.extend_from_slice(&0u16.to_le_bytes());
        assert!(Acl::parse(&raw).is_err());
    }

    // Valid ACL header containing an ACE with ace_size = 2 (underflow guard)
    let bad_size_ace = [ACCESS_ALLOWED_ACE_TYPE, 0x00, 0x02, 0x00];
    let raw_bad_size = build_acl(2, &[&bad_size_ace]);
    assert!(Acl::parse(&raw_bad_size).is_err());

    // Valid ACL header containing an unknown ACE type (0x09)
    let sid = build_sid_bytes(1, [0, 0, 0, 0, 0, 5], &[18]);
    let bad_type_ace = build_standard_ace(0x09, 0x00, 0x0000_0001, &sid, 0);
    let raw_bad_type = build_acl(4, &[&bad_type_ace]);
    assert!(Acl::parse(&raw_bad_type).is_err());
}

// ---------------------------------------------------------------------------
// sid.rs helpers & panic regressions
// ---------------------------------------------------------------------------

#[test]
fn sid_maker_handles_short_authority_without_panicking_and_boundary_lengths() {
    // Short/empty identifier_authority vector must not panic
    let malformed = LdapSid {
        revision: 1,
        sub_authority_count: 1,
        identifier_authority: LdapSidIdentifiedAuthority { value: vec![] },
        sub_authority: vec![500],
    };
    assert_eq!(sid_maker(malformed, "test.local"), "TEST.LOCAL-S-1-0-500");

    // Length 16 ("S-1-5-21-1234567") gets domain-prefixed; length 17 ("S-1-5-21-12345678") does not
    let len_16 = LdapSid {
        revision: 1,
        sub_authority_count: 2,
        identifier_authority: LdapSidIdentifiedAuthority {
            value: vec![0, 0, 0, 0, 0, 5],
        },
        sub_authority: vec![21, 1_234_567],
    };
    assert_eq!(sid_maker(len_16, "corp.local"), "CORP.LOCAL-S-1-5-21-1234567");

    let len_17 = LdapSid {
        revision: 1,
        sub_authority_count: 2,
        identifier_authority: LdapSidIdentifiedAuthority {
            value: vec![0, 0, 0, 0, 0, 5],
        },
        sub_authority: vec![21, 12_345_678],
    };
    assert_eq!(sid_maker(len_17, "corp.local"), "S-1-5-21-12345678");
}

#[test]
fn guid_decoders_handle_real_ad_guid_and_reject_short_slices_without_panicking() {
    // AD schemaClassGUID for "user": BF967ABA-0DE6-11D0-A285-00AA003049E2
    let user_class_guid: [u8; 16] = [
        0xba, 0x7a, 0x96, 0xbf, 0xe6, 0x0d, 0xd0, 0x11, 0xa2, 0x85, 0x00, 0xaa, 0x00, 0x30, 0x49,
        0xe2,
    ];
    assert_eq!(
        decode_guid_le(&user_class_guid),
        "BF967ABA-0DE6-11D0-A285-00AA003049E2"
    );

    // Leading-zero bytes stay zero-padded in decode_guid_le
    let zero_guid = [0u8; 16];
    assert_eq!(
        decode_guid_le(&zero_guid),
        "00000000-0000-0000-0000-000000000000"
    );

    // Truncated slices (0..16 bytes) must not panic in any GUID decoder
    let short_buf = [0xABu8; 16];
    for len in 0..16 {
        let short = &short_buf[..len];
        assert_eq!(decode_guid_le(short), "");
        assert_eq!(_decode_guid(short), "");
        assert_eq!(bin_to_string(short), "");
    }
}

#[test]
fn sid_utility_helpers_match_expected_mappings() {
    assert_eq!(objectsid_to_vec8("S-1-5-18"), b"S-1-5-18".as_slice());
    assert_eq!(hex_push(&[]), "");
    assert_eq!(hex_push(&[0x00, 0x0A, 0xFF]), "0AFF");

    assert!(is_sid("S-1-5-18").unwrap());
    assert!(is_sid("DOMAIN.LOCAL-S-1-5-32-544").unwrap());
    assert!(!is_sid("").unwrap());
    assert!(!is_sid("S-1-1-0").unwrap());

    for group_sid in [
        "S-1-5-32-544",
        "S-1-5-32-545",
        "S-1-5-32-555",
        "S-1-5-32-562",
        "S-1-5-32-580",
        "S-1-5-11",
        "S-1-5-4",
        "S-1-1-0",
    ] {
        assert_eq!(guess_object_type_from_str(group_sid), "Group");
    }

    for user_sid in ["S-1-5-18", "S-1-5-19", "S-1-5-20"] {
        assert_eq!(guess_object_type_from_str(user_sid), "User");
    }

    assert_eq!(
        guess_object_type_from_str("S-1-5-21-1107894465-4120007728-1603665553-500"),
        "Base"
    );
    assert_eq!(guess_object_type_from_str(""), "Base");
}