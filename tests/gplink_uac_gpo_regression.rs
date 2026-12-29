use rusthound_ce::enums::gplink::parse_gplink;
use rusthound_ce::enums::uacflags::get_flag;
use rusthound_ce::modules::gpo::{
    decode_gpttmpl_bytes, parse_gpttmpl, parse_gpttmpl_bytes, parse_groups_xml, GpoError,
    GppGroupAction, GppMemberAction, RestrictedGroupOperation,
};

// ---------------------------------------------------------------------------
// gplink.rs regression tests
// ---------------------------------------------------------------------------

#[test]
fn gplink_uppercases_guids_handles_whitespace_and_semicolons_in_dn() {
    let guid_a = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let guid_b = "12345678-9abc-def0-1234-56789abcdef0";
    let input = format!(
        "  [LDAP://CN=foo;bar,CN={{{guid_a}}},CN=Policies,CN=System,DC=essos,DC=local;0] \t\r\n\
         [LDAP://CN={{{guid_b}}},CN=Policies,CN=System,DC=essos,DC=local;2]  "
    );

    let links = parse_gplink(input).expect("valid gPLink with whitespace and DN semicolon");
    assert_eq!(links.len(), 2);
    assert_eq!(links[0].guid(), &guid_a.to_uppercase());
    assert!(!*links[0].is_enforced());
    assert_eq!(links[1].guid(), &guid_b.to_uppercase());
    assert!(*links[1].is_enforced());
}

#[test]
fn gplink_handles_whitespace_only_and_extended_option_bitmasks() {
    assert!(parse_gplink("   \t\r\n  ".to_string()).unwrap().is_empty());

    let g0 = "00000000-0000-0000-0000-000000000000";
    let g1 = "11111111-1111-1111-1111-111111111111";
    let g2 = "22222222-2222-2222-2222-222222222222";
    let g3 = "33333333-3333-3333-3333-333333333333";

    // Bit 0 = disabled, Bit 1 = enforced; higher bits must preserve those semantics.
    let input = format!(
        "[LDAP://CN={{{g0}}},CN=Policies,CN=System,DC=corp,DC=local;4]\
         [LDAP://CN={{{g1}}},CN=Policies,CN=System,DC=corp,DC=local;5]\
         [LDAP://CN={{{g2}}},CN=Policies,CN=System,DC=corp,DC=local;6]\
         [LDAP://CN={{{g3}}},CN=Policies,CN=System,DC=corp,DC=local;7]"
    );

    let links = parse_gplink(input).expect("extended bitmask values");
    assert_eq!(links.len(), 2);
    assert_eq!(links[0].guid(), g0);
    assert!(!*links[0].is_enforced());
    assert_eq!(links[1].guid(), g2);
    assert!(*links[1].is_enforced());
}

#[test]
fn gplink_rejects_malformed_entries_without_panicking() {
    let valid_guid = "11111111-1111-1111-1111-111111111111";
    let invalid_cases = [
        // Missing opening '['
        format!("LDAP://CN={{{valid_guid}}},CN=Policies,CN=System,DC=corp,DC=local;0]"),
        // Missing closing ']'
        format!("[LDAP://CN={{{valid_guid}}},CN=Policies,CN=System,DC=corp,DC=local;0"),
        // Empty brackets
        "[]".to_string(),
        // Missing ';' options separator
        format!("[LDAP://CN={{{valid_guid}}},CN=Policies,CN=System,DC=corp,DC=local]"),
        // Missing GUID / too short to match 36-char GUID
        "[LDAP://CN={short-guid},CN=Policies,CN=System,DC=corp,DC=local;0]".to_string(),
        // Empty options
        format!("[LDAP://CN={{{valid_guid}}},CN=Policies,CN=System,DC=corp,DC=local;]"),
        // Non-numeric options
        format!("[LDAP://CN={{{valid_guid}}},CN=Policies,CN=System,DC=corp,DC=local;abc]"),
        // Negative options
        format!("[LDAP://CN={{{valid_guid}}},CN=Policies,CN=System,DC=corp,DC=local;-1]"),
        // Overflowing u32 options
        format!("[LDAP://CN={{{valid_guid}}},CN=Policies,CN=System,DC=corp,DC=local;4294967296]"),
        // Trailing garbage after a valid entry
        format!("[LDAP://CN={{{valid_guid}}},CN=Policies,CN=System,DC=corp,DC=local;0]trailing"),
    ];

    for bad in invalid_cases {
        assert!(
            parse_gplink(bad.clone()).is_err(),
            "expected Err for malformed gPLink: {bad}"
        );
    }
}

// ---------------------------------------------------------------------------
// uacflags.rs regression tests
// ---------------------------------------------------------------------------

#[test]
fn uac_get_flag_maps_every_defined_bit_individually() {
    let defined: [(u32, &str); 22] = [
        (0x0001, "Script"),
        (0x0002, "AccountDisable"),
        (0x0008, "HomeDirRequired"),
        (0x0010, "Lockout"),
        (0x0020, "PasswordNotRequired"),
        (0x0040, "PasswordCantChange"),
        (0x0080, "EncryptedTextPwdAllowed"),
        (0x0100, "TempDuplicateAccount"),
        (0x0200, "NormalAccount"),
        (0x0800, "InterdomainTrustAccount"),
        (0x1000, "WorkstationTrustAccount"),
        (0x2000, "ServerTrustAccount"),
        (0x10000, "DontExpirePassword"),
        (0x20000, "MnsLogonAccount"),
        (0x40000, "SmartcardRequired"),
        (0x80000, "TrustedForDelegation"),
        (0x10_0000, "NotDelegated"),
        (0x20_0000, "UseDesKeyOnly"),
        (0x40_0000, "DontReqPreauth"),
        (0x80_0000, "PasswordExpired"),
        (0x100_0000, "TrustedToAuthForDelegation"),
        (0x0400_0000, "PartialSecretsAccount"),
    ];

    for (bit, expected) in defined {
        assert_eq!(get_flag(bit), vec![expected], "mismatch for bit 0x{bit:08X}");
    }

    // All bits set returns all 22 flags in canonical bit order without panicking.
    let expected_all: Vec<String> = defined.iter().map(|(_, name)| (*name).to_string()).collect();
    assert_eq!(get_flag(u32::MAX), expected_all);
}

#[test]
fn uac_get_flag_ignores_zero_and_unmapped_bits_and_decodes_ad_archetypes() {
    assert!(get_flag(0).is_empty());

    // Reserved / unmapped UAC bits must be ignored cleanly.
    let unmapped = 0x0004 | 0x0400 | 0x4000 | 0x8000 | 0x0200_0000 | 0x0800_0000 | 0xF000_0000;
    assert!(get_flag(unmapped).is_empty());

    // Disabled normal user with non-expiring password (66050 = 0x10202)
    assert_eq!(
        get_flag(66_050),
        vec!["AccountDisable", "NormalAccount", "DontExpirePassword"]
    );

    // AS-REP roastable user (4194816 = 0x400200)
    assert_eq!(
        get_flag(0x40_0200),
        vec!["NormalAccount", "DontReqPreauth"]
    );

    // Domain Controller with unconstrained delegation (532480 = 0x82000)
    assert_eq!(
        get_flag(0x8_2000),
        vec!["ServerTrustAccount", "TrustedForDelegation"]
    );

    // Constrained delegation with protocol transition on workstation account
    assert_eq!(
        get_flag(0x100_1000),
        vec!["WorkstationTrustAccount", "TrustedToAuthForDelegation"]
    );

    // Read-Only Domain Controller (RODC)
    assert_eq!(
        get_flag(0x0400_2000),
        vec!["ServerTrustAccount", "PartialSecretsAccount"]
    );
}

// ---------------------------------------------------------------------------
// GptTmpl.inf regression tests
// ---------------------------------------------------------------------------

#[test]
fn gpttmpl_decodes_bomless_utf16le_without_nul_corruption() {
    let text = "[Privilege Rights]\r\n\
                SeDebugPrivilege = *S-1-5-32-544\r\n\
                [Group Membership]\r\n\
                *S-1-5-32-544__Members = *S-1-5-21-1-2-3-1001, DOMAIN\\alice\r\n";

    let mut bomless_utf16le = Vec::with_capacity(text.len() * 2);
    for unit in text.encode_utf16() {
        bomless_utf16le.extend_from_slice(&unit.to_le_bytes());
    }

    let decoded = decode_gpttmpl_bytes(&bomless_utf16le).expect("BOM-less UTF-16LE should decode");
    assert!(!decoded.contains('\0'));

    let policy = parse_gpttmpl_bytes(&bomless_utf16le).expect("BOM-less UTF-16LE should parse");
    let debug = policy
        .get_privilege("SeDebugPrivilege")
        .expect("SeDebugPrivilege should be present");
    assert_eq!(debug.principals(), &["*S-1-5-32-544"]);

    let groups = policy.restricted_groups();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].target(), "*S-1-5-32-544");
    assert_eq!(
        groups[0].operation(),
        RestrictedGroupOperation::ReplaceMembers
    );
    assert_eq!(
        groups[0].principals(),
        &["*S-1-5-21-1-2-3-1001", "DOMAIN\\alice"]
    );
}

#[test]
fn gpttmpl_handles_bom_only_and_rejects_corrupted_encodings_without_panicking() {
    // BOM-only payloads decode to empty string and empty policy.
    for bom in [
        &[0xEFu8, 0xBB, 0xBF][..],
        &[0xFFu8, 0xFE][..],
        &[0xFEu8, 0xFF][..],
    ] {
        assert_eq!(decode_gpttmpl_bytes(bom).unwrap(), "");
        let policy = parse_gpttmpl_bytes(bom).unwrap();
        assert!(policy.privilege_rights().is_empty());
        assert!(policy.restricted_groups().is_empty());
    }

    // Invalid UTF-8 after UTF-8 BOM
    assert!(matches!(
        decode_gpttmpl_bytes(&[0xEF, 0xBB, 0xBF, 0xFF, 0xFE]),
        Err(GpoError::InvalidEncoding(_))
    ));

    // Truncated UTF-16BE (odd byte count after BOM)
    assert!(matches!(
        decode_gpttmpl_bytes(&[0xFE, 0xFF, 0x00]),
        Err(GpoError::InvalidEncoding(_))
    ));

    // Unpaired surrogate in UTF-16BE
    let mut bad_be = vec![0xFE, 0xFF];
    bad_be.extend_from_slice(&0xD800u16.to_be_bytes());
    assert!(matches!(
        decode_gpttmpl_bytes(&bad_be),
        Err(GpoError::InvalidEncoding(_))
    ));

    // Unpaired surrogate in BOM-less UTF-16LE
    let mut bad_bomless_le = Vec::new();
    bad_bomless_le.extend_from_slice(&u16::from(b'[').to_le_bytes());
    bad_bomless_le.extend_from_slice(&0xD800u16.to_le_bytes());
    assert!(matches!(
        decode_gpttmpl_bytes(&bad_bomless_le),
        Err(GpoError::InvalidEncoding(_))
    ));

    // Non-UTF-8 odd-length arbitrary binary payload
    assert!(matches!(
        decode_gpttmpl_bytes(&[0xFF, 0x80, 0x81]),
        Err(GpoError::InvalidEncoding(_))
    ));
}

#[test]
fn gpttmpl_handles_case_insensitive_merges_stray_header_lines_and_malformed_sections() {
    let content = "\
stray line before any section header is ignored
[  privilege rights  ]
SeDebugPrivilege = *S-1-5-32-544, , *S-1-5-32-545
sedebugprivilege = *S-1-5-32-545, *S-1-5-32-555

[GROUP MEMBERSHIP]
*S-1-5-32-544__MEMBERS = , DOMAIN\\alice , , *S-1-5-21-1-2-3-500 ; comment
DOMAIN\\Helpdesk__MEMBEROF = *S-1-5-32-544
";

    let policy = parse_gpttmpl(content).expect("mixed-case sections and suffixes");
    let debug = policy.get_privilege("SEDEBUGPRIVILEGE").unwrap();
    assert_eq!(debug.privilege(), "SeDebugPrivilege");
    assert_eq!(
        debug.principals(),
        &["*S-1-5-32-544", "*S-1-5-32-545", "*S-1-5-32-555"]
    );

    let groups = policy.restricted_groups();
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].target(), "*S-1-5-32-544");
    assert_eq!(
        groups[0].operation(),
        RestrictedGroupOperation::ReplaceMembers
    );
    assert_eq!(
        groups[0].principals(),
        &["DOMAIN\\alice", "*S-1-5-21-1-2-3-500"]
    );
    assert_eq!(groups[1].target(), "DOMAIN\\Helpdesk");
    assert_eq!(
        groups[1].operation(),
        RestrictedGroupOperation::AddToParentGroups
    );
    assert_eq!(groups[1].principals(), &["*S-1-5-32-544"]);

    // Unclosed section header inside [Privilege Rights] is treated as a malformed assignment.
    let unclosed = "[Privilege Rights]\n[UnclosedSection\n";
    assert!(matches!(
        parse_gpttmpl(unclosed),
        Err(GpoError::MalformedContent(_))
    ));
}

// ---------------------------------------------------------------------------
// Groups.xml regression tests
// ---------------------------------------------------------------------------

#[test]
fn groups_xml_rejects_dtd_xxe_cdata_unexpected_text_and_invalid_utf8() {
    let malformed_docs: [&[u8]; 6] = [
        // DTD / XXE-style declaration
        br#"<!DOCTYPE Groups [<!ENTITY xxe "injected">]><Groups/>"#,
        // CDATA section
        br#"<Groups><![CDATA[payload]]></Groups>"#,
        // Unexpected text directly inside <Groups>
        br#"<Groups>unexpected</Groups>"#,
        // Unexpected text inside <Group>
        br#"<Groups><Group>unexpected<Properties groupName="Admins"/></Group></Groups>"#,
        // Unexpected text inside <Members>
        br#"<Groups><Group><Properties groupName="Admins"><Members>text</Members></Properties></Group></Groups>"#,
        // Invalid UTF-8 sequence in attribute value
        b"<Groups><Group><Properties groupName=\"\xFF\xFE\"/></Group></Groups>",
    ];

    for raw in malformed_docs {
        assert!(
            matches!(parse_groups_xml(raw), Err(GpoError::MalformedContent(_))),
            "expected MalformedContent for {:?}",
            String::from_utf8_lossy(raw)
        );
    }
}

#[test]
fn groups_xml_handles_comments_entities_case_insensitive_actions_and_multiple_member_blocks() {
    let xml = br#"<?xml version="1.0" encoding="utf-8"?>
<!-- Top-level GPP comment -->
<Groups disabled=" false ">
  <!-- Group item comment -->
  <Group disabled=" 0 ">
    <Properties
      action="r"
      groupName="A &lt; B &gt; &quot;C&quot; &apos;D&apos; &amp; E"
      deleteAllUsers=" 1 "
      deleteAllGroups=" true ">
      <Members/>
      <Members>
        <!-- First member -->
        <Member name="DOMAIN\alice" action="add"/>
      </Members>
      <Members>
        <Member sid="S-1-5-21-1-2-3-500" action="remove"/>
      </Members>
    </Properties>
  </Group>
</Groups>"#;

    let groups = parse_groups_xml(xml).expect("valid Groups.xml with comments and entities");
    assert_eq!(groups.len(), 1);
    let group = &groups[0];
    assert_eq!(group.action(), GppGroupAction::Replace);
    assert_eq!(group.target(), Some(r#"A < B > "C" 'D' & E"#));
    assert!(group.delete_all_users());
    assert!(group.delete_all_groups());
    assert!(!group.has_item_level_targeting());
    assert_eq!(group.members().len(), 2);
    assert_eq!(group.members()[0].principal(), Some(r"DOMAIN\alice"));
    assert_eq!(group.members()[0].action(), GppMemberAction::Add);
    assert_eq!(
        group.members()[1].principal(),
        Some("S-1-5-21-1-2-3-500")
    );
    assert_eq!(group.members()[1].action(), GppMemberAction::Remove);
}