use std::collections::HashMap;
use std::fs::{self, File};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use rusthound_ce::api::ADResults;
use rusthound_ce::enums::ldaptype::Type;
use rusthound_ce::json::checker::common::{
    add_affected_computers, add_contained_by_for, add_default_groups, add_default_users,
    add_trustdomain, add_type_for_ace, add_type_for_allowtedtoact, add_type_for_sidhistory,
    replace_fqdn_by_sid, replace_guid_gplink, replace_sid_members,
};
use rusthound_ce::json::maker::common::{make_a_zip, BLOODHOUND_VERSION_4};
use rusthound_ce::objects::common::{AceTemplate, LdapObject, Link, Member};
use rusthound_ce::objects::computer::Computer;
use rusthound_ce::objects::container::Container;
use rusthound_ce::objects::domain::Domain;
use rusthound_ce::objects::gpo::Gpo;
use rusthound_ce::objects::group::Group;
use rusthound_ce::objects::ou::Ou;
use rusthound_ce::objects::trust::Trust;
use rusthound_ce::objects::user::User;
use serde_json::Value;
use zip::ZipArchive;

static NEXT_TEMP_ID: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rusthound-ce-{prefix}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp test directory");
        Self(dir)
    }

    fn path_str(&self) -> &str {
        self.0.to_str().expect("temp directory path must be UTF-8")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_member(sid: &str, obj_type: &str) -> Member {
    let mut m = Member::new();
    *m.object_identifier_mut() = sid.to_string();
    *m.object_type_mut() = obj_type.to_string();
    m
}

fn make_user(sid: &str, name: &str, domain_sid: &str) -> User {
    let mut user = User::new();
    *user.object_identifier_mut() = sid.to_string();
    *user.properties_mut().name_mut() = name.to_string();
    *user.properties_mut().domainsid_mut() = domain_sid.to_string();
    user
}

fn make_group(sid: &str, name: &str) -> Group {
    let mut group = Group::new();
    *group.object_identifier_mut() = sid.to_string();
    *group.properties_mut().name_mut() = name.to_string();
    group
}

fn make_domain(sid: &str, name: &str) -> Domain {
    let mut domain = Domain::new();
    *domain.object_identifier_mut() = sid.to_string();
    *domain.properties_mut().name_mut() = name.to_uppercase();
    *domain.properties_mut().domain_mut() = name.to_uppercase();
    *domain.properties_mut().distinguishedname_mut() = name
        .to_uppercase()
        .split('.')
        .map(|label| format!("DC={label}"))
        .collect::<Vec<_>>()
        .join(",");
    domain
}

// ---------------------------------------------------------------------------
// maker/common.rs BloodHound CE v6 JSON envelope & ZIP invariants
// ---------------------------------------------------------------------------

#[test]
fn make_a_zip_skips_empty_collections() {
    let dir = TempDir::new("empty-zip");
    let ad = ADResults::default();
    let datetime = "20261229190000";
    let domain = "corp-local";

    let zip_path = make_a_zip(datetime, domain, dir.path_str(), &ad).expect("make empty zip");
    assert_eq!(
        zip_path,
        format!("{}/{datetime}_{domain}_rusthound-ce.zip", dir.path_str())
    );

    let file = File::open(&zip_path).expect("open generated zip");
    let archive = ZipArchive::new(file).expect("read zip archive");
    assert!(archive.is_empty(), "empty collections must not emit entries");
}

#[test]
fn make_a_zip_emits_valid_bloodhound_ce_v6_envelope_and_required_keys() {
    let dir = TempDir::new("envelope-zip");
    let datetime = "20261229190001";
    let domain_slug = "corp-local";

    let mut ad = ADResults::default();
    ad.users.push(make_user(
        "S-1-5-21-1-2-3-1001",
        "ALICE@CORP.LOCAL",
        "S-1-5-21-1-2-3",
    ));
    ad.groups
        .push(make_group("S-1-5-21-1-2-3-512", "DOMAIN ADMINS@CORP.LOCAL"));
    ad.computers.push(Computer::new());
    ad.ous.push(Ou::new());
    ad.domains.push(make_domain("S-1-5-21-1-2-3", "corp.local"));
    ad.gpos.push(Gpo::new());
    ad.containers.push(Container::new());

    let zip_path =
        make_a_zip(datetime, domain_slug, dir.path_str(), &ad).expect("make populated zip");
    let file = File::open(&zip_path).expect("open zip");
    let mut archive = ZipArchive::new(file).expect("parse zip");

    let expected_present = [
        "users",
        "groups",
        "computers",
        "ous",
        "domains",
        "gpos",
        "containers",
    ];
    let expected_absent = [
        "ntauthstores",
        "aiacas",
        "rootcas",
        "enterprisecas",
        "certtemplates",
        "issuancepolicies",
        "sites",
        "siteservers",
        "sitesubnets",
        "fsps",
        "trusts",
    ];

    assert_eq!(archive.len(), expected_present.len());

    let expected_collector = format!("RustHound-CE v{}", env!("CARGO_PKG_VERSION"));
    for collection in expected_present {
        let entry_name = format!("{datetime}_{domain_slug}_{collection}.json");
        let entry = archive
            .by_name(&entry_name)
            .unwrap_or_else(|_| panic!("missing zip entry {entry_name}"));
        let doc: Value = serde_json::from_reader(entry).expect("entry must be valid JSON");

        let obj = doc.as_object().expect("root must be a JSON object");
        assert_eq!(obj.len(), 2, "{collection}: root must only have data and meta");
        let data = obj
            .get("data")
            .and_then(Value::as_array)
            .expect("data must be an array");
        let meta = obj
            .get("meta")
            .and_then(Value::as_object)
            .expect("meta must be an object");

        assert_eq!(meta.get("methods").and_then(Value::as_i64), Some(0));
        assert_eq!(meta.get("type").and_then(Value::as_str), Some(collection));
        assert_eq!(
            meta.get("count").and_then(Value::as_u64),
            Some(data.len() as u64)
        );
        assert_eq!(
            meta.get("version").and_then(Value::as_i64),
            Some(i64::from(BLOODHOUND_VERSION_4))
        );
        assert_eq!(
            meta.get("collectorversion").and_then(Value::as_str),
            Some(expected_collector.as_str())
        );

        match collection {
            "users" => {
                let u = data[0].as_object().expect("user object");
                for key in [
                    "ObjectIdentifier",
                    "IsDeleted",
                    "IsACLProtected",
                    "Properties",
                    "PrimaryGroupSID",
                    "SPNTargets",
                    "UnconstrainedDelegation",
                    "DomainSID",
                    "Aces",
                    "AllowedToDelegate",
                    "HasSIDHistory",
                    "ContainedBy",
                ] {
                    assert!(u.contains_key(key), "user missing required key {key}");
                }
                assert_eq!(u["ObjectIdentifier"].as_str(), Some("S-1-5-21-1-2-3-1001"));
            }
            "groups" => {
                let g = data[0].as_object().expect("group object");
                for key in [
                    "ObjectIdentifier",
                    "IsDeleted",
                    "IsACLProtected",
                    "Properties",
                    "Members",
                    "HasSIDHistory",
                    "Aces",
                    "ContainedBy",
                ] {
                    assert!(g.contains_key(key), "group missing required key {key}");
                }
                assert_eq!(g["ObjectIdentifier"].as_str(), Some("S-1-5-21-1-2-3-512"));
            }
            "computers" => {
                let c = data[0].as_object().expect("computer object");
                for key in [
                    "Properties",
                    "Aces",
                    "ObjectIdentifier",
                    "IsDeleted",
                    "IsACLProtected",
                    "ContainedBy",
                    "PrimaryGroupSID",
                    "AllowedToDelegate",
                    "AllowedToAct",
                    "HasSIDHistory",
                    "DumpSMSAPassword",
                    "Sessions",
                ] {
                    assert!(c.contains_key(key), "computer missing required key {key}");
                }
            }
            "domains" => {
                assert_eq!(
                    data[0]["ObjectIdentifier"].as_str(),
                    Some("S-1-5-21-1-2-3")
                );
            }
            _ => {}
        }
    }

    for omitted in expected_absent {
        let entry_name = format!("{datetime}_{domain_slug}_{omitted}.json");
        assert!(
            archive.by_name(&entry_name).is_err(),
            "empty/non-emitted collection {omitted} must not appear in zip"
        );
    }
}

// ---------------------------------------------------------------------------
// checker/common.rs default object invariants
// ---------------------------------------------------------------------------

#[test]
fn add_default_groups_emits_twelve_well_known_groups_and_highvalue_flags() {
    let mut groups = Vec::new();
    add_default_groups(&mut groups, &[], "corp.local".to_string()).unwrap();

    assert_eq!(groups.len(), 12);

    let expected: [(&str, &str, bool); 12] = [
        ("CORP.LOCAL-S-1-5-9", "ENTERPRISE DOMAIN CONTROLLERS@CORP.LOCAL", false),
        ("CORP.LOCAL-S-1-5-32-548", "ACCOUNT OPERATORS@CORP.LOCAL", true),
        ("CORP.LOCAL-S-1-5-32-560", "WINDOWS AUTHORIZATION ACCESS GROUP@CORP.LOCAL", false),
        ("CORP.LOCAL-S-1-1-0", "EVERYONE@CORP.LOCAL", false),
        ("CORP.LOCAL-S-1-5-11", "AUTHENTICATED USERS@CORP.LOCAL", false),
        ("CORP.LOCAL-S-1-5-32-544", "ADMINISTRATORS@CORP.LOCAL", true),
        ("CORP.LOCAL-S-1-5-32-554", "PRE-WINDOWS 2000 COMPATIBLE ACCESS@CORP.LOCAL", false),
        ("CORP.LOCAL-S-1-5-4", "INTERACTIVE@CORP.LOCAL", false),
        ("CORP.LOCAL-S-1-5-32-550", "PRINT OPERATORS@CORP.LOCAL", true),
        ("CORP.LOCAL-S-1-5-32-561", "TERMINAL SERVER LICENSE SERVERS@CORP.LOCAL", false),
        ("CORP.LOCAL-S-1-5-32-557", "INCOMING FOREST TRUST BUILDERS@CORP.LOCAL", false),
        ("CORP.LOCAL-S-1-5-15", "THIS ORGANIZATION@CORP.LOCAL", false),
    ];

    for (group, (expected_sid, expected_name, expected_highvalue)) in groups.iter().zip(expected) {
        let json = serde_json::to_value(group).expect("serialize group");
        assert_eq!(json["ObjectIdentifier"].as_str(), Some(expected_sid));
        assert_eq!(json["Properties"]["name"].as_str(), Some(expected_name));
        assert_eq!(
            json["Properties"]["highvalue"].as_bool(),
            Some(expected_highvalue),
            "highvalue mismatch for {expected_name}"
        );
    }

    // EVERYONE and AUTHENTICATED USERS carry two Group-typed members (-515, -513).
    // When no DC computer is supplied, member_sid is empty in current implementation.
    for sid in ["CORP.LOCAL-S-1-1-0", "CORP.LOCAL-S-1-5-11"] {
        let g = groups
            .iter()
            .find(|g| g.get_object_identifier() == sid)
            .expect("group must exist");
        let json = serde_json::to_value(g).expect("serialize group");
        let members = json["Members"].as_array().expect("Members array");
        assert_eq!(members.len(), 2);
        assert_eq!(members[0]["ObjectIdentifier"].as_str(), Some("-515"));
        assert_eq!(members[0]["ObjectType"].as_str(), Some("Group"));
        assert_eq!(members[1]["ObjectIdentifier"].as_str(), Some("-513"));
        assert_eq!(members[1]["ObjectType"].as_str(), Some("Group"));
    }
}

#[test]
fn add_default_users_propagates_domain_sid_and_handles_empty_input() {
    let mut empty_users = Vec::new();
    add_default_users(&mut empty_users, "corp.local".to_string()).unwrap();
    assert_eq!(empty_users.len(), 1);
    let empty_json = serde_json::to_value(&empty_users[0]).unwrap();
    assert_eq!(
        empty_json["ObjectIdentifier"].as_str(),
        Some("CORP.LOCAL-S-1-5-20")
    );
    assert_eq!(
        empty_json["Properties"]["name"].as_str(),
        Some("NT AUTHORITY@CORP.LOCAL")
    );
    assert_eq!(empty_json["Properties"]["domainsid"].as_str(), Some(""));

    let mut populated = vec![make_user(
        "S-1-5-21-10-20-30-1001",
        "ALICE@CORP.LOCAL",
        "S-1-5-21-10-20-30",
    )];
    add_default_users(&mut populated, "corp.local".to_string()).unwrap();
    assert_eq!(populated.len(), 2);
    assert_eq!(
        populated[1].properties().domainsid(),
        "S-1-5-21-10-20-30"
    );
}

// ---------------------------------------------------------------------------
// checker/common.rs relationship & type-resolution invariants
// ---------------------------------------------------------------------------

#[test]
fn add_type_helpers_resolve_known_sids_and_apply_expected_defaults() {
    let mut sid_type = HashMap::new();
    sid_type.insert("S-1-5-21-1-2-3-512".to_string(), "Group".to_string());
    sid_type.insert("S-1-5-21-1-2-3-1001".to_string(), "User".to_string());
    sid_type.insert("S-1-5-21-1-2-3-2001".to_string(), "Computer".to_string());

    let mut user = make_user("S-1-5-21-1-2-3-1001", "ALICE@CORP.LOCAL", "S-1-5-21-1-2-3");
    user.set_aces(vec![
        AceTemplate::new(
            "S-1-5-21-1-2-3-512".to_string(),
            "".to_string(),
            "GenericAll".to_string(),
            true,
            "hash-1".to_string(),
        ),
        AceTemplate::new(
            "S-1-5-21-9-9-9-9999".to_string(),
            "".to_string(),
            "WriteDacl".to_string(),
            false,
            "".to_string(),
        ),
    ]);
    user.has_sid_history_mut()
        .push(make_member("S-1-5-21-1-2-3-1001", ""));
    user.has_sid_history_mut()
        .push(make_member("S-1-5-21-9-9-9-8888", ""));

    let mut group = make_group("S-1-5-21-1-2-3-512", "DOMAIN ADMINS@CORP.LOCAL");
    group
        .has_sid_history_mut()
        .push(make_member("S-1-5-21-1-2-3-512", ""));
    group
        .has_sid_history_mut()
        .push(make_member("S-1-5-21-9-9-9-7777", ""));

    let mut computer = Computer::new();
    computer
        .allowed_to_act_mut()
        .push(make_member("S-1-5-21-1-2-3-2001", ""));
    computer
        .allowed_to_act_mut()
        .push(make_member("S-1-5-21-9-9-9-6666", ""));
    computer
        .has_sid_history_mut()
        .push(make_member("S-1-5-21-1-2-3-2001", ""));
    computer
        .has_sid_history_mut()
        .push(make_member("S-1-5-21-9-9-9-5555", ""));

    let mut users = vec![user];
    let mut groups = vec![group];
    let mut computers = vec![computer];

    add_type_for_ace(&mut users, &sid_type).unwrap();
    add_type_for_allowtedtoact(&mut computers, &sid_type).unwrap();
    add_type_for_sidhistory(&mut users, &mut groups, &mut computers, &sid_type).unwrap();

    let user_json = serde_json::to_value(&users[0]).unwrap();
    let aces = user_json["Aces"].as_array().unwrap();
    assert_eq!(aces[0]["PrincipalType"].as_str(), Some("Group"));
    assert_eq!(aces[0]["RightName"].as_str(), Some("GenericAll"));
    assert_eq!(aces[0]["IsInherited"].as_bool(), Some(true));
    assert_eq!(aces[0]["InheritanceHash"].as_str(), Some("hash-1"));
    assert_eq!(aces[1]["PrincipalType"].as_str(), Some("Base"));

    assert_eq!(computers[0].allowed_to_act_mut()[0].object_type(), "Computer");
    assert_eq!(computers[0].allowed_to_act_mut()[1].object_type(), "Computer");

    assert_eq!(users[0].has_sid_history_mut()[0].object_type(), "User");
    assert_eq!(users[0].has_sid_history_mut()[1].object_type(), "Base");
    assert_eq!(groups[0].has_sid_history_mut()[0].object_type(), "Group");
    assert_eq!(groups[0].has_sid_history_mut()[1].object_type(), "Base");
    assert_eq!(computers[0].has_sid_history_mut()[0].object_type(), "Computer");
    assert_eq!(computers[0].has_sid_history_mut()[1].object_type(), "Base");
}

#[test]
fn replace_fqdn_by_sid_and_replace_sid_members_preserve_unresolved_entries() {
    let mut fqdn_sid = HashMap::new();
    fqdn_sid.insert(
        "WEB01.CORP.LOCAL".to_string(),
        "S-1-5-21-1-2-3-2001".to_string(),
    );

    let mut user = make_user("S-1-5-21-1-2-3-1001", "ALICE@CORP.LOCAL", "S-1-5-21-1-2-3");
    user.set_allowed_to_delegate(vec![
        make_member("WEB01.CORP.LOCAL", "Computer"),
        make_member("UNKNOWN.CORP.LOCAL", "Computer"),
    ]);
    let mut users = vec![user];
    replace_fqdn_by_sid(Type::User, &mut users, &fqdn_sid).unwrap();
    assert_eq!(
        users[0].get_allowed_to_delegate()[0].object_identifier(),
        "S-1-5-21-1-2-3-2001"
    );
    assert_eq!(
        users[0].get_allowed_to_delegate()[1].object_identifier(),
        "UNKNOWN.CORP.LOCAL"
    );

    let mut computer = Computer::new();
    computer.set_allowed_to_delegate(vec![
        make_member("WEB01.CORP.LOCAL", "Computer"),
        make_member("OTHER.CORP.LOCAL", "Computer"),
    ]);
    let mut computers = vec![computer];
    replace_fqdn_by_sid(Type::Computer, &mut computers, &fqdn_sid).unwrap();
    assert_eq!(
        computers[0].get_allowed_to_delegate()[0].object_identifier(),
        "S-1-5-21-1-2-3-2001"
    );
    assert_eq!(
        computers[0].get_allowed_to_delegate()[1].object_identifier(),
        "OTHER.CORP.LOCAL"
    );

    let mut dn_sid = HashMap::new();
    dn_sid.insert(
        "CN=ALICE,OU=STAFF,DC=CORP,DC=LOCAL".to_string(),
        "S-1-5-21-1-2-3-1001".to_string(),
    );
    dn_sid.insert(
        "CN=UNTYPED,OU=STAFF,DC=CORP,DC=LOCAL".to_string(),
        "S-1-5-21-1-2-3-1002".to_string(),
    );
    dn_sid.insert(
        "CN=NULLENTRY,OU=STAFF,DC=CORP,DC=LOCAL".to_string(),
        "NULL".to_string(),
    );
    let mut sid_type = HashMap::new();
    sid_type.insert("S-1-5-21-1-2-3-1001".to_string(), "User".to_string());

    let mut group = make_group("S-1-5-21-1-2-3-512", "DOMAIN ADMINS@CORP.LOCAL");
    *group.members_mut() = vec![
        make_member("CN=ALICE,OU=STAFF,DC=CORP,DC=LOCAL", ""),
        make_member("CN=UNTYPED,OU=STAFF,DC=CORP,DC=LOCAL", ""),
        make_member("CN=NULLENTRY,OU=STAFF,DC=CORP,DC=LOCAL", ""),
        make_member("SID", ""),
        make_member("   ", ""),
        make_member("CN=MISSING,OU=STAFF,DC=CORP,DC=LOCAL", ""),
    ];
    let mut groups = vec![group];
    replace_sid_members(&mut groups, &dn_sid, &sid_type, &[]).unwrap();

    let members = groups[0].members_mut();
    assert_eq!(members[0].object_identifier(), "S-1-5-21-1-2-3-1001");
    assert_eq!(members[0].object_type(), "User");
    assert_eq!(members[1].object_identifier(), "S-1-5-21-1-2-3-1002");
    assert_eq!(members[1].object_type(), "Base");
    assert_eq!(
        members[2].object_identifier(),
        "CN=NULLENTRY,OU=STAFF,DC=CORP,DC=LOCAL"
    );
    assert_eq!(members[3].object_identifier(), "SID");
    assert_eq!(members[4].object_identifier(), "   ");
    assert_eq!(
        members[5].object_identifier(),
        "CN=MISSING,OU=STAFF,DC=CORP,DC=LOCAL"
    );
}

#[test]
fn add_contained_by_for_is_deterministic_on_duplicate_sid_dns_and_skips_domains() {
    let mut dn_sid = HashMap::new();
    dn_sid.insert("OU=AAA,DC=CORP,DC=LOCAL".to_string(), "OU-SID-AAA".to_string());
    dn_sid.insert(
        "OU=STAFF,DC=CORP,DC=LOCAL".to_string(),
        "OU-SID-STAFF".to_string(),
    );
    // Same SID mapped to two DNs: lexicographically smaller DN (OU=AAA) must win.
    dn_sid.insert(
        "CN=ALICE,OU=STAFF,DC=CORP,DC=LOCAL".to_string(),
        "S-1-5-21-1-2-3-1001".to_string(),
    );
    dn_sid.insert(
        "CN=ALICE,OU=AAA,DC=CORP,DC=LOCAL".to_string(),
        "S-1-5-21-1-2-3-1001".to_string(),
    );
    dn_sid.insert("DC=CORP,DC=LOCAL".to_string(), "S-1-5-21-1-2-3".to_string());

    let mut sid_type = HashMap::new();
    sid_type.insert("OU-SID-AAA".to_string(), "OU".to_string());
    sid_type.insert("OU-SID-STAFF".to_string(), "OU".to_string());
    sid_type.insert("S-1-5-21-1-2-3-1001".to_string(), "User".to_string());
    sid_type.insert("S-1-5-21-1-2-3".to_string(), "Domain".to_string());

    let mut users = vec![
        make_user("S-1-5-21-1-2-3-1001", "ALICE@CORP.LOCAL", "S-1-5-21-1-2-3"),
        make_user("S-1-5-21-1-2-3-9999", "GHOST@CORP.LOCAL", "S-1-5-21-1-2-3"),
    ];
    add_contained_by_for(&mut users, &dn_sid, &sid_type).unwrap();

    let alice_parent = users[0].get_contained_by().as_ref().expect("ContainedBy set");
    assert_eq!(alice_parent.object_identifier(), "OU-SID-AAA");
    assert_eq!(alice_parent.object_type(), "OU");
    assert!(users[1].get_contained_by().is_none());

    let mut domains = vec![make_domain("S-1-5-21-1-2-3", "corp.local")];
    add_contained_by_for(&mut domains, &dn_sid, &sid_type).unwrap();
    assert!(domains[0].get_contained_by().is_none());
}

#[test]
fn replace_guid_gplink_and_add_affected_computers_preserve_invariants() {
    let mut dn_sid = HashMap::new();
    dn_sid.insert(
        "CN={11111111-1111-1111-1111-111111111111},CN=Policies,CN=System,DC=CORP,DC=LOCAL"
            .to_string(),
        "GPO-OBJ-ID-1".to_string(),
    );

    let mut domain = make_domain("S-1-5-21-1-2-3", "corp.local");
    domain.set_links(vec![
        Link::new(true, "11111111-1111-1111-1111-111111111111".to_string()),
        Link::new(false, "22222222-2222-2222-2222-222222222222".to_string()),
    ]);
    let mut domains = vec![domain];

    replace_guid_gplink(&mut domains, &dn_sid).unwrap();
    assert_eq!(domains[0].get_links()[0].guid(), "GPO-OBJ-ID-1");
    assert!(*domains[0].get_links()[0].is_enforced());
    assert_eq!(
        domains[0].get_links()[1].guid(),
        "22222222-2222-2222-2222-222222222222"
    );
    assert!(!*domains[0].get_links()[1].is_enforced());

    let mut sid_type = HashMap::new();
    sid_type.insert("S-1-5-21-1-2-3-2001".to_string(), "Computer".to_string());
    sid_type.insert("S-1-5-21-1-2-3-1001".to_string(), "User".to_string());
    sid_type.insert("S-1-5-21-1-2-3-512".to_string(), "Group".to_string());

    add_affected_computers(&mut domains, &sid_type).unwrap();
    let affected = domains[0].gpo_changes_mut().affected_computers_mut();
    assert_eq!(affected.len(), 1);
    assert_eq!(affected[0].object_identifier(), "S-1-5-21-1-2-3-2001");
    assert_eq!(affected[0].object_type(), "Computer");

    // Empty domains slice must not panic.
    let mut no_domains: Vec<Domain> = Vec::new();
    add_affected_computers(&mut no_domains, &sid_type).unwrap();
}

#[test]
fn add_trustdomain_handles_empty_trusts_and_empty_domains_without_panicking() {
    let mut domains = vec![make_domain("S-1-5-21-1-2-3", "corp.local")];
    add_trustdomain(&mut domains, &mut []).unwrap();
    assert_eq!(domains.len(), 1);

    let mut empty_domains: Vec<Domain> = Vec::new();
    let mut trusts = vec![Trust::new()];
    add_trustdomain(&mut empty_domains, &mut trusts).unwrap();
    assert!(empty_domains.is_empty());
}