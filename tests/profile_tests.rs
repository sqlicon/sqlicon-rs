#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers; doc/coding_rust.md allows unwrap/expect in tests"
)]

use sqlicon_rs::profile::crypto::{decrypt_profile_secret, encrypt_profile_secret};
use sqlicon_rs::profile::store::{Profile, ProfileStore};
use std::fs;

#[test]
fn test_profile_secret_encryption_roundtrip() {
    let password = "super_secret_db_password_123!";
    let encrypted = encrypt_profile_secret(password).expect("encryption failed");
    assert_ne!(encrypted, password);

    let decrypted = decrypt_profile_secret(&encrypted).expect("decryption failed");
    assert_eq!(decrypted, password);
}

#[test]
fn test_profile_crud_and_store_serialization() {
    let temp_dir = std::env::temp_dir().join(format!("sqlicon_test_{}", std::process::id()));
    fs::create_dir_all(&temp_dir).unwrap();
    let config_file = temp_dir.join("profiles.conf");

    let mut store = ProfileStore::default();
    let mut prof = Profile::new("test_db");
    prof.host = Some("127.0.0.1".into());
    prof.port = Some("9088".into());
    prof.server = Some("ol_test".into());
    prof.database = Some("stores".into());
    prof.user = Some("informix".into());
    prof.password = Some("testpass".into());

    store.profiles.insert("test_db".into(), prof);
    store.default_name = Some("test_db".into());

    store.save_to_path(&config_file).expect("save failed");

    // Reload and verify
    let loaded = ProfileStore::load_from_path(&config_file).expect("load failed");
    assert_eq!(loaded.default_name, Some("test_db".into()));
    let loaded_prof = loaded.get("test_db").expect("profile test_db not found");
    assert_eq!(loaded_prof.host.as_deref(), Some("127.0.0.1"));
    assert_eq!(loaded_prof.port.as_deref(), Some("9088"));
    assert_eq!(loaded_prof.server.as_deref(), Some("ol_test"));
    assert_eq!(loaded_prof.database.as_deref(), Some("stores"));
    assert_eq!(loaded_prof.user.as_deref(), Some("informix"));
    assert_eq!(loaded_prof.password.as_deref(), Some("testpass"));

    // Cleanup
    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_profile_to_connect_params() {
    let mut prof = Profile::new("dev_profile");
    prof.host = Some("10.0.0.1".into());
    prof.port = Some("9089".into());
    prof.server = Some("ol_iep".into());
    prof.database = Some("unorech".into());
    prof.user = Some("admin".into());
    prof.password = Some("admin".into());
    prof.client_locale = Some("de_DE.utf8".into());
    prof.db_locale = Some("de_DE.1252".into());

    let params = prof.to_connect_params().expect("connect params conversion");
    assert_eq!(params.hostname, "10.0.0.1");
    assert_eq!(params.service, "9089");
    assert_eq!(params.server, "ol_iep");
    assert_eq!(params.database.as_deref(), Some("unorech"));
    assert_eq!(params.username, "admin");
    assert_eq!(params.password, "admin");
    assert_eq!(params.client_locale, "de_DE.utf8");
    assert_eq!(params.db_locale, "de_DE.1252");
}

#[test]
fn test_profile_corrupt_encrypted_secret_surfaces_error_not_silent_none() {
    let temp_dir = std::env::temp_dir().join(format!("sqlicon_test_corrupt_{}", std::process::id()));
    fs::create_dir_all(&temp_dir).unwrap();
    let config_file = temp_dir.join("profiles.conf");

    // A profile whose password_enc value is garbage (as if the profile were
    // copied to a machine with a different /etc/machine-id, or the file was
    // corrupted). This must NOT be silently treated as "no password stored".
    let contents = "version=2\n\
kdf_method=uuid_uid_v1\n\
default=broken\n\
profile.broken.host=127.0.0.1\n\
profile.broken.server=ol_test\n\
profile.broken.user=informix\n\
profile.broken.password_enc=not-valid-base64-ciphertext\n";
    fs::write(&config_file, contents).unwrap();

    let loaded = ProfileStore::load_from_path(&config_file).expect("load should still succeed");
    let prof = loaded.get("broken").expect("profile not found");

    assert!(prof.password.is_none());
    assert!(
        prof.password_decrypt_error.is_some(),
        "decrypt failure must be surfaced, not silently swallowed"
    );

    // to_connect_params() must error instead of silently connecting with an
    // empty/missing password.
    assert!(prof.to_connect_params().is_err());

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn profile_debug_redacts_password() {
    let mut profile = sqlicon_rs::Profile::new("prod");
    profile.user = Some("admin".into());
    profile.password = Some("s3cret-pw".into());
    let debug = format!("{profile:?}");
    assert!(!debug.contains("s3cret-pw"), "password leaked: {debug}");
    assert!(debug.contains("<redacted>"));
}

fn scratch_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("sqlicon_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir); // Leftover from an earlier aborted run, if any.
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Ciphertext encrypted on another machine: well-formed, but not decryptable here.
fn foreign_ciphertext() -> String {
    let mine = encrypt_profile_secret("other-machine-secret").unwrap();
    // Flip one character of the base64 payload so the AES-GCM tag no longer verifies.
    let mut chars: Vec<char> = mine.chars().collect();
    let last = chars.len() - 2;
    chars[last] = if chars[last] == 'A' { 'B' } else { 'A' };
    chars.into_iter().collect()
}

#[test]
fn save_keeps_a_password_that_could_not_be_decrypted() {
    let dir = scratch_dir("undecryptable");
    let path = dir.join("profiles.conf");
    let enc = foreign_ciphertext();
    fs::write(
        &path,
        format!(
            "version=2\nkdf_method=uuid_uid_v1\ndefault=\n\
             profile.prod.server=ol_prod\nprofile.prod.password_enc={enc}\n"
        ),
    )
    .unwrap();

    let mut store = ProfileStore::load_from_path(&path).unwrap();
    let prod = store.get("prod").unwrap();
    assert!(prod.password.is_none());
    assert!(prod.password_decrypt_error.is_some());

    // An unrelated edit followed by a save must not drop the stored password.
    store.profiles.get_mut("prod").unwrap().database = Some("stores".into());
    store.save_to_path(&path).unwrap();

    let content = fs::read_to_string(&path).unwrap();
    assert!(
        content.contains(&format!("profile.prod.password_enc={enc}\n")),
        "password_enc lost: {content}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn new_password_replaces_an_undecryptable_one() {
    let dir = scratch_dir("replace_undecryptable");
    let path = dir.join("profiles.conf");
    let enc = foreign_ciphertext();
    fs::write(
        &path,
        format!("version=2\nprofile.prod.server=ol_prod\nprofile.prod.password_enc={enc}\n"),
    )
    .unwrap();

    let mut store = ProfileStore::load_from_path(&path).unwrap();
    store.profiles.get_mut("prod").unwrap().password = Some("fresh".into());
    store.save_to_path(&path).unwrap();

    let reloaded = ProfileStore::load_from_path(&path).unwrap();
    let password = reloaded.get("prod").unwrap().password.as_deref();
    assert_eq!(password, Some("fresh"));
    assert!(!fs::read_to_string(&path).unwrap().contains(&enc));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn save_rejects_names_and_values_that_would_corrupt_the_file() {
    let dir = scratch_dir("invalid_names");
    let path = dir.join("profiles.conf");
    let original = "version=2\nprofile.ok.server=ol_ok\n";
    fs::write(&path, original).unwrap();

    for bad_name in ["", "a=b", "two\nlines"] {
        let mut store = ProfileStore::default();
        let mut p = Profile::new(bad_name);
        p.server = Some("s".into());
        store.profiles.insert(bad_name.into(), p);
        let saved = store.save_to_path(&path);
        assert!(saved.is_err(), "name {bad_name:?} accepted");
    }

    let mut store = ProfileStore::default();
    let mut p = Profile::new("ok");
    p.server = Some("s\nprofile.ok.host=evil".into());
    store.profiles.insert("ok".into(), p);
    let saved = store.save_to_path(&path);
    assert!(saved.is_err(), "line break in value accepted");

    // A rejected save leaves the existing file untouched.
    assert_eq!(fs::read_to_string(&path).unwrap(), original);
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn saved_store_is_private_and_leaves_no_temporary_file() {
    use std::os::unix::fs::PermissionsExt;

    let dir = scratch_dir("atomic_save");
    let path = dir.join("profiles.conf");
    fs::write(&path, "version=2\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

    let mut store = ProfileStore::default();
    let mut p = Profile::new("prod");
    p.password = Some("pw".into());
    store.profiles.insert("prod".into(), p);
    store.save_to_path(&path).unwrap();

    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let entries: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(entries, vec![std::ffi::OsString::from("profiles.conf")]);
    let _ = fs::remove_dir_all(&dir);
}
