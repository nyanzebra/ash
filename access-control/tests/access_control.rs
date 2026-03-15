use std::path::{Path, PathBuf};
use std::process::Command;

use access_control::{Entry, Flag, Perm, Permission, get_perms, set_perms};
use exacl::{AclEntry, AclEntryKind, getfacl, setfacl};

struct AclGuard {
    path: PathBuf,
    original: Vec<AclEntry>,
}

impl AclGuard {
    fn new(path: &Path) -> Self {
        let original = getfacl(path, None).unwrap();
        Self {
            path: path.to_path_buf(),
            original,
        }
    }
}

impl Drop for AclGuard {
    fn drop(&mut self) {
        let _ = setfacl(&[self.path.as_path()], &self.original, None);
    }
}

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn current_user() -> String {
    std::env::var("USER").unwrap_or_else(|_| "root".to_string())
}

fn current_group() -> String {
    if let Ok(output) = Command::new("id").arg("-gn").output() {
        if output.status.success() {
            let group = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !group.is_empty() {
                return group;
            }
        }
    }
    std::env::var("USER").unwrap_or_else(|_| "root".to_string())
}

#[test]
fn test_set_perms_allows_user_read() {
    let path = fixture_path("user_read.txt");
    let _guard = AclGuard::new(&path);
    let user = current_user();

    set_perms(
        &path,
        None,
        [Permission::Allow(Entry::User {
            name: user.clone(),
            perms: Perm::READ,
            flags: None::<Flag>,
        })]
        .into_iter(),
    )
    .unwrap();

    let perms = get_perms(&path, None).unwrap();
    assert!(
        perms.iter().any(|entry| matches!(
            entry,
            Entry::User { name, perms, .. }
                if name == &user && perms.contains(Perm::READ)
        )),
        "expected user entry with READ"
    );
}

#[test]
fn test_set_perms_denies_user_read() {
    let path = fixture_path("user_deny.txt");
    let _guard = AclGuard::new(&path);
    let user = current_user();

    set_perms(
        &path,
        None,
        [Permission::Deny(Entry::User {
            name: user.clone(),
            perms: Perm::READ,
            flags: None::<Flag>,
        })]
        .into_iter(),
    )
    .unwrap();

    let raw = getfacl(&path, None).unwrap();
    let user_entry = raw
        .into_iter()
        .find(|entry| entry.kind == AclEntryKind::User && entry.name == user)
        .expect("expected user ACL entry");

    assert!(
        !user_entry.perms.contains(Perm::READ),
        "expected READ to be denied"
    );
}

#[test]
fn test_group_write_and_get_perms_filtering() {
    let path = fixture_path("group_write.txt");
    let _guard = AclGuard::new(&path);
    let group = current_group();

    set_perms(
        &path,
        None,
        [Permission::Allow(Entry::Group {
            name: group.clone(),
            perms: Perm::WRITE,
            flags: None::<Flag>,
        })]
        .into_iter(),
    )
    .unwrap();

    let raw = getfacl(&path, None).unwrap();
    let has_mask_or_other = raw
        .iter()
        .any(|entry| matches!(entry.kind, AclEntryKind::Mask | AclEntryKind::Other));

    let perms = get_perms(&path, None).unwrap();
    assert!(
        perms
            .iter()
            .all(|entry| matches!(entry, Entry::User { .. } | Entry::Group { .. })),
        "get_perms should only return user/group entries"
    );

    assert!(
        perms.iter().any(|entry| matches!(
            entry,
            Entry::Group { name, perms, .. }
                if name == &group && perms.contains(Perm::WRITE)
        )),
        "expected group entry with WRITE"
    );

    if has_mask_or_other {
        assert!(
            perms.len() <= raw.len(),
            "filtered entries should not exceed raw entries"
        );
    }
}
