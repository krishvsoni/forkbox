#![allow(clippy::unwrap_used, clippy::panic)]

use forkbox_artifact::{ArtifactGate, ArtifactPolicy, Deliverable, DiffError, Rejection};
use forkbox_core::isolation::Trust;
use forkbox_core::secrets::SecretScanner;
use forkbox_core::trust::Untrusted;
use forkbox_policy::{IsolationRequest, PatchPolicy};

const SHIPPED: &str = include_str!("../../../harness/policies/patch.rego");

fn patches() -> PatchPolicy {
    PatchPolicy::parse("patch.rego", SHIPPED.into()).unwrap()
}

fn origin() -> IsolationRequest {
    IsolationRequest {
        tenant: "local".into(),
        workflow: "patch".into(),
        trust: Trust::Hostile,
    }
}

fn review(patch: &str) -> Result<Vec<String>, Rejection> {
    let policy = ArtifactPolicy {
        max_bytes: 4096,
        max_files: 2,
    };
    let patches = patches();
    let gate = ArtifactGate::new(policy, &patches, origin(), SecretScanner::new().unwrap());
    gate.review(
        Untrusted::new(patch.as_bytes().to_vec()),
        &Deliverable::Patch,
    )
    .map(|reviewed| reviewed.files)
}

fn edit(path: &str, added: &str) -> String {
    format!(
        "diff --git a/{path} b/{path}\nindex 111..222 100644\n--- a/{path}\n+++ b/{path}\n\
         @@ -1 +1 @@\n-old\n+{added}\n"
    )
}

#[test]
fn accepts_edits_additions_and_deletions() {
    assert_eq!(review(&edit("src/a b.js", "new")).unwrap(), ["src/a b.js"]);
    let added = "diff --git a/n.js b/n.js\nnew file mode 100644\nindex 000..111\n\
                 --- /dev/null\n+++ b/n.js\n@@ -0,0 +1,2 @@\n+one\n+two\n\
                 \\ No newline at end of file\n";
    assert_eq!(review(added).unwrap(), ["n.js"]);
    assert_eq!(review("").unwrap(), Vec::<String>::new());
}

#[test]
fn rejects_protected_paths_in_any_case() {
    for path in [
        ".github/workflows/ci.yml",
        ".GitHub/x",
        "a/.husky/pre-commit",
        "makefile",
    ] {
        let result = review(&edit(path, "new"));
        assert!(
            matches!(&result, Err(Rejection::Protected { path: named, .. }) if named == path),
            "{result:?}"
        );
    }
}

#[test]
fn hunk_content_cannot_pose_as_a_header_or_hide_one() {
    let disguised = "diff --git a/a b/a\nindex 1..2 100644\n--- a/a\n+++ b/a\n\
                     @@ -1,2 +1 @@\n--- a/.github/x\n-gone\n+++ b/fine\n";
    assert_eq!(review(disguised).unwrap(), ["a"]);
    let smuggled = format!(
        "{}--- a/.github/x\n+++ b/.github/x\n@@ -1 +1 @@\n-a\n+b\n",
        edit("a", "b")
    );
    assert!(matches!(
        review(&smuggled),
        Err(Rejection::Malformed(DiffError::Unexpected(8)))
    ));
}

#[test]
fn rejects_mismatched_and_unsafe_paths() {
    let mismatch = edit("ok.js", "x").replace("+++ b/ok.js", "+++ b/.github/x");
    assert!(matches!(
        review(&mismatch),
        Err(Rejection::Malformed(DiffError::PathMismatch(4)))
    ));
    for path in ["../up", "a/../../up", "a//b", "a/./b", "c:evil"] {
        assert!(
            matches!(
                review(&edit(path, "x")),
                Err(Rejection::Malformed(DiffError::UnsafePath(1)))
            ),
            "{path}"
        );
    }
    let renamed = "diff --git a/a b/b\nrename from a\nrename to b\n";
    assert!(matches!(review(renamed), Err(Rejection::Malformed(_))));
}

#[test]
fn rejects_symlinks_binaries_modes_and_truncation() {
    let symlink = "diff --git a/l b/l\nnew file mode 120000\n";
    assert!(matches!(
        review(symlink),
        Err(Rejection::Malformed(DiffError::SpecialFile(2)))
    ));
    let binary = "diff --git a/l b/l\nindex 1..2 100644\nGIT binary patch\n";
    assert!(matches!(
        review(binary),
        Err(Rejection::Malformed(DiffError::Binary(3)))
    ));
    let executable = "diff --git a/l b/l\nold mode 100644\nnew mode 100755\n";
    assert_eq!(review(executable), Err(Rejection::ModeChange("l".into())));
    let truncated = edit("a", "b").replace("@@ -1 +1 @@", "@@ -1,9 +1,9 @@");
    assert!(matches!(
        review(&truncated),
        Err(Rejection::Malformed(DiffError::TruncatedHunk))
    ));
}

#[test]
fn rejects_secrets_and_oversized_input() {
    let secret = format!("AKIA{}", "ABCDEFGHIJKLMNOP");
    assert_eq!(
        review(&edit("a", &secret)),
        Err(Rejection::Secret("aws_access_key"))
    );
    assert_eq!(review(&"x".repeat(5000)), Err(Rejection::TooLarge));
    let many: String = ["a", "b", "c"].iter().map(|path| edit(path, "x")).collect();
    assert_eq!(review(&many), Err(Rejection::TooManyFiles));
}

#[test]
fn a_policy_without_a_decision_rejects_the_patch() {
    let silent = PatchPolicy::parse("patch.rego", "package forkbox.patch\n".into()).unwrap();
    let limits = ArtifactPolicy {
        max_bytes: 4096,
        max_files: 2,
    };
    let gate = ArtifactGate::new(limits, &silent, origin(), SecretScanner::new().unwrap());
    let patch = Untrusted::new(edit("src/a.js", "x").into_bytes());
    let result = gate.review(patch, &Deliverable::Patch);
    assert!(matches!(result, Err(Rejection::Policy(_))));
}
