#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::Path;

use forkbox_egress::{Service, Source};
use forkbox_harness::Config;

fn load(extra: &str) -> Result<Config, String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let usual = std::fs::read_to_string(root.join("harness/policies/default.toml")).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("policy.toml");
    std::fs::write(&path, format!("{usual}\n{extra}")).unwrap();
    Config::load(&path).map_err(|error| error.to_string())
}

#[test]
fn every_key_source_can_be_configured() {
    let config = load(
        r#"
        [credentials]
        plain = "FORKBOX_PKG_TOKEN"

        [credentials.leased]
        source = "vault"
        address = "https://vault.example.com"
        path = "database/creds/reader"
        field = "password"

        [credentials.cred_git_rw]
        source = "github_app"
        app_id = 7
        installation_id = 42
        key_file = "/etc/forkbox/app.pem"
        "#,
    )
    .unwrap();
    assert!(
        matches!(&config.credentials["plain"], Source::Variable(name) if name == "FORKBOX_PKG_TOKEN")
    );
    let Source::Service(Service::Vault(vault)) = &config.credentials["leased"] else {
        panic!("{:?}", config.credentials);
    };
    assert_eq!(vault.token_variable, "VAULT_TOKEN");
    let Source::Service(Service::GithubApp(app)) = &config.credentials["cred_git_rw"] else {
        panic!("{:?}", config.credentials);
    };
    assert_eq!(app.api, "https://api.github.com");
}

#[test]
fn a_misspelled_source_is_refused() {
    for wrong in [
        "a = { source = \"vualt\", address = \"https://x\" }",
        "a = { source = \"github_app\", app_id = 7, installation_id = 1, key_file = \"k\", key = \"k\" }",
    ] {
        let Err(error) = load(&format!("[credentials]\n{wrong}")) else {
            panic!("{wrong}");
        };
        assert!(!error.is_empty());
    }
}
