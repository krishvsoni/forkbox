#![allow(clippy::unwrap_used, clippy::panic)]

use forkbox_artifact::{
    ArtifactGate, ArtifactPolicy, Deliverable, Rejection, ReportError, TableError, TableRules,
};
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

fn review(kind: &Deliverable, text: &str) -> Result<(), Rejection> {
    let policy = ArtifactPolicy {
        max_bytes: 4096,
        max_files: 2,
    };
    ArtifactGate::new(policy, &patches(), origin(), SecretScanner::new().unwrap())
        .review(Untrusted::new(text.as_bytes().to_vec()), kind)
        .map(|_| ())
}

fn table() -> Deliverable {
    let rules: TableRules = toml::from_str(
        r#"
        max_rows = 3
        columns = [
            { type = "label", name = "region", allowed = ["North", "South"] },
            { type = "count", name = "patients", smallest = 10 },
            { type = "number", name = "average_age" },
        ]
        "#,
    )
    .unwrap();
    Deliverable::Table(rules)
}

#[test]
fn a_plain_report_passes() {
    let text = "# Invoices\n\n| Invoice | Total |\n| --- | --- |\n| 1001 | 250.00 |\n\n\
                - Sender used hxxps[:]//pay.example[.]test\n- 3 < 4 and naïve café\n";
    assert_eq!(review(&Deliverable::Report, text), Ok(()));
}

#[test]
fn a_report_cannot_carry_anything_that_acts_when_opened() {
    let live = |line| Rejection::Report(ReportError::LiveLink(line));
    for (text, expected) in [
        ("ok\n![x](http://evil.test/?d=1)", live(2)),
        ("see https://evil.test", live(1)),
        ("see WWW.evil.test", live(1)),
        ("[pay here](evil)", live(1)),
        ("[a]: evil.test", live(1)),
        ("javascript:alert(1)", live(1)),
        ("<img src=x>", Rejection::Report(ReportError::Html(1))),
        ("</p>", Rejection::Report(ReportError::Html(1))),
        (
            "a\u{1b}[31mb",
            Rejection::Report(ReportError::HiddenCharacter(1)),
        ),
        (
            "a\u{202e}b",
            Rejection::Report(ReportError::HiddenCharacter(1)),
        ),
        (
            "a\u{e0041}b",
            Rejection::Report(ReportError::HiddenCharacter(1)),
        ),
        (" \n", Rejection::Report(ReportError::Empty)),
    ] {
        assert_eq!(
            review(&Deliverable::Report, text),
            Err(expected),
            "{text:?}"
        );
    }
    let key = format!("key AKIA{}", "ABCDEFGHIJKLMNOP");
    assert_eq!(
        review(&Deliverable::Report, &key),
        Err(Rejection::Secret("aws_access_key"))
    );
}

#[test]
fn a_table_passes_only_with_known_columns_and_values() {
    let head = "region,patients,average_age\n";
    let run = |rows: &str| review(&table(), &format!("{head}{rows}"));
    assert_eq!(run("North,12,41.5\nSouth,10,-3\n"), Ok(()));
    for rows in [
        "Jane Doe,12,41\n",
        "North,=1+1,41\n",
        "North,12,=cmd()\n",
        "North,+12,41\n",
        "North,12,1e9\n",
    ] {
        assert!(
            matches!(run(rows), Err(Rejection::Table(TableError::Value { .. }))),
            "{rows}"
        );
    }
    for rows in ["North,12\n", "North,12,41,Jane\n", "\"North\",12,41\n"] {
        assert_eq!(run(rows), Err(Rejection::Table(TableError::Malformed(1))));
    }
    let four = "North,12,41\n".repeat(4);
    assert_eq!(
        run(&four),
        Err(Rejection::Table(TableError::TooManyRows(3)))
    );
    assert_eq!(run(""), Err(Rejection::Table(TableError::Empty)));
    let named = review(&table(), "name,patients,average_age\nNorth,12,41\n");
    assert!(matches!(
        named,
        Err(Rejection::Table(TableError::Columns(_)))
    ));
}

#[test]
fn a_small_group_blocks_the_whole_table() {
    let text = "region,patients,average_age\nNorth,12,41\nSouth,9,40\n";
    assert_eq!(
        review(&table(), text),
        Err(Rejection::Table(TableError::SmallGroup {
            row: 2,
            column: "patients".into(),
            smallest: 10,
        }))
    );
}
