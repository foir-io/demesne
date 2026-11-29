use demesne_cli::{Files, Output, run_pure};
use std::collections::BTreeMap;

struct Mem(BTreeMap<String, Vec<u8>>);

impl Files for Mem {
    fn read(&self, path: &str) -> Result<Vec<u8>, String> {
        self.0.get(path).cloned().ok_or_else(|| format!("open {path}: no such file or directory"))
    }
}

fn spec(edit_suffix: &str) -> String {
    format!(
        r"
topology {{
  level org       col org_ref  claim org
  level workspace parent org col ws_ref claim ws
}}

subject member {{ anchor workspace reach self identifies member_ref roles none binds owner }}

object note {{
  table  notes
  pk     note_pk
  scoped org > workspace
  relation owner:   member via owner_ref
  relation grantee: member via grant note_acl(note_ref, grantee_kind, grantee_ref, perm)
  permission view = owner @rls maps select
  permission edit = owner + grantee:write @rls maps update{edit_suffix}
}}
"
    )
}

fn run(cmd: &str, src: &str) -> Output {
    let files = Mem(BTreeMap::from([("spec.demesne".to_string(), src.as_bytes().to_vec())]));
    run_pure(&[cmd.to_string(), "spec.demesne".to_string()], &files).expect("a pure command")
}

#[test]
fn a_blind_write_validates_and_warns_on_stderr() {
    let o = run("validate", &spec(" blind"));
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.code, 0, "{stderr}");
    assert!(String::from_utf8_lossy(&o.stdout).starts_with("ok: 1 objects"));
    assert!(stderr.starts_with("warning: spec.demesne: line 16: permission note.edit maps update, and its term `grantee:write`"), "{stderr}");
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
}

#[test]
fn emit_carries_the_warning_beside_its_output() {
    let o = run("emit", &spec(" blind"));
    assert_eq!(o.code, 0);
    assert!(String::from_utf8_lossy(&o.stdout).contains("CREATE POLICY notes_update"));
    assert!(String::from_utf8_lossy(&o.stderr).starts_with("warning: spec.demesne:"));
}

#[test]
fn an_unmarked_wider_write_fails_validation() {
    let o = run("validate", &spec(""));
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.code, 1);
    assert_eq!(o.stdout, b"");
    assert!(stderr.starts_with("demesne: validate spec.demesne: line 16: permission note.edit maps update"), "{stderr}");
}

const CARRIED: &str = "topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
subject stand_in { anchor estate; reach self; identifies stand_in_for; roles none; transient }
object note {
  table notes
  scoped estate
  relation owner: member via owner_id
  relation stood: stand_in via owner_id
  permission view = owner and not stood and not @claim(\"tier\", \"gold\") @rls maps select
}
";

fn run_with(args: &[&str], src: &str) -> Output {
    let files = Mem(BTreeMap::from([("spec.demesne".to_string(), src.as_bytes().to_vec())]));
    run_pure(&args.iter().map(ToString::to_string).collect::<Vec<_>>(), &files).expect("a pure command")
}

#[test]
fn a_claim_named_by_carries_is_never_taken_as_missing() {
    let warned = |o: &Output| String::from_utf8_lossy(&o.stderr).lines().filter(|l| l.contains("is undecided")).map(str::to_string).collect::<Vec<_>>();
    for cmd in ["validate", "emit"] {
        let all = warned(&run_with(&[cmd, "spec.demesne"], CARRIED));
        assert_eq!(all.len(), 2, "{cmd}: {all:?}");
        let one = run_with(&[cmd, "spec.demesne", "--carries", "stand_in_for"], CARRIED);
        assert_eq!(one.code, 0);
        assert!(warned(&one).len() == 1 && warned(&one)[0].contains("no \"tier\" claim"), "{cmd}: {:?}", warned(&one));
        for both in [&[cmd, "spec.demesne", "--carries", "stand_in_for,tier"][..], &[cmd, "--carries=tier", "spec.demesne", "--carries", "stand_in_for"]] {
            let o = run_with(both, CARRIED);
            assert_eq!((o.code, warned(&o)), (0, Vec::new()), "{both:?}: {}", String::from_utf8_lossy(&o.stderr));
        }
    }
    let empty = run_with(&["validate", "spec.demesne", "--carries", "tier,"], CARRIED);
    assert_eq!(empty.code, 1);
    assert!(String::from_utf8_lossy(&empty.stderr).contains("--carries names an empty claim key"), "{}", String::from_utf8_lossy(&empty.stderr));
}
