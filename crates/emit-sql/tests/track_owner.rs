use demesne_emit_sql::Sql;
use demesne_syntax::TrackOwner;

fn spec(relations: &str, track: &str) -> String {
    format!(
        "topology {{ level estate level space parent estate }}\nsubject member {{ anchor space; reach self; identifies sub; roles none; binds owner }}\nsubject steward {{ anchor space; reach self; identifies steward_id; roles none }}\nobject doc {{\n  table docs\n  scoped estate > space\n{relations}  relation grantee: member via grant doc_acl(doc_id, principal_kind, principal_id, access) tracked\n  permission view = owner + grantee:read @rls maps select\n  permission edit = owner @rls maps update\n  {track}\n}}\n"
    )
}

const AUTHOR: &str = "  relation owner: member via author_id\n";
const DISCRIMINATED: &str = "  relation owner: member via owner_id where owner_kind = \"member\"\n";

fn parsed(src: &str) -> demesne_syntax::Spec {
    demesne_syntax::parse(src).unwrap_or_else(|e| panic!("{e}\n{src}"))
}

fn changelog(src: &str) -> String {
    let s = parsed(src);
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("{e}\n{src}"));
    Sql::new(&s).changelog_sql()
}

fn refusal(src: &str) -> String {
    let s = parsed(src);
    demesne_emit_sql::validate(&s).map_or_else(|e| e.to_string(), |()| panic!("the spec validates:\n{src}"))
}

fn tracked(src: &str) -> Option<TrackOwner> {
    parsed(src).objects.into_iter().find(|o| o.name == "doc").expect("the object").track_owner
}

#[test]
fn track_owner_names_its_relation_after_via() {
    assert_eq!(tracked(&spec(AUTHOR, "track owner via owner")), Some(TrackOwner::Relation("owner".into())));
    assert_eq!(tracked(&spec(DISCRIMINATED, "track owner")), Some(TrackOwner::Discriminated));
    assert_eq!(tracked(&spec(DISCRIMINATED, "")), None);
    let one_line = "topology { level estate level space parent estate }\nsubject member { anchor space reach self identifies sub roles none binds owner }\nobject doc { table docs scoped estate > space relation owner: member via owner_id where owner_kind = \"member\" track owner permission view = owner @rls maps select }\n";
    assert_eq!(tracked(one_line), Some(TrackOwner::Discriminated));
    demesne_syntax::parse(&spec(AUTHOR, "track owner via")).expect_err("`via` names a relation");
}

#[test]
fn a_relation_with_no_kind_column_writes_its_subject_type_as_the_principal_kind() {
    let sql = changelog(&spec(AUTHOR, "track owner via owner"));
    assert!(sql.contains("AFTER UPDATE OF author_id ON public.docs"), "{sql}");
    assert!(sql.contains("  IF OLD.author_id IS DISTINCT FROM NEW.author_id THEN"), "{sql}");
    assert!(sql.contains("VALUES ('doc', NEW.id, 'member', OLD.author_id, 'revoke');"), "{sql}");
    assert!(sql.contains("VALUES ('doc', NEW.id, 'member', NEW.author_id, 'grant');"), "{sql}");
    assert!(sql.contains("'principal_kind', 'member', 'principal_id', NEW.author_id, 'op', 'grant'"), "{sql}");
    assert!(!sql.contains("COALESCE(OLD.") && !sql.contains("COALESCE(NEW."), "{sql}");
}

#[test]
fn a_checked_changelog_asks_for_the_subject_type_as_the_principal_kind() {
    let sql = changelog(&format!("changelog checked\n{}", spec(AUTHOR, "track owner via owner")));
    for op in ["revoke", "grant"] {
        let row = if op == "revoke" { "OLD" } else { "NEW" };
        let check = format!("principal_kind = 'member' AND principal_id = ({row}.author_id)::text AND op = '{op}'");
        assert!(sql.contains(&check), "{check}\n{sql}");
    }
    assert!(sql.contains("AFTER UPDATE OF author_id ON public.docs DEFERRABLE INITIALLY DEFERRED"), "{sql}");
}

#[test]
fn naming_a_relation_with_a_kind_column_tracks_as_the_bare_form_does() {
    assert_eq!(changelog(&spec(DISCRIMINATED, "track owner via owner")), changelog(&spec(DISCRIMINATED, "track owner")));
    let both = format!("{DISCRIMINATED}  relation keeper: member via keeper_id where keeper_kind = \"member\"\n");
    let sql = changelog(&spec(&both, "track owner via keeper"));
    assert!(sql.contains("AFTER UPDATE OF keeper_id, keeper_kind ON public.docs"), "{sql}");
    assert!(sql.contains("COALESCE(NEW.keeper_kind, '')") && !sql.contains("owner_kind"), "{sql}");
}

#[test]
fn a_relation_the_changelog_cannot_read_an_owner_kind_from_is_refused() {
    let declared = "object \"doc\" declares `track owner via";
    let cases = [
        (spec(AUTHOR, "track owner via keeper"), "but declares no relation \"keeper\""),
        (spec(AUTHOR, "track owner via grantee"), "but relation \"grantee\" is not a `via <column>` relation"),
        (
            spec("  relation owner: member | steward via author_id\n", "track owner via owner"),
            "but relation \"owner\" names 2 subject types and no kind column",
        ),
    ];
    for (src, why) in cases {
        let refused = refusal(&src);
        assert!(refused.contains(declared) && refused.contains(why), "{why}: {refused}");
    }
    let bare = refusal(&spec(AUTHOR, "track owner"));
    assert!(bare.contains("declares `track owner` but has no owner column (a `via <id> where <kind> = ...` relation)"), "{bare}");
}

#[test]
fn a_subject_type_reaches_the_changelog_only_as_a_quoted_literal() {
    let sql = changelog(&spec(AUTHOR, "track owner via owner"));
    assert_eq!(sql.matches("'member'").count(), 4, "{sql}");
    assert!(!sql.contains(", member,") && !sql.contains("(member"), "{sql}");
}
