use demesne_emit_sql::Sql;

const REFUSED: &str = "declares `track visibility` but has no `mode <col>` term";

fn spec(view: &str) -> String {
    format!(
        "topology {{ level estate level space parent estate }}\nsubject member {{ anchor space; reach self; identifies sub; roles none; binds owner }}\nobject doc {{\n  table docs\n  scoped estate > space\n  relation owner: member via owner_id where owner_kind = \"member\"\n  permission view = {view} @rls maps select\n  permission edit = owner @rls maps update\n  track visibility\n}}\n"
    )
}

fn changelog(view: &str) -> String {
    let src = spec(view);
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("{e}\n{src}"));
    Sql::new(&s).changelog_sql()
}

fn refusal(view: &str) -> String {
    let src = spec(view);
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    demesne_emit_sql::validate(&s).map_or_else(|e| e.to_string(), |()| panic!("the spec validates:\n{src}"))
}

fn tracks(sql: &str, col: &str) -> bool {
    sql.contains(&format!("AFTER UPDATE OF {col} ON public.docs"))
}

#[test]
fn a_mode_term_inside_a_some_tracks_the_column_it_tracks_at_the_top() {
    let top = changelog(r#"owner + mode visibility = "public""#);
    assert!(tracks(&top, "visibility"), "{top}");
    for view in [
        r#"owner + some r in tags prefix "read." (mode visibility = "public")"#,
        r#"owner + some r in tags (@element prefix "read." and mode visibility = "public")"#,
        r#"owner + (@row(kind, "doc") and some r in tags prefix "read." clear of retired (owner + mode visibility = "public"))"#,
    ] {
        assert_eq!(changelog(view), top, "{view}");
    }
}

#[test]
fn with_no_mode_term_anywhere_track_visibility_is_refused() {
    for view in ["owner", r#"owner + some r in tags (@element prefix "read." and owner)"#] {
        let refused = refusal(view);
        assert!(refused.contains(REFUSED), "{view}: {refused}");
    }
}

#[test]
fn a_mode_term_inside_every_or_none_brackets_declares_no_column() {
    for view in [
        r#"owner + some r in tags (every s in setting slots where role = "require" nonempty (@slot(kind, "open") and mode visibility = "public"))"#,
        r#"owner and some r in tags (none s in setting slots where role = "except" (@slot(kind, "open") and mode visibility = "public"))"#,
    ] {
        let refused = refusal(view);
        assert!(refused.contains(REFUSED), "{view}: {refused}");
    }
}

#[test]
fn a_mode_term_at_the_top_is_tracked_before_one_inside_a_some() {
    for view in [
        r#"owner + some r in tags prefix "read." (mode shown = "yes") + mode visibility = "public""#,
        r#"owner + mode visibility = "public" + some r in tags prefix "read." (mode shown = "yes")"#,
    ] {
        let sql = changelog(view);
        assert!(tracks(&sql, "visibility") && !sql.contains("shown"), "{view}:\n{sql}");
    }
    let inside = changelog(r#"owner + some r in tags prefix "read." (mode shown = "yes")"#);
    assert!(tracks(&inside, "shown") && !tracks(&inside, "visibility"), "{inside}");
}
