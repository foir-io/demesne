use demesne_emit_sql::Sql;

fn spec(view: &str) -> String {
    format!(
        "topology {{ level estate level space parent estate }}\nsubject member {{ anchor space; reach self; identifies sub; roles none; binds owner }}\nobject doc {{\n  table docs\n  scoped estate > space\n  relation owner: member via owner_id where owner_kind = \"member\"\n  relation keeper: member via v where keeper_kind = \"member\"\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule\n  permission view = {view} @rls maps select\n  permission edit = owner @rls maps update blind\n  track visibility\n}}\n"
    )
}

fn hop_spec(body: &str) -> String {
    format!(
        "definers schema \"auth\"\ntables schema \"public\"\ntopology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject doc {{\n  table docs\n  scoped estate\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule\n  nested 0\n  relation under: member via composition doc_routes(below_id, above_id) where chain = \"under\" path route along (every h in route_hops(route) (@slot(kind, \"live\") and @holds_at(doc_id, rule for select)))\n  permission view = some r in rules_live prefix \"read.\" ({body}) + under @rls maps select\n}}\n"
    )
}

fn validated(src: &str) -> Result<(), String> {
    let s = demesne_syntax::parse(src).unwrap_or_else(|e| panic!("the spec parses: {e}\n{src}"));
    demesne_emit_sql::validate(&s).map_err(|e| e.to_string())
}

fn scans(sql: &str) -> Vec<&str> {
    sql.match_indices("(SELECT 1 FROM unnest(").filter_map(|(start, _)| closing(&sql[start..]).map(|end| &sql[start..=start + end])).collect()
}

fn closing(group: &str) -> Option<usize> {
    let mut depth = 0usize;
    group.char_indices().find_map(|(at, c)| {
        depth = match c {
            '(' => depth + 1,
            ')' => depth - 1,
            _ => depth,
        };
        (c == ')' && depth == 0).then_some(at)
    })
}

fn refused(src: &str, name: &str, term: &str) {
    let e = validated(src).expect_err(src);
    assert!(e.contains(&format!("its brackets read a column named `{name}`")) && e.contains(term) && e.lines().count() == 1, "{e}\n{src}");
}

#[test]
fn a_column_named_v_read_inside_the_scan_of_the_elements_is_refused() {
    for view in [
        r#"owner + some r in tags (@element prefix "read." and mode v = "public")"#,
        r#"owner + some r in tags (shared and @row(v, "x")) + mode access = "open""#,
        r#"owner + some r in tags (shared and not @row(v, null)) + mode access = "open""#,
        r#"owner + some r in tags (@element prefix "read." and keeper) + mode access = "open""#,
        r#"owner + some r in tags (every s in setting slots where role = "require" nonempty (@slot(kind, "share") and mode v = "open")) + mode access = "open""#,
    ] {
        refused(&spec(view), "v", "some r in tags");
    }
}

#[test]
fn a_column_named_v_read_where_no_element_is_scanned_reads_the_row() {
    for view in [
        r#"owner + mode v = "public""#,
        r#"owner + some r in tags prefix "read." (mode v = "public")"#,
        r#"owner + (mode v = "public" and some r in tags (shared))"#,
    ] {
        let src = spec(view);
        validated(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
        let s = demesne_syntax::parse(&src).expect("parses");
        let sql = Sql::new(&s);
        let using: String = sql.emit_rls().expect("the policies compile").policies.iter().map(|p| p.using.clone()).collect();
        assert!(using.contains("v = 'public'") && scans(&using).iter().all(|scan| !scan.contains("v = 'public'")), "{using}");
        assert!(sql.changelog_sql().contains("AFTER UPDATE OF v ON public.docs"), "{view}");
    }
}

#[test]
fn at_a_hop_brackets_that_read_no_element_are_still_inside_the_scan() {
    validated(&hop_spec("shared")).unwrap_or_else(|e| panic!("{e}"));
    refused(&hop_spec(r#"shared and @row(v, "x")"#), "v", "some r in rules_live");
    let read_after = hop_spec(r#"mode v = "x""#);
    let s = demesne_syntax::parse(&read_after).expect("parses");
    let using: String = Sql::new(&s).emit_rls().expect("the policy alone compiles").policies.iter().map(|p| p.using.clone()).collect();
    assert!(using.contains("THEN (v = 'x') IS TRUE"), "the policy reads the column after its scan:\n{using}");
    refused(&read_after, "v", "some r in rules_live");
}

#[test]
fn a_declared_field_read_as_a_row_column_inside_every_or_none_is_refused() {
    for (view, term) in [
        (
            r#"owner + some r in tags (every s in setting slots where role = "require" nonempty (@slot(kind, "share") and shared and @row(kind, "doc"))) + mode access = "open""#,
            "every s in setting slots",
        ),
        (
            r#"(owner and some r in tags (none s in setting slots where role = "except" (@slot(kind, "share") and shared and @row(role, "doc")))) + mode access = "open""#,
            "none s in setting slots",
        ),
        (
            r#"owner + some r in tags (every s in setting slots where role = "require" nonempty and none where role = "except" ((@slot(kind, "share") and shared) + (@slot(state, "live") and shared and @row(state, "doc")))) + mode access = "open""#,
            "every s … and none where …",
        ),
    ] {
        let src = spec(view);
        let e = validated(&src).expect_err(&src);
        assert!(
            e.contains("its brackets read a column named `")
                && e.contains("inside them that name is the declared rows' field")
                && e.contains(term)
                && e.lines().count() == 1,
            "{e}\n{src}"
        );
    }
    let unshared = spec(
        r#"owner + some r in tags (every s in setting slots where role = "require" nonempty (@slot(kind, "share") and shared and @row(owner_kind, "member"))) + mode access = "open""#,
    );
    validated(&unshared).unwrap_or_else(|e| panic!("{e}\n{unshared}"));
}
