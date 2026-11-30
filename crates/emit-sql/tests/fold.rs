use demesne_emit_sql::Sql;

const P: &str = "(@slot(kind, \"edge\") and shared) + (@slot(kind, \"tree\") and under)";
const HOPS: &str = "(every h in route_hops(route) (@slot(kind, \"live\") and @holds_at(doc_id, rule for select)))";

fn spec(view: &str) -> String {
    format!(
        "definers schema \"auth\"\ntables schema \"rows\"\ntopology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none; binds owner }}\nobject doc {{\n  table docs\n  scoped estate\n  nested 0\n  relation owner: member via owner_id\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule\n  relation terms: member via conditions doc_terms(doc_id, term, op) values (num, txt, at) key rule on id from claim facts\n  relation under: member via composition doc_routes(below_id, above_id) where chain = \"under\" path route along {HOPS}\n  permission view = {view} @rls maps select\n}}\n"
    )
}

fn pair(every: &str, none: &str) -> String {
    format!(
        "owner + some r in rules_live prefix \"read.\" (every s in setting rule_slots where role = \"require\" nonempty ({every}) and none s in setting rule_slots where role = \"except\" ({none}))"
    )
}

fn sugar(body: &str) -> String {
    format!(
        "owner + some r in rules_live prefix \"read.\" (every s in setting rule_slots where role = \"require\" nonempty and none where role = \"except\" ({body}))"
    )
}

fn compiled(src: &str) -> Result<demesne_syntax::Spec, String> {
    let s = demesne_syntax::parse(src).map_err(|e| e.to_string())?;
    demesne_emit_sql::validate(&s).map_err(|e| e.to_string())?;
    Ok(s)
}

fn emitted(view: &str) -> (String, String) {
    let src = spec(view);
    let s = compiled(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let sql = Sql::new(&s);
    let using = sql.emit_rls().expect("the policies compile").policies.iter().map(|p| p.using.clone()).collect::<Vec<_>>().join("\n");
    (using, demesne_emit_sql::definers_sql(&sql.emit_definers().expect("the definers compile")))
}

#[test]
fn and_none_where_reads_as_the_pair_it_stands_for() {
    let (s, l) = (compiled(&spec(&sugar(P))).expect("the sugar compiles"), compiled(&spec(&pair(P, P))).expect("the pair compiles"));
    let (s, l) = (Sql::new(&s), Sql::new(&l));
    assert_eq!(s.emit_rls().expect("rls").policies, l.emit_rls().expect("rls").policies);
    assert_eq!(demesne_emit_sql::definers_sql(&s.emit_definers().expect("definers")), demesne_emit_sql::definers_sql(&l.emit_definers().expect("definers")));
    let longer = format!(
        "owner + some r in rules_live prefix \"read.\" (every s in setting rule_slots where role = \"require\" nonempty and none where role = \"except\" ({P}) and @element prefix \"read.u.\")"
    );
    compiled(&spec(&longer)).expect("the pair sits in a conjunction like any term");
    for (bad, why) in [
        ("none s in setting rule_slots where role = \"except\" and none where role = \"other\" (shared)", "follows an `every`"),
        ("every s in setting rule_slots nonempty and none where role = \"except\" (shared)", "needs the `every` to read only the rows of one value"),
        ("every s in setting rule_slots where role = \"require\" and none where kind = \"except\" (shared)", "reads the column the `every` does"),
        ("every s in setting rule_slots where role = \"require\" and none where role = \"require\" (shared)", "names the value the `every` reads"),
    ] {
        let err = demesne_syntax::parse(&spec(&format!("owner + some r in rules_live ({bad})"))).expect_err(bad).to_string();
        assert!(err.contains(why), "{bad}: {err}");
    }
}

#[test]
fn a_pair_over_the_same_rows_and_brackets_judges_them_in_one_pass_naming_its_brackets_once() {
    let (using, _) = emitted(&sugar(P));
    assert_eq!(using.matches("demesne_slot.kind = 'edge'").count(), 1, "the brackets are written once:\n{using}");
    assert!(
        using.contains("CASE WHEN jsonb_typeof(")
            && using.contains("FROM (VALUES ('require'), ('except')) AS demesne_pass(v), LATERAL (SELECT * FROM jsonb_to_recordset("),
        "require rows pass before except rows, and the setting is tested per element:\n{using}"
    );
    assert!(using.contains("IS DISTINCT FROM (demesne_slot.role = 'require')"), "{using}");
    assert!(
        using.contains("(CASE WHEN demesne_slot.role = 'require' THEN (auth.doc_composition_under(")
            && using.contains("ELSE (auth.doc_composition_under_upper("),
        "a term whose bounds differ is asked of each row's own side:\n{using}"
    );
    assert!(!using.contains("THEN (auth.doc_shared_keyed("), "a term judged alike under both bounds is written once:\n{using}");
    let (plain, _) = emitted(&sugar("@slot(kind, \"edge\") and shared"));
    assert!(plain.contains("demesne_pass") && !plain.contains("demesne_slot.role = 'require' THEN"), "{plain}");
}

#[test]
fn a_pair_whose_brackets_or_rows_differ_is_judged_as_two_scopes() {
    let reordered = "(@slot(kind, \"tree\") and under) + (@slot(kind, \"edge\") and shared)";
    for (why, view) in [
        ("brackets written otherwise", pair(P, reordered)),
        ("rows of another setting", pair(P, P).replacen("none s in setting rule_slots", "none s in setting other_slots", 1)),
    ] {
        let (using, _) = emitted(&view);
        assert!(!using.contains("demesne_pass"), "{why}:\n{using}");
    }
}

#[test]
fn a_hop_judged_as_an_upper_bound_reads_the_pair_by_the_bounds_flipped() {
    let (_, definers) = emitted(&sugar(P));
    assert!(definers.contains("IS NOT DISTINCT FROM (demesne_slot.role <> 'require')"), "the upper bound bars only a row it surely fails:\n{definers}");
    assert!(
        definers.contains("IS DISTINCT FROM 'object' OR (EXISTS (SELECT 1 FROM jsonb_to_recordset("),
        "a setting that lists no rows bars nothing there:\n{definers}"
    );
}

#[test]
fn element_held_narrows_beside_a_term_that_grants_and_never_admits_by_itself() {
    let narrowed = "owner + some r in rules_live prefix \"read.\" ((not (@element prefix \"read.h.\" + @element prefix \"read.k.\") + @element held rules_held) and every s in setting rule_slots where role = \"require\" nonempty (@slot(kind, \"edge\") and shared))";
    let (using, _) = emitted(narrowed);
    assert!(
        using.contains("(starts_with(demesne_element.v, 'read.h.') OR starts_with(demesne_element.v, 'read.k.')) IS NOT TRUE OR demesne_element.v = ANY(")
            && using.contains("demesne_element.v = ANY(ARRAY(SELECT e FROM jsonb_array_elements_text((SELECT current_setting('request.jwt.claims', true)::json ->> 'rules_held')::jsonb) e))"),
        "{using}"
    );
    for (alone, why) in [
        ("owner + some r in rules_live (@element held rules_held)", "would admit a caller by itself"),
        ("owner + some r in rules_live (not @element prefix \"a.\" + @element held rules_held)", "would admit a caller by itself"),
        ("owner + @element held rules_held", "outside a `some`"),
    ] {
        let err = compiled(&spec(alone)).expect_err(alone);
        assert!(err.contains(why), "{alone}: {err}");
    }
}

#[test]
fn stored_conditions_asked_of_some_elements_narrow_beside_a_term_that_grants() {
    let grant = "every s in setting rule_slots where role = \"require\" nonempty (@slot(kind, \"edge\") and shared)";
    let guarded = "(not (@element prefix \"read.t.\" + @element prefix \"read.k.\") + terms)";
    let (using, _) = emitted(&format!("owner + some r in rules_live prefix \"read.\" ({guarded} and {grant})"));
    assert!(using.contains("(starts_with(demesne_element.v, 'read.t.') OR starts_with(demesne_element.v, 'read.k.')) IS NOT TRUE OR "), "{using}");
    for (alone, why) in [
        (format!("owner + some r in rules_live ({guarded})"), "would admit a caller by itself"),
        (format!("owner + some r in rules_live (not @element prefix \"a.\" and {guarded})"), "would admit a caller by itself"),
        ("owner + some r in rules_live ((@element prefix \"a.\" + @element prefix \"b.\") and terms)".to_string(), "would admit a caller by itself"),
    ] {
        let err = compiled(&spec(&alone)).expect_err(&alone);
        assert!(err.contains(why), "{alone}: {err}");
    }
}
