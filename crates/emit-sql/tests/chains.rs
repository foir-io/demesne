mod hoisted;

use demesne_emit_sql::{Execute, GenFn, Language, Sql};

const HEAD: &str = "topology { level estate }\nsubject member { anchor estate; reach self; identifies sub; roles none }\n";
const HOPS: &str = "(every h in doc_trail_hops(trail) ((@slot(kind, \"claim\") and @slot(rule held rules_held)) + (@slot(kind, \"live\") and @holds_at(doc_id, rule slot field))))";
const VIEW: &str = "some r in rules_live held rules_held (every s in rule_slots(rule) where role = \"require\" ((@slot(kind, \"edge\") and shared) + (@slot(kind, \"lend\") and lent) + (@slot(kind, \"tree\") and under)) and none s in rule_slots(rule) where role = \"except\" (@slot(kind, \"lend\") and lent))";

fn path() -> String {
    format!("path trail along {HOPS}")
}

fn spec(nested: &str, path: &str, view: &str) -> String {
    let tree = if path.is_empty() { String::new() } else { format!("path seen along {}", HOPS.replace(" slot field", "")) };
    format!(
        "{HEAD}object doc {{\n  table docs\n  scoped estate\n{nested}\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule\n  relation lent: member via composition doc_lends(borrower_id, lender_id) slot field from param {path}\n  relation under: member via composition doc_tree(below_id, above_id) {tree}\n  permission view = {view} @rls maps select\n}}\n"
    )
}

fn compiled(src: &str) -> Result<(String, Vec<GenFn>), String> {
    let s = demesne_syntax::parse(src).map_err(|e| e.to_string())?;
    demesne_emit_sql::validate(&s).map_err(|e| e.to_string())?;
    let sql = Sql::new(&s);
    let using = sql.emit_rls().map_err(|e| e.to_string())?.policies.into_iter().find(|p| p.name == "docs_select").ok_or("no select policy")?.using;
    let claims = |text: &str| text.replace(&sql.claim("sub"), "SUB").replace(&sql.claim("rules_held"), "HELD").replace(&sql.claim("estate_id"), "ESTATE");
    let defs = sql.emit_definers().map_err(|e| e.to_string())?;
    Ok((
        claims(&using),
        defs.into_iter()
            .map(|d| GenFn {
                body: claims(&hoisted::plain(&d.body)),
                arms: d.arms.into_iter().map(|a| demesne_emit_sql::DefinerArm { body: claims(&a.body), ..a }).collect(),
                ..d
            })
            .collect(),
    ))
}

fn emitted(nested: &str) -> (String, Vec<GenFn>) {
    let src = spec(nested, &path(), VIEW);
    compiled(&src).unwrap_or_else(|e| panic!("{e}\n{src}"))
}

fn named<'a>(defs: &'a [GenFn], name: &str) -> &'a GenFn {
    defs.iter().find(|d| d.name == name).unwrap_or_else(|| panic!("no {name} among {:?}", defs.iter().map(|d| &d.name).collect::<Vec<_>>()))
}

fn holds(text: &str, parts: &[&str]) {
    for part in parts {
        assert!(text.contains(part), "missing `{part}` in:\n{text}");
    }
}

fn lacks(text: &str, parts: &[&str]) {
    for part in parts {
        assert!(!text.contains(part), "unexpected `{part}` in:\n{text}");
    }
}

const EXCEPT: &str = "demesne_slot.role = 'except' AND ((demesne_slot.kind = 'lend') AND";
const ONCE: &str = "(SELECT gen_random_uuid()::text)";

#[test]
fn the_terms_display_as_written() {
    let s = demesne_syntax::parse(&spec("  nested 2", &path(), VIEW)).expect("parses");
    let demesne_syntax::Repr::Composition(vc) = &s.objects[0].relations[1].repr else { panic!("a composition") };
    let path = vc.path.as_ref().expect("a path");
    assert_eq!((path.col_for("select"), path.col_for("delete"), s.objects[0].nested), (Some("trail"), Some("trail"), Some(2)));
    assert_eq!(
        path.along.display(),
        "every h in doc_trail_hops(trail) (@slot(kind, \"claim\") and @slot(rule held rules_held) + @slot(kind, \"live\") and @holds_at(doc_id, rule slot field))"
    );
    let per_op = demesne_syntax::parse(&spec("  nested 0", &self::path().replace("path trail", "path select seen, update changed"), VIEW)).expect("parses");
    let demesne_syntax::Repr::Composition(vc) = &per_op.objects[0].relations[1].repr else { panic!("a composition") };
    let path = vc.path.as_ref().expect("a path");
    assert_eq!((path.col_for("select"), path.col_for("update"), path.col_for("delete")), (Some("seen"), Some("changed"), None));
}

#[test]
fn the_policy_follows_a_composition_that_widens_by_its_lower_bound_and_one_that_narrows_by_its_upper() {
    let (using, _) = emitted("  nested 1");
    holds(
        &using,
        &[
            &format!("(demesne_slot.kind = 'lend') AND (auth.doc_composition_lent(docs.id, 'read', demesne_slot.param, {ONCE}))"),
            &format!("(demesne_slot.kind = 'tree') AND (auth.doc_composition_under(docs.id, 'read', {ONCE}))) IS NOT TRUE)"),
            &format!("{EXCEPT} (auth.doc_composition_lent_upper(docs.id, 'read', demesne_slot.param, {ONCE}))) IS NOT FALSE)"),
        ],
    );
}

const ALONG: &str = "NOT EXISTS (SELECT 1 FROM auth.doc_trail_hops_along_trail(";
const HOP: &str = "(SELECT CASE WHEN demesne_hop.record IS NULL OR demesne_hop.element IS NULL";

fn between<'a>(text: &'a str, open: &str, close: &str) -> &'a str {
    let at = text.find(open).unwrap_or_else(|| panic!("no `{open}` in {text}")) + open.len();
    let end = text[at..].find(close).unwrap_or_else(|| panic!("no `{close}` after `{open}` in {text}"));
    &text[at..at + end]
}

struct Judged<'a> {
    routes: &'a str,
    ancestor: &'a str,
    path: &'a str,
}

fn judged<'a>(defs: &'a [GenFn], name: &str) -> Judged<'a> {
    let body = &named(defs, name).body;
    Judged {
        routes: between(body, "FOR demesne_route IN ", " LOOP"),
        ancestor: between(body, "      ELSE\n        demesne_ok := ", ";\n        IF demesne_on THEN"),
        path: body
            .split_once("        ELSE\n          demesne_ok := (")
            .map(|(_, rest)| between(rest, "", ");\n          IF demesne_paths_on THEN"))
            .or_else(|| body.split_once("IF demesne_ok THEN\n        IF (").map(|(_, rest)| between(rest, "", ") THEN\n          RETURN true;")))
            .unwrap_or_default(),
    }
}

fn own_and_hop<'a>(defs: &'a [GenFn], name: &str) -> (&'a str, &'a str) {
    let (own, along) = if let Some(arm) = named(defs, name).arms.first() {
        arm.body.split_once(&format!(" THEN ({ALONG}")).unwrap_or_else(|| panic!("no path in {}", arm.body))
    } else {
        let parts = judged(defs, name);
        (parts.ancestor, parts.path)
    };
    let at = along.find(HOP).unwrap_or_else(|| panic!("no hop judged in {along}"));
    (own, &along[at..])
}

#[test]
fn a_hop_counts_only_when_every_row_declared_for_its_path_key_holds() {
    let (_, defs) = emitted("  nested 1");
    let followed = judged(&defs, "doc_composition_lent");
    assert_eq!(
        followed.routes,
        "SELECT e.lender_id AS demesne_ancestor, e.trail::text AS demesne_path FROM doc_lends e WHERE e.borrower_id = p_doc_id AND e.field::text = p_slot"
    );
    assert!(
        followed.ancestor.starts_with("EXISTS (SELECT 1 FROM docs WHERE docs.id = demesne_route.demesne_ancestor AND ((estate_id = ESTATE AND"),
        "{}",
        followed.ancestor
    );
    holds(
        followed.path,
        &[&format!(
            "{ALONG}demesne_route.demesne_path) AS demesne_slot WHERE (((demesne_slot.kind = 'claim') AND (demesne_slot.rule = ANY(ARRAY(SELECT e FROM jsonb_array_elements_text(HELD::jsonb) e)))) OR ((demesne_slot.kind = 'live') AND ({HOP} OR demesne_hop.slot IS NULL THEN NULL ELSE EXISTS (SELECT 1 FROM docs WHERE docs.id = demesne_hop.record AND "
        )],
    );
    assert!(
        followed.path.ends_with(
            " END FROM (SELECT demesne_slot.doc_id AS record, demesne_slot.rule AS element, demesne_slot.field AS slot) AS demesne_hop)))) IS NOT TRUE)"
        ),
        "{}",
        followed.path
    );
    let (own, _) = own_and_hop(&defs, "doc_composition_lent");
    holds(own, &[&format!("{EXCEPT} (auth.doc_composition_lent_0_upper(docs.id, 'read', demesne_slot.param))) IS NOT FALSE)")]);
    lacks(own, &["demesne_slot.kind = 'tree'", "auth.doc_composition_lent(", "auth.doc_composition_under"]);
    let (lowest, _) = own_and_hop(&defs, "doc_composition_lent_0");
    holds(lowest, &["demesne_slot.role = 'except' AND ((demesne_slot.kind = 'lend')) IS NOT FALSE)"]);
    let tree = judged(&defs, "doc_composition_under");
    assert!(tree.routes.contains("e.seen::text AS demesne_path"), "{}", tree.routes);
    holds(
        tree.path,
        &[
            "doc_trail_hops_along_trail(demesne_route.demesne_path)",
            " END FROM (SELECT demesne_slot.doc_id AS record, demesne_slot.rule AS element) AS demesne_hop)",
        ],
    );
    let rows = named(&defs, "doc_trail_hops_along_trail");
    assert_eq!(rows.returns, "TABLE(doc_id text, field text, kind text, rule text)");
}

#[test]
fn a_path_reads_its_rows_through_a_function_no_caller_may_run_where_a_policy_reads_the_same_table_by_the_same_key() {
    let view = "some r in rules_live held rules_held (every s in doc_trail_hops(trail) ((@slot(kind, \"edge\") and shared) + (@slot(kind, \"lend\") and lent) + (@slot(kind, \"tree\") and under)))";
    let src = spec("  nested 1", &path(), view);
    let (using, defs) = compiled(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    holds(&using, &["auth.doc_trail_hops_declared_by_trail(demesne_element.v) AS demesne_slot"]);
    lacks(&using, &["doc_trail_hops_along_trail"]);
    let read = |name: &str| {
        let f = named(&defs, name);
        (f.returns.clone(), f.execute)
    };
    assert_eq!(read("doc_trail_hops_declared_by_trail"), ("TABLE(kind text, param text)".to_string(), Execute::Public));
    assert_eq!(read("doc_trail_hops_along_trail"), ("TABLE(doc_id text, field text, kind text, rule text)".to_string(), Execute::Revoked));
}

#[test]
fn a_hop_is_judged_with_its_own_composition_taken_as_followed_and_the_others_one_level_down() {
    let (using, defs) = emitted("  nested 1");
    let (_, lent) = own_and_hop(&defs, "doc_composition_lent");
    holds(
        lent,
        &[
            "EXISTS (SELECT 1 FROM docs WHERE docs.id = demesne_hop.record AND estate_id = ESTATE AND (EXISTS (SELECT 1 FROM unnest(docs.rules_live) AS demesne_element(v) WHERE demesne_element.v = demesne_hop.element AND demesne_element.v = ANY(ARRAY(SELECT e FROM jsonb_array_elements_text(HELD::jsonb) e)) AND ",
            "(demesne_slot.kind = 'lend') AND ((demesne_slot.param = demesne_hop.slot OR auth.doc_composition_lent_0(docs.id, 'read', demesne_slot.param)))",
            "(demesne_slot.kind = 'tree') AND (auth.doc_composition_under_0(docs.id, 'read'))",
            &format!(
                "{EXCEPT} ((demesne_slot.param = demesne_hop.slot OR auth.doc_composition_lent_0_upper(docs.id, 'read', demesne_slot.param)))) IS NOT FALSE)"
            ),
        ],
    );
    let (_, lowest) = own_and_hop(&defs, "doc_composition_lent_0");
    holds(lowest, &["(demesne_slot.kind = 'lend') AND (demesne_slot.param = demesne_hop.slot)", &format!("{EXCEPT} (true)) IS NOT FALSE)")]);
    lacks(lowest, &["demesne_slot.kind = 'tree'", "auth.doc_composition"]);
    let (_, tree) = own_and_hop(&defs, "doc_composition_under");
    lacks(tree, &["demesne_hop.slot"]);
    holds(
        tree,
        &["(demesne_slot.kind = 'tree') AND (true)", "(demesne_slot.kind = 'lend') AND (auth.doc_composition_lent_0(docs.id, 'read', demesne_slot.param))"],
    );
    assert!(defs.iter().all(|d| d.name != "doc_select_holds_at"), "nothing calls the evaluator, so it is not emitted");
    holds(
        &using,
        &[
            &format!("auth.doc_composition_lent(docs.id, 'read', demesne_slot.param, {ONCE})"),
            &format!("auth.doc_composition_under(docs.id, 'read', {ONCE})"),
            &format!("auth.doc_composition_lent_upper(docs.id, 'read', demesne_slot.param, {ONCE})"),
        ],
    );
}

#[test]
fn an_upper_bound_counts_what_cannot_be_decided_and_what_lies_deeper_than_the_nesting() {
    let (_, defs) = emitted("  nested 1");
    let (_, lowest) = own_and_hop(&defs, "doc_composition_lent_0_upper");
    holds(
        lowest,
        &[
            "(demesne_slot.kind = 'lend') AND (true)",
            "OR (demesne_slot.kind = 'tree')) IS FALSE)",
            &format!("{EXCEPT} (demesne_slot.param = demesne_hop.slot)) IS TRUE)"),
            " IS NOT FALSE))) END FROM (SELECT demesne_slot.doc_id AS record",
        ],
    );
    let (own, above) = own_and_hop(&defs, "doc_composition_lent_upper");
    holds(
        above,
        &[
            "(demesne_slot.param = demesne_hop.slot OR auth.doc_composition_lent_0_upper(docs.id, 'read', demesne_slot.param))",
            "auth.doc_composition_under_0_upper(docs.id, 'read')",
            &format!("{EXCEPT} ((demesne_slot.param = demesne_hop.slot OR auth.doc_composition_lent_0(docs.id, 'read', demesne_slot.param)))) IS TRUE)"),
        ],
    );
    assert!(own.ends_with(" IS NOT FALSE)"), "{own}");
    assert!(above.ends_with(" AS demesne_hop)))) IS FALSE)"), "{above}");
    holds(own, &["OR (demesne_slot.kind = 'tree')) IS FALSE)"]);
    lacks(own, &["demesne_hop"]);
}

#[test]
fn only_the_functions_something_calls_are_emitted_and_those_a_chain_calls_keep_their_plans() {
    let names = |defs: &[GenFn]| {
        defs.iter().map(|d| d.name.clone()).filter(|n| n.contains("holds_at") || n.contains("composition")).collect::<std::collections::BTreeSet<_>>()
    };
    let languages = |defs: &[GenFn]| ["doc_shared_keyed", "rule_slots_declared_by_rule"].map(|n| named(defs, n).language);
    let widening = "some r in rules_live held rules_held (every s in rule_slots(rule) ((@slot(kind, \"edge\") and shared) + (@slot(kind, \"lend\") and lent) + (@slot(kind, \"tree\") and under)))";
    let src = spec("  nested 1", &path(), widening);
    let (_, defs) = compiled(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    assert_eq!(
        names(&defs).into_iter().collect::<Vec<_>>(),
        ["doc_composition_lent", "doc_composition_lent_0", "doc_composition_under", "doc_composition_under_0"],
        "nothing narrows by a composition, so no upper bound is emitted, a hop is judged where it is followed, and nothing calls the evaluator"
    );
    assert_eq!(languages(&defs), [Language::Plpgsql, Language::Plpgsql]);
    let edge = named(&defs, "doc_shared_keyed").create_sql();
    assert!(
        edge.ends_with(
            "  END IF;\n  RETURN p_principal = (SELECT NULLIF(current_setting('request.jwt.claims', true), '')::json ->> 'sub') AND (EXISTS (SELECT 1 FROM doc_shares WHERE member_id = p_principal AND doc_id = p_object AND rule = p_key));\nEND\n$$;\nGRANT EXECUTE ON FUNCTION auth.doc_shared_keyed(text, text, text) TO PUBLIC;"
        ),
        "{edge}"
    );
    let copy = named(&defs, "doc_shared_keyed_inside").create_sql();
    assert!(
        copy.ends_with(
            "AS $$\n#variable_conflict use_column\nBEGIN\n  RETURN p_principal = p_principal AND (EXISTS (SELECT 1 FROM doc_shares WHERE member_id = p_principal AND doc_id = p_object AND rule = p_key));\nEND\n$$;\nREVOKE EXECUTE ON FUNCTION auth.doc_shared_keyed_inside(text, text, text) FROM PUBLIC, authenticated;"
        ),
        "{copy}"
    );
    assert!(
        copy.contains("\nSECURITY INVOKER\n") && edge.contains("\nSECURITY DEFINER\n"),
        "the copy runs with its caller's rights, the bound function with its owner's:\n{copy}\n{edge}"
    );
    let rows = named(&defs, "rule_slots_declared_by_rule").create_sql();
    assert!(
        rows.ends_with("BEGIN\n  RETURN QUERY SELECT rule_slots.kind::text, rule_slots.param::text FROM rule_slots WHERE rule_slots.rule = p_key;\nEND\n$$;\nGRANT EXECUTE ON FUNCTION auth.rule_slots_declared_by_rule(text) TO PUBLIC;"),
        "{rows}"
    );
    let src = spec("", "", widening);
    let (_, defs) = compiled(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    assert_eq!(
        names(&defs).into_iter().collect::<Vec<_>>(),
        ["doc_composition_lent", "doc_composition_under"],
        "a spec with no path and no nesting emits what it did"
    );
    assert_eq!([named(&defs, "doc_shared_keyed").language, named(&defs, "rule_slots_declared_by_rule").language], [Language::Sql, Language::Sql]);
}

#[test]
fn a_set_a_chain_reaches_is_returned_as_a_query() {
    let down = "member via closure paths(anc, des) on folder_id from claim folder_id missing allow";
    let up = "member via closure paths(des, anc) on folder_id from claim folder_id missing deny";
    let with_closures = |src: String| {
        src.replace("object doc {", "closure paths(anc, des)\nobject doc {")
            .replace("  permission view", &format!("  relation beneath: {down}\n  relation above: {up}\n  permission view"))
    };
    let src = with_closures(spec("  nested 0", &path(), &format!("beneath + above + {VIEW}")));
    let (_, defs) = compiled(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let own = "p_node = (SELECT NULLIF(current_setting('request.jwt.claims', true), '')::json ->> 'folder_id')";
    for (name, returned, bound) in [("paths_descendants", "des", "anc"), ("paths_ancestors", "anc", "des")] {
        let helper = named(&defs, name);
        let text = helper.create_sql();
        assert_eq!(helper.language, Language::Plpgsql, "{text}");
        assert!(
            text.contains(&format!(
                "RETURNS SETOF text\nLANGUAGE plpgsql\nSTABLE\nSTRICT\nSECURITY DEFINER\nSET search_path = public, pg_temp\nSET plan_cache_mode = force_generic_plan\nAS $$\n#variable_conflict use_column\nBEGIN\n  RETURN QUERY SELECT {returned} FROM paths WHERE {bound} = p_node AND {own};\nEND\n$$;"
            )),
            "{text}"
        );
    }
    let undeclared = with_closures(spec("  nested 0", &path(), &format!("beneath + above + {VIEW}"))).replace("closure paths(anc, des)\n", "");
    let (_, defs) = compiled(&undeclared).unwrap_or_else(|e| panic!("{e}\n{undeclared}"));
    let reach = named(&defs, "paths_reachable").create_sql();
    assert!(
        reach.contains("RETURNS boolean\nLANGUAGE plpgsql\nSTABLE\nSTRICT\nSECURITY DEFINER\nSET search_path = public, pg_temp\nSET plan_cache_mode = force_generic_plan\nAS $$\n#variable_conflict use_column\nBEGIN\n  RETURN EXISTS (SELECT 1 FROM paths WHERE "),
        "a value the chain reaches is returned as itself:\n{reach}"
    );
    let unchained =
        format!("beneath + above + {}", VIEW.replace(" and none s in rule_slots(rule) where role = \"except\" (@slot(kind, \"lend\") and lent)", ""));
    let src = with_closures(spec("", "", &unchained));
    let (_, defs) = compiled(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let helper = named(&defs, "paths_descendants");
    assert_eq!((helper.language, helper.raw_body), (Language::Sql, false), "with no chain a set stays a plain SQL function:\n{}", helper.create_sql());
    assert!(helper.create_sql().contains(&format!(
        "LANGUAGE sql\nSTABLE\nSTRICT\nSECURITY DEFINER\nSET search_path = public, pg_temp\nAS $$\n  SELECT des FROM paths WHERE anc = p_node AND {own};\n$$;"
    )));
}

#[test]
fn a_chain_is_refused_where_nothing_could_judge_it() {
    let hop = "@holds_at(doc_id, rule slot field)";
    let cases = [
        ("a path with no nesting", spec("", &path(), VIEW), "declares a `path`, but the object declares no `nested <n>`"),
        ("nesting with no some", spec("  nested 1", "", "shared"), "declares `nested`, but no permission of it holds a `some`"),
        ("a path of something else", spec("  nested 0", "path trail along (@kind(\"x\"))", VIEW), "a path holds `every` and `none` terms"),
        (
            "a hop tested by a relation",
            spec("  nested 0", "path trail along (every h in doc_trail_hops(trail) (@slot(kind, \"live\") and shared))", VIEW),
            "a hop is tested with `@slot` and `@holds_at`",
        ),
        (
            "an unknown operation",
            spec("  nested 0", &path().replace(hop, "@holds_at(doc_id, rule slot field for insert)"), VIEW),
            "\"insert\" is not select, update or delete",
        ),
        (
            "an operation that judges no element",
            spec("  nested 0", &path().replace(hop, "@holds_at(doc_id, rule slot field for update)"), VIEW),
            "no permission that maps update holds a `some`",
        ),
        (
            "a slot-bound composition's hop naming no slot",
            spec("  nested 0", &path().replace(hop, "@holds_at(doc_id, rule)"), VIEW),
            "so a hop says which slot it follows",
        ),
        (
            "two columns for one operation",
            spec("  nested 0", &path().replace("path trail", "path select a, select b"), VIEW),
            "names two path columns for \"select\"",
        ),
        ("no column for a mapped operation", spec("  nested 0", &path().replace("path trail", "path update a"), VIEW), "names no path column for select"),
        ("holds_at beside a some", spec("  nested 0", &path(), &format!("{VIEW} and @holds_at(a, b)")), "outside a composition's `path`"),
        (
            "holds_at outside a path",
            spec("  nested 0", &path(), &VIEW.replace("(@slot(kind, \"lend\") and lent))", "(@holds_at(a, b) and lent))")),
            "outside a composition's `path`",
        ),
        (
            "a path reading its rows from a setting",
            spec("  nested 0", &path().replace("doc_trail_hops(trail)", "setting trail_hops"), VIEW),
            "a path reads the rows a table declares for its key, not a setting",
        ),
    ];
    for (what, src, want) in cases {
        let err = compiled(&src).map(|(using, _)| using).expect_err(what);
        assert!(err.contains(want), "{what}: {err}");
    }
    let unmapped = demesne_syntax::parse(&spec("  nested 0", &path().replace("path trail", "path update a"), VIEW)).expect("parses");
    let err = demesne_emit_sql::validate(&unmapped).map_err(|e| e.to_string()).expect_err("the validator refuses it before anything is emitted");
    assert!(err.contains("names no path column for select, which a permission of the object maps"), "{err}");
}

#[test]
fn a_write_that_repeats_the_read_rule_is_reached_by_it_unless_a_composition_narrows() {
    let edit = |view: &str| {
        let written = view.replacen("some r in rules_live", "some w in rules_live prefix \"w.\"", 1);
        spec("  nested 0", &path(), view)
            .replace("@rls maps select\n", &format!("@rls maps select\n  permission edit = {written} and {view} @rls maps update\n"))
            .replace(" slot field))))", " slot field for select))))")
    };
    let widening = "some r in rules_live held rules_held (every s in rule_slots(rule) ((@slot(kind, \"edge\") and shared) + (@slot(kind, \"lend\") and lent)))";
    compiled(&edit(widening)).unwrap_or_else(|e| panic!("a composition followed for write reaches no further than for read: {e}"));
    let err = compiled(&edit(VIEW)).map(|(using, _)| using).expect_err("an exception by a composition is weaker for write than for read");
    assert!(err.contains("admits callers the select permission doc.view does not reach"), "{err}");
}

#[test]
fn a_composition_under_not_is_followed_by_its_upper_bound_and_a_declared_row_is_tested_against_a_claim() {
    let view = "some r in rules_live held rules_held (every s in rule_slots(rule) (@slot(kind held kinds_held) and shared) and not under)";
    let src = spec("  nested 0", &path(), view);
    let s = demesne_syntax::parse(&src).expect("parses");
    let kinds = Sql::new(&s).claim("kinds_held");
    let (using, defs) = compiled(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let using = using.replace(&kinds, "KINDS");
    holds(
        &using,
        &[
            "(demesne_slot.kind = ANY(ARRAY(SELECT e FROM jsonb_array_elements_text(KINDS::jsonb) e))) AND (auth.doc_shared_keyed(SUB, docs.id, demesne_element.v))",
            &format!("AND ((auth.doc_composition_under_upper(docs.id, 'read', {ONCE})) IS NOT TRUE)"),
        ],
    );
    assert_eq!(named(&defs, "rule_slots_declared_by_rule").returns, "TABLE(kind text)");
    lacks(&using, &["auth.doc_composition_under(docs.id"]);
    assert!(defs.iter().all(|d| d.name != "doc_composition_under"), "only the upper bound is called, so the lower is not emitted");
    let widened = spec("  nested 0", &path(), &format!("({view}) + under"));
    let (_, defs) = compiled(&widened).unwrap_or_else(|e| panic!("{e}\n{widened}"));
    let never = judged(&defs, "doc_composition_under").ancestor;
    assert_eq!(
        never, "EXISTS (SELECT 1 FROM docs WHERE docs.id = demesne_route.demesne_ancestor AND (false))",
        "an own rule that an exception always bars admits nobody"
    );
}

#[test]
fn the_manifest_names_the_policy_under_the_form_it_calls_and_none_under_the_earlier_form() {
    let src = spec("", &path(), VIEW);
    let s = demesne_syntax::parse(&src).expect("the spec parses");
    let mut sql = String::new();
    Sql::new(&s).write_all_sql(&mut sql).expect("the spec emits");
    let heads = demesne_emit_sql::Manifest::from_sql(&sql).expect("a manifest").heads.expect("the heads");
    let policies = |sig: &str| heads.get(sig).unwrap_or_else(|| panic!("no head for {sig}: {:?}", heads.keys().collect::<Vec<_>>())).policies.clone();
    let lent = "auth.doc_composition_lent";
    let asked: Vec<_> = policies(&format!("{lent}(text, text, text, text)")).into_iter().map(|(_, name)| name).collect();
    assert!(asked.contains(&"docs_select".to_string()), "the policy calls the form taking the statement token: {asked:?}");
    assert!(policies(&format!("{lent}(text, text, text)")).is_empty(), "no policy calls the earlier form, which only passes NULL to the later one");
}

fn across(nested: &str, lent_hop: &str, under_hop: &str) -> String {
    let hops = |key: &str, own: &str, other: &str| {
        format!(
            "(every h in doc_trail_hops({key}) ((@slot(kind, \"claim\") and @slot(rule held rules_held)) + (@slot(kind, \"live\") and {own}) + (@slot(kind, \"across\") and {other})))"
        )
    };
    format!(
        "{HEAD}object doc {{\n  table docs\n  scoped estate\n{nested}\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule\n  relation lent: member via composition doc_lends(borrower_id, lender_id) slot field from param path trail along {}\n  relation under: member via composition doc_tree(below_id, above_id) path seen along {}\n  permission view = some r in rules_live held rules_held (every s in rule_slots(rule) where role = \"require\" ((@slot(kind, \"edge\") and shared) + (@slot(kind, \"lend\") and lent) + (@slot(kind, \"tree\") and under))) @rls maps select\n}}\n",
        hops("trail", "@holds_at(doc_id, rule slot field)", lent_hop),
        hops("seen", "@holds_at(doc_id, rule)", under_hop),
    )
}

const LENT_GIVEN: &str = "@holds_at(doc_id, rule slot field given lent for select)";
const UNDER_GIVEN: &str = "@holds_at(doc_id, rule given under)";

fn across_hop<'a>(defs: &'a [GenFn], name: &str) -> &'a str {
    let (_, along) = own_and_hop(defs, name);
    between(along, "(demesne_slot.kind = 'across') AND (", " AS demesne_hop)")
}

#[test]
fn a_hop_names_the_composition_it_takes_as_followed() {
    let src = across("  nested 1", UNDER_GIVEN, LENT_GIVEN);
    let s = demesne_syntax::parse(&src).expect("parses");
    let demesne_syntax::Repr::Composition(vc) = &s.objects[0].relations[2].repr else { panic!("a composition") };
    let along = vc.path.as_ref().expect("a path").along.display();
    assert!(along.ends_with(&format!("@slot(kind, \"across\") and {LENT_GIVEN})")), "{along}");
    let (_, defs) = compiled(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));

    let tree_by_lend = across_hop(&defs, "doc_composition_under");
    holds(
        tree_by_lend,
        &[
            "demesne_hop.slot IS NULL THEN NULL",
            "(demesne_slot.kind = 'lend') AND ((demesne_slot.param = demesne_hop.slot OR auth.doc_composition_lent_0(docs.id, 'read', demesne_slot.param)))",
            "(demesne_slot.kind = 'tree') AND (auth.doc_composition_under_0(docs.id, 'read'))",
            "demesne_slot.field AS slot",
        ],
    );
    let lend_by_tree = across_hop(&defs, "doc_composition_lent");
    holds(
        lend_by_tree,
        &["(demesne_slot.kind = 'tree') AND (true)", "(demesne_slot.kind = 'lend') AND (auth.doc_composition_lent_0(docs.id, 'read', demesne_slot.param))"],
    );
    lacks(lend_by_tree, &["demesne_hop.slot", "demesne_slot.param = demesne_hop"]);

    let (_, lowest) = compiled(&across("  nested 0", UNDER_GIVEN, LENT_GIVEN)).expect("compiles");
    let tree_by_lend = across_hop(&lowest, "doc_composition_under");
    holds(tree_by_lend, &["(demesne_slot.kind = 'lend') AND (demesne_slot.param = demesne_hop.slot)"]);
    lacks(tree_by_lend, &["demesne_slot.kind = 'tree'", "auth.doc_composition"]);
    let lend_by_tree = across_hop(&lowest, "doc_composition_lent");
    holds(lend_by_tree, &["(demesne_slot.kind = 'tree') AND (true)"]);
    lacks(lend_by_tree, &["demesne_slot.kind = 'lend'", "auth.doc_composition"]);
}

#[test]
fn a_hop_given_a_composition_is_refused_unless_it_names_a_path_composition_of_the_object_by_its_slot() {
    let unpathed = across("  nested 0", UNDER_GIVEN, LENT_GIVEN).replace(" path seen along ", " ").replacen(
        "(every h in doc_trail_hops(seen) ((@slot(kind, \"claim\") and @slot(rule held rules_held)) + (@slot(kind, \"live\") and @holds_at(doc_id, rule)) + (@slot(kind, \"across\") and @holds_at(doc_id, rule slot field given lent for select))))",
        "",
        1,
    );
    let cases = [
        ("an unknown relation", across("  nested 0", "@holds_at(doc_id, rule given over)", LENT_GIVEN), "object \"doc\" has no relation \"over\""),
        (
            "a relation that is no composition",
            across("  nested 0", "@holds_at(doc_id, rule given shared)", LENT_GIVEN),
            "relation \"shared\" is not a composition",
        ),
        ("a composition with no path", unpathed, "composition \"under\" declares no `path`"),
        (
            "a slot-bound composition given with no slot",
            across("  nested 0", UNDER_GIVEN, "@holds_at(doc_id, rule given lent for select)"),
            "composition \"lent\" binds slot \"field\", so a hop says which slot it follows",
        ),
        (
            "a slot named for a composition that binds none",
            across("  nested 0", "@holds_at(doc_id, rule slot field given under)", LENT_GIVEN),
            "but composition \"under\" binds no slot for a hop to name",
        ),
    ];
    for (what, src, want) in cases {
        let err = compiled(&src).map(|(using, _)| using).expect_err(what);
        assert!(err.contains(want), "{what}: {err}");
    }
    compiled(&across("  nested 0", "@holds_at(doc_id, rule slot field given lent)", "@holds_at(doc_id, rule given under)"))
        .expect("each composition may name itself, as a hop with no `given` does");
}

fn kinds(nested: &str) -> String {
    let hops = |live: &str, across: &str| {
        let across = if across.is_empty() { String::new() } else { format!(" + (@slot(kind, \"across\") and {across})") };
        format!("(every h in route_hops(route) ((@slot(kind, \"claim\") and @slot(rule held rules_held)) + (@slot(kind, \"live\") and {live}){across}))")
    };
    let some = |prefix: &str, tree: &str| {
        format!(
            "some r in rules_live prefix \"{prefix}\" held rules_held (every s in rule_slots(rule) where role = \"require\" ((@slot(kind, \"edge\") and shared) + (@slot(kind, \"lend\") and lent) + (@slot(kind, \"tree\") and {tree})) and none s in rule_slots(rule) where role = \"except\" ((@slot(kind, \"lend\") and lent) + (@slot(kind, \"tree\") and {tree})))"
        )
    };
    let view = some("read.", "under");
    format!(
        "{HEAD}object doc {{\n  table docs\n  scoped estate\n{nested}\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule\n  relation lent: member via composition doc_routes(below_id, above_id) where chain = \"lend\" slot field from param path route along {}\n  relation under: member via composition doc_routes(below_id, above_id) where chain = \"under\" path route along {}\n  relation under_write: member via composition doc_routes(below_id, above_id) where chain = \"under_write\" path route along {}\n  permission view = {view} @rls maps select\n  permission edit = {} and {view} @rls maps update blind\n}}\n",
        hops("@holds_at(doc_id, rule slot field for select)", UNDER_GIVEN),
        hops("@holds_at(doc_id, rule for select)", LENT_GIVEN),
        hops("@holds_at(doc_id, rule for update)", ""),
        some("write.", "under_write"),
    )
}

#[test]
fn a_write_chain_follows_the_read_chains_at_its_ancestors_and_a_read_chain_follows_none() {
    let (_, defs) = compiled(&kinds("  nested 0")).unwrap_or_else(|e| panic!("{e}"));
    let write = &named(&defs, "doc_composition_under_write").body;
    for access in ["read", "write"] {
        holds(
            write,
            &[
                &format!("(demesne_slot.kind = 'lend') AND (auth.doc_composition_lent(docs.id, '{access}', demesne_slot.param, p_statement))"),
                &format!("(demesne_slot.kind = 'tree') AND (auth.doc_composition_under(docs.id, '{access}', p_statement))"),
                &format!(
                    "demesne_slot.role = 'except' AND ((demesne_slot.kind = 'lend') AND (auth.doc_composition_lent_upper(docs.id, '{access}', demesne_slot.param, p_statement)) OR (demesne_slot.kind = 'tree') AND (auth.doc_composition_under_upper(docs.id, '{access}', p_statement))) IS NOT FALSE)"
                ),
            ],
        );
    }
    lacks(write, &["auth.doc_composition_under_write(", "auth.doc_composition_under_write_upper("]);
    let upper = &named(&defs, "doc_composition_under_write_upper").body;
    holds(
        upper,
        &[
            "(demesne_slot.kind = 'lend') AND (auth.doc_composition_lent_upper(docs.id, 'write', demesne_slot.param, p_statement))",
            "(demesne_slot.kind = 'tree') AND (auth.doc_composition_under_upper(docs.id, 'write', p_statement))",
            "demesne_slot.role = 'except' AND ((demesne_slot.kind = 'lend') AND (auth.doc_composition_lent(docs.id, 'write', demesne_slot.param, p_statement)) OR (demesne_slot.kind = 'tree') AND (auth.doc_composition_under(docs.id, 'write', p_statement))) IS TRUE)",
        ],
    );
    for read in ["doc_composition_lent", "doc_composition_lent_upper", "doc_composition_under", "doc_composition_under_upper"] {
        let body = &named(&defs, read).body;
        let (_, own_rule) = body.split_once("FOR demesne_route IN").unwrap_or_else(|| panic!("{read} loops over its routes"));
        let asks: Vec<&str> =
            own_rule.match_indices("auth.doc_composition_").map(|(at, _)| &own_rule[at..]).filter(|call| !call.starts_with(&format!("auth.{read}."))).collect();
        assert_eq!(asks, [] as [&str; 0], "{read} judges each ancestor and hop with no composition followed");
    }
}

#[test]
fn a_write_chain_s_hop_asks_what_its_some_is_and_ed_with_and_a_read_chain_s_hop_its_brackets_alone() {
    let (_, defs) = compiled(&kinds("  nested 0")).unwrap_or_else(|e| panic!("{e}"));
    let hop = |name: &str| {
        let body = &named(&defs, name).body;
        let hops: Vec<&str> = body.match_indices(HOP).map(|(at, _)| between(&body[at..], "", " AS demesne_hop)")).collect();
        assert!(!hops.is_empty(), "{name} judges its hops");
        hops.join("\n")
    };
    let write = hop("doc_composition_under_write");
    holds(
        &write,
        &[
            "WHERE demesne_element.v = demesne_hop.element AND starts_with(demesne_element.v, 'write.')",
            "AS demesne_element(v) WHERE starts_with(demesne_element.v, 'read.')",
            "(demesne_slot.kind = 'tree') AND (auth.doc_composition_under(docs.id, 'write', p_statement))",
            "(demesne_slot.kind = 'lend') AND (auth.doc_composition_lent(docs.id, 'write', demesne_slot.param, p_statement))",
        ],
    );
    lacks(&write, &["auth.doc_composition_under_write("]);
    let hops = write.matches(HOP).count();
    assert_eq!(write.matches("AS demesne_element(v) WHERE starts_with(demesne_element.v, 'read.')").count(), hops, "the read part is asked once a hop");
    lacks(&hop("doc_composition_under"), &["starts_with(demesne_element.v, 'write.')", "auth.doc_composition_"]);
}

#[test]
fn a_chain_passes_its_own_statement_to_the_chains_it_follows_and_only_where_it_has_one() {
    for nested in ["  nested 0", "  nested 1"] {
        let (_, defs) = compiled(&kinds(nested)).unwrap_or_else(|e| panic!("{e}"));
        for f in &defs {
            let declares = f.params.iter().any(|p| p.name == "p_statement");
            let texts = std::iter::once(f.body.as_str()).chain(f.arms.iter().map(|arm| arm.body.as_str()));
            for text in texts {
                assert!(declares || !text.contains("p_statement"), "{nested}: {} passes a statement it has none of", f.name);
            }
        }
        let earlier = defs.iter().find(|f| f.name == "doc_composition_under_write" && f.params.len() == 2).expect("the earlier form");
        holds(&earlier.body, &["auth.doc_composition_under_write(p_doc_id, p_access, NULL)"]);
    }
    let (_, defs) = compiled(&kinds("  nested 0")).unwrap_or_else(|e| panic!("{e}"));
    holds(&named(&defs, "doc_composition_under_write").body, &["auth.doc_composition_lent(docs.id, 'write', demesne_slot.param, p_statement)"]);
    let (_, nested) = compiled(&kinds("  nested 1")).unwrap_or_else(|e| panic!("{e}"));
    let top = &named(&nested, "doc_composition_under_write").body;
    holds(top, &["auth.doc_composition_lent_0(docs.id, 'write', demesne_slot.param)"]);
    lacks(top, &["auth.doc_composition_lent(docs.id, 'write', demesne_slot.param, p_statement)"]);
}
