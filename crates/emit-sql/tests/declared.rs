use demesne_emit_sql::{GenFn, Sql};
use demesne_model::{ConditionalExt, SpecExt};

const HEAD: &str =
    "topology { level estate level space parent estate }\nsubject member { anchor space; reach self; identifies sub; roles none; binds owner }\n";
const RELATIONS: &str = "  relation owner: member via owner_id\n  relation grantee: member via grant doc_acl(doc_id, principal_kind, principal_id, access)\n  relation named: member via edge doc_edges(principal_id, object_id) key rule_id\n  relation edge_slot: member via edge doc_edges(principal_id, object_id) key rule_id slot slot\n  relation by_part: member via edge doc_edges(principal_id, object_id) key rule_id slot part from slot\n  relation borrow: member via composition doc_reads(descendant_id, ancestor_id) slot first_field from param\n";

fn view(expr: &str) -> String {
    format!("{HEAD}object doc {{\n  table docs\n  scoped estate > space\n{RELATIONS}  permission view = {expr} @rls maps select\n}}\n")
}

fn compile(src: &str) -> Result<demesne_syntax::Spec, String> {
    let s = demesne_syntax::parse(src).map_err(|e| e.to_string())?;
    demesne_emit_sql::validate(&s).map_err(|e| e.to_string())?;
    Ok(s)
}

fn emitted(src: &str) -> (String, Vec<GenFn>) {
    let s = compile(src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let sql = Sql::new(&s);
    let using = sql.emit_rls().expect("the policies compile").policies.into_iter().find(|p| p.name == "docs_select").expect("a select policy").using;
    (using.replace(&sql.claim("sub"), "SUB"), sql.emit_definers().expect("the definers compile"))
}

const ROWS: &str = "auth.rule_slots_declared_by_rule_id(demesne_element.v) AS demesne_slot";

#[test]
fn the_terms_display_as_written() {
    let expr = "some r in rules_live (every s in rule_slots(rule_id) where role = \"require\" (@slot(kind, \"edge\") and edge_slot) and none s in rule_slots(rule_id) (@slot(kind, \"edge\") and edge_slot))";
    assert_eq!(compile(&view(expr)).expect("compiles").objects[0].perms[0].tree.display(), expr);
}

#[test]
fn every_refuses_when_a_declared_row_fails_and_none_when_one_matches() {
    let (using, _) = emitted(&view(
        "some r in rules_live (every s in rule_slots(rule_id) where role = \"require\" ((@slot(kind, \"edge\") and edge_slot) + (@slot(kind, \"grant\") and grantee:read)) and none s in rule_slots(rule_id) where role = \"except\" (@slot(kind, \"edge\") and edge_slot))",
    ));
    let edge = "(demesne_slot.kind = 'edge') AND (auth.doc_edge_slot_keyed(SUB, docs.id, demesne_element.v, demesne_slot.slot))";
    let every = format!(
        "NOT EXISTS (SELECT 1 FROM {ROWS} WHERE demesne_slot.role = 'require' AND ({edge} OR (demesne_slot.kind = 'grant') AND (auth.doc_acl_grants(SUB, docs.id, 'read'))) IS NOT TRUE)"
    );
    let none = format!("NOT EXISTS (SELECT 1 FROM {ROWS} WHERE demesne_slot.role = 'except' AND ({edge}) IS NOT FALSE)");
    assert!(using.contains(&format!("WHERE ((CASE WHEN ({every}) THEN ({none}) ELSE false END))")), "{using}");
    let (unfiltered, _) = emitted(&view("some r in rules_live (every s in rule_slots(rule_id) (@slot(kind, \"edge\") and edge_slot))"));
    assert!(unfiltered.contains(&format!("NOT EXISTS (SELECT 1 FROM {ROWS} WHERE ({edge}) IS NOT TRUE)")), "{unfiltered}");
}

#[test]
fn a_nonempty_every_also_needs_a_counted_row_so_no_declared_row_admits_nobody() {
    let expr = "some r in rules_live (every s in rule_slots(rule_id) where role = \"require\" nonempty (@slot(kind, \"edge\") and edge_slot))";
    assert_eq!(compile(&view(expr)).expect("compiles").objects[0].perms[0].tree.display(), expr);
    let edge = "(demesne_slot.kind = 'edge') AND (auth.doc_edge_slot_keyed(SUB, docs.id, demesne_element.v, demesne_slot.slot))";
    let (using, _) = emitted(&view(expr));
    let want = format!(
        "(EXISTS (SELECT 1 FROM {ROWS} WHERE demesne_slot.role = 'require') AND NOT EXISTS (SELECT 1 FROM {ROWS} WHERE demesne_slot.role = 'require' AND ({edge}) IS NOT TRUE))"
    );
    assert!(using.contains(&want), "{using}");
    let (unfiltered, _) = emitted(&view("some r in rules_live (every s in rule_slots(rule_id) nonempty (@slot(kind, \"edge\") and edge_slot))"));
    assert!(unfiltered.contains(&format!("(EXISTS (SELECT 1 FROM {ROWS}) AND NOT EXISTS (SELECT 1 FROM {ROWS} WHERE ({edge}) IS NOT TRUE))")), "{unfiltered}");
    let (plain, _) = emitted(&view("some r in rules_live (every s in rule_slots(rule_id) (@slot(kind, \"edge\") and edge_slot))"));
    assert!(
        !plain.contains("EXISTS (SELECT 1 FROM auth.rule_slots_declared_by_rule_id(demesne_element.v) AS demesne_slot)"),
        "a plain every counts nothing: {plain}"
    );
}

#[test]
fn the_declared_rows_come_through_one_definer_that_returns_only_the_columns_the_spec_reads() {
    let (_, defs) = emitted(&view(
        "some r in rules_live (every s in rule_slots(rule_id) where role = \"require\" ((@slot(kind, \"edge\") and edge_slot) + (@slot(kind, \"borrow\") and borrow)) and none s in rule_slots(rule_id) where role = \"except\" (@slot(kind, \"edge\") and by_part))",
    ));
    let rows: Vec<&GenFn> = defs.iter().filter(|d| d.name.starts_with("rule_slots_declared")).collect();
    assert_eq!(rows.len(), 1, "one definer for the table and key");
    let f = rows[0];
    assert_eq!((f.name.as_str(), f.sig().as_str(), f.strict), ("rule_slots_declared_by_rule_id", "p_key text", true));
    assert_eq!(f.returns, "TABLE(kind text, param text, role text, slot text)");
    assert_eq!(
        f.body,
        "  SELECT rule_slots.kind::text, rule_slots.param::text, rule_slots.role::text, rule_slots.slot::text FROM rule_slots WHERE rule_slots.rule_id = p_key;"
    );
}

#[test]
fn a_slot_binds_into_a_keyed_edge_and_into_the_hops_a_composition_follows() {
    let (using, defs) =
        emitted(&view("some r in rules_live (every s in rule_slots(rule_id) ((@slot(kind, \"edge\") and by_part) + (@slot(kind, \"borrow\") and borrow)))"));
    let get = |name: &str| defs.iter().find(|d| d.name == name).unwrap_or_else(|| panic!("no {name}"));
    let edge = get("doc_by_part_keyed");
    assert_eq!(edge.sig(), "p_principal text, p_object text, p_key text, p_slot text");
    assert_eq!(
        edge.body,
        "p_principal = (SELECT NULLIF(current_setting('request.jwt.claims', true), '')::json ->> 'sub') AND (EXISTS (SELECT 1 FROM doc_edges WHERE principal_id = p_principal AND object_id = p_object AND rule_id = p_key AND part::text = p_slot))"
    );
    assert!(
        using.contains("auth.doc_by_part_keyed(SUB, docs.id, demesne_element.v, demesne_slot.slot)"),
        "the edge's column is matched against the declared column named after `from`:\n{using}"
    );
    let (_, plain) = emitted(&view("some r in rules_live (named)"));
    let named = plain.iter().find(|d| d.name == "doc_named_keyed").expect("an edge a rule reads");
    assert_eq!(named.sig(), "p_principal text, p_object text, p_key text", "an edge with no slot keeps three arguments");
    let borrow = get("doc_composition_borrow");
    assert_eq!(borrow.sig(), "p_doc_id text, p_access text, p_slot text, p_statement text");
    assert!(
        borrow.body.contains("FOR demesne_route IN SELECT e.ancestor_id AS demesne_ancestor FROM doc_reads e WHERE e.descendant_id = p_doc_id AND e.first_field::text = p_slot LOOP"),
        "{}",
        borrow.body
    );
    assert!(borrow.body.contains("demesne_ok := EXISTS (SELECT 1 FROM docs WHERE docs.id = demesne_route.demesne_ancestor AND "), "{}", borrow.body);
    assert!(using.contains("auth.doc_composition_borrow(docs.id, 'read', demesne_slot.param, (SELECT gen_random_uuid()::text))"), "{using}");
}

#[test]
fn the_cascade_judges_an_ancestor_without_the_branches_that_need_a_composition() {
    let (_, defs) = emitted(&view(
        "owner + some r in rules_live (every s in rule_slots(rule_id) ((@slot(kind, \"edge\") and edge_slot) + (@slot(kind, \"borrow\") and borrow)))",
    ));
    let arm = &defs.iter().find(|d| d.name == "doc_composition_borrow").expect("the cascade").body;
    assert!(arm.contains("doc_edge_slot_keyed(") && arm.contains(ROWS), "the ancestor still admits by its declared edges:\n{arm}");
    assert!(!arm.contains("doc_composition_borrow(") && !arm.contains("demesne_slot.kind = 'borrow'"), "{arm}");
    let except = "owner + some r in rules_live (named and none s in rule_slots(rule_id) where role = \"except\" ((@slot(kind, \"borrow\") and borrow) + (@slot(kind, \"edge\") and edge_slot)))";
    let (_, under_none) = emitted(&view(except));
    assert!(under_none.iter().all(|d| d.name != "doc_composition_borrow"), "under `none` only the upper bound is called");
    let widened = format!("{except} + some r in rules_live (every s in rule_slots(rule_id) (@slot(kind, \"borrow\") and borrow))");
    let (_, barred) = emitted(&view(&widened));
    let arm = &barred.iter().find(|d| d.name == "doc_composition_borrow").expect("the cascade a widening borrow calls").body;
    assert!(
        arm.contains(&format!("NOT EXISTS (SELECT 1 FROM {ROWS} WHERE demesne_slot.role = 'except' AND ((demesne_slot.kind = 'borrow') OR (demesne_slot.kind = 'edge') AND (auth.doc_edge_slot_keyed(")),
        "at the ancestor a declared exception that needs a composition bars by being declared, since one hop cannot tell whether it matches:\n{arm}"
    );
    let (_, every) = emitted(&view("owner + some r in rules_live (named and every s in rule_slots(rule_id) (@slot(kind, \"borrow\") and borrow))"));
    let arm = &every.iter().find(|d| d.name == "doc_composition_borrow").expect("the cascade").body;
    assert!(!arm.contains("unnest("), "an `every` that can be met only through a composition is never met at the ancestor, so its `some` goes:\n{arm}");
}

#[test]
fn declared_scopes_and_slot_terms_are_refused_where_they_bind_nothing() {
    let cases = [
        ("every outside a some", view("owner and every s in rule_slots(rule_id) (@slot(kind, \"edge\") and named)"), "outside a `some`"),
        (
            "a slot test outside every",
            view("some r in rules_live (named and @slot(kind, \"edge\"))"),
            "uses @slot(kind, \"edge\") outside an `every` or `none`",
        ),
        ("a slot-bound edge outside every", view("some r in rules_live (edge_slot)"), "uses slot-bound relation \"edge_slot\" outside an `every` or `none`"),
        ("a slot-bound composition outside every", view("some r in rules_live (borrow)"), "uses slot-bound relation \"borrow\" outside an `every` or `none`"),
        (
            "every inside every",
            view("some r in rules_live (every s in rule_slots(rule_id) (edge_slot and every t in rule_slots(rule_id) (edge_slot)))"),
            "nests every t in rule_slots(rule_id) (edge_slot) inside `every s`",
        ),
        (
            "only a slot test inside",
            view("some r in rules_live (every s in rule_slots(rule_id) (@slot(kind, \"edge\")))"),
            "@slot(kind, \"edge\") would admit a caller by itself",
        ),
        (
            "only a negation inside",
            view("some r in rules_live (named and none s in rule_slots(rule_id) (not edge_slot))"),
            "uses `none s` whose brackets hold no positive term",
        ),
        ("a containment term inside", view("some r in rules_live (every s in rule_slots(rule_id) (@scoped and edge_slot))"), "uses @scoped inside `every s`"),
        (
            "a none that counts its rows",
            view("some r in rules_live (named and none s in rule_slots(rule_id) nonempty (edge_slot))"),
            "`nonempty` counts the rows an `every` reads",
        ),
    ];
    for (what, src, want) in cases {
        let err = compile(&src).map(|_| ()).expect_err(what);
        assert!(err.contains(want), "{what}: {err}");
    }
}

fn listing(src: &str, name: &str) -> String {
    emitted(src).1.into_iter().find(|d| d.name == name).unwrap_or_else(|| panic!("no {name} in\n{src}")).create_sql()
}

fn conditional_rows(src: &str) -> Vec<(String, String)> {
    let s = compile(src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    s.conditional_accessors(s.object_by_name("doc").expect("the object")).into_iter().map(|r| (r.source, r.row_cond)).collect()
}

const BOUND: &str = "EXISTS (SELECT 1 FROM unnest(rules_live) AS demesne_element(v) WHERE starts_with(demesne_element.v, 'read.'))";

#[test]
fn a_some_over_declared_rows_lists_the_principals_their_shapes_name_on_the_rows_it_binds() {
    let src = view(
        "some r in rules_live prefix \"read.\" (every s in rule_slots(rule_id) where role = \"require\" nonempty ((@slot(kind, \"owner\") and owner) + (@slot(kind, \"grant\") and grantee:read)) and none s in rule_slots(rule_id) where role = \"except\" (@slot(kind, \"owner\") and owner))",
    );
    assert_eq!(conditional_rows(&src), Vec::new(), "every shape names its principals, so no row admits anyone unnamed");
    let listed = listing(&src, "docs_accessors");
    assert!(listed.contains(&format!("WHERE EXISTS (SELECT 1 FROM docs WHERE id = p_id AND {BOUND})")), "named only where an element is bound:\n{listed}");
    assert!(listed.contains("'owner'::text, 'member'::text, owner_id"), "the owner shape's principal:\n{listed}");
    assert!(listed.contains("doc_acl"), "the grant shape's principals:\n{listed}");
    assert!(!listed.contains("demesne_slot"), "the declared rows' tests are left to the policy:\n{listed}");
}

const SETTING: &str = "(SELECT NULLIF(current_setting('request.rule_slots', true), '')::jsonb)";

#[test]
fn a_setting_scope_reads_the_rows_its_setting_lists_under_the_element_and_calls_no_definer() {
    let expr = "some r in rules_live (every s in setting rule_slots where role = \"require\" nonempty (@slot(kind, \"edge\") and edge_slot) and none s in setting rule_slots where role = \"except\" (@slot(kind, \"edge\") and edge_slot))";
    assert_eq!(compile(&view(expr)).expect("compiles").objects[0].perms[0].tree.display(), expr);
    let (using, defs) = emitted(&view(expr));
    let rows = format!("jsonb_to_recordset({SETTING} -> demesne_element.v) AS demesne_slot(kind text, role text, slot text)");
    let edge = "(demesne_slot.kind = 'edge') AND (auth.doc_edge_slot_keyed(SUB, docs.id, demesne_element.v, demesne_slot.slot))";
    let every = format!(
        "jsonb_typeof({SETTING}) IS NOT DISTINCT FROM 'object' AND (EXISTS (SELECT 1 FROM {rows} WHERE demesne_slot.role = 'require') AND NOT EXISTS (SELECT 1 FROM {rows} WHERE demesne_slot.role = 'require' AND ({edge}) IS NOT TRUE))"
    );
    let none = format!(
        "jsonb_typeof({SETTING}) IS NOT DISTINCT FROM 'object' AND NOT EXISTS (SELECT 1 FROM {rows} WHERE demesne_slot.role = 'except' AND ({edge}) IS NOT FALSE)"
    );
    assert!(using.contains(&format!("WHERE ((CASE WHEN ({every}) THEN ({none}) ELSE false END))")), "{using}");
    assert!(
        defs.iter().all(|d| !d.name.contains("_declared_by_")),
        "a setting scope needs no definer to read its rows: {:?}",
        defs.iter().map(|d| &d.name).collect::<Vec<_>>()
    );
    let (table, defs) = emitted(&view(&expr.replace("setting rule_slots", "rule_slots(rule_id)")));
    assert!(!table.contains("jsonb_to_recordset") && !table.contains("jsonb_typeof"), "{table}");
    assert!(defs.iter().any(|d| d.name == "rule_slots_declared_by_rule_id"), "the table scope keeps its definer");
}

#[test]
fn a_setting_scope_that_holds_no_object_holds_only_inside_a_not() {
    let (using, _) = emitted(&view("some r in rules_live (named and not every s in setting rule_slots nonempty (@slot(kind, \"lock\") and edge_slot))"));
    assert!(using.contains(&format!("(((jsonb_typeof({SETTING}) IS DISTINCT FROM 'object' OR (EXISTS (SELECT 1 FROM jsonb_to_recordset(")), "{using}");
    assert!(using.contains(" IS FALSE)))) IS NOT TRUE)"), "{using}");
}

#[test]
fn a_definer_reads_a_setting_scope_as_the_policy_does() {
    let src = format!(
        "{HEAD}object doc {{\n  table docs\n  scoped estate > space\n{RELATIONS}  permission view = owner + some r in rules_live (every s in setting rule_slots nonempty (@slot(kind, \"edge\") and edge_slot)) @rls maps select\n}}\nobject note {{\n  table notes\n  scoped estate > space\n  relation of: member via object doc->view on doc_id\n  permission view = of @rls maps select\n  export view as note_view_allowed(id text as row_id, estate_id text as row_estate_id, space_id text as row_space_id, doc_id text as row_doc_id)\n}}\n"
    );
    let body = emitted(&src).1.into_iter().find(|d| d.name == "doc_can_view").expect("the borrow's definer").body;
    assert!(
        body.contains(&format!("jsonb_typeof({SETTING}) IS NOT DISTINCT FROM 'object' AND (EXISTS (SELECT 1 FROM jsonb_to_recordset({SETTING} -> demesne_element.v) AS demesne_slot(kind text, slot text))")),
        "{body}"
    );
    assert!(!body.contains("-> 'rule_slots'"), "no claim is read for the rows:\n{body}");
}

#[test]
fn a_declared_scope_that_reads_nothing_of_its_rows_or_names_a_field_in_upper_case_is_refused() {
    for (what, expr, want) in [
        (
            "a table scope reading nothing",
            "some r in rules_live (every s in rule_slots(rule_id) nonempty (owner))",
            "reads nothing of the rows declared for the element",
        ),
        (
            "a setting scope reading nothing",
            "some r in rules_live (none s in setting rule_slots (owner))",
            "reads nothing of the rows declared for the element",
        ),
        (
            "a setting field in upper case",
            "some r in rules_live (every s in setting rule_slots where Role = \"require\" (@slot(kind, \"edge\") and edge_slot))",
            "reads field \"Role\" of setting \"rule_slots\", a JSON key that Postgres would read in lower case",
        ),
    ] {
        let err = compile(&view(expr)).map(|_| ()).expect_err(what);
        assert!(err.contains(want), "{what}: {err}");
    }
    compile(&view("some r in rules_live (every s in rule_slots(rule_id) where Role = \"require\" (@slot(kind, \"edge\") and edge_slot))"))
        .expect("a table's column is a SQL identifier, which Postgres folds the same way everywhere");
}

#[test]
fn a_table_named_setting_is_still_a_table() {
    let expr = "some r in rules_live (every s in setting(rule_id) (@slot(kind, \"edge\") and edge_slot))";
    let (using, defs) = emitted(&view(expr));
    assert!(using.contains("auth.setting_declared_by_rule_id(demesne_element.v) AS demesne_slot"), "{using}");
    assert!(defs.iter().any(|d| d.name == "setting_declared_by_rule_id"));
}

#[test]
fn the_scopes_of_a_conjunction_are_tested_in_the_order_written() {
    let (every, none) = (
        "every s in rule_slots(rule_id) where role = \"require\" (@slot(kind, \"edge\") and edge_slot)",
        "none s in setting rule_slots where role = \"except\" (@slot(kind, \"edge\") and edge_slot)",
    );
    let (using, _) = emitted(&view(&format!("some r in rules_live ({every} and {none})")));
    let (first, second) = (
        using.find("WHERE ((CASE WHEN (NOT EXISTS (SELECT 1 FROM auth.rule_slots_declared_by_rule_id(").expect("the every leads"),
        using.find("THEN (jsonb_typeof(").expect("the none follows"),
    );
    assert!(first < second && using.contains("ELSE false END))"), "{using}");
    let (swapped, _) = emitted(&view(&format!("some r in rules_live ({none} and {every})")));
    assert!(
        swapped.contains("WHERE ((CASE WHEN (jsonb_typeof(") && swapped.contains("THEN (NOT EXISTS (SELECT 1 FROM auth.rule_slots_declared_by_rule_id("),
        "{swapped}"
    );
    let (three, _) = emitted(&view(&format!("some r in rules_live (named and {every} and {none} and {every})")));
    assert!(
        three.contains("WHERE ((auth.doc_named_keyed(SUB, docs.id, demesne_element.v)) AND (CASE WHEN (NOT EXISTS"),
        "a term beside the scopes stays a conjunct of its own:\n{three}"
    );
    assert_eq!(three.matches("CASE WHEN").count(), 2, "{three}");
    assert!(three.contains("ELSE false END ELSE false END))"), "three scopes nest:\n{three}");
    let (one, _) = emitted(&view(&format!("some r in rules_live (named and {every})")));
    assert!(!one.contains("CASE WHEN"), "one scope needs no order:\n{one}");
}
