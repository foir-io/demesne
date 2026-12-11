mod hoisted;
mod split;

use demesne_emit_sql::{Execute, GenFn, Language, ParamKind, Security, Sql};

const HOPS: &str = "(every h in route_hops(route) ((@slot(kind, \"claim\") and @slot(rule held rules_held)) + (@slot(kind, \"live\") and @holds_at(doc_id, rule for select))))";
const SOME: &str = "some r in rules_live prefix \"read.\" held rules_held (every s in setting rule_slots where role = \"require\" nonempty ((@slot(kind, \"edge\") and shared) + (@slot(kind, \"tree\") and under) + (@slot(kind, \"up\") and over)))";

fn spec(object: &str, nested: usize, view: &str) -> String {
    let path = format!(" path route along {HOPS}");
    let (nested, path) = if view.contains("some ") { (format!("  nested {nested}\n"), path.as_str()) } else { (String::new(), "") };
    format!(
        "definers schema \"auth\"\ntables schema \"rows\"\ntopology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none; binds owner }}\nobject {object} {{\n  table docs\n  scoped estate\n{nested}  relation owner: member via owner_id\n  relation grantee: member via grant doc_acl(doc_id, principal_kind, principal_id, access)\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule\n  relation under: member via composition doc_routes(below_id, above_id) where chain = \"under\"{path}\n  relation over: member via composition doc_routes(below_id, above_id) where chain = \"over\"{path}\n  permission view = {view} @rls maps select\n}}\n"
    )
}

fn definers(src: &str) -> Vec<GenFn> {
    let s = demesne_syntax::parse(src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("{e}\n{src}"));
    Sql::new(&s).emit_definers().expect("the definers compile")
}

fn read_judgment(f: &GenFn) -> String {
    let arm = f.body.split_once("IF p_access = 'read' THEN").map_or("", |(_, arm)| arm);
    let judged = arm.split_once("demesne_ok := EXISTS").or_else(|| arm.split_once("demesne_ok := (WITH")).map_or("", |(_, j)| j);
    judged.split_once(";\n").map_or("", |(j, _)| j).to_string()
}

fn rests(defs: &[GenFn]) -> Vec<&GenFn> {
    defs.iter().filter(|f| f.name.contains("_rest")).collect()
}

fn get<'d>(defs: &'d [GenFn], name: &str) -> &'d GenFn {
    let named = || defs.iter().filter(|f| f.name == name);
    named()
        .find(|f| f.params.iter().any(|p| p.name == "p_statement"))
        .or_else(|| named().next())
        .unwrap_or_else(|| panic!("no {name} among {:?}", defs.iter().map(|f| &f.name).collect::<Vec<_>>()))
}

#[test]
fn a_judgment_keeps_its_light_first_arms_and_calls_its_tail_after_them() {
    let defs = definers(&spec("doc", 0, &format!("owner + @claim(\"k0\", \"v0\") + grantee:read + @claim(\"k1\", \"v1\") + {SOME}")));
    let under = get(&defs, "doc_composition_under");
    let judged = read_judgment(under);
    let (head, called) = judged.rsplit_once(" OR ").unwrap_or_else(|| panic!("the judgment ends in its tail:\n{judged}"));
    assert_eq!(
        called, "auth.doc_view_rest(docs.tableoid, docs.ctid, p_statement)))))",
        "the tail is the last arm, passed the row's place and the call's own statement"
    );
    let at = |text: &str| head.find(text).unwrap_or_else(|| panic!("{text} is in the head:\n{head}"));
    let order = [at("->> 'sub')"), at("->> 'k0') = 'v0'"), at("doc_acl_grants_inside("), at("->> 'k1') = 'v1'")];
    assert!(order.windows(2).all(|pair| pair[0] < pair[1]), "the head keeps the arms in the order they compile:\n{head}");
    for moved in ["unnest(", "rule_slots"] {
        assert!(!head.contains(moved), "{moved} is in the tail, not started where a light arm admits:\n{head}");
    }
    assert_eq!(read_judgment(get(&defs, "doc_composition_over")), judged, "two compositions judging the same ancestor rule call one tail");
    let tail = split::rests_of(&defs).into_iter().next().expect("one tail").tail();
    assert!(tail.starts_with("(EXISTS (SELECT 1 FROM unnest(docs.rules_live)"), "the tail holds the arm too heavy to start on every call:\n{tail}");
    assert!(!under.body.contains("doc_acl_grants("), "the caller's own claim reaches the copy PUBLIC cannot run");
    let whole = split::whole(&defs, "doc_composition_under");
    assert!(whole.contains("->> 'k1') = 'v1' OR (EXISTS (SELECT 1 FROM unnest("), "judged whole, the arms stand as they compile:\n{whole}");
}

#[test]
fn the_head_takes_light_arms_until_they_would_start_more_than_its_budget() {
    let claims: Vec<String> = (0..30).map(|i| format!("@claim(\"k{i}\", \"v\")")).collect();
    let defs = definers(&spec("doc", 0, &format!("owner + {} + {SOME}", claims.join(" + "))));
    let (head, _) = read_judgment(get(&defs, "doc_composition_under")).rsplit_once(" OR ").map(|(h, c)| (h.to_string(), c.to_string())).expect("a tail");
    assert!(head.contains("->> 'k22')") && !head.contains("->> 'k23')"), "the owner and 23 claims start 24 sub-selects, the head's budget:\n{head}");
    let tail = split::rests_of(&defs).into_iter().next().expect("one tail").tail();
    assert!(tail.starts_with("((SELECT current_setting('request.jwt.claims', true)::json ->> 'k23')") && tail.contains("->> 'k29')"), "{tail}");
    let light = "some r in rules_live prefix \"x.\" (every s in setting rule_slots where role = \"require\" (@slot(kind, \"x\") and shared))";
    let defs = definers(&spec("doc", 0, &format!("owner + {light} + {SOME}")));
    let judged = read_judgment(get(&defs, "doc_composition_under"));
    assert!(
        judged.contains("starts_with(demesne_element.v, 'x.')") && judged.contains("(SELECT v FROM demesne_read_0)::jsonb"),
        "a light arm in the head reads a setting it names twice once, as the statement's own read:\n{judged}"
    );
}

#[test]
fn a_tail_runs_as_its_caller_only_inside_the_generated_functions_and_answers_unknown_as_unknown() {
    let src = spec("doc", 0, &format!("owner + {SOME}"));
    let defs = definers(&src);
    let rest = get(&defs, "doc_view_rest");
    assert_eq!(
        (rest.execute, rest.security, rest.strict, rest.language),
        (Execute::Revoked, Security::Invoker, false, Language::Plpgsql),
        "revoked, as its caller, not STRICT: a NULL statement token is no reason to answer NULL"
    );
    let params: Vec<(&str, &ParamKind)> = rest.params.iter().map(|p| (p.name.as_str(), &p.kind)).collect();
    let typed = |t: &str| ParamKind::Typed(t.into());
    assert_eq!(
        params,
        [("p_tableoid", &typed("oid")), ("p_ctid", &typed("tid")), ("p_statement", &typed("text"))],
        "the row is passed by where it is, so none of its columns is copied"
    );
    assert!(rest.body.ends_with(" FROM docs WHERE docs.tableoid = p_tableoid AND docs.ctid = p_ctid);\nEND"), "it reads that one row again:\n{}", rest.body);
    assert!(rest.create_sql().ends_with("REVOKE EXECUTE ON FUNCTION auth.doc_view_rest(oid, tid, text) FROM PUBLIC, authenticated;"));
    let s = demesne_syntax::parse(&src).expect("parses");
    let manifest = Sql::new(&s).manifest().expect("a manifest");
    let lists = manifest.execute.expect("the manifest records who runs each function");
    assert!(lists.revoked.contains("auth.doc_view_rest(oid, tid, text)"), "{:?}", lists.revoked);
    assert!(!rest.body.contains("demesne_route") && !rest.body.contains("p_doc_id"), "a tail reads only the row and the statement it is passed");
}

#[test]
fn a_tail_that_would_start_little_or_a_judgment_whose_first_arm_is_heavy_stays_whole() {
    for (why, view) in [
        ("a tail of one helper call", "owner + @claim(\"k0\", \"v0\") + grantee:read + under".to_string()),
        ("a first arm too heavy to start on every call", format!("({SOME} and @claim(\"k0\", \"v0\")) + owner")),
        ("every branch reads only claims", "owner + @claim(\"k0\", \"v0\") + under".to_string()),
    ] {
        let defs = definers(&spec("doc", 0, &view));
        assert!(rests(&defs).is_empty(), "{why}: no tail");
        assert!(!read_judgment(get(&defs, "doc_composition_under")).contains("_rest("), "{why}");
    }
}

#[test]
fn compositions_judging_the_same_branches_share_one_tail_and_each_bound_has_its_own() {
    let view = SOME.replacen("and over)))", "and over)) and none s in setting rule_slots where role = \"except\" (@slot(kind, \"tree\") and over))", 1);
    let defs = definers(&spec("doc", 0, &format!("owner + {view}")));
    let names: Vec<&str> = rests(&defs).iter().map(|f| f.name.as_str()).collect();
    assert_eq!(
        names,
        ["doc_view_rest", "doc_view_upper_rest_2"],
        "one tail for the lower bound, which both compositions share, and one for over's upper bound, where each composition cuts the \
         other as a bound would, so it is not the tail a judgment of under's would share"
    );
    for (composition, tail) in
        [("doc_composition_under", "doc_view_rest("), ("doc_composition_over", "doc_view_rest("), ("doc_composition_over_upper", "doc_view_upper_rest_2(")]
    {
        assert!(read_judgment(get(&defs, composition)).contains(tail), "{composition} calls {tail}");
    }
}

#[test]
fn only_the_function_a_policy_calls_splits_its_judgment_and_a_name_too_long_for_postgres_keeps_it_whole() {
    let defs = definers(&spec("doc", 1, &format!("owner + {SOME}")));
    let nested = get(&defs, "doc_composition_over_0");
    assert!(
        nested.arms.iter().all(|arm| !arm.body.contains("_rest(")) && nested.arms.iter().any(|arm| arm.body.contains("unnest(")),
        "the level below judges whole"
    );
    assert!(read_judgment(get(&defs, "doc_composition_under")).contains("auth.doc_view_rest("), "the level a policy calls splits");
    let long = "d".repeat(54);
    let defs = definers(&spec(&long, 0, &format!("owner + {SOME}")));
    assert!(rests(&defs).is_empty(), "{long}_view_rest would pass Postgres' 63 bytes");
    let fits = "d".repeat(53);
    assert_eq!(rests(&definers(&spec(&fits, 0, &format!("owner + {SOME}")))).len(), 1, "{fits}_view_rest fits");
}

#[test]
fn a_composition_keys_its_memo_by_every_setting_its_tail_reads() {
    let src = spec("doc", 0, &format!("owner + {SOME}")).replace(&format!(" path route along {HOPS}"), "").replace("  nested 0\n", "");
    let defs = definers(&src);
    let under = get(&defs, "doc_composition_under");
    let own = under.body.replace("coalesce(current_setting('request.rule_slots', true), '')", "");
    assert!(!own.contains("request.rule_slots") && get(&defs, "doc_view_rest").body.contains("request.rule_slots"), "only the tail reads the slots");
    assert!(
        under.body.contains("IS DISTINCT FROM coalesce(current_setting('request.rule_slots', true), '')"),
        "the memo's head compares a setting the tail reads, so a changed setting never answers from the memo:\n{}",
        under.body
    );
}

const CLAIM: &str = "(SELECT current_setting('request.jwt.claims', true)::json ->> ";

fn related(n: usize) -> String {
    format!("r{n}_id = {CLAIM}'sub')")
}

fn claimed(key: &str) -> String {
    format!("{CLAIM}'{key}') = 'v{}'", &key[1..])
}

fn parts_spec(view: &str) -> String {
    let lister = "subject lister { anchor estate; reach self; identifies all_of; roles none; transient set }\n";
    let related = (0..4).map(|n| format!("  relation r{n}: member via r{n}_id\n")).collect::<Vec<_>>().concat();
    spec("doc", 0, view).replacen("object doc {", &format!("{lister}object doc {{"), 1).replacen(
        "  relation owner:",
        &format!("{related}  relation listed: lister via kind_key\n  relation owner:"),
        1,
    )
}

#[test]
fn a_conjunction_the_head_cannot_hold_leaves_the_light_first_branches_of_each_part_before_the_call() {
    let write = SOME.replace("\"read.\"", "\"write.\"");
    let defs = definers(&parts_spec(&format!("owner + ((r0 + {write}) and (@claim(\"k1\", \"v1\") + r1 + grantee:read + {SOME}))")));
    let judged = read_judgment(get(&defs, "doc_composition_under"));
    let (r0, r1, k1) = (related(0), related(1), claimed("k1"));
    let grants = format!("auth.doc_acl_grants_inside({CLAIM}'sub'), docs.id, 'read')");
    let held = format!(" OR (({r0}) IS TRUE AND ({k1} OR {r1}) IS TRUE) OR auth.doc_view_rest(docs.tableoid, docs.ctid, p_statement)");
    assert!(judged.contains(&held), "each part's light branches up to its first that is no bulk claim, each held true, before the tail:\n{judged}");
    assert!(!judged.contains("unnest(") && !judged.contains("doc_acl_grants_inside("), "no branch after them starts in the head:\n{judged}");
    let tail = split::rests_of(&defs).into_iter().next().expect("one tail").tail();
    assert!(
        tail.starts_with(&format!("(({r0} OR EXISTS (SELECT 1 FROM unnest(docs.rules_live)")),
        "the tail judges the conjunction again from its start:\n{tail}"
    );
    assert!(tail.contains(&format!(") AND ({k1} OR {r1} OR {grants} OR EXISTS (SELECT 1 FROM unnest(")), "{tail}");
}

#[test]
fn a_part_s_head_ends_at_its_first_branch_that_is_no_bulk_claim() {
    let write = SOME.replace("\"read.\"", "\"write.\"");
    let (r0, r1, k0) = (related(0), related(1), claimed("k0"));
    let judged = read_judgment(get(
        &definers(&parts_spec(&format!("owner + ((@claim(\"k0\", \"v0\") + r0 + @claim(\"k2\", \"v2\") + r2 + {write}) and (r1 + grantee:read + {SOME}))"))),
        "doc_composition_under",
    ));
    assert!(judged.contains(&format!(" OR (({k0} OR {r0}) IS TRUE AND ({r1}) IS TRUE) OR auth.doc_view_rest(")), "{judged}");
    assert!(!judged.contains("->> 'k2'") && !judged.contains("r2_id") && !judged.contains("doc_acl_grants_inside("), "{judged}");
    let judged = read_judgment(get(&definers(&parts_spec(&format!("owner + ((r0 + @claim(\"k2\", \"v2\")) and (r1 + {SOME}))"))), "doc_composition_under"));
    assert!(
        judged.contains(&format!(" OR (({r0}) IS TRUE AND ({r1}) IS TRUE) OR auth.doc_view_rest(")),
        "a part light enough to hold whole ends there too:\n{judged}"
    );
    let judged = read_judgment(get(
        &definers(&parts_spec(&format!("owner + ((r0 + @claim(\"k2\", \"v2\")) and (r1 + @claim(\"k3\", \"v3\"))) + {SOME}"))),
        "doc_composition_under",
    ));
    assert!(
        judged.contains(&claimed("k2")) && judged.contains(&claimed("k3")) && judged.contains("auth.doc_view_rest("),
        "a conjunction the head holds whole keeps every branch:\n{judged}"
    );
}

#[test]
fn a_conjunction_keeps_no_head_unless_every_part_has_a_light_first_branch_and_the_budget_has_room() {
    let write = SOME.replace("\"read.\"", "\"write.\"");
    let both = format!("((r0 + {write}) and (r1 + {SOME}))");
    let claims = |n: usize| (2..2 + n).map(|i| format!(" + @claim(\"k{i}\", \"v{i}\")")).collect::<Vec<_>>().concat();
    for (why, view, held) in [
        ("a part whose first branch is heavy", format!("owner + (({write} + {SOME}) and (r1 + {SOME}))"), false),
        ("the owner and 21 claims start 22, the parts' heads 2 more", format!("owner{} + {both}", claims(21)), true),
        ("the owner and 22 claims start 23, one short of the parts' heads", format!("owner{} + {both}", claims(22)), false),
    ] {
        let judged = read_judgment(get(&definers(&parts_spec(&view)), "doc_composition_under"));
        assert!(judged.contains("auth.doc_view_rest("), "{why}: a tail:\n{judged}");
        assert_eq!(judged.contains(" IS TRUE) OR auth.doc_view_rest("), held, "{why}:\n{judged}");
    }
}

#[test]
fn a_conjunction_keeps_no_head_when_a_part_s_head_admits_only_by_a_claim() {
    let write = SOME.replace("\"read.\"", "\"write.\"");
    let row = "@row(kind_key, \"k\")";
    for (why, first, held) in [
        ("an @claim test", "@claim(\"k0\", \"v0\")".to_string(), false),
        ("a transient set relation", "listed".to_string(), false),
        ("both", "@claim(\"k0\", \"v0\") + listed".to_string(), false),
        ("a claim narrowed by a row test", format!("@claim(\"k0\", \"v0\") and {row}"), false),
        ("a relation narrowed by a claim", "r0 and @claim(\"k0\", \"v0\")".to_string(), false),
        ("a claim beside a relation", "@claim(\"k0\", \"v0\") + r0".to_string(), true),
        ("a relation narrowed by a row test", format!("{row} and r0"), true),
        ("claims joined by +, narrowed by a row test", format!("(@claim(\"k0\", \"v0\") + listed) and {row}"), false),
        ("a claim or a relation, narrowed by a row test", format!("(@claim(\"k0\", \"v0\") + r0) and {row}"), true),
        ("a relation narrowed by a negated claim", "r0 and not @claim(\"k0\", \"v0\")".to_string(), true),
    ] {
        let judged = read_judgment(get(&definers(&parts_spec(&format!("owner + (({first} + {write}) and (r1 + {SOME}))"))), "doc_composition_under"));
        assert!(judged.contains("auth.doc_view_rest("), "{why}: a tail:\n{judged}");
        assert_eq!(judged.contains(" IS TRUE) OR auth.doc_view_rest("), held, "a first part whose head holds {why}:\n{judged}");
    }
    for (why, view) in [
        ("a whole first part of claims", format!("owner + ((@claim(\"k0\", \"v0\") + listed) and (r1 + {SOME}))")),
        ("a second part of claims", format!("owner + ((r0 + {write}) and (@claim(\"k1\", \"v1\") + {SOME}))")),
    ] {
        let judged = read_judgment(get(&definers(&parts_spec(&view)), "doc_composition_under"));
        assert!(
            judged.contains("auth.doc_view_rest(") && !judged.contains(" IS TRUE) OR auth.doc_view_rest("),
            "{why}: no head for the conjunction:\n{judged}"
        );
    }
}

#[test]
fn a_part_s_head_holds_a_conjunction_inside_it_the_same_way() {
    let write = SOME.replace("\"read.\"", "\"write.\"");
    let inner = format!("((r2 + {write}) and (r3 + {SOME}))");
    let (r0, r1, r2, r3, k1) = (related(0), related(1), related(2), related(3), claimed("k1"));
    let judged =
        read_judgment(get(&definers(&parts_spec(&format!("owner + ((r0 + {write}) and (@claim(\"k1\", \"v1\") + {inner}))"))), "doc_composition_under"));
    let held = format!(" OR (({r0}) IS TRUE AND ({k1} OR (({r2}) IS TRUE AND ({r3}) IS TRUE)) IS TRUE) OR auth.doc_view_rest(");
    assert!(judged.contains(&held), "the second part's head is its claim, then its conjunction's head:\n{judged}");
    let judged = read_judgment(get(&definers(&parts_spec(&format!("owner + ((r0 + {write}) and (r1 + {inner}))"))), "doc_composition_under"));
    let held = format!(" OR (({r0}) IS TRUE AND ({r1}) IS TRUE) OR auth.doc_view_rest(");
    assert!(judged.contains(&held), "a relation ahead of the conjunction ends the part's head before it:\n{judged}");
    let bulk = format!("((@claim(\"k2\", \"v2\") + {write}) and (r3 + {SOME}))");
    let judged =
        read_judgment(get(&definers(&parts_spec(&format!("owner + ((r0 + {write}) and (@claim(\"k1\", \"v1\") + {bulk}))"))), "doc_composition_under"));
    assert!(
        judged.contains("auth.doc_view_rest(") && !judged.contains(" IS TRUE) OR auth.doc_view_rest("),
        "a part whose head keeps only its claim, the conjunction inside it admitting only by one, leaves no head:\n{judged}"
    );
}

#[test]
fn a_part_s_head_reads_a_setting_as_the_statement_s_own_read() {
    let write = SOME.replace("\"read.\"", "\"write.\"");
    let light = "some r in rules_live prefix \"x.\" (every s in setting rule_slots where role = \"require\" (@slot(kind, \"x\") and shared))";
    let judged = read_judgment(get(
        &definers(&parts_spec(&format!("owner + ((@claim(\"k0\", \"v0\") + {light} + {write}) and (r1 + {SOME}))"))),
        "doc_composition_under",
    ));
    assert!(
        judged.contains("starts_with(demesne_element.v, 'x.')") && judged.contains(" IS TRUE) OR auth.doc_view_rest("),
        "the light some is in the first part's head:\n{judged}"
    );
    assert!(
        judged.contains("jsonb_typeof((SELECT v FROM demesne_read_") && !judged.contains("jsonb_typeof((SELECT NULLIF(current_setting('request.rule_slots'"),
        "the head reads the slots once for the statement, not where the some names them:\n{judged}"
    );
}

#[test]
fn a_conjunction_s_head_hoists_only_the_reads_its_held_branches_name_twice() {
    let write = SOME.replace("\"read.\"", "\"write.\"");
    let judged = read_judgment(get(&definers(&parts_spec(&format!("owner + ((r0 + {write}) and (r1 + {SOME}))"))), "doc_composition_under"));
    assert!(judged.contains(&format!(" OR (({}) IS TRUE AND ({}) IS TRUE) OR auth.doc_view_rest(", related(0), related(1))), "{judged}");
    assert!(!judged.contains("demesne_read_"), "the somes the head drops read nothing for the statement:\n{judged}");
    let judged = read_judgment(get(&definers(&parts_spec(&format!("owner + ((listed + r0 + {write}) and (r1 + listed + {SOME}))"))), "doc_composition_under"));
    assert!(
        judged.contains(&format!("jsonb_array_elements_text({CLAIM}'all_of')::jsonb)")) && judged.contains(" IS TRUE) OR auth.doc_view_rest("),
        "the set the first part's head holds is read where it is named:\n{judged}"
    );
    assert!(!judged.contains("demesne_read_"), "a set the head names once, beside its copy in a dropped branch, stays inline:\n{judged}");
    let light = "some r in rules_live prefix \"x.\" (every s in setting rule_slots where role = \"require\" (@slot(kind, \"x\") and shared))";
    let judged =
        read_judgment(get(&definers(&parts_spec(&format!("owner + ((r0 + {write}) and (@claim(\"k1\", \"v1\") + {light}))"))), "doc_composition_under"));
    assert!(
        judged.contains(" IS TRUE) OR auth.doc_view_rest(") && judged.contains("jsonb_typeof((SELECT v FROM demesne_read_"),
        "a part the head holds whole reads the slots it names twice once for the statement:\n{judged}"
    );
}
