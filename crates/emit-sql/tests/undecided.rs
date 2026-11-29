use demesne_emit_sql::{validate, validate_warnings};

const HEAD: &str = "topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
subject stand_in { anchor estate; reach self; identifies stand_in_for; roles none; transient }
subject curator { anchor estate; reach self; identifies curates; roles none; transient set }
";

const EXCEPT: &str = "none s in rule_slots(rule) where role = \"except\"";
const REQUIRE: &str = "every s in rule_slots(rule) where role = \"require\"";

fn spec(composition: &str, view: &str) -> String {
    let nested = if composition.is_empty() { "" } else { "  nested 0\n" };
    format!(
        "{HEAD}object note {{\n  table notes\n  scoped estate\n{nested}  relation owner: member via owner_id\n  relation stood: stand_in via owner_id\n  relation curated: curator via shelf\n  relation lent: member via composition note_lends(borrower_id, lender_id){composition}\n  permission view = {view} @rls maps select\n}}\n"
    )
}

const PATH: &str = " slot field from param path trail along (every h in trail_hops(trail) ((@slot(kind, \"claim\") and @slot(rule held rules_held)) + (@slot(kind, \"live\") and @holds_at(note_id, rule slot field for select))))";

fn warned_in(src: &str) -> Vec<String> {
    let s = demesne_syntax::parse(src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    validate(&s).unwrap_or_else(|e| panic!("{e}\n{src}"));
    validate_warnings(&s).iter().map(ToString::to_string).collect()
}

fn view_line(src: &str) -> usize {
    src.lines().position(|l| l.contains("permission view")).expect("the spec has a view") + 1
}

fn warned(view: &str) -> Vec<String> {
    warned_in(&spec("", view))
}

fn owned(body: &str) -> String {
    format!("some r in rules_live ({REQUIRE} (@slot(kind, \"owner\") and owner) and {EXCEPT} ({body}))")
}

#[test]
fn an_except_names_each_transient_relation_and_claim_test_it_leaves_undecided() {
    let src =
        spec("", &owned("(@slot(kind, \"stand\") and stood) + (@slot(kind, \"tier\") and @claim(\"tier\", \"gold\")) + (@slot(kind, \"shelf\") and curated)"));
    let line = view_line(&src);
    assert_eq!(
        warned_in(&src),
        [
            format!(
                "line {line}: permission note.view: stood is undecided for a request that carries no \"stand_in_for\" claim, and here an undecided term counts as holding, so it refuses such a request"
            ),
            format!(
                "line {line}: permission note.view: @claim(\"tier\", \"gold\") is undecided for a request that carries no \"tier\" claim, and here an undecided term counts as holding, so it refuses such a request"
            ),
        ],
        "a transient set is decided without its claim, so only the other two are named"
    );
}

#[test]
fn a_bare_not_decides_what_it_negates_and_a_negated_some_does_not() {
    assert_eq!(warned("owner and not stood and not @claim(\"tier\", \"gold\")"), [] as [&str; 0], "a bare not reads an undecided term as false");
    assert_eq!(warned("stood + owner + @claim(\"tier\", \"gold\")"), [] as [&str; 0], "where it widens, an undecided term refuses as false does");
    let negated_some = warned("owner and not some r in rules_live (stood)");
    assert_eq!(negated_some.len(), 1, "{negated_some:?}");
    assert!(negated_some[0].contains("stood is undecided"), "{negated_some:?}");
    assert_eq!(warned("owner and not (owner and not some r in rules_live (stood))"), [] as [&str; 0], "two negations cancel");
    assert_eq!(
        warned(&format!("owner and not some r in rules_live ({EXCEPT} (@slot(kind, \"stand\") and stood))")),
        [] as [&str; 0],
        "a none under a not counts an undecided row as not matching, so the some it sits in is decided"
    );
    let negated_every = warned(&format!("owner and not some r in rules_live ({REQUIRE} (@slot(kind, \"stand\") and stood))"));
    assert_eq!(negated_every.len(), 1, "an every under a not counts an undecided row as holding: {negated_every:?}");
}

#[test]
fn a_composition_asked_by_its_upper_bound_names_what_its_rule_leaves_undecided() {
    for (composition, kind) in [("", "a composition"), (PATH, "a chain")] {
        let barred = format!("stood + {}", owned("@slot(kind, \"lend\") and lent"));
        let src = spec(composition, &barred);
        let line = view_line(&src);
        assert_eq!(
            warned_in(&src),
            [format!(
                "line {line}: permission note.view: lent is asked by its upper bound, and in the rule it follows, stood is undecided for a request that carries no \"stand_in_for\" claim (line {line}): such a request counts as reaching every row it names, so it refuses the request"
            )],
            "{kind}"
        );
        let widened = format!("stood + some r in rules_live ({REQUIRE} ((@slot(kind, \"owner\") and owner) + (@slot(kind, \"lend\") and lent)))");
        assert_eq!(warned_in(&spec(composition, &widened)), [] as [&str; 0], "{kind} that widens is asked by its lower bound");
    }
}

#[test]
fn a_require_clause_is_walked_as_a_permission_is() {
    let src = spec("", "owner")
        .replace(" @rls maps select\n", " @rls maps select\n  require view = @claim(\"tier\", null) + (owner and not some r in rules_live (stood))\n");
    let got = warned_in(&src);
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(got[0].starts_with(&format!("line {}: require note.view: stood is undecided", view_line(&src) + 1)), "{got:?}");
}
