mod hoisted;

use demesne_emit_sql::{GenFn, Language, Sql};
use std::collections::{BTreeMap, BTreeSet};

const EXPENSIVE: [&str; 2] = ["(SELECT NULLIF(current_setting('request.", "ARRAY(SELECT e"];

fn spec(nested: usize) -> String {
    let hops =
        |live: &str| format!("(every h in route_hops(route) ((@slot(kind, \"claim\") and @slot(rule held rules_held)) + (@slot(kind, \"live\") and {live})))");
    let some = |prefix: &str, tree: &str| {
        format!(
            "some r in rules_live prefix \"{prefix}\" held rules_held (every s in setting rule_slots where role = \"require\" nonempty ((@slot(kind, \"edge\") and shared) + (@slot(kind, \"lend\") and lent) + (@slot(kind, \"tree\") and {tree})))"
        )
    };
    format!(
        "definers schema \"auth\"\ntables schema \"rows\"\ntopology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject doc {{\n  table docs\n  scoped estate\n  nested {nested}\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule\n  relation lent: member via composition doc_routes(below_id, above_id) where chain = \"lend\" slot field from param path route along {}\n  relation under: member via composition doc_routes(below_id, above_id) where chain = \"under\" path route along {}\n  relation under_write: member via composition doc_routes(below_id, above_id) where chain = \"under_write\" path route along {}\n  permission view = {} @rls maps select\n  permission edit = {} and {} @rls maps update blind\n}}\n",
        hops("@holds_at(doc_id, rule slot field for select)"),
        hops("@holds_at(doc_id, rule for select)"),
        hops("@holds_at(doc_id, rule for update)"),
        some("read.", "under"),
        some("write.", "under_write"),
        some("read.", "under"),
    )
}

fn emitted(nested: usize) -> (Vec<GenFn>, String) {
    let src = spec(nested);
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let sql = Sql::new(&s);
    let rls = sql.emit_rls().expect("the policies compile");
    let policies: Vec<String> = rls.policies.iter().map(|p| format!("{} {}", p.using, p.check)).collect();
    (sql.emit_definers().expect("the definers compile"), policies.join("\n"))
}

fn kept_a_statement(f: &GenFn) -> bool {
    f.language == Language::Plpgsql && f.name.contains("_composition_") && f.params.iter().any(|p| p.name == "p_statement")
}

fn settings_named(text: &str) -> BTreeSet<String> {
    text.match_indices("current_setting('")
        .filter_map(|(at, open)| text[at + open.len()..].split_once('\'').map(|(name, _)| name.to_string()))
        .filter(|name| !name.starts_with("demesne."))
        .collect()
}

fn reads_inline(expr: &str) -> BTreeMap<String, usize> {
    let mut found = BTreeMap::new();
    for start in EXPENSIVE {
        for (at, _) in expr.match_indices(start) {
            let close = at + closing(&expr[at..]);
            *found.entry(expr[at..=close].to_string()).or_insert(0) += 1;
        }
    }
    found
}

fn closing(text: &str) -> usize {
    let open = text.find('(').expect("a read opens a parenthesis");
    let (mut depth, mut quoted) = (0usize, false);
    for (at, c) in text.char_indices().skip(open) {
        match c {
            '\'' => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted => {
                depth -= 1;
                if depth == 0 {
                    return at;
                }
            }
            _ => {}
        }
    }
    panic!("a read closes: {text:.200}")
}

fn statement_checked(f: &GenFn, judged: &str) -> usize {
    let Some(k) = hoisted::kept(judged) else {
        let twice: Vec<_> = reads_inline(judged).into_iter().filter(|(_, n)| *n > 1).collect();
        assert!(twice.is_empty(), "{}: a statement that keeps no read names none twice: {twice:?}", f.name);
        return 0;
    };
    let inline = reads_inline(&k.expr);
    for (name, sql) in &k.reads {
        let named = k.expr.matches(&format!("(SELECT v FROM {name})")).count();
        assert!(named > 1, "{}: {name} is kept only because the statement names it more than once, not {named}", f.name);
        assert!(EXPENSIVE.iter().any(|e| sql.starts_with(e)), "{}: only a setting or a held list is kept: {sql:.120}", f.name);
        assert!(!inline.contains_key(sql), "{}: a kept read is never also read inline in its statement: {sql:.120}", f.name);
    }
    let twice: Vec<_> = inline.into_iter().filter(|(_, n)| *n > 1).collect();
    assert!(twice.is_empty(), "{}: a read the statement names twice is kept: {twice:?}", f.name);
    assert!(!k.expr.contains("WITH demesne_read_"), "{}: one WITH a statement", f.name);
    k.reads.len()
}

fn body_checked(f: &GenFn) -> (usize, usize) {
    let (mut judged, mut kept) = (0, 0);
    for line in f.body.lines().map(str::trim) {
        if let Some(statement) = line.strip_prefix("demesne_ok := ").filter(|l| !l.starts_with("substr(")).and_then(|l| l.strip_suffix(';')) {
            judged += 1;
            kept += statement_checked(f, statement);
        } else {
            assert!(!line.contains("demesne_read_"), "{}: only a judgment keeps a read: {line:.200}", f.name);
        }
    }
    assert!(!hoisted::plain(&f.body).contains("demesne_read_"), "{}: every kept read expands back to the read", f.name);
    (judged, kept)
}

#[test]
fn a_composition_reads_a_setting_named_twice_in_a_judgment_once_for_that_judgment() {
    for nested in [0, 1] {
        let (defs, policies) = emitted(nested);
        assert!(!policies.contains("demesne_read_"), "a policy reads its settings once a statement as it did");
        let (mut judged, mut kept) = (0, 0);
        for f in &defs {
            if !kept_a_statement(f) {
                assert!(!f.create_sql().contains("demesne_read_"), "{} keeps no read of its own:\n{}", f.name, f.create_sql());
                continue;
            }
            let (j, k) = body_checked(f);
            judged += j;
            kept += k;
        }
        assert!(judged >= 6 && kept >= 6, "the grid judged ancestors and hops, and kept the settings they name twice, nested {nested}: {judged}, {kept}");
    }
}

#[test]
fn the_memo_head_compares_each_setting_a_composition_reads_with_a_copy_it_keeps() {
    for nested in [0, 1] {
        let (defs, _) = emitted(nested);
        let everything: BTreeSet<String> = defs.iter().flat_map(|f| settings_named(&f.create_sql())).collect();
        let mut checked = 0;
        for f in defs.iter().filter(|f| kept_a_statement(f)) {
            let memo = format!("demesne.auth.{}.memo_head", f.name);
            let head = f.body.lines().map(str::trim).find(|l| l.starts_with(&format!("IF current_setting('{memo}', true) IS DISTINCT FROM demesne_head")));
            let head = head.unwrap_or_else(|| panic!("{} keeps a memo head:\n{}", f.name, f.body));
            assert!(f.body.contains("      demesne_head := statement_timestamp()::text;\n"), "{}: the head itself is the statement's time", f.name);
            let compared: Vec<(usize, String)> = head
                .split(" OR current_setting('")
                .skip(1)
                .filter_map(|part| {
                    let (copy, rest) = part.split_once("', true) IS DISTINCT FROM coalesce(current_setting('")?;
                    let i = copy.strip_prefix(&format!("{memo}_"))?.parse().ok()?;
                    Some((i, rest.split_once('\'')?.0.to_string()))
                })
                .collect();
            let names: BTreeSet<String> = compared.iter().map(|(_, n)| n.clone()).collect();
            let own = settings_named(&f.body);
            assert!(own.is_subset(&names), "{}: the head compares every setting the function reads: {own:?} against {names:?}", f.name);
            assert!(names.is_subset(&everything), "{}: the head compares only settings a function reads: {names:?}", f.name);
            assert_eq!(compared.iter().map(|(i, _)| *i).collect::<Vec<_>>(), (0..compared.len()).collect::<Vec<_>>(), "{}: one copy a setting", f.name);
            for (i, name) in &compared {
                let kept = format!("demesne_set := set_config('{memo}_{i}', coalesce(current_setting('{name}', true), ''), true);");
                assert!(f.body.contains(&kept), "{}: the head keeps a copy of {name} when it starts again:\n{}", f.name, f.body);
            }
            checked += 1;
        }
        assert!(checked >= 3, "every chain keeps a memo, nested {nested}: {checked}");
    }
}
