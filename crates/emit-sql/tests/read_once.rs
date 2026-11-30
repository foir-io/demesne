use demesne_emit_sql::{GenFn, Language, Sql};
use std::collections::{BTreeMap, BTreeSet};

const REFERENCE: &str = "(CASE WHEN demesne_read_";
const GUARD_LINES: usize = 8;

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

fn inline_end(rest: &str) -> usize {
    let (mut depth, mut quoted) = (0usize, false);
    for (at, c) in rest.char_indices() {
        match c {
            '\'' => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted => depth = depth.checked_sub(1).unwrap_or_else(|| panic!("a read's inline form is balanced: {rest:.200}")),
            _ if !quoted && depth == 0 && rest[at..].starts_with(" END)") => return at,
            _ => {}
        }
    }
    panic!("a read's inline form ends with its CASE: {rest:.200}")
}

fn references(text: &str) -> (Vec<(usize, String)>, String) {
    let (mut found, mut left, mut rest) = (Vec::new(), String::new(), text);
    while let Some(at) = rest.find(REFERENCE) {
        left.push_str(&rest[..at]);
        let after = &rest[at + REFERENCE.len()..];
        let digits = after.find(|c: char| !c.is_ascii_digit()).expect("a reference names its read");
        let i: usize = after[..digits].parse().expect("a read's index is a number");
        let head = format!("_at = 1 THEN demesne_read_{i} ELSE ");
        assert!(after[digits..].starts_with(&head), "a reference takes its own read: {after:.120}");
        let inline = &after[digits + head.len()..];
        let end = inline_end(inline);
        found.push((i, inline[..end].to_string()));
        rest = &inline[end + " END)".len()..];
    }
    left.push_str(rest);
    (found, left)
}

struct Guard {
    read: usize,
    assigns: String,
}

fn guard_at(lines: &[&str], at: usize) -> Option<Guard> {
    let open = lines[at].trim();
    let read: usize = open.strip_prefix("IF demesne_read_")?.strip_suffix("_at = 0 THEN")?.parse().ok()?;
    let want = [
        "BEGIN".to_string(),
        format!("demesne_read_{read} := "),
        format!("demesne_read_{read}_at := 1;"),
        "EXCEPTION WHEN OTHERS THEN".to_string(),
        format!("demesne_read_{read}_at := 2;"),
        "END;".to_string(),
        "END IF;".to_string(),
    ];
    for (k, w) in want.iter().enumerate() {
        let line = lines.get(at + 1 + k).map(|l| l.trim()).unwrap_or_default();
        assert!(line.starts_with(w.as_str()), "read {read}'s guard line {k} is `{w}`, not `{line}`");
    }
    let assigns = lines[at + 2].trim().strip_prefix(&format!("demesne_read_{read} := "))?.strip_suffix(';')?.to_string();
    Some(Guard { read, assigns })
}

fn settings_named(text: &str) -> BTreeSet<String> {
    text.match_indices("current_setting('")
        .filter_map(|(at, open)| text[at + open.len()..].split_once('\'').map(|(name, _)| name.to_string()))
        .filter(|name| !name.starts_with("demesne."))
        .collect()
}

fn judgments_checked(f: &GenFn) -> usize {
    let mut judged = 0;
    let lines: Vec<&str> = f.body.lines().collect();
    let declared: BTreeMap<usize, String> = lines
        .iter()
        .filter_map(|l| l.trim().strip_prefix("demesne_read_")?.strip_suffix(';').and_then(|d| d.split_once(' ')))
        .filter(|(i, _)| !i.ends_with("_at"))
        .map(|(i, ty)| (i.parse().expect("a declared read's index is a number"), ty.to_string()))
        .collect();
    assert!(!declared.is_empty(), "{} reads the caller's claims and settings in its judgments", f.name);
    let mut assigned: BTreeMap<usize, String> = BTreeMap::new();
    let mut guarded: BTreeSet<usize> = BTreeSet::new();
    let mut at = 0;
    while at < lines.len() {
        if let Some(g) = guard_at(&lines, at) {
            assert!(declared.contains_key(&g.read), "{}: read {} is declared", f.name, g.read);
            let first = assigned.entry(g.read).or_insert_with(|| g.assigns.clone());
            assert_eq!(*first, g.assigns, "{}: every guard of read {} takes the same read", f.name, g.read);
            guarded.insert(g.read);
            at += GUARD_LINES;
            continue;
        }
        let t = lines[at].trim();
        at += 1;
        if t.starts_with("demesne_read_") {
            continue;
        }
        let (named, left) = references(t);
        if t.starts_with("demesne_ok := ") && !t.starts_with("demesne_ok := substr(") {
            judged += 1;
            let wanted: BTreeSet<usize> = named.iter().map(|(i, _)| *i).collect();
            assert_eq!(wanted, guarded, "{}: the guards right above a judgment take exactly the reads it names:\n{t:.300}", f.name);
            assert!(!left.contains("current_setting("), "{}: a judgment reads a setting only through its read: {left:.300}", f.name);
        } else {
            assert!(named.is_empty(), "{}: only a judgment names a read: {t:.200}", f.name);
        }
        for (i, inline) in &named {
            let taken = assigned.get(i).unwrap_or_else(|| panic!("{}: read {i} is taken before it is named", f.name));
            assert!(
                inline == taken || *inline == format!("(SELECT {taken})"),
                "{}: read {i} falls back to the read its guard takes: {inline} against {taken}",
                f.name
            );
        }
        guarded.clear();
    }
    let reads: BTreeSet<&String> = assigned.values().collect();
    assert_eq!(reads.len(), assigned.len(), "{}: two reads never take the same setting the same way: {assigned:#?}", f.name);
    assert_eq!(assigned.keys().collect::<Vec<_>>(), declared.keys().collect::<Vec<_>>(), "{}: every declared read is taken", f.name);
    judged
}

#[test]
fn a_composition_reads_each_setting_once_a_call_and_only_before_a_judgment_that_names_it() {
    for nested in [0, 1] {
        let (defs, policies) = emitted(nested);
        assert!(!policies.contains("demesne_read_"), "a policy reads its settings once a statement as it did");
        let mut judged = 0;
        for f in &defs {
            if !kept_a_statement(f) {
                assert!(!f.create_sql().contains("demesne_read_"), "{} keeps no read of its own:\n{}", f.name, f.create_sql());
                continue;
            }
            judged += judgments_checked(f);
        }
        assert!(judged >= 6, "the grid judged ancestors and hops in every chain, nested {nested}: {judged}");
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
