use postgres::{Client, NoTls, Transaction};
use std::collections::BTreeMap;

const CALLER: &str = "demesne_fold_caller";
const SLOTS: &str = r#"{"read.u.a":[{"role":"require","kind":"edge"}],"read.h.a":[{"role":"require","kind":"edge"}],"read.k.b":[{"role":"require","kind":"edge"},{"role":"except","kind":"tree"}],"read.t.c":[{"role":"require","kind":"tree"}],"read.u.x":[{"role":"require","kind":"edge"},{"role":"except","kind":"edge"}],"read.h.n":[{"role":"except","kind":"edge"}]}"#;
const LETTERS: [(&str, bool, bool); 4] = [("u", false, false), ("t", false, true), ("h", true, false), ("k", true, true)];

fn claims(held: &str) -> String {
    format!(r#"{{"sub":"ann","estate_id":"e1","facts":{{"level":5}}{held}}}"#)
}

fn settings() -> Vec<(&'static str, Option<String>, Option<&'static str>)> {
    vec![
        ("as issued", Some(claims(r#","rules_held":["read.h.a","read.k.b","read.h.n"]"#)), Some(SLOTS)),
        ("held some", Some(claims(r#","rules_held":["read.h.a"]"#)), Some(SLOTS)),
        ("held none", Some(claims(r#","rules_held":[]"#)), Some(SLOTS)),
        ("held unset", Some(claims("")), Some(SLOTS)),
        ("held a string", Some(claims(r#","rules_held":"read.h.a""#)), Some(SLOTS)),
        ("held not JSON inside", Some(claims(r#","rules_held":"[read.h.a""#)), Some(SLOTS)),
        ("no sub", Some(r#"{"estate_id":"e1","rules_held":["read.h.a","read.k.b"]}"#.into()), Some(SLOTS)),
        ("claims not JSON", Some("not json".into()), Some(SLOTS)),
        ("claims unset", None, Some(SLOTS)),
        ("slots not JSON", Some(claims(r#","rules_held":["read.h.a"]"#)), Some("{read")),
        ("slots an array", Some(claims(r#","rules_held":["read.h.a"]"#)), Some("[1]")),
        ("slots unset", Some(claims(r#","rules_held":["read.h.a"]"#)), None),
        ("facts low", Some(r#"{"sub":"ann","estate_id":"e1","facts":{"level":1},"rules_held":["read.h.a","read.k.b"]}"#.into()), Some(SLOTS)),
        ("no facts", Some(r#"{"sub":"ann","estate_id":"e1","rules_held":["read.h.a","read.k.b"]}"#.into()), Some(SLOTS)),
    ]
}

const P: &str = "(@slot(kind, \"edge\") and shared) + (@slot(kind, \"tree\") and under)";
const P_REORDERED: &str = "(@slot(kind, \"tree\") and under) + (@slot(kind, \"edge\") and shared)";

fn folded() -> String {
    format!(
        "some r in rules_live prefix \"read.\" ((not (@element prefix \"read.h.\" + @element prefix \"read.k.\") + @element held rules_held) and (not (@element prefix \"read.t.\" + @element prefix \"read.k.\") + terms) and every s in setting rule_slots where role = \"require\" nonempty and none where role = \"except\" ({P}))"
    )
}

fn by_letter() -> String {
    let arm = |(letter, held, terms): (&str, bool, bool)| {
        let held = if held { " held rules_held" } else { "" };
        let terms = if terms { "terms and " } else { "" };
        format!(
            "some r in rules_live prefix \"read.{letter}.\"{held} ({terms}every s in setting rule_slots where role = \"require\" nonempty ({P}) and none s in setting rule_slots where role = \"except\" ({P_REORDERED}))"
        )
    };
    LETTERS.map(arm).join(" + ")
}

fn spec(rows: &str, auth: &str, arms: &str) -> String {
    format!(
        "definers schema \"{auth}\"\ntables schema \"{rows}\"\ntopology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject doc {{\n  table docs\n  scoped estate\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule\n  relation terms: member via conditions doc_terms(doc_id, term, op) values (num, txt, at) key rule on id from claim facts\n  nested 0\n  relation under: member via composition doc_routes(below_id, above_id) where chain = \"under\" path route along (every h in route_hops(route) (@slot(kind, \"live\") and @holds_at(doc_id, rule for select)))\n  permission view = {arms} @rls maps select\n}}\n"
    )
}

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the fold checks against a live Postgres");
    Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL")
}

struct Installed {
    rows: String,
    auth: String,
}

const DATA: &str = "
    INSERT INTO docs VALUES
      ('top', 'e1', '{read.u.a}'), ('top_none', 'e1', '{}'),
      ('d_u', 'e1', '{read.u.a}'), ('d_h', 'e1', '{read.h.a}'), ('d_k', 'e1', '{read.k.b}'), ('d_t', 'e1', '{read.t.c}'), ('d_t_none', 'e1', '{read.t.c}'),
      ('d_ux', 'e1', '{read.u.x}'), ('d_hn', 'e1', '{read.h.n}'), ('d_mixed', 'e1', '{read.h.a,read.k.b}'), ('d_other', 'e1', '{write.u.a}'), ('d_far', 'e2', '{read.u.a}');
    INSERT INTO doc_shares VALUES ('ann', 'top', 'read.u.a'), ('ann', 'd_u', 'read.u.a'), ('ann', 'd_h', 'read.h.a'), ('ann', 'd_k', 'read.k.b'), ('ann', 'd_ux', 'read.u.x'),
      ('ann', 'd_mixed', 'read.h.a'), ('ann', 'd_mixed', 'read.k.b'), ('ann', 'd_far', 'read.u.a'), ('ann', 'd_hn', 'read.h.n');
    INSERT INTO doc_routes VALUES ('d_t', 'top', 'under', '', 'r_h'), ('d_k', 'top', 'under', '', 'r_none'), ('d_t_none', 'top_none', 'under', '', 'r_none'),
      ('d_mixed', 'top_none', 'under', '', 'r_none'), ('d_u', 'top', 'under', '', 'r_k'), ('d_hn', 'top', 'under', '', 'r_ux'), ('d_other', 'top', 'under', '', 'r_hn');
    INSERT INTO doc_terms VALUES ('d_t', 'read.t.c', 'level', 'le', 3, NULL, NULL), ('d_k', 'read.k.b', 'level', 'le', 3, NULL, NULL), ('d_u', 'read.u.a', 'level', 'le', 9, NULL, NULL);
    INSERT INTO route_hops VALUES ('r_h', 'd_h', 'read.h.a', 'live'), ('r_k', 'd_k', 'read.k.b', 'live'), ('r_ux', 'd_ux', 'read.u.x', 'live'), ('r_hn', 'd_hn', 'read.h.n', 'live');
";

fn install(db: &mut Client, tag: &str, arms: &str) -> Installed {
    let (rows, auth) = (format!("demesne_fold_{tag}_rows"), format!("demesne_fold_{tag}_auth"));
    let src = spec(&rows, &auth, arms);
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("the spec parses: {e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("the spec validates: {e}\n{src}"));
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    let using: String = rls.policies.iter().map(|p| p.using.clone()).collect();
    assert_eq!(using.contains("demesne_pass"), tag == "folded", "only the folded arm reads require and except rows in one pass");
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {rows} CASCADE; DROP SCHEMA IF EXISTS {auth} CASCADE; CREATE SCHEMA {rows}; CREATE SCHEMA {auth};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {rows};
         CREATE TABLE docs (id text PRIMARY KEY, estate_id text, rules_live text[]);
         CREATE TABLE doc_shares (member_id text, doc_id text, rule text);
         CREATE TABLE doc_routes (below_id text, above_id text, chain text, field text, route text);
         CREATE TABLE route_hops (route text, doc_id text, rule text, kind text);
         CREATE TABLE doc_terms (doc_id text, rule text, term text, op text, num double precision, txt text, at timestamptz);
         {DATA}
         RESET search_path;"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {:?}", e.as_db_error().map(|d| d.message().to_string())));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {rows}, {auth} TO {CALLER}; GRANT SELECT ON {rows}.docs TO {CALLER};")).expect("grants");
    Installed { rows, auth }
}

type Outcome = Result<String, String>;

fn asked(tx: &mut Transaction<'_>, sql: &str) -> Outcome {
    tx.batch_execute("SAVEPOINT asked").expect("a savepoint");
    let outcome = match tx.query_one(sql, &[]) {
        Ok(row) => Ok(row.get::<_, Option<String>>(0).unwrap_or_else(|| "NULL".into())),
        Err(e) => Err(e.as_db_error().map_or_else(|| e.to_string(), |d| format!("{} {}", d.code().code(), d.message()))),
    };
    tx.batch_execute("ROLLBACK TO SAVEPOINT asked").expect("back to the savepoint");
    outcome
}

const DOCS: [&str; 12] = ["top", "top_none", "d_u", "d_h", "d_k", "d_t", "d_t_none", "d_ux", "d_hn", "d_mixed", "d_other", "d_far"];

fn outcomes(db: &mut Client, at: &Installed) -> BTreeMap<(String, String), Outcome> {
    let mut out = BTreeMap::new();
    for (label, claims, slots) in settings() {
        let mut tx = db.transaction().expect("a transaction");
        let set = |name: &str, value: Option<&str>| match value {
            Some(v) => format!("SELECT set_config('{name}', '{}', true);", v.replace('\'', "''")),
            None => format!("RESET \"{name}\";"),
        };
        tx.batch_execute(&format!("{} {} SET LOCAL ROLE {CALLER};", set("request.jwt.claims", claims.as_deref()), set("request.rule_slots", slots)))
            .expect("the caller");
        let mut ask = |what: String, sql: String| {
            out.insert((label.to_string(), what), asked(&mut tx, &sql));
        };
        ask("the policy reads".into(), format!("SELECT string_agg(id, ',' ORDER BY id) FROM {}.docs", at.rows));
        for doc in DOCS {
            ask(format!("the policy reads {doc}"), format!("SELECT count(*)::text FROM {}.docs WHERE id = '{doc}'", at.rows));
            for (bound, token) in ["", "_upper"].iter().flat_map(|b| ["NULL", "'a-statement'"].map(move |t| (b, t))) {
                ask(format!("under{bound} {doc} {token}"), format!("SELECT {}.doc_composition_under{bound}('{doc}', 'read', {token})::text", at.auth));
            }
        }
        tx.rollback().expect("rollback");
    }
    out
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn one_arm_that_narrows_by_element_and_reads_require_and_except_rows_once_answers_and_raises_as_an_arm_for_each_letter() {
    let mut db = connect();
    let folded = install(&mut db, "folded", &folded());
    let letters = install(&mut db, "letters", &by_letter());
    let (got, want) = (outcomes(&mut db, &folded), outcomes(&mut db, &letters));
    for at in [folded, letters] {
        db.batch_execute(&format!("DROP SCHEMA {} CASCADE; DROP SCHEMA {} CASCADE;", at.rows, at.auth)).expect("drop the schemas");
    }
    let differ: Vec<_> = got.iter().filter(|(k, v)| want.get(*k) != Some(*v)).map(|(k, v)| (k.clone(), v.clone(), want.get(k).cloned())).collect();
    assert!(differ.is_empty(), "every call answers or raises alike: {differ:#?}");
    let reads = |label: &str| got.get(&(label.to_string(), "the policy reads".to_string())).cloned();
    assert_eq!(
        reads("as issued"),
        Some(Ok("d_h,d_mixed,d_t,d_u,top".into())),
        "ann reads the letters she holds where held is asked, the rest as shared or under"
    );
    assert_eq!(reads("held none"), Some(Ok("d_u,top".into())), "with nothing held only letters that ask no held rule admit, and d_t's hop is an h letter");
    assert_eq!(
        reads("facts low"),
        Some(Ok("d_h,d_mixed,d_u,top".into())),
        "the stored terms bar the t letter where they fail, and a u letter's term is never asked"
    );
    assert_eq!(reads("no facts"), Some(Ok("d_h,d_mixed,d_u,top".into())), "a term the claim cannot decide admits nobody where it is asked");
    for (relation, doc, label, want) in [
        ("under", "d_t", "as issued", "true"),
        ("under", "d_t_none", "as issued", "false"),
        ("under_upper", "d_k", "no sub", "true"),
        ("under", "d_k", "no sub", "false"),
    ] {
        let at = got.get(&(label.to_string(), format!("{relation} {doc} NULL"))).cloned();
        assert_eq!(at, Some(Ok(want.to_string())), "{label}: {relation} at {doc}");
    }
    let raising: Vec<&str> = settings().iter().map(|(label, _, _)| *label).filter(|label| got.iter().any(|((l, _), v)| l == label && v.is_err())).collect();
    assert!(raising.len() >= 4, "malformed settings raise where a judgment reaches them: {raising:?}");
}
