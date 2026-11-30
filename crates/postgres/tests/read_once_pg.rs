mod hoisted;

use postgres::{Client, NoTls, Transaction};
use std::collections::BTreeMap;

const CALLER: &str = "demesne_once_caller";
const ANN: &str = r#"{"sub":"ann","estate_id":"e1","rules_held":["read.edge","write.edge","read.lend","read.tree","write.tree"]}"#;
const SLOTS: &str = r#"{"read.edge":[{"role":"require","kind":"edge","param":""}],"write.edge":[{"role":"require","kind":"edge","param":""}],"read.lend":[{"role":"require","kind":"lend","param":"f1"}],"read.tree":[{"role":"require","kind":"tree","param":""}],"write.tree":[{"role":"require","kind":"tree","param":""}]}"#;

const SETTINGS: [(&str, Option<&str>, Option<&str>); 11] = [
    ("as issued", Some(ANN), Some(SLOTS)),
    ("claims not JSON", Some("not json"), Some(SLOTS)),
    ("claims empty", Some(""), Some(SLOTS)),
    ("claims unset", None, Some(SLOTS)),
    ("rules held a string", Some(r#"{"sub":"ann","estate_id":"e1","rules_held":"read.edge"}"#), Some(SLOTS)),
    ("rules held an object", Some(r#"{"sub":"ann","estate_id":"e1","rules_held":{"read.edge":true}}"#), Some(SLOTS)),
    ("rules held not JSON inside", Some(r#"{"sub":"ann","estate_id":"e1","rules_held":"[read.edge"}"#), Some(SLOTS)),
    ("no sub", Some(r#"{"estate_id":"e1","rules_held":["read.edge","read.lend","read.tree"]}"#), Some(SLOTS)),
    ("slots not JSON", Some(ANN), Some("{read.edge")),
    ("slots an array", Some(ANN), Some("[1, 2]")),
    ("slots unset", Some(ANN), None),
];

fn spec(rows: &str, auth: &str) -> String {
    let hops =
        |live: &str| format!("(every h in route_hops(route) ((@slot(kind, \"claim\") and @slot(rule held rules_held)) + (@slot(kind, \"live\") and {live})))");
    let some = |prefix: &str, tree: &str| {
        format!(
            "some r in rules_live prefix \"{prefix}\" held rules_held (every s in setting rule_slots where role = \"require\" nonempty ((@slot(kind, \"edge\") and shared) + (@slot(kind, \"lend\") and lent) + (@slot(kind, \"tree\") and {tree})))"
        )
    };
    format!(
        "definers schema \"{auth}\"\ntables schema \"{rows}\"\ntopology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject doc {{\n  table docs\n  scoped estate\n  nested 0\n  relation owner: member via owner_id\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule\n  relation lent: member via composition doc_routes(below_id, above_id) where chain = \"lend\" slot field from param path route along {}\n  relation under: member via composition doc_routes(below_id, above_id) where chain = \"under\" path route along {}\n  relation under_write: member via composition doc_routes(below_id, above_id) where chain = \"under_write\" path route along {}\n  permission view = owner + {} @rls maps select\n  permission edit = {} and (owner + {}) @rls maps update blind\n}}\n",
        hops("@holds_at(doc_id, rule slot field for select)"),
        hops("@holds_at(doc_id, rule for select)"),
        hops("@holds_at(doc_id, rule for update)"),
        some("read.", "under"),
        some("write.", "under_write"),
        some("read.", "under"),
    )
}

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the read-once checks against a live Postgres");
    Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reads {
    OnceAStatement,
    WhereNamed,
}

struct Installed {
    rows: String,
    auth: String,
}

const DATA: &str = "
    INSERT INTO docs VALUES ('a_mine', 'e1', '{}', '', 'ann'), ('b_mine', 'e1', '{read.lend}', '', 'zed'), ('t_mine', 'e1', '{read.tree}', '', 'zed');
    INSERT INTO docs (id, estate_id, rules_live, note) VALUES
      ('a_own', 'e1', '{read.edge,write.edge}', ''), ('a_none', 'e1', '{}', ''), ('a_other', 'e1', '{other.x}', ''), ('a_far', 'e2', '{read.edge}', ''),
      ('b_own', 'e1', '{read.lend}', ''), ('b_none', 'e1', '{read.lend}', ''), ('b_other', 'e1', '{read.lend}', ''),
      ('t_live', 'e1', '{read.tree,write.tree}', ''), ('t_claim', 'e1', '{read.tree}', ''), ('t_bare', 'e1', '{read.tree}', ''), ('t_far', 'e1', '{read.tree}', ''),
      ('w_own', 'e1', '{read.edge,write.tree}', ''), ('w_none', 'e1', '{read.edge,write.tree}', '');
    INSERT INTO doc_shares VALUES ('ann', 'a_own', 'read.edge'), ('ann', 'a_own', 'write.edge'), ('ann', 'a_far', 'read.edge'), ('ann', 'w_own', 'read.edge'), ('ann', 'w_none', 'read.edge');
    INSERT INTO doc_routes VALUES ('b_mine', 'a_mine', 'lend', 'f1', 'l_mine'), ('t_mine', 'a_mine', 'under', '', 'u_mine');
    INSERT INTO doc_routes VALUES
      ('b_own', 'a_own', 'lend', 'f1', 'l_own'), ('b_none', 'a_none', 'lend', 'f1', 'l_none'), ('b_other', 'a_other', 'lend', 'f1', 'l_other'),
      ('t_live', 'a_own', 'under', '', 'u_live'), ('t_claim', 'a_own', 'under', '', 'u_claim'), ('t_bare', 'a_none', 'under', '', 'u_bare'), ('t_far', 'a_far', 'under', '', 'u_far'),
      ('w_own', 'a_own', 'under_write', '', 'w_live'), ('w_none', 'a_none', 'under_write', '', 'w_bare'),
      ('w_own', 'a_own', 'under', '', 'u_claim');
    INSERT INTO route_hops VALUES
      ('l_own', 'a_own', 'read.edge', 'live', 'f1'), ('u_live', 'a_own', 'read.edge', 'live', ''), ('u_claim', 'a_own', 'read.edge', 'claim', ''),
      ('w_live', 'a_own', 'write.edge', 'live', '');
";

fn install(db: &mut Client, tag: &str, reads: Reads) -> Installed {
    let (rows, auth) = (format!("demesne_once_{tag}_rows"), format!("demesne_once_{tag}_auth"));
    let src = spec(&rows, &auth);
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("the spec parses: {e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("the spec validates: {e}"));
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    let definers = demesne_emit_sql::definers_sql(&defs);
    assert!(definers.contains("(WITH demesne_read_0 AS MATERIALIZED (SELECT "), "the chains read a setting a judgment names twice once for it");
    let definers = match reads {
        Reads::OnceAStatement => definers,
        Reads::WhereNamed => hoisted::plain(&definers),
    };
    let kept = definers.find("demesne_read_").map(|at| definers[at.saturating_sub(200)..(at + 80).min(definers.len())].to_string());
    assert_eq!(kept.is_some(), reads == Reads::OnceAStatement, "read where named, no judgment keeps a read: {kept:?}");
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {rows} CASCADE; DROP SCHEMA IF EXISTS {auth} CASCADE; CREATE SCHEMA {rows}; CREATE SCHEMA {auth};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {rows};
         CREATE TABLE docs (id text PRIMARY KEY, estate_id text, rules_live text[], note text, owner_id text DEFAULT 'zed');
         CREATE TABLE doc_shares (member_id text, doc_id text, rule text);
         CREATE TABLE doc_routes (below_id text, above_id text, chain text, field text, route text);
         CREATE TABLE route_hops (route text, doc_id text, rule text, kind text, field text);
         {DATA}
         RESET search_path;"
    ))
    .expect("fresh schemas and tables");
    for stmt in [definers, rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {:?}", e.as_db_error().map(|d| d.message().to_string())));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {rows}, {auth} TO {CALLER}; GRANT SELECT, UPDATE ON {rows}.docs TO {CALLER};")).expect("grants");
    Installed { rows, auth }
}

impl Installed {
    fn remove(self, db: &mut Client) {
        db.batch_execute(&format!("DROP SCHEMA {} CASCADE; DROP SCHEMA {} CASCADE;", self.rows, self.auth)).expect("drop the schemas");
    }
}

type Outcome = Result<String, String>;

fn asked(tx: &mut Transaction<'_>, sql: &str) -> Outcome {
    tx.batch_execute("SAVEPOINT asked").expect("a savepoint");
    let got = tx.query_one(sql, &[]);
    let outcome = match got {
        Ok(row) => Ok(row.get::<_, Option<String>>(0).unwrap_or_else(|| "NULL".into())),
        Err(e) => Err(e.as_db_error().map_or_else(|| e.to_string(), |d| format!("{} {}", d.code().code(), d.message()))),
    };
    tx.batch_execute("ROLLBACK TO SAVEPOINT asked").expect("back to the savepoint");
    outcome
}

fn as_caller(tx: &mut Transaction<'_>, claims: Option<&str>, slots: Option<&str>) {
    let set = |name: &str, value: Option<&str>| match value {
        Some(v) => format!("SELECT set_config('{name}', '{}', true);", v.replace('\'', "''")),
        None => format!("RESET \"{name}\";"),
    };
    tx.batch_execute(&format!("{} {} SET LOCAL ROLE {CALLER};", set("request.jwt.claims", claims), set("request.rule_slots", slots))).expect("the caller");
}

const DOCS: [&str; 16] = [
    "a_mine", "b_mine", "t_mine", "a_own", "a_none", "a_other", "a_far", "b_own", "b_none", "b_other", "t_live", "t_claim", "t_bare", "t_far", "w_own",
    "w_none",
];
const RELATIONS: [(&str, &str); 3] = [("lent", ", 'f1'"), ("under", ""), ("under_write", "")];

fn direct_calls(auth: &str) -> Vec<(String, String)> {
    let mut calls = Vec::new();
    for (doc, access) in DOCS.iter().flat_map(|doc| ["read", "write", "delete"].map(move |access| (doc, access))) {
        for (token, (relation, slot)) in ["NULL", "'a-statement'"].iter().flat_map(|token| RELATIONS.map(move |r| (token, r))) {
            calls.push((
                format!("{relation} {doc} {access} {token}"),
                format!("SELECT {auth}.doc_composition_{relation}('{doc}', '{access}'{slot}, {token})::text"),
            ));
        }
    }
    calls
}

fn outcomes(db: &mut Client, at: &Installed) -> BTreeMap<(String, String), Outcome> {
    let mut out = BTreeMap::new();
    for (label, claims, slots) in SETTINGS {
        let mut tx = db.transaction().expect("a transaction");
        as_caller(&mut tx, claims, slots);
        let mut ask = |what: String, sql: String| {
            out.insert((label.to_string(), what), asked(&mut tx, &sql));
        };
        ask("the policy reads".into(), format!("SELECT string_agg(id, ',' ORDER BY id) FROM {}.docs", at.rows));
        ask(
            "the policy changes".into(),
            format!("WITH u AS (UPDATE {}.docs SET note = note RETURNING id) SELECT string_agg(id, ',' ORDER BY id) FROM u", at.rows),
        );
        for (what, sql) in direct_calls(&at.auth) {
            ask(what, sql);
        }
        tx.rollback().expect("rollback");
    }
    out
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_setting_read_once_a_statement_answers_and_raises_as_reading_it_where_named_does() {
    let mut db = connect();
    let once = install(&mut db, "once", Reads::OnceAStatement);
    let inline = install(&mut db, "inline", Reads::WhereNamed);
    let (got, want) = (outcomes(&mut db, &once), outcomes(&mut db, &inline));
    once.remove(&mut db);
    inline.remove(&mut db);
    let differ: Vec<_> = got.iter().filter(|(k, v)| want.get(*k) != Some(*v)).map(|(k, v)| (k.clone(), v.clone(), want.get(k).cloned())).collect();
    assert!(differ.is_empty(), "every call answers or raises alike, read once a statement and read where named: {differ:#?}");
    let issued: Vec<&Outcome> = got.iter().filter(|((label, _), _)| label == "as issued").map(|(_, v)| v).collect();
    assert!(issued.contains(&&Ok("true".into())) && issued.contains(&&Ok("false".into())), "as issued, the grid both admits and refuses");
    assert_eq!(
        got.get(&("as issued".into(), "the policy reads".into())),
        Some(&Ok("a_mine,a_own,b_mine,b_own,t_claim,t_live,t_mine,w_none,w_own".into())),
        "ann reads what she owns, is shared, lent and under, in her own estate only"
    );
    for (label, _, _) in SETTINGS.iter().skip(1) {
        let calls: Vec<&Outcome> = got.iter().filter(|((l, what), _)| l == label && !what.starts_with("the policy")).map(|(_, v)| v).collect();
        let raised = calls.iter().filter(|o| o.is_err()).count();
        assert!(raised < calls.len(), "{label}: a call whose judgment never reaches the setting still answers ({raised} of {} raised)", calls.len());
    }
    let raising: Vec<&str> = SETTINGS
        .iter()
        .skip(1)
        .map(|(label, _, _)| *label)
        .filter(|label| got.iter().any(|((l, what), v)| l == label && !what.starts_with("the policy") && v.is_err()))
        .collect();
    assert!(raising.len() >= 5, "most malformed settings raise in some judgment that reaches them: {raising:?}");
}
