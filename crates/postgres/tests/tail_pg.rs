mod hoisted;
mod split;

use postgres::{Client, NoTls, Transaction};
use std::collections::BTreeMap;

const CALLER: &str = "demesne_tail_caller";
const RULES: &str = r#""rules_held":["read.edge","write.edge","read.lend","read.tree","write.tree"]"#;
const SLOTS: &str = r#"{"read.edge":[{"role":"require","kind":"edge","param":""}],"write.edge":[{"role":"require","kind":"edge","param":""}],"read.lend":[{"role":"require","kind":"lend","param":"f1"}],"read.tree":[{"role":"require","kind":"tree","param":""}],"write.tree":[{"role":"require","kind":"tree","param":""}],"read.barred":[{"role":"require","kind":"edge","param":""},{"role":"except","kind":"tree","param":""}]}"#;

fn ann(extra: &str) -> String {
    format!(r#"{{"sub":"ann","estate_id":"e1",{RULES}{extra}}}"#)
}

fn settings() -> Vec<(&'static str, Option<String>, Option<&'static str>)> {
    vec![
        ("as issued", Some(ann("")), Some(SLOTS)),
        ("first claim", Some(ann(r#","k0":"v0""#)), Some(SLOTS)),
        ("first claim another value", Some(ann(r#","k0":"no""#)), Some(SLOTS)),
        ("second claim", Some(ann(r#","k1":"v1""#)), Some(SLOTS)),
        ("second claim a number", Some(ann(r#","k1":1"#)), Some(SLOTS)),
        ("both claims", Some(ann(r#","k0":"v0","k1":"v1""#)), Some(SLOTS)),
        ("claims not JSON", Some("not json".into()), Some(SLOTS)),
        ("claims empty", Some(String::new()), Some(SLOTS)),
        ("claims unset", None, Some(SLOTS)),
        ("rules held a string", Some(r#"{"sub":"ann","estate_id":"e1","rules_held":"read.edge"}"#.into()), Some(SLOTS)),
        ("rules held not JSON inside", Some(r#"{"sub":"ann","estate_id":"e1","rules_held":"[read.edge"}"#.into()), Some(SLOTS)),
        ("no sub", Some(format!(r#"{{"estate_id":"e1",{RULES}}}"#)), Some(SLOTS)),
        ("no sub, second claim", Some(format!(r#"{{"estate_id":"e1","k1":"v1",{RULES}}}"#)), Some(SLOTS)),
        ("slots not JSON", Some(ann("")), Some("{read.edge")),
        ("slots an array", Some(ann("")), Some("[1, 2]")),
        ("slots unset", Some(ann("")), None),
    ]
}

fn spec(rows: &str, auth: &str) -> String {
    let hops =
        |live: &str| format!("(every h in route_hops(route) ((@slot(kind, \"claim\") and @slot(rule held rules_held)) + (@slot(kind, \"live\") and {live})))");
    let slots = |tree: &str| format!("(@slot(kind, \"edge\") and shared) + (@slot(kind, \"lend\") and lent) + (@slot(kind, \"tree\") and {tree})");
    let read = format!(
        "some r in rules_live prefix \"read.\" held rules_held (every s in setting rule_slots where role = \"require\" nonempty ({}) and none s in setting rule_slots where role = \"except\" ((@slot(kind, \"lend\") and lent) + (@slot(kind, \"tree\") and under)))",
        slots("under")
    );
    format!(
        "definers schema \"{auth}\"\ntables schema \"{rows}\"\ntopology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none; binds owner }}\nobject doc {{\n  table docs\n  scoped estate\n  nested 0\n  relation owner: member via owner_id\n  relation grantee: member via grant doc_acl(doc_id, principal_kind, principal_id, access)\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule\n  relation lent: member via composition doc_routes(below_id, above_id) where chain = \"lend\" slot field from param path route along {}\n  relation under: member via composition doc_routes(below_id, above_id) where chain = \"under\" path route along {}\n  relation under_write: member via composition doc_routes(below_id, above_id) where chain = \"under_write\" path route along {}\n  permission view = owner + @claim(\"k0\", \"v0\") + grantee:read + @claim(\"k1\", \"v1\") + {read} @rls maps select\n  permission edit = some r in rules_live prefix \"write.\" held rules_held (every s in setting rule_slots where role = \"require\" nonempty ({})) and (owner + {read}) @rls maps update blind\n}}\n",
        hops("@holds_at(doc_id, rule slot field for select)"),
        hops("@holds_at(doc_id, rule for select)"),
        hops("@holds_at(doc_id, rule for update)"),
        slots("under_write"),
    )
}

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the tail checks against a live Postgres");
    Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Table {
    Plain,
    Partitioned,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    TailCalled,
    Whole,
}

struct Installed {
    rows: String,
    auth: String,
}

const DATA: &str = "
    INSERT INTO docs VALUES
      ('a_mine', 'e1', '{}', '', 'ann'), ('a_k', 'e1', '{}', '', 'zed'), ('a_grant', 'e1', '{}', '', 'zed'), ('a_own', 'e1', '{read.edge,write.edge}', '', 'zed'),
      ('a_barred', 'e1', '{read.barred}', '', 'zed'), ('a_none', 'e1', '{}', '', 'zed'), ('a_far', 'e2', '{read.edge}', '', 'ann'),
      ('b_mine', 'e1', '{read.lend}', '', 'zed'), ('b_grant', 'e1', '{read.lend}', '', 'zed'), ('b_own', 'e1', '{read.lend}', '', 'zed'), ('b_none', 'e1', '{read.lend}', '', 'zed'),
      ('t_mine', 'e1', '{read.tree}', '', 'zed'), ('t_k', 'e1', '{read.tree}', '', 'zed'), ('t_grant', 'e1', '{read.tree}', '', 'zed'), ('t_own', 'e1', '{read.tree,write.tree}', '', 'zed'),
      ('t_live', 'e1', '{read.tree}', '', 'zed'), ('t_none', 'e1', '{read.tree}', '', 'zed'), ('t_far', 'e1', '{read.tree}', '', 'zed'), ('t_barred', 'e1', '{read.tree}', '', 'zed'),
      ('w_own', 'e1', '{read.edge,write.tree}', '', 'zed'), ('w_none', 'e1', '{read.edge,write.tree}', '', 'zed'), ('w_mine', 'e1', '{read.edge,write.tree}', '', 'zed');
    INSERT INTO doc_acl VALUES ('a_grant', 'member', 'ann', 'read'), ('a_far', 'member', 'ann', 'read');
    INSERT INTO doc_shares VALUES ('ann', 'a_own', 'read.edge'), ('ann', 'a_own', 'write.edge'), ('ann', 'a_far', 'read.edge'), ('ann', 'a_barred', 'read.barred'),
      ('ann', 'w_own', 'read.edge'), ('ann', 'w_none', 'read.edge'), ('ann', 'w_mine', 'read.edge');
    INSERT INTO doc_routes VALUES
      ('b_mine', 'a_mine', 'lend', 'f1', 'l_mine'), ('b_grant', 'a_grant', 'lend', 'f1', 'l_grant'), ('b_own', 'a_own', 'lend', 'f1', 'l_own'), ('b_none', 'a_none', 'lend', 'f1', 'l_none'),
      ('t_mine', 'a_mine', 'under', '', 'u_bare'), ('t_k', 'a_k', 'under', '', 'u_bare'), ('t_grant', 'a_grant', 'under', '', 'u_bare'), ('t_own', 'a_own', 'under', '', 'u_claim'),
      ('t_live', 'a_own', 'under', '', 'u_live'), ('t_none', 'a_none', 'under', '', 'u_bare'), ('t_far', 'a_far', 'under', '', 'u_bare'), ('t_barred', 'a_barred', 'under', '', 'u_bare'),
      ('a_barred', 'a_own', 'under', '', 'u_bare'),
      ('w_own', 'a_own', 'under_write', '', 'w_live'), ('w_none', 'a_none', 'under_write', '', 'w_bare'), ('w_mine', 'a_mine', 'under_write', '', 'w_bare'),
      ('w_own', 'a_own', 'under', '', 'u_claim'), ('w_mine', 'a_mine', 'under', '', 'u_bare');
    INSERT INTO route_hops VALUES
      ('l_own', 'a_own', 'read.edge', 'live', 'f1'), ('u_live', 'a_own', 'read.edge', 'live', ''), ('u_claim', 'a_own', 'read.edge', 'claim', ''),
      ('w_live', 'a_own', 'write.edge', 'live', '');
";

fn install(db: &mut Client, tag: &str, form: Form, table: Table) -> Installed {
    let (rows, auth) = (format!("demesne_tail_{tag}_rows"), format!("demesne_tail_{tag}_auth"));
    let src = spec(&rows, &auth);
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("the spec parses: {e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("the spec validates: {e}"));
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    let definers = demesne_emit_sql::definers_sql(&defs);
    for called in [
        "_view_rest(docs.tableoid, docs.ctid, p_statement)",
        "_view_upper_rest(docs.tableoid, docs.ctid, p_statement)",
        "_view_rest_2(docs.tableoid, docs.ctid, p_statement)",
    ] {
        assert!(definers.contains(called), "the chains call their tails: {called}");
    }
    let definers = match form {
        Form::TailCalled => definers,
        Form::Whole => hoisted::plain(&split::unsplit(&split::without_partial_heads(&definers).0)),
    };
    assert_eq!(definers.contains("_rest"), form == Form::TailCalled, "judged whole, no judgment calls a tail");
    let docs = match table {
        Table::Plain => "CREATE TABLE docs (id text PRIMARY KEY, estate_id text, rules_live text[], note text, owner_id text);",
        Table::Partitioned => {
            "CREATE TABLE docs (id text, estate_id text, rules_live text[], note text, owner_id text) PARTITION BY LIST (estate_id);
             CREATE TABLE docs_e1 PARTITION OF docs FOR VALUES IN ('e1'); CREATE TABLE docs_e2 PARTITION OF docs FOR VALUES IN ('e2');"
        }
    };
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {rows} CASCADE; DROP SCHEMA IF EXISTS {auth} CASCADE; CREATE SCHEMA {rows}; CREATE SCHEMA {auth};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {rows};
         {docs}
         CREATE TABLE doc_acl (doc_id text, principal_kind text, principal_id text, access text);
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

const DOCS: [&str; 22] = [
    "a_mine", "a_k", "a_grant", "a_own", "a_barred", "a_none", "a_far", "b_mine", "b_grant", "b_own", "b_none", "t_mine", "t_k", "t_grant", "t_own", "t_live",
    "t_none", "t_far", "t_barred", "w_own", "w_none", "w_mine",
];
const RELATIONS: [(&str, &str); 5] = [("lent", ", 'f1'"), ("lent_upper", ", 'f1'"), ("under", ""), ("under_upper", ""), ("under_write", "")];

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
    for (label, claims, slots) in settings() {
        let mut tx = db.transaction().expect("a transaction");
        as_caller(&mut tx, claims.as_deref(), slots);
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

fn answered<'o>(got: &'o BTreeMap<(String, String), Outcome>, label: &str, what: &str) -> Option<&'o Outcome> {
    got.get(&(label.to_string(), what.to_string()))
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_judgment_that_calls_its_tail_answers_and_raises_as_the_judgment_whole_does() {
    let mut db = connect();
    let called = install(&mut db, "called", Form::TailCalled, Table::Plain);
    let whole = install(&mut db, "whole", Form::Whole, Table::Plain);
    let (got, want) = (outcomes(&mut db, &called), outcomes(&mut db, &whole));
    called.remove(&mut db);
    whole.remove(&mut db);
    let differ: Vec<_> = got.iter().filter(|(k, v)| want.get(*k) != Some(*v)).map(|(k, v)| (k.clone(), v.clone(), want.get(k).cloned())).collect();
    assert!(differ.is_empty(), "every call answers or raises alike, its tail called or judged whole: {differ:#?}");
    let reads = |label: &str| answered(&got, label, "the policy reads").cloned();
    assert_eq!(
        reads("as issued"),
        Some(Ok("a_grant,a_mine,a_own,b_grant,b_mine,b_own,t_grant,t_live,t_mine,t_own,w_mine,w_none,w_own".into())),
        "ann reads what she owns, is granted and is shared, and what is lent and under them, in her own estate only"
    );
    assert_eq!(
        reads("first claim"),
        Some(Ok(
            "a_barred,a_grant,a_k,a_mine,a_none,a_own,b_grant,b_mine,b_none,b_own,t_barred,t_far,t_grant,t_k,t_live,t_mine,t_none,t_own,w_mine,w_none,w_own"
                .into()
        )),
        "a claim the judgment keeps inline admits every row in the caller's estate"
    );
    assert_eq!(reads("second claim"), reads("first claim"), "a claim in the tail admits as one kept inline does");
    for (relation, doc) in [("under", "t_none"), ("lent", "b_none")] {
        for label in ["as issued", "first claim", "second claim"] {
            let lower = answered(&got, label, &format!("{relation} {doc} read NULL"));
            let upper = answered(&got, label, &format!("{relation}_upper {doc} read NULL"));
            let expected =
                if label == "as issued" { (Ok("false".to_string()), Ok("true".to_string())) } else { (Ok("true".to_string()), Ok("true".to_string())) };
            assert_eq!((lower.cloned(), upper.cloned()), (Some(expected.0), Some(expected.1)), "{label}: {relation} at {doc}, where an unknown claim decides");
        }
    }
    for (relation, doc) in [("under", "t_none"), ("lent", "b_none")] {
        let lower = answered(&got, "first claim another value", &format!("{relation} {doc} read NULL")).cloned();
        let upper = answered(&got, "first claim another value", &format!("{relation}_upper {doc} read NULL")).cloned();
        assert_eq!((lower, upper), (Some(Ok("false".into())), Some(Ok("true".into()))), "{relation} at {doc}: every inline branch false, the tail unknown");
    }
    for label in settings().iter().skip(6).map(|(label, _, _)| *label) {
        let calls: Vec<&Outcome> = got.iter().filter(|((l, what), _)| l == label && !what.starts_with("the policy")).map(|(_, v)| v).collect();
        assert!(calls.iter().any(|o| o.is_ok()), "{label}: a call whose judgment never reaches the setting still answers");
    }
    let raising = settings().iter().skip(6).filter(|(label, _, _)| got.iter().any(|((l, _), v)| l == label && v.is_err())).count();
    assert!(raising >= 5, "most malformed settings raise in some judgment that reaches them ({raising})");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_tail_judges_the_row_it_is_passed_where_partitions_hold_rows_at_the_same_place() {
    let mut db = connect();
    let called = install(&mut db, "parts_called", Form::TailCalled, Table::Partitioned);
    let whole = install(&mut db, "parts_whole", Form::Whole, Table::Partitioned);
    let shared: i64 = db
        .query_one(&format!("SELECT count(*) FROM (SELECT ctid FROM {}.docs GROUP BY ctid HAVING count(DISTINCT tableoid) > 1) AS places", called.rows), &[])
        .expect("the rows' places")
        .get(0);
    assert!(shared > 0, "two partitions hold a row at one place, so a tail that found its row by place alone would read two");
    let (got, want) = (outcomes(&mut db, &called), outcomes(&mut db, &whole));
    called.remove(&mut db);
    whole.remove(&mut db);
    let differ: Vec<_> = got.iter().filter(|(k, v)| want.get(*k) != Some(*v)).map(|(k, v)| (k.clone(), v.clone(), want.get(k).cloned())).collect();
    assert!(differ.is_empty(), "every call answers or raises alike over a partitioned table: {differ:#?}");
    assert!(got.values().filter(|o| o.is_ok()).count() > got.len() / 2, "most calls answer");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_tail_runs_only_inside_the_judgment_that_calls_it_and_tells_a_direct_caller_nothing() {
    let mut db = connect();
    let at = install(&mut db, "direct", Form::TailCalled, Table::Plain);
    let tails: Vec<(String, bool, bool, String, String)> = db
        .query(
            "SELECT p.oid::regprocedure::text, p.prosecdef, p.proisstrict, p.provolatile::text, coalesce(p.proacl::text, '') FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = $1 AND p.proname LIKE '%\\_rest%' ORDER BY 1",
            &[&at.auth],
        )
        .expect("the tails")
        .iter()
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4)))
        .collect();
    assert_eq!(
        tails.len(),
        4,
        "a tail for each distinct judgment, two of them upper bounds, since each composition's upper judgment cuts the others as a bound \
         would: {tails:#?}"
    );
    for (name, definer, strict, volatility, acl) in &tails {
        assert!(!definer && !strict && volatility == "s", "{name} runs as its caller, answers NULL where its branches do, and is STABLE");
        let grantees: Vec<&str> = acl.trim_matches(['{', '}']).split(',').filter_map(|entry| entry.split_once('=').map(|(who, _)| who)).collect();
        assert!(
            !grantees.is_empty() && grantees.iter().all(|who| !who.is_empty() && *who != CALLER),
            "{name}: neither PUBLIC nor the policy's role may run it: {acl}"
        );
    }
    let mut tx = db.transaction().expect("a transaction");
    as_caller(&mut tx, Some(&ann(r#","k1":"v1""#)), Some(SLOTS));
    for (name, _, _, _, _) in &tails {
        let fn_name = name.split('(').next().expect("a signature has a name");
        let made_up = format!("SELECT {fn_name}('{}.docs'::regclass, '(0,1)'::tid, NULL)::text", at.rows);
        let outcome = asked(&mut tx, &made_up);
        assert!(outcome.as_ref().is_err_and(|e| e.starts_with("42501 ")), "{name}, asked directly of a row by its place, answers nothing: {outcome:?}");
    }
    tx.rollback().expect("rollback");
    at.remove(&mut db);
}
