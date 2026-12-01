mod hoisted;
mod split;

use postgres::{Client, NoTls, Transaction};
use std::collections::BTreeMap;

const CALLER: &str = "demesne_and_head_caller";
const HELD: &str = r#""rules_held":["read.h.1","gone.h.1","read.x.1","gone.x.1"]"#;
const SLOTS: &str = r#"{"read.x.1":[{"role":"require","kind":"x"}],"gone.x.1":[{"role":"require","kind":"x"}]}"#;
const SCALAR: &str = "22023 cannot extract elements from a scalar";
const NOT_JSON: &str = "22P02 invalid input syntax for type json";
const NOT_A_LIST: &str = "22023 cannot call jsonb_to_recordset on a non-array";
const READ_SLOT_NOT_A_LIST: &str = r#"{"read.x.1":7,"gone.x.1":[{"role":"require","kind":"x"}]}"#;

fn ann(extra: &str) -> String {
    format!(r#"{{"sub":"ann","estate_id":"e1",{HELD}{extra}}}"#)
}

fn held_a_string(extra: &str) -> String {
    format!(r#"{{"sub":"ann","estate_id":"e1","rules_held":"gone.h.1"{extra}}}"#)
}

fn held_a_number(extra: &str) -> String {
    format!(r#"{{"sub":"ann","estate_id":"e1","rules_held":7{extra}}}"#)
}

fn settings() -> Vec<(&'static str, Option<String>, Option<&'static str>)> {
    vec![
        ("as issued", Some(ann("")), Some(SLOTS)),
        ("first part's claim", Some(ann(r#","k0":"v0""#)), Some(SLOTS)),
        ("first part's claim another value", Some(ann(r#","k0":"no""#)), Some(SLOTS)),
        ("second part's claim", Some(ann(r#","k1":"v1""#)), Some(SLOTS)),
        ("both parts' claims", Some(ann(r#","k0":"v0","k1":"v1""#)), Some(SLOTS)),
        ("a claim in a conjunction whose second part has no light branch", Some(ann(r#","k2":"v2""#)), Some(SLOTS)),
        ("the claim before the conjunction", Some(ann(r#","k9":"v9""#)), Some(SLOTS)),
        ("a claim inside the heavy branches", Some(ann(r#","a1":"v""#)), Some(SLOTS)),
        ("claims not JSON", Some("not json".into()), Some(SLOTS)),
        ("claims empty", Some(String::new()), Some(SLOTS)),
        ("claims unset", None, Some(SLOTS)),
        ("no sub", Some(format!(r#"{{"estate_id":"e1",{HELD}}}"#)), Some(SLOTS)),
        ("rules held a string", Some(held_a_string("")), Some(SLOTS)),
        ("slots not JSON", Some(ann("")), Some("{read.x.1")),
        ("slots an array", Some(ann("")), Some("[1, 2]")),
        ("slots unset", Some(ann("")), None),
        ("first part unknown, its tail raising, the second part's head raising", Some(held_a_number("")), Some(READ_SLOT_NOT_A_LIST)),
        ("first part's head admitting, the second part's head raising", Some(ann(r#","k0":"v0""#)), Some("{read.x.1")),
        ("first part's head admitting, the second part's slot list not a list", Some(ann(r#","k0":"v0""#)), Some(READ_SLOT_NOT_A_LIST)),
        ("first part's head false, its tail raising", Some(held_a_number(r#","k0":"no""#)), Some(SLOTS)),
        ("first part's head admitting, the second part's tail raising", Some(held_a_number(r#","k0":"v0""#)), Some(SLOTS)),
    ]
}

fn spec(rows: &str, auth: &str) -> String {
    let hops =
        |live: &str| format!("(every h in route_hops(route) ((@slot(kind, \"claim\") and @slot(rule held rules_held)) + (@slot(kind, \"live\") and {live})))");
    let light = |verb: &str| {
        format!("some r in rules_live prefix \"{verb}.x.\" (every s in setting rule_slots where role = \"require\" (@slot(kind, \"x\") and shared))")
    };
    let claims = (1..=8).map(|i| format!(" + @claim(\"a{i}\", \"v\")")).collect::<Vec<_>>().concat();
    let heavy = |verb: &str, chain: &str| format!("some r in rules_live prefix \"{verb}.h.\" held rules_held (shared + {chain}{claims})");
    format!(
        "definers schema \"{auth}\"\ntables schema \"{rows}\"\ntopology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none; binds owner }}\nobject doc {{\n  table docs\n  scoped estate\n  nested 0\n  relation owner: member via owner_id\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule\n  relation under: member via composition doc_routes(below_id, above_id) where chain = \"under\" path route along {}\n  relation under_gone: member via composition doc_routes(below_id, above_id) where chain = \"under_gone\" path route along {}\n  permission view = owner + {} + {} + ((@claim(\"k2\", \"v2\") + owner + {} + {}) and ({} + {})) @rls maps select\n  permission delete = @claim(\"k9\", \"v9\") + ((@claim(\"k0\", \"v0\") + {} + {}) and (owner + @claim(\"k1\", \"v1\") + {} + {})) @rls maps delete blind\n}}\n",
        hops("@holds_at(doc_id, rule for select)"),
        hops("@holds_at(doc_id, rule for delete)"),
        light("read"),
        heavy("read", "under"),
        light("gone"),
        heavy("read", "under"),
        heavy("gone", "under_gone"),
        heavy("read", "under"),
        light("gone"),
        heavy("gone", "under_gone"),
        light("read"),
        heavy("read", "under"),
    )
}

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the head checks against a live Postgres");
    Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    HeadAndTail,
    Whole,
}

struct Installed {
    rows: String,
    auth: String,
}

const ANCESTORS: [(&str, &str, &str, &str, &[&str]); 6] = [
    ("a_mine", "e1", "ann", "{}", &[]),
    ("a_light", "e1", "zed", "{gone.x.1,read.x.1}", &["gone.x.1", "read.x.1"]),
    ("a_lightd", "e1", "zed", "{gone.x.1,read.h.1}", &["gone.x.1", "read.h.1"]),
    ("a_heavy", "e1", "zed", "{gone.h.1,read.x.1}", &["gone.h.1", "read.x.1"]),
    ("a_none", "e1", "zed", "{gone.h.1,gone.x.1,read.x.1}", &[]),
    ("a_far", "e2", "ann", "{}", &[]),
];

fn data() -> String {
    let mut docs = Vec::new();
    let (mut shares, mut routes) = (Vec::new(), Vec::new());
    for (id, estate, owner, live, shared) in ANCESTORS {
        docs.push(format!("('{id}', '{estate}', '{live}', '', '{owner}')"));
        shares.extend(shared.iter().map(|rule| format!("('ann', '{id}', '{rule}')")));
        let below = &id[2..];
        docs.push(format!("('t_{below}', 'e1', '{{read.h.1}}', '', 'zed')"));
        docs.push(format!("('g_{below}', 'e1', '{{gone.h.1,read.h.1}}', '', 'zed')"));
        routes.push(format!("('t_{below}', '{id}', 'under', '', 'r_bare')"));
        routes.push(format!("('g_{below}', '{id}', 'under', '', 'r_bare')"));
        routes.push(format!("('g_{below}', '{id}', 'under_gone', '', 'r_bare')"));
    }
    format!(
        "INSERT INTO docs VALUES {}; INSERT INTO doc_shares VALUES {}; INSERT INTO doc_routes VALUES {};",
        docs.join(", "),
        shares.join(", "),
        routes.join(", ")
    )
}

fn docs() -> Vec<String> {
    ANCESTORS.iter().flat_map(|(id, ..)| [id.to_string(), format!("t_{}", &id[2..]), format!("g_{}", &id[2..])]).collect()
}

fn install(db: &mut Client, tag: &str, form: Form) -> Installed {
    let (rows, auth) = (format!("demesne_and_head_{tag}_rows"), format!("demesne_and_head_{tag}_auth"));
    let src = spec(&rows, &auth);
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("the spec parses: {e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("the spec validates: {e}"));
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    let definers = demesne_emit_sql::definers_sql(&defs);
    let (whole, stripped) = split::without_partial_heads(&definers);
    assert_eq!(stripped, 2, "each composition's delete judgment keeps the conjunction's head before its tail:\n{definers}");
    let definers = match form {
        Form::HeadAndTail => definers,
        Form::Whole => hoisted::plain(&split::unsplit(&whole)),
    };
    assert_eq!(definers.contains("_rest"), form == Form::HeadAndTail, "judged whole, no judgment calls a tail");
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {rows} CASCADE; DROP SCHEMA IF EXISTS {auth} CASCADE; CREATE SCHEMA {rows}; CREATE SCHEMA {auth};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {rows};
         CREATE TABLE docs (id text PRIMARY KEY, estate_id text, rules_live text[], note text, owner_id text);
         CREATE TABLE doc_shares (member_id text, doc_id text, rule text);
         CREATE TABLE doc_routes (below_id text, above_id text, chain text, field text, route text);
         CREATE TABLE route_hops (route text, doc_id text, rule text, kind text, field text);
         {}
         RESET search_path;",
        data()
    ))
    .expect("fresh schemas and tables");
    for stmt in [definers, rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {:?}", e.as_db_error().map(|d| d.message().to_string())));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {rows}, {auth} TO {CALLER}; GRANT SELECT, DELETE ON {rows}.docs TO {CALLER};")).expect("grants");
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

const RELATIONS: [&str; 2] = ["under", "under_gone"];

fn outcomes(db: &mut Client, at: &Installed) -> BTreeMap<(String, String), Outcome> {
    let mut out = BTreeMap::new();
    for (label, claims, slots) in settings() {
        let mut tx = db.transaction().expect("a transaction");
        as_caller(&mut tx, claims.as_deref(), slots);
        let mut ask = |what: String, sql: String| {
            out.insert((label.to_string(), what), asked(&mut tx, &sql));
        };
        ask("the policy reads".into(), format!("SELECT string_agg(id, ',' ORDER BY id) FROM {}.docs", at.rows));
        ask("the policy deletes".into(), format!("WITH gone AS (DELETE FROM {}.docs RETURNING id) SELECT string_agg(id, ',' ORDER BY id) FROM gone", at.rows));
        for doc in docs() {
            for (access, relation, token) in ["read", "delete"]
                .into_iter()
                .flat_map(|access| RELATIONS.into_iter().flat_map(move |r| ["NULL", "'a-statement'"].map(move |t| (access, r, t))))
            {
                ask(format!("{relation} {doc} {access} {token}"), format!("SELECT {}.doc_composition_{relation}('{doc}', '{access}', {token})::text", at.auth));
            }
        }
        tx.rollback().expect("rollback");
    }
    out
}

fn answered<'o>(got: &'o BTreeMap<(String, String), Outcome>, label: &str, what: &str) -> &'o Outcome {
    got.get(&(label.to_string(), what.to_string())).unwrap_or_else(|| panic!("asked {what} under {label}"))
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_conjunction_s_head_answers_and_raises_as_the_conjunction_judged_whole_does() {
    let mut db = connect();
    let split = install(&mut db, "split", Form::HeadAndTail);
    let whole = install(&mut db, "whole", Form::Whole);
    let (got, want) = (outcomes(&mut db, &split), outcomes(&mut db, &whole));
    split.remove(&mut db);
    whole.remove(&mut db);
    let differ: Vec<_> = got.iter().filter(|(k, v)| want.get(*k) != Some(*v)).map(|(k, v)| (k.clone(), v.clone(), want.get(k).cloned())).collect();
    assert!(differ.is_empty(), "every call answers or raises alike, the conjunction's head kept or not: {differ:#?}");
    let deletes = |label: &'static str| got.iter().filter(move |((l, what), _)| l == label && what.contains(" delete ")).map(|(_, v)| v);
    for (label, answers) in [("as issued", ["true", "false"]), ("first part's claim", ["true", "false"])] {
        for answer in answers {
            assert!(deletes(label).any(|o| o.as_deref() == Ok(answer)), "{label}: some delete judgment answers {answer}");
        }
    }
    assert_eq!(answered(&got, "as issued", "under_gone g_light delete NULL"), &Ok("true".into()), "both parts' light branches admit the whole");
    assert_eq!(answered(&got, "as issued", "under_gone g_lightd delete NULL"), &Ok("true".into()), "the first part's head and the second part's tail admit");
    assert_eq!(answered(&got, "as issued", "under_gone g_heavy delete NULL"), &Ok("true".into()), "the first part's tail and the second part's head admit");
    assert_eq!(answered(&got, "as issued", "under_gone g_none delete NULL"), &Ok("false".into()), "no branch of the first part admits");
    assert_eq!(answered(&got, "first part's claim", "under_gone g_mine delete NULL"), &Ok("true".into()), "a claim and the owner admit in the head");
    let headless = "a claim in a conjunction whose second part has no light branch";
    assert_eq!(answered(&got, headless, "under g_none read NULL"), &Ok("false".into()), "the claim admits the first part, the second part is false");
    for relation in ["under_gone", "under"] {
        let order = answered(&got, "first part unknown, its tail raising, the second part's head raising", &format!("{relation} g_heavy delete NULL"));
        assert!(
            order.as_ref().is_err_and(|e| e.starts_with(SCALAR)),
            "{relation}: a first part the head can't decide is judged to its end before the second part's head is read: {order:?}"
        );
        let second = answered(&got, "first part's head admitting, the second part's head raising", &format!("{relation} g_heavy delete NULL"));
        assert!(second.as_ref().is_err_and(|e| e.starts_with(NOT_JSON)), "{relation}: the second part's head raises once the first admits: {second:?}");
        let control = answered(&got, "first part's head admitting, the second part's slot list not a list", &format!("{relation} g_heavy delete NULL"));
        assert!(control.as_ref().is_err_and(|e| e.starts_with(NOT_A_LIST)), "{relation}: those slots raise in the second part's head: {control:?}");
        let false_first = answered(&got, "first part's head false, its tail raising", &format!("{relation} g_heavy delete NULL"));
        assert!(false_first.as_ref().is_err_and(|e| e.starts_with(SCALAR)), "{relation}: a head that is false reads on into the tail: {false_first:?}");
        let second_tail = answered(&got, "first part's head admitting, the second part's tail raising", &format!("{relation} g_lightd delete NULL"));
        assert!(
            second_tail.as_ref().is_err_and(|e| e.starts_with(SCALAR)),
            "{relation}: a second part its head leaves undecided raises in the tail: {second_tail:?}"
        );
    }
}
