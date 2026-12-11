//! The grid encodes two sentences of GUIDE.md. "An ancestor is judged by its own rule, with the compositions in it cut: the chain's
//! own where it widens the rule, because the closure holds a route on through the ancestor, and every other composition term as a
//! bound would." And: "a composition under `not` or inside `none` is followed by the upper bound, so what cannot be followed bars, and
//! so does what cannot be decided."

use postgres::{Client, NoTls};
use std::collections::BTreeSet;

const ROWS: &str = "demesne_reached_rows";
const AUTH: &str = "demesne_reached_auth";
const CALLER: &str = "demesne_reached_caller";
const RULE: &str = "(owner + lent) and not (@row(kind, \"gate\") and follow)";
const CALLERS: [(&str, &str); 3] = [("ann", "e1"), ("bob", "e1"), ("cat", "e2")];

struct Doc {
    id: &'static str,
    estate: &'static str,
    owner: &'static str,
    gate: bool,
}

const fn doc(id: &'static str, estate: &'static str, owner: &'static str, gate: bool) -> Doc {
    Doc { id, estate, owner, gate }
}

const DOCS: [Doc; 12] = [
    doc("gate_on_a_lending_row", "e1", "ann", true),
    doc("lends_from_ann", "e1", "bob", false),
    doc("ann_lends", "e1", "ann", false),
    doc("gate_on_an_owned_row", "e1", "ann", true),
    doc("owned_by_ann", "e1", "ann", false),
    doc("gate_on_a_row_lending_nothing", "e1", "ann", true),
    doc("lends_nothing", "e1", "bob", false),
    doc("gate_on_a_far_row", "e1", "ann", true),
    doc("far", "e2", "cat", false),
    doc("gate_following_nothing", "e1", "ann", true),
    doc("plain_on_a_lending_row", "e1", "ann", false),
    doc("bobs_gate_on_a_lending_row", "e1", "bob", true),
];

const FOLLOWS: [(&str, &str); 6] = [
    ("gate_on_a_lending_row", "lends_from_ann"),
    ("gate_on_an_owned_row", "owned_by_ann"),
    ("gate_on_a_row_lending_nothing", "lends_nothing"),
    ("gate_on_a_far_row", "far"),
    ("plain_on_a_lending_row", "lends_from_ann"),
    ("bobs_gate_on_a_lending_row", "lends_from_ann"),
];

const LENDS: [(&str, &str); 1] = [("lends_from_ann", "ann_lends")];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Rel {
    Follow,
    Lent,
}

enum Rule {
    Owner,
    Gate,
    Composition(Rel),
    And(Vec<Rule>),
    Or(Vec<Rule>),
    Not(Box<Rule>),
}

fn rule() -> Rule {
    Rule::And(vec![Rule::Or(vec![Rule::Owner, Rule::Composition(Rel::Lent)]), Rule::Not(Box::new(Rule::And(vec![Rule::Gate, Rule::Composition(Rel::Follow)])))])
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Bound {
    Lower,
    Upper,
}

impl Bound {
    fn flipped(self) -> Bound {
        match self {
            Bound::Lower => Bound::Upper,
            Bound::Upper => Bound::Lower,
        }
    }
}

#[derive(Clone, Copy)]
enum Judged {
    AtTheRow,
    Reached { through: Rel, bound: Bound },
}

fn by_id(id: &str) -> &'static Doc {
    DOCS.iter().find(|d| d.id == id).unwrap_or_else(|| panic!("no doc {id}"))
}

fn reached(rel: Rel, id: &str) -> Vec<&'static Doc> {
    let table: &[(&str, &str)] = match rel {
        Rel::Follow => &FOLLOWS,
        Rel::Lent => &LENDS,
    };
    table.iter().filter(|(child, _)| *child == id).map(|(_, parent)| by_id(parent)).collect()
}

fn holds(r: &Rule, (who, estate): (&str, &str), row: &Doc, judged: Judged, at: Bound) -> bool {
    match r {
        Rule::Owner => row.owner == who,
        Rule::Gate => row.gate,
        Rule::Composition(rel) => match judged {
            Judged::AtTheRow => reached(*rel, row.id).into_iter().any(|a| admits((who, estate), a, Judged::Reached { through: *rel, bound: at })),
            Judged::Reached { through, bound } if through == *rel && at == bound => false,
            Judged::Reached { .. } => at == Bound::Upper,
        },
        Rule::And(kids) => kids.iter().all(|k| holds(k, (who, estate), row, judged, at)),
        Rule::Or(kids) => kids.iter().any(|k| holds(k, (who, estate), row, judged, at)),
        Rule::Not(k) => !holds(k, (who, estate), row, judged, at.flipped()),
    }
}

fn admits((who, estate): (&str, &str), row: &Doc, judged: Judged) -> bool {
    let root = match judged {
        Judged::AtTheRow => Bound::Lower,
        Judged::Reached { bound, .. } => bound,
    };
    row.estate == estate && holds(&rule(), (who, estate), row, judged, root)
}

fn install(db: &mut Client) {
    let spec = format!(
        "definers schema \"{AUTH}\"\ntables schema \"{ROWS}\"\ntopology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none; binds owner }}\nobject doc {{\n  table docs\n  scoped estate\n  relation owner: member via owner_id\n  relation follow: member via composition doc_follows(child_id, parent_id)\n  relation lent: member via composition doc_lends(child_id, parent_id)\n  permission view = {RULE} @rls maps select\n  permission edit = {RULE} @rls maps update blind\n}}\n"
    );
    let s = demesne_syntax::parse(&spec).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {ROWS} CASCADE; DROP SCHEMA IF EXISTS {AUTH} CASCADE; CREATE SCHEMA {ROWS}; CREATE SCHEMA {AUTH};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {ROWS};
         CREATE TABLE docs (id text PRIMARY KEY, estate_id text, owner_id text, kind text);
         CREATE TABLE doc_follows (child_id text, parent_id text);
         CREATE TABLE doc_lends (child_id text, parent_id text);"
    ))
    .expect("fresh schemas and tables");
    for d in &DOCS {
        let kind = if d.gate { "gate" } else { "plain" };
        db.execute("INSERT INTO docs VALUES ($1, $2, $3, $4)", &[&d.id, &d.estate, &d.owner, &kind]).expect("a doc");
    }
    for (child, parent) in FOLLOWS {
        db.execute("INSERT INTO doc_follows VALUES ($1, $2)", &[&child, &parent]).expect("a follow");
    }
    for (child, parent) in LENDS {
        db.execute("INSERT INTO doc_lends VALUES ($1, $2)", &[&child, &parent]).expect("a lend");
    }
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER}; GRANT SELECT, UPDATE ON ALL TABLES IN SCHEMA {ROWS} TO {CALLER};"))
        .expect("grants");
}

fn answered(db: &mut Client, (who, estate): (&str, &str), statement: &str) -> BTreeSet<String> {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller role");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&format!("{{\"sub\":\"{who}\",\"estate_id\":\"{estate}\"}}")]).expect("the claims");
    let ids = tx.query(statement, &[]).expect("the statement").iter().map(|r| r.get(0)).collect();
    tx.rollback().expect("rollback");
    ids
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn an_exception_through_a_composition_bars_whoever_the_followed_row_may_admit_through_another() {
    let url =
        std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the reached-row bounds against a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    install(&mut db);
    let ann = CALLERS[0];
    assert!(
        !answered(&mut db, ann, "SELECT id FROM docs").contains("gate_on_a_lending_row"),
        "the row ann's gate follows admits ann through `lent`, so the gate bars ann"
    );
    assert!(answered(&mut db, ann, "SELECT id FROM docs").contains("lends_from_ann"), "ann reads the followed row through `lent`");
    let mut gates = BTreeSet::new();
    for caller in CALLERS {
        let want: BTreeSet<String> = DOCS.iter().filter(|d| admits(caller, d, Judged::AtTheRow)).map(|d| d.id.to_string()).collect();
        for statement in ["SELECT id FROM docs", "UPDATE docs SET kind = kind RETURNING id"] {
            assert_eq!(answered(&mut db, caller, statement), want, "{} by {statement}", caller.0);
        }
        for d in DOCS.iter().filter(|d| d.gate && d.owner == caller.0) {
            gates.insert(want.contains(d.id));
        }
    }
    assert_eq!(gates.len(), 2, "the grid holds gates their owner reads and gates that bar their owner");
    db.batch_execute(&format!("RESET search_path; DROP SCHEMA {ROWS} CASCADE; DROP SCHEMA {AUTH} CASCADE;")).expect("drop the schemas");
}
