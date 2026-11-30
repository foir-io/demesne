use postgres::{Client, NoTls, Transaction};
use std::collections::BTreeSet;

const CALLER: &str = "demesne_across_caller";

fn hops(live: &str, across: Option<&str>) -> String {
    let across = across.map(|hop| format!(" + (@slot(kind, \"across\") and {hop})")).unwrap_or_default();
    format!("(every h in route_hops(route) ((@slot(kind, \"claim\") and @slot(rule held rules_held)) + (@slot(kind, \"live\") and {live}){across}))")
}

fn some(prefix: &str, tree: &str) -> String {
    format!(
        "some r in rules_live prefix \"{prefix}\" held rules_held (every s in rule_slots(rule) where role = \"require\" ((@slot(kind, \"edge\") and shared) + (@slot(kind, \"lend\") and lent) + (@slot(kind, \"tree\") and {tree})) and none s in rule_slots(rule) where role = \"except\" ((@slot(kind, \"edge\") and barred) + (@slot(kind, \"lend\") and lent) + (@slot(kind, \"tree\") and {tree})))"
    )
}

fn spec(rows: &str, auth: &str) -> String {
    let view = some("read.", "under");
    format!(
        "definers schema \"{auth}\"\ntables schema \"{rows}\"\ntopology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject doc {{\n  table docs\n  scoped estate\n  nested 0\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule\n  relation barred: member via edge doc_bars(member_id, doc_id) key rule\n  relation lent: member via composition doc_routes(below_id, above_id) where chain = \"lend\" slot field from param path route along {}\n  relation under: member via composition doc_routes(below_id, above_id) where chain = \"under\" path route along {}\n  relation under_write: member via composition doc_routes(below_id, above_id) where chain = \"under_write\" path route along {}\n  relation under_drop: member via composition doc_routes(below_id, above_id) where chain = \"under_drop\" path route along {}\n  permission view = {view} @rls maps select\n  permission edit = (@claim(\"writes_all\", \"true\") + {}) and {view} @rls maps update blind\n  permission remove = {} and {view} @rls maps delete blind\n}}\n",
        hops("@holds_at(doc_id, rule slot field for select)", Some("@holds_at(doc_id, rule given under for select)")),
        hops("@holds_at(doc_id, rule for select)", Some("@holds_at(doc_id, rule slot field given lent for select)")),
        hops("@holds_at(doc_id, rule for update)", None),
        hops("@holds_at(doc_id, rule for delete)", None),
        some("write.", "under_write"),
        some("delete.", "under_drop"),
    )
}

const SLOTS: [(&str, &str, &str, &str); 11] = [
    ("read.edge", "require", "edge", ""),
    ("write.edge", "require", "edge", ""),
    ("delete.edge", "require", "edge", ""),
    ("read.lend", "require", "lend", "f1"),
    ("read.tree", "require", "tree", ""),
    ("write.tree", "require", "tree", ""),
    ("delete.tree", "require", "tree", ""),
    ("read.lend_unless", "require", "lend", "f1"),
    ("read.lend_unless", "except", "lend", "f2"),
    ("write.unless_tree", "require", "edge", ""),
    ("write.unless_tree", "except", "tree", ""),
];

const RULES: [&str; 9] =
    ["read.edge", "write.edge", "delete.edge", "read.lend", "read.tree", "write.tree", "delete.tree", "read.lend_unless", "write.unless_tree"];

const DOCS: [(&str, &[&str]); 16] = [
    ("team", &["read.edge", "write.edge", "delete.edge"]),
    ("project", &["read.lend", "write.edge", "delete.edge"]),
    ("task", &["read.tree", "write.tree", "delete.tree"]),
    ("whole", &["read.edge"]),
    ("part", &["read.tree"]),
    ("borrower", &["read.lend"]),
    ("lender", &["read.lend_unless", "write.edge"]),
    ("piece", &["read.edge", "write.tree"]),
    ("other", &["read.edge", "write.edge"]),
    ("held_back", &["read.edge", "write.unless_tree"]),
    ("shelf", &["read.edge", "write.edge"]),
    ("box", &["read.edge", "write.tree"]),
    ("item", &["read.edge", "write.tree"]),
    ("top", &["read.edge", "write.edge"]),
    ("mid", &["read.tree", "write.tree"]),
    ("low", &["read.tree", "write.tree"]),
];

const SHARES: [(&str, &str, &str); 29] = [
    ("ann", "team", "read.edge"),
    ("ann", "team", "write.edge"),
    ("ann", "team", "delete.edge"),
    ("ann", "project", "write.edge"),
    ("ann", "project", "delete.edge"),
    ("ann", "whole", "read.edge"),
    ("ann", "lender", "write.edge"),
    ("ann", "piece", "read.edge"),
    ("cat", "team", "read.edge"),
    ("cat", "project", "write.edge"),
    ("dan", "team", "read.edge"),
    ("dan", "team", "write.edge"),
    ("dan", "lender", "write.edge"),
    ("dan", "other", "read.edge"),
    ("dan", "other", "write.edge"),
    ("dan", "piece", "read.edge"),
    ("ann", "held_back", "read.edge"),
    ("ann", "held_back", "write.unless_tree"),
    ("cat", "held_back", "write.unless_tree"),
    ("ann", "shelf", "read.edge"),
    ("ann", "shelf", "write.edge"),
    ("ann", "item", "read.edge"),
    ("cat", "shelf", "read.edge"),
    ("cat", "shelf", "write.edge"),
    ("cat", "box", "read.edge"),
    ("cat", "item", "read.edge"),
    ("bob", "box", "read.edge"),
    ("ann", "top", "read.edge"),
    ("ann", "top", "write.edge"),
];

type Hop = (&'static str, &'static str, &'static str, &'static str);

const ROUTES: [(&str, &str, &str, &str, &[Hop]); 21] = [
    ("project", "team", "lend", "f1", &[]),
    ("task", "project", "under", "", &[]),
    ("task", "team", "under", "", &[("project", "read.lend", "across", "f1")]),
    ("task", "project", "under_write", "", &[]),
    ("task", "project", "under_drop", "", &[]),
    ("part", "whole", "under", "", &[]),
    ("borrower", "part", "lend", "f1", &[]),
    ("borrower", "whole", "lend", "f1", &[("part", "read.tree", "across", "")]),
    ("lender", "team", "lend", "f1", &[]),
    ("lender", "other", "lend", "f2", &[]),
    ("piece", "lender", "under_write", "", &[]),
    ("held_back", "project", "under_write", "", &[]),
    ("item", "box", "under_write", "", &[]),
    ("box", "shelf", "under_write", "", &[]),
    ("item", "shelf", "under_write", "", &[("box", "write.tree", "live", "")]),
    ("mid", "top", "under", "", &[]),
    ("low", "mid", "under", "", &[]),
    ("low", "top", "under", "", &[("mid", "read.tree", "live", "")]),
    ("mid", "top", "under_write", "", &[]),
    ("low", "mid", "under_write", "", &[]),
    ("low", "top", "under_write", "", &[("mid", "write.tree", "live", "")]),
];

struct Installed {
    rows: String,
    auth: String,
}

fn install(db: &mut Client, tag: &str) -> Installed {
    let (rows, auth) = (format!("demesne_across_{tag}_rows"), format!("demesne_across_{tag}_auth"));
    let src = spec(&rows, &auth);
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("the spec parses: {e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("the spec validates: {e}"));
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    assert_eq!(rls.unsupported, [] as [String; 0]);
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {rows} CASCADE; DROP SCHEMA IF EXISTS {auth} CASCADE; CREATE SCHEMA {rows}; CREATE SCHEMA {auth};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {rows};
         CREATE TABLE docs (id text PRIMARY KEY, estate_id text, rules_live text[], note text);
         CREATE TABLE rule_slots (rule text, role text, kind text, param text);
         CREATE TABLE doc_shares (member_id text, doc_id text, rule text);
         CREATE TABLE doc_bars (member_id text, doc_id text, rule text);
         CREATE TABLE doc_routes (below_id text, above_id text, chain text, field text, route text);
         CREATE TABLE route_hops (route text, doc_id text, rule text, kind text, field text);
         RESET search_path;"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {:?}", e.as_db_error().map(|d| (d.message(), d.where_()))));
    }
    db.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA {rows}, {auth} TO {CALLER}; GRANT SELECT, UPDATE, DELETE ON {rows}.docs TO {CALLER}; SET search_path = {rows};"
    ))
    .expect("grants");
    for (id, rules) in DOCS {
        let rules: Vec<String> = rules.iter().map(ToString::to_string).collect();
        db.execute("INSERT INTO docs VALUES ($1, 'e1', $2, 'first')", &[&id, &rules]).expect("a doc");
    }
    for (rule, role, kind, param) in SLOTS {
        db.execute("INSERT INTO rule_slots VALUES ($1, $2, $3, $4)", &[&rule, &role, &kind, &param]).expect("a slot");
    }
    for (who, at, rule) in SHARES {
        db.execute("INSERT INTO doc_shares VALUES ($1, $2, $3)", &[&who, &at, &rule]).expect("a share");
    }
    for (below, above, chain, field, hops) in ROUTES {
        let route = format!("{chain}:{below}:{above}:{field}");
        db.execute("INSERT INTO doc_routes VALUES ($1, $2, $3, $4, $5)", &[&below, &above, &chain, &field, &route]).expect("a route");
        for (at, rule, kind, field) in hops {
            db.execute("INSERT INTO route_hops VALUES ($1, $2, $3, $4, $5)", &[&route, at, rule, kind, field]).expect("a hop");
        }
    }
    Installed { rows, auth }
}

fn claims(tx: &mut Transaction<'_>, who: &str) {
    let held: Vec<String> = RULES.iter().map(|r| format!("\"{r}\"")).collect();
    let claims = format!("{{\"sub\":\"{who}\",\"estate_id\":\"e1\",\"rules_held\":[{}]}}", held.join(","));
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
}

fn reached(db: &mut Client, who: &str, op: &str) -> BTreeSet<String> {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller role");
    claims(&mut tx, who);
    let sql = match op {
        "select" => "SELECT id FROM docs",
        "update" => "UPDATE docs SET note = 'second' RETURNING id",
        _ => "DELETE FROM docs RETURNING id",
    };
    let got = tx.query(sql, &[]).unwrap_or_else(|e| panic!("{sql}: {e}")).iter().map(|r| r.get(0)).collect();
    tx.rollback().expect("rollback");
    got
}

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the checks against a live Postgres");
    Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL")
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(ToString::to_string).collect()
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_chain_reads_and_changes_across_the_other_kind_of_chain_as_the_rule_says() {
    let mut db = connect();
    let at = install(&mut db, "grid");
    let want: [(&str, &str, &[&str]); 12] = [
        ("ann", "select", &["borrower", "held_back", "item", "lender", "low", "mid", "part", "piece", "project", "shelf", "task", "team", "top", "whole"]),
        ("ann", "update", &["lender", "low", "mid", "piece", "project", "shelf", "task", "team", "top"]),
        ("ann", "delete", &["project", "task", "team"]),
        ("bob", "select", &["box"]),
        ("bob", "update", &[]),
        ("bob", "delete", &[]),
        ("cat", "select", &["box", "item", "lender", "project", "shelf", "task", "team"]),
        ("cat", "update", &["box", "item", "shelf"]),
        ("cat", "delete", &[]),
        ("dan", "select", &["other", "piece", "project", "task", "team"]),
        ("dan", "update", &["other", "team"]),
        ("dan", "delete", &[]),
    ];
    for (who, op, docs) in want {
        assert_eq!(reached(&mut db, who, op), set(docs), "{op} by {who}");
    }
    for (who, op, id, why) in [
        ("ann", "select", "task", "a tree's route passes a hop its borrow confers, taken as followed there"),
        ("ann", "select", "borrower", "a borrow's route passes a hop its tree confers, taken as followed there"),
        ("ann", "update", "task", "the ancestor a write tree reaches is read through its borrow, as a change reads it"),
        ("ann", "delete", "task", "and so for a delete tree"),
        ("ann", "update", "piece", "an exception through a borrow at the ancestor is followed, and does not reach the caller"),
        ("cat", "update", "item", "a middle hop of a write tree is read by the caller as a change reads it"),
        ("ann", "update", "low", "a middle hop read only through its own tree is read through it, as a change reads it"),
    ] {
        assert!(reached(&mut db, who, op).contains(id), "{who} may {op} {id}: {why}");
    }
    for (who, op, id, why) in [
        ("cat", "update", "task", "the ancestor's read part borrows for writing, and the caller does not write what it borrows from"),
        ("dan", "update", "piece", "the exception through a borrow at the ancestor reaches the caller"),
        ("dan", "update", "task", "the caller may not change the ancestor"),
        ("ann", "update", "held_back", "an exception through a write tree bars a caller who changes the ancestor through its borrow"),
        ("ann", "update", "item", "a middle hop of a write tree is changed only by one who reads it as a change reads it"),
    ] {
        assert!(!reached(&mut db, who, op).contains(id), "{who} may not {op} {id}: {why}");
    }
    db.batch_execute(&format!("RESET search_path; DROP SCHEMA {} CASCADE; DROP SCHEMA {} CASCADE;", at.rows, at.auth)).expect("drop the schemas");
}
