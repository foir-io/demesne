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
type Route = (&'static str, &'static str, &'static str, &'static str, &'static [Hop]);

struct World {
    docs: &'static [(&'static str, &'static [&'static str])],
    shares: &'static [(&'static str, &'static str, &'static str)],
    routes: &'static [Route],
}

const GRID: World = World { docs: &DOCS, shares: &SHARES, routes: &ROUTES };

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kept {
    OncePerStatement,
    EachCallAlone,
}

const ROUTES: [Route; 21] = [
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

fn install(db: &mut Client, tag: &str, world: &World, kept: Kept) -> Installed {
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
    let policies = match kept {
        Kept::OncePerStatement => rls.policy_sql(CALLER),
        Kept::EachCallAlone => rls.policy_sql(CALLER).replace("(SELECT gen_random_uuid()::text)", "NULL"),
    };
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), policies] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {:?}", e.as_db_error().map(|d| (d.message(), d.where_()))));
    }
    db.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA {rows}, {auth} TO {CALLER}; GRANT SELECT, UPDATE, DELETE ON {rows}.docs TO {CALLER}; SET search_path = {rows};"
    ))
    .expect("grants");
    for (id, rules) in world.docs {
        let rules: Vec<String> = rules.iter().map(ToString::to_string).collect();
        db.execute("INSERT INTO docs VALUES ($1, 'e1', $2, 'first')", &[&id, &rules]).expect("a doc");
    }
    for (rule, role, kind, param) in SLOTS {
        db.execute("INSERT INTO rule_slots VALUES ($1, $2, $3, $4)", &[&rule, &role, &kind, &param]).expect("a slot");
    }
    for (who, at, rule) in world.shares {
        db.execute("INSERT INTO doc_shares VALUES ($1, $2, $3)", &[&who, &at, &rule]).expect("a share");
    }
    for (below, above, chain, field, hops) in world.routes {
        let route = format!("{chain}:{below}:{above}:{field}");
        db.execute("INSERT INTO doc_routes VALUES ($1, $2, $3, $4, $5)", &[&below, &above, &chain, &field, &route]).expect("a route");
        for (at, rule, kind, field) in *hops {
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
    let at = install(&mut db, "grid", &GRID, Kept::OncePerStatement);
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

const STATEMENT_DOCS: [(&str, &[&str]); 9] = [
    ("anchor", &["read.edge", "write.edge"]),
    ("top", &["read.edge", "write.edge"]),
    ("team", &["read.edge", "write.edge"]),
    ("mid", &["read.lend", "write.tree"]),
    ("p1", &["read.edge", "write.tree"]),
    ("p2", &["read.edge", "write.tree"]),
    ("p2z", &["read.edge", "write.edge"]),
    ("p3", &["read.edge", "write.tree"]),
    ("p4", &["read.edge", "write.tree"]),
];

const STATEMENT_SHARES: [(&str, &str, &str); 12] = [
    ("ann", "anchor", "read.edge"),
    ("ann", "anchor", "write.edge"),
    ("ann", "top", "read.edge"),
    ("ann", "top", "write.edge"),
    ("ann", "team", "read.edge"),
    ("ann", "team", "write.edge"),
    ("ann", "p1", "read.edge"),
    ("ann", "p2", "read.edge"),
    ("ann", "p2z", "read.edge"),
    ("ann", "p2z", "write.edge"),
    ("ann", "p3", "read.edge"),
    ("ann", "p4", "read.edge"),
];

const STATEMENT_ROUTES: [Route; 10] = [
    ("mid", "team", "lend", "f1", &[]),
    ("mid", "top", "under_write", "", &[]),
    ("p1", "top", "under_write", "", &[("mid", "write.tree", "live", "")]),
    ("p2", "top", "under_write", "", &[("mid", "write.tree", "live", "")]),
    ("p3", "top", "under_write", "", &[("mid", "write.tree", "live", "")]),
    ("p4", "top", "under_write", "", &[("mid", "write.tree", "live", "")]),
    ("p1", "mid", "under_write", "", &[]),
    ("p2", "mid", "under_write", "", &[]),
    ("p3", "mid", "under_write", "", &[]),
    ("p4", "mid", "under_write", "", &[]),
];

const STATEMENT: World = World { docs: &STATEMENT_DOCS, shares: &STATEMENT_SHARES, routes: &STATEMENT_ROUTES };

type Act<'a> = (&'a str, &'a str, &'a str);
type Outcome = Result<BTreeSet<String>, String>;

fn written_by_one_statement(db: &mut Client, at: &Installed, (before, on, then): Act<'_>) -> Outcome {
    let rows = &at.rows;
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!(
        "SET search_path = {rows}; {before}
         CREATE TABLE acts (on_id text, what text);
         INSERT INTO acts VALUES ('{on}', '{}');
         CREATE FUNCTION acted() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = {rows} AS $$
         DECLARE a record;
         BEGIN
           FOR a IN SELECT what FROM acts WHERE on_id = NEW.id LOOP EXECUTE a.what; END LOOP;
           RETURN NEW;
         END $$;
         CREATE TRIGGER acting BEFORE UPDATE ON docs FOR EACH ROW EXECUTE FUNCTION acted();",
        then.replace('\'', "''")
    ))
    .unwrap_or_else(|e| panic!("{on}: {then}: {e}"));
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller role");
    claims(&mut tx, "ann");
    let sql = "UPDATE docs SET note = 'second' WHERE id = 'anchor' OR id LIKE 'p%' RETURNING id";
    let got = tx
        .query(sql, &[])
        .map(|rows| rows.iter().map(|r| r.get(0)).collect())
        .map_err(|e| e.as_db_error().map_or_else(|| e.to_string(), |d| d.message().to_string()));
    tx.rollback().expect("rollback");
    got
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_statement_that_writes_access_the_chain_reads_while_it_writes_the_parts_answers_as_each_call_alone_would() {
    let mut db = connect();
    let kept = install(&mut db, "kept", &STATEMENT, Kept::OncePerStatement);
    let alone = install(&mut db, "alone", &STATEMENT, Kept::EachCallAlone);
    let all = set(&["anchor", "p1", "p2z", "p2", "p3", "p4"]);
    let cases: [(Act<'_>, Outcome); 7] = [
        (("", "p2z", "SELECT 1"), Ok(all.clone())),
        (("", "p2z", "UPDATE docs SET rules_live = '{write.tree}' WHERE id = 'mid'"), Ok(all.clone())),
        (("", "p2z", "DELETE FROM doc_routes WHERE below_id = 'mid' AND chain = 'lend'"), Ok(all.clone())),
        (("", "p2z", "DELETE FROM doc_shares WHERE doc_id = 'team' AND rule = 'write.edge'"), Ok(all.clone())),
        (("", "p2z", "DELETE FROM doc_shares WHERE doc_id = 'top' AND rule = 'write.edge'"), Ok(all.clone())),
        (("", "p2z", "DELETE FROM doc_shares WHERE doc_id IN ('p3', 'p4')"), Ok(all.clone())),
        (
            ("DELETE FROM doc_shares WHERE doc_id = 'team' AND rule = 'write.edge';", "anchor", "INSERT INTO doc_shares VALUES ('ann', 'team', 'write.edge')"),
            Ok(set(&["anchor", "p2z"])),
        ),
    ];
    let mut wrong = Vec::new();
    for (case, want) in cases {
        let (once, each) = (written_by_one_statement(&mut db, &kept, case), written_by_one_statement(&mut db, &alone, case));
        if once != each || once != want {
            wrong.push(format!("{case:?}: kept for the statement {once:?}, each call alone {each:?}, as the access stood {want:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "a statement answers alike whether each judgment is kept for it or asked alone, and as the access stood when it began:\n{}",
        wrong.join("\n")
    );
    let changing: i64 = db
        .query_one(&format!("SELECT count(*) FROM pg_proc WHERE pronamespace = '{}'::regnamespace AND provolatile <> 's'", kept.auth), &[])
        .expect("the functions' volatility")
        .get(0);
    assert_eq!(changing, 0, "every function reads the snapshot its statement began with, so an answer kept for the statement is the one a call alone gives");
    for at in [kept, alone] {
        db.batch_execute(&format!("RESET search_path; DROP SCHEMA {} CASCADE; DROP SCHEMA {} CASCADE;", at.rows, at.auth)).expect("drop the schemas");
    }
}
