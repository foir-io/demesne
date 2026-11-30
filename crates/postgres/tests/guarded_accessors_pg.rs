use demesne_model::SurfaceExt;
use postgres::{Client, NoTls};
use std::collections::BTreeSet;

const CALLER: &str = "demesne_guard_caller";

struct Schemas {
    rows: String,
    auth: String,
}

fn schemas(tag: &str) -> Schemas {
    Schemas { rows: format!("demesne_guard_{tag}_rows"), auth: format!("demesne_guard_{tag}_auth") }
}

const SHARED: &str = "(mode visibility = \"public\") + owner + grantee:read";

fn spec(at: &Schemas) -> String {
    let object = |name: &str, view: &str| {
        format!(
            "object {name}_doc {{\n  table {name}_docs\n  scoped estate\n  relation owner: member via owner_id\n  relation grantee: member via grant {name}_acl(doc_id, principal_kind, principal_id, access)\n  relation shared: member via edge {name}_shares(member_id, doc_id) key rule\n  permission view = {view} @rls maps select\n  track visibility\n}}\n"
        )
    };
    let apart = format!("some r in tags prefix \"read.s.\" ({SHARED}) + some r in tags prefix \"read.k.\" (shared)");
    let merged = format!("some r in tags prefix \"read.\" ((@element prefix \"read.s.\" and ({SHARED})) + (@element prefix \"read.k.\" and shared))");
    format!(
        "definers schema \"{}\"\ntables schema \"{}\"\ntopology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\n{}{}",
        at.auth,
        at.rows,
        object("apart", &apart),
        object("merged", &merged)
    )
}

const IDS: [&str; 5] = ["d_s", "d_s_private", "d_k", "d_other", "d_none"];
const MEMBERS: [&str; 4] = ["m1", "m2", "m3", "m4"];

fn tables(name: &str) -> String {
    format!(
        "CREATE TABLE {name}_docs (id text PRIMARY KEY, estate_id text, tags text[], owner_id text, visibility text);
         CREATE TABLE {name}_acl (doc_id text, principal_kind text, principal_id text, access text);
         CREATE TABLE {name}_shares (member_id text, doc_id text, rule text);
         INSERT INTO {name}_docs VALUES ('d_s', 'e1', '{{read.s.a}}', 'm1', 'public'), ('d_s_private', 'e1', '{{read.s.b,read.k.b}}', 'm1', 'private'),
           ('d_k', 'e1', '{{read.k.a}}', 'm1', 'public'), ('d_other', 'e1', '{{read.x.a}}', 'm1', 'public'), ('d_none', 'e1', '{{}}', 'm1', 'public');
         INSERT INTO {name}_acl SELECT id, 'member', 'm2', 'read' FROM {name}_docs;
         INSERT INTO {name}_shares VALUES ('m3', 'd_k', 'read.k.a'), ('m3', 'd_s_private', 'read.k.b');"
    )
}

fn install(db: &mut Client, at: &Schemas) -> demesne_syntax::Spec {
    let src = spec(at);
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("the spec parses: {e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("the spec validates: {e}\n{src}"));
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    let Schemas { rows, auth } = at;
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {rows} CASCADE; DROP SCHEMA IF EXISTS {auth} CASCADE; CREATE SCHEMA {rows}; CREATE SCHEMA {auth};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {rows}; {} {} RESET search_path;",
        tables("apart"),
        tables("merged")
    ))
    .expect("fresh schemas, tables and rows");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {rows}, {auth} TO {CALLER}; GRANT SELECT ON ALL TABLES IN SCHEMA {rows} TO {CALLER};")).expect("grants");
    s
}

fn connect() -> Client {
    let url =
        std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the guarded accessor checks against a live Postgres");
    Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL")
}

fn admitted(db: &mut Client, at: &Schemas, (name, id, member): (&str, &str, &str)) -> bool {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller role");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&format!(r#"{{"sub":"{member}","estate_id":"e1"}}"#)]).expect("the claims");
    let n: i64 = tx.query_one(&format!("SELECT count(*) FROM {}.{name}_docs WHERE id = $1", at.rows), &[&id]).expect("the select").get(0);
    tx.rollback().expect("rollback");
    n > 0
}

struct Listing {
    named: BTreeSet<String>,
    conditional: BTreeSet<String>,
}

fn listing(db: &mut Client, at: &Schemas, name: &str, id: &str) -> Listing {
    let rows = db
        .query(&format!("SELECT source, principal_kind, principal_id FROM {}.{name}_docs_accessors_conditional($1)", at.auth), &[&id])
        .unwrap_or_else(|e| panic!("{name}_docs_accessors_conditional: {e}"));
    let mut out = Listing { named: BTreeSet::new(), conditional: BTreeSet::new() };
    for r in rows {
        match r.get::<_, Option<String>>(2) {
            Some(principal) => out.named.insert(format!("{}:{}", r.get::<_, Option<String>>(1).unwrap_or_default(), principal)),
            None => out.conditional.insert(r.get(0)),
        };
    }
    out
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_disjunct_an_element_test_guards_lists_its_readers_as_a_some_of_its_own_would() {
    let (mut db, at) = (connect(), schemas("list"));
    install(&mut db, &at);
    let mut failures = Vec::new();
    for id in IDS {
        let (apart, merged) = (listing(&mut db, &at, "apart", id), listing(&mut db, &at, "merged", id));
        if (&apart.named, &apart.conditional) != (&merged.named, &merged.conditional) {
            failures.push(format!(
                "{id}: apart names {:?} with {:?}, merged names {:?} with {:?}",
                apart.named, apart.conditional, merged.named, merged.conditional
            ));
        }
        for member in MEMBERS {
            let admits = admitted(&mut db, &at, ("merged", id, member));
            if admits != admitted(&mut db, &at, ("apart", id, member)) {
                failures.push(format!("{id}: the two policies disagree on {member}"));
            }
            if admits && !merged.named.contains(&format!("member:{member}")) && merged.conditional.is_empty() {
                failures.push(format!("{id}: RLS admits {member}, whom the merged listing neither names nor covers by a condition"));
            }
        }
    }
    let at_s = listing(&mut db, &at, "merged", "d_s");
    if !(at_s.named.contains("member:m1") && at_s.named.contains("member:m2") && at_s.conditional.contains("mode")) {
        failures.push(format!("d_s: the merged listing names {:?} with {:?}, so the case tests nothing", at_s.named, at_s.conditional));
    }
    for id in ["d_k", "d_other", "d_none"] {
        if listing(&mut db, &at, "merged", id).named.contains("member:m1") {
            failures.push(format!("{id}: a row with no read.s. element names the owner, whom only the guarded disjunct names"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_mode_term_inside_a_some_is_the_column_the_surface_reads_and_sets() {
    let (mut db, at) = (connect(), schemas("mode"));
    let s = install(&mut db, &at);
    let surface = s.conditional_resource_access_surface("merged_doc").expect("the merged object has an access surface");
    assert!(surface.is_read_mode("public"), "{surface:?}");
    db.batch_execute(&format!("SET search_path = {}", at.rows)).expect("search path");
    let mode: String = db.query_one(&surface.mode_sql(), &[&"d_s_private"]).unwrap_or_else(|e| panic!("{}: {e}", surface.mode_sql())).get(0);
    assert_eq!(mode, "private");
    db.execute(&surface.set_visibility_sql(), &[&"public", &"d_s_private"]).unwrap_or_else(|e| panic!("{}: {e}", surface.set_visibility_sql()));
    let mode: String = db.query_one(&surface.mode_sql(), &[&"d_s_private"]).expect("the mode again").get(0);
    db.batch_execute("RESET search_path").expect("reset");
    assert_eq!(mode, "public");
}
