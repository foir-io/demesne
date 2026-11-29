use postgres::{Client, NoTls};
use std::collections::BTreeSet;

const CALLER: &str = "demesne_undecided_caller";
const EXCEPT: &str = "none s in rule_slots(rule) where role = \"except\"";
const REQUIRE: &str = "every s in rule_slots(rule) where role = \"require\"";
const PATH: &str = " slot field from param path trail along (every h in trail_hops(trail) ((@slot(kind, \"claim\") and @slot(rule held rules_held)) + (@slot(kind, \"live\") and @holds_at(note_id, rule slot field for select))))";

struct Variant {
    name: &'static str,
    path: bool,
    view: String,
    slots: &'static [(&'static str, &'static str, &'static str)],
    set: bool,
}

fn plain(name: &'static str, view: impl Into<String>, slots: &'static [(&'static str, &'static str, &'static str)]) -> Variant {
    Variant { name, path: false, view: view.into(), slots, set: false }
}

fn owned(body: &str) -> String {
    format!("some r in rules_live ({REQUIRE} (@slot(kind, \"owner\") and owner) and {EXCEPT} ({body}))")
}

fn variants() -> Vec<Variant> {
    let barred = format!("stood + {}", owned("@slot(kind, \"lend\") and lent"));
    let widened = format!("stood + some r in rules_live ({REQUIRE} ((@slot(kind, \"owner\") and owner) + (@slot(kind, \"lend\") and lent)))");
    let mut out = vec![
        plain("an except on a transient relation", owned("@slot(kind, \"stand\") and stood"), &[("require", "owner", ""), ("except", "stand", "")]),
        plain("an except on a claim test", owned("@slot(kind, \"tier\") and @claim(\"tier\", \"gold\")"), &[("require", "owner", ""), ("except", "tier", "")]),
        Variant {
            set: true,
            ..plain("an except on a transient set", owned("@slot(kind, \"shelf\") and curated"), &[("require", "owner", ""), ("except", "shelf", "")])
        },
        plain("a bare not", "owner and not stood and not @claim(\"tier\", \"gold\")", &[]),
        plain("a bare not inside a some", "some r in rules_live (owner and not stood)", &[]),
        plain("a bare not inside a none", owned("@slot(kind, \"stand\") and owner and not stood"), &[("require", "owner", ""), ("except", "stand", "")]),
        plain("a bare not under another not", "owner and not (owner and not stood)", &[]),
        Variant { set: true, ..plain("a bare not on a transient set", "owner and not curated", &[]) },
        plain("a negated some", "owner and not some r in rules_live (stood)", &[]),
        plain("two negations", "owner and not (owner and not some r in rules_live (stood))", &[]),
        plain(
            "a none under a negated some",
            format!("owner and not some r in rules_live ({EXCEPT} (@slot(kind, \"stand\") and stood))"),
            &[("except", "stand", "")],
        ),
        plain(
            "an every under a negated some",
            format!("owner and not some r in rules_live ({REQUIRE} (@slot(kind, \"stand\") and stood))"),
            &[("require", "stand", "")],
        ),
    ];
    for path in [false, true] {
        let slots: &'static [(&str, &str, &str)] =
            if path { &[("require", "owner", ""), ("except", "lend", "f1")] } else { &[("require", "owner", ""), ("except", "lend", "")] };
        out.push(Variant { name: if path { "a chain that narrows" } else { "a composition that narrows" }, path, view: barred.clone(), slots, set: false });
        let slots: &'static [(&str, &str, &str)] =
            if path { &[("require", "owner", ""), ("require", "lend", "f1")] } else { &[("require", "owner", ""), ("require", "lend", "")] };
        out.push(Variant { name: if path { "a chain that widens" } else { "a composition that widens" }, path, view: widened.clone(), slots, set: false });
    }
    out
}

fn spec(rows: &str, auth: &str, v: &Variant) -> String {
    let (nested, composition) = if v.path { ("  nested 0\n", PATH) } else { ("", "") };
    format!(
        "definers schema \"{auth}\"\ntables schema \"{rows}\"\ntopology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nsubject stand_in {{ anchor estate; reach self; identifies stand_in_for; roles none; transient }}\nsubject curator {{ anchor estate; reach self; identifies curates; roles none; transient set }}\nobject note {{\n  table notes\n  scoped estate\n{nested}  relation owner: member via owner_id\n  relation stood: stand_in via owner_id\n  relation curated: curator via shelf\n  relation lent: member via composition note_lends(borrower_id, lender_id){composition}\n  permission view = {} @rls maps select\n}}\n",
        v.view
    )
}

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the undecided checks against a live Postgres");
    Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL")
}

fn install(db: &mut Client, tag: usize, v: &Variant) -> (Vec<String>, String, String) {
    let (rows, auth) = (format!("demesne_undecided_{tag}_rows"), format!("demesne_undecided_{tag}_auth"));
    let src = spec(&rows, &auth, v);
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("{}: the spec parses: {e}\n{src}", v.name));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("{}: the spec validates: {e}\n{src}", v.name));
    let warned = demesne_emit_sql::validate_warnings(&s).iter().map(ToString::to_string).collect();
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {rows} CASCADE; DROP SCHEMA IF EXISTS {auth} CASCADE; CREATE SCHEMA {rows}; CREATE SCHEMA {auth};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {rows};
         CREATE TABLE notes (id text PRIMARY KEY, estate_id text, owner_id text, shelf text, rules_live text[]);
         CREATE TABLE rule_slots (rule text, role text, kind text, param text);
         CREATE TABLE note_lends (borrower_id text, lender_id text, field text, trail text);
         CREATE TABLE trail_hops (trail text, note_id text, rule text, kind text, field text);
         INSERT INTO notes VALUES ('mine', 'e1', 'ann', 'a', '{{read.x}}'), ('theirs', 'e1', 'bob', 'a', '{{read.x}}');
         INSERT INTO note_lends VALUES ('mine', 'theirs', 'f1', 't1');
         RESET search_path;"
    ))
    .expect("fresh schemas and tables");
    for (role, kind, param) in v.slots {
        db.execute(&format!("INSERT INTO {rows}.rule_slots VALUES ('read.x', $1, $2, $3)"), &[role, kind, param]).expect("a slot");
    }
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("{}: apply: {:?}", v.name, e.as_db_error().map(|d| d.message().to_string())));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {rows}, {auth} TO {CALLER}; GRANT SELECT ON {rows}.notes TO {CALLER};")).expect("grants");
    (warned, rows, auth)
}

fn read(db: &mut Client, rows: &str, claims: &str) -> BTreeSet<String> {
    let mut tx = db.transaction().expect("a transaction");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller role");
    let got = tx.query(&format!("SELECT id FROM {rows}.notes"), &[]).expect("the read").iter().map(|r| r.get(0)).collect();
    tx.rollback().expect("rollback");
    got
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_term_is_named_exactly_where_a_missing_claim_changes_the_answer_and_in_the_direction_it_does() {
    let mut db = connect();
    let (mut neither, mut refusing, mut admitting) = (0, 0, 0);
    for (tag, v) in variants().iter().enumerate() {
        let (warned, rows, auth) = install(&mut db, tag, v);
        let (refuses, admits) = (warned.iter().any(|w| w.contains("so it refuses")), warned.iter().any(|w| w.contains("so it admits")));
        let base = "\"sub\":\"ann\",\"estate_id\":\"e1\",\"rules_held\":[\"read.x\"]";
        let without = read(&mut db, &rows, &format!("{{{base}}}"));
        let matching_nothing = read(&mut db, &rows, &format!("{{{base},\"stand_in_for\":\"\",\"tier\":\"\",\"curates\":[]}}"));
        let matching = read(&mut db, &rows, &format!("{{{base},\"stand_in_for\":\"ann\",\"tier\":\"gold\",\"curates\":[\"a\"]}}"));
        let seen = format!("{}: warned {warned:?}; without the claims {without:?}, matching nothing {matching_nothing:?}, matching {matching:?}", v.name);
        assert_eq!(refuses, without != matching_nothing, "named as refusing exactly where a missing claim refuses what one matching nothing admits: {seen}");
        if refuses {
            assert!(without.is_subset(&matching_nothing), "an undecided term that counts as holding only ever refuses: {seen}");
        }
        let opened = without == matching_nothing && matching.is_subset(&without) && matching != without;
        assert_eq!(
            admits,
            opened && !v.set,
            "named as admitting exactly where a missing claim is read as one matching nothing and a matching claim would refuse: {seen}"
        );
        refusing += usize::from(refuses);
        admitting += usize::from(admits);
        neither += usize::from(!refuses && !admits);
        db.batch_execute(&format!("DROP SCHEMA {rows} CASCADE; DROP SCHEMA {auth} CASCADE;")).expect("drop the schemas");
    }
    assert!(
        neither >= 2 && refusing >= 2 && admitting >= 2,
        "the grid names terms in both directions and leaves others: {neither} neither, {refusing} refusing, {admitting} admitting"
    );
    eprintln!("undecided grid: {neither} variants named neither way, {refusing} as refusing, {admitting} as admitting");
}
