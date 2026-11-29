use postgres::{Client, NoTls, Transaction};

const CALLER: &str = "demesne_memo_caller";
const ANN: &str = "{\"sub\":\"ann\",\"estate_id\":\"e1\",\"rules_held\":[\"read.own\",\"read.lend\"]}";
const BOB: &str = "{\"sub\":\"bob\",\"estate_id\":\"e1\",\"rules_held\":[\"read.own\",\"read.lend\"]}";
const SLOTS: &str = "{\"read.own\":[{\"role\":\"require\",\"kind\":\"owner\",\"param\":\"\"},{\"role\":\"require\",\"kind\":\"edge\",\"param\":\"\"}],\"read.lend\":[{\"role\":\"require\",\"kind\":\"lend\",\"param\":\"f1\"}]}";
const NOBODY: &str =
    "{\"read.own\":[{\"role\":\"require\",\"kind\":\"nobody\",\"param\":\"\"}],\"read.lend\":[{\"role\":\"require\",\"kind\":\"lend\",\"param\":\"f1\"}]}";

struct Installed {
    rows: String,
    auth: String,
}

fn spec(rows: &str, auth: &str) -> String {
    format!(
        "definers schema \"{auth}\"\ntables schema \"{rows}\"\ntopology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject doc {{\n  table docs\n  scoped estate\n  nested 0\n  relation owner: member via owner_id\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule\n  relation lent: member via composition doc_lends(borrower_id, lender_id) slot field from param path trail along (every h in trail_hops(trail) ((@slot(kind, \"claim\") and @slot(rule held rules_held)) + (@slot(kind, \"live\") and @holds_at(doc_id, rule slot field for select))))\n  permission view = some r in rules_live prefix \"read.\" held rules_held (every s in setting rule_slots where role = \"require\" nonempty ((@slot(kind, \"owner\") and owner) + (@slot(kind, \"edge\") and shared) + (@slot(kind, \"lend\") and lent))) @rls maps select\n}}\n"
    )
}

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the memo checks against a live Postgres");
    Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL")
}

fn install(db: &mut Client, tag: &str, borrowers: usize, ancestors: usize) -> Installed {
    let (rows, auth) = (format!("demesne_memo_{tag}_rows"), format!("demesne_memo_{tag}_auth"));
    let src = spec(&rows, &auth);
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("the spec parses: {e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("the spec validates: {e}"));
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {rows} CASCADE; DROP SCHEMA IF EXISTS {auth} CASCADE; CREATE SCHEMA {rows}; CREATE SCHEMA {auth};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {rows};
         CREATE TABLE docs (id text PRIMARY KEY, estate_id text, owner_id text, rules_live text[]);
         CREATE TABLE doc_shares (member_id text, doc_id text, rule text);
         CREATE TABLE doc_lends (borrower_id text, lender_id text, field text, trail text);
         CREATE TABLE trail_hops (trail text, doc_id text, rule text, kind text, field text);
         INSERT INTO docs SELECT 'ancestor-' || lpad(g::text, 12, '0'), 'e1', 'ann', '{{read.own}}' FROM generate_series(1, {ancestors}) g;
         INSERT INTO doc_shares SELECT 'ann', 'ancestor-' || lpad(g::text, 12, '0'), 'read.own' FROM generate_series(1, {ancestors}) g;
         INSERT INTO docs SELECT 'd' || lpad(g::text, 6, '0'), 'e1', 'zed', '{{read.lend}}' FROM generate_series(1, {borrowers}) g;
         INSERT INTO doc_lends SELECT 'd' || lpad(g::text, 6, '0'), 'ancestor-' || lpad((1 + g % {ancestors})::text, 12, '0'), 'f1', 't' || g FROM generate_series(1, {borrowers}) g;
         ANALYZE docs; ANALYZE doc_lends;
         RESET search_path;"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {:?}", e.as_db_error().map(|d| d.message().to_string())));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {rows}, {auth} TO {CALLER}; GRANT SELECT ON {rows}.docs TO {CALLER};")).expect("grants");
    Installed { rows, auth }
}

impl Installed {
    fn remove(self, db: &mut Client) {
        db.batch_execute(&format!("DROP SCHEMA {} CASCADE; DROP SCHEMA {} CASCADE;", self.rows, self.auth)).expect("drop the schemas");
    }

    fn memo(&self) -> String {
        format!("demesne.{}.doc_composition_lent.memo", self.auth)
    }
}

fn as_caller(tx: &mut Transaction<'_>, claims: &str, slots: &str) {
    tx.execute("SELECT set_config('request.jwt.claims', $1, true), set_config('request.rule_slots', $2, true)", &[&claims, &slots]).expect("the claims");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller role");
}

fn count(tx: &mut Transaction<'_>, sql: &str) -> i64 {
    tx.query_one(sql, &[]).unwrap_or_else(|e| panic!("{sql}: {e}")).get(0)
}

fn read(db: &mut Client, at: &Installed, claims: &str) -> i64 {
    let mut tx = db.transaction().expect("a transaction");
    as_caller(&mut tx, claims, SLOTS);
    let n = count(&mut tx, &format!("SELECT count(*) FROM {}.docs", at.rows));
    tx.rollback().expect("rollback");
    n
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn the_memo_is_never_run_by_a_parallel_worker_and_a_forced_parallel_plan_answers_alike() {
    let mut db = connect();
    let at = install(&mut db, "parallel", 2000, 4);
    let unsafe_only: Vec<(String, String)> = db
        .query("SELECT p.proname::text, p.proparallel::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = $1 AND p.proname LIKE 'doc\\_composition\\_%'", &[&at.auth])
        .expect("the labels")
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    assert!(!unsafe_only.is_empty() && unsafe_only.iter().all(|(_, label)| label == "u"), "every composition is parallel unsafe: {unsafe_only:?}");
    let plain = (read(&mut db, &at, ANN), read(&mut db, &at, BOB));
    db.batch_execute("SET debug_parallel_query = on; SET parallel_setup_cost = 0; SET parallel_tuple_cost = 0; SET min_parallel_table_scan_size = 0; SET max_parallel_workers_per_gather = 4;")
        .expect("force parallel plans");
    let forced = (read(&mut db, &at, ANN), read(&mut db, &at, BOB));
    db.batch_execute("RESET debug_parallel_query; RESET parallel_setup_cost; RESET parallel_tuple_cost; RESET min_parallel_table_scan_size; RESET max_parallel_workers_per_gather;")
        .expect("reset");
    assert_eq!(plain, (2004, 0), "ann reads every borrower and her own ancestors, bob nothing");
    assert_eq!(forced, plain, "a forced parallel plan answers alike");
    at.remove(&mut db);
}

fn settings_memory(tx: &mut Transaction<'_>) -> i64 {
    tx.batch_execute("RESET ROLE").expect("the connecting role reads the memory contexts");
    let bytes = count(tx, "SELECT total_bytes FROM pg_backend_memory_contexts WHERE name = 'GUCMemoryContext'");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller role");
    bytes
}

fn memo_bytes(tx: &mut Transaction<'_>, at: &Installed) -> i64 {
    let names: Vec<String> = [at.memo(), format!("{}_head", at.memo())].into_iter().chain((0..8).map(|slot| format!("{}_{slot}", at.memo()))).collect();
    let reads: Vec<String> = names.iter().map(|name| format!("coalesce(length(current_setting('{name}', true)), 0)")).collect();
    count(tx, &format!("SELECT ({})::bigint", reads.join(" + ")))
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn the_memo_holds_a_fixed_set_of_settings_and_a_bounded_map_however_many_statements_run() {
    let mut db = connect();
    let at = install(&mut db, "bounded", 30, 3);
    let mut tx = db.transaction().expect("a transaction");
    as_caller(&mut tx, ANN, SLOTS);
    let mut seen = Vec::new();
    for statements in [100, 10_000] {
        tx.batch_execute(&format!("DO $$ BEGIN FOR i IN 1..{statements} LOOP PERFORM count(*) FROM {}.docs; END LOOP; END $$;", at.rows))
            .expect("the statements");
        seen.push((settings_memory(&mut tx), memo_bytes(&mut tx, &at)));
    }
    tx.rollback().expect("rollback");
    assert_eq!(seen[0].0, seen[1].0, "the bytes the settings hold, after 100 and after 10,000 statements in one transaction: {seen:?}");
    assert!(seen[0].1.abs_diff(seen[1].1) <= 8, "the memo's length moves only with the statement time's text: {seen:?}");
    assert!(seen[1].1 > 0, "the memo was written: {seen:?}");
    let mut per_session = Vec::new();
    for round in 0..10_000 {
        let mut tx = db.transaction().expect("a transaction");
        as_caller(&mut tx, ANN, SLOTS);
        count(&mut tx, &format!("SELECT count(*) FROM {}.docs", at.rows));
        if round == 99 || round == 9_999 {
            per_session.push((settings_memory(&mut tx), memo_bytes(&mut tx, &at)));
        }
        tx.rollback().expect("rollback");
    }
    assert_eq!(per_session[0].0, per_session[1].0, "the bytes the settings hold, after 100 and after 10,000 transactions in one session: {per_session:?}");
    assert!(per_session[0].1.abs_diff(per_session[1].1) <= 8, "the memo's length moves only with the statement time's text: {per_session:?}");
    at.remove(&mut db);
    let wide = install(&mut db, "wide", 4000, 4000);
    let mut tx = db.transaction().expect("a transaction");
    as_caller(&mut tx, ANN, SLOTS);
    assert_eq!(count(&mut tx, &format!("SELECT count(*) FROM {}.docs", wide.rows)), 8000);
    let capped = memo_bytes(&mut tx, &wide);
    tx.rollback().expect("rollback");
    assert!(
        capped > 0 && capped < 8_000,
        "a statement over 4000 ancestors, whose entries would take some 230 KB, keeps its map within the cap: {capped} bytes"
    );
    wide.remove(&mut db);
}

fn switching(db: &mut Client, at: &Installed, switch: &str) -> i64 {
    let mut tx = db.transaction().expect("a transaction");
    as_caller(&mut tx, ANN, SLOTS);
    let n = count(&mut tx, &format!("SELECT count(*) FROM (SELECT id, {switch} FROM {}.docs WHERE id LIKE 'd%') AS read_through", at.rows));
    tx.rollback().expect("rollback");
    n
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn every_input_the_judgment_reads_is_in_the_key_so_a_change_within_a_statement_counts() {
    let mut db = connect();
    let at = install(&mut db, "key", 40, 1);
    assert_eq!(switching(&mut db, &at, "1"), 40, "ann reads every borrower through the one ancestor");
    assert_eq!(
        switching(&mut db, &at, &format!("set_config('request.jwt.claims', '{BOB}', true)")),
        1,
        "after the first row the claims are bob's, and bob reads no ancestor"
    );
    assert_eq!(
        switching(&mut db, &at, &format!("set_config('request.rule_slots', '{NOBODY}', true)")),
        1,
        "after the first row the ancestor's rule requires a slot nobody fills"
    );
    let forged = format!(
        "set_config('demesne.{0}.doc_shared_keyed.own', 'bob', true), set_config('demesne.{0}.doc_shared_keyed.seen', current_setting('request.jwt.claims'), true)",
        at.auth
    );
    assert_eq!(switching(&mut db, &at, &forged), 40, "a binding setting changes no answer the rule asks, since the rule asks only for the caller's own claim");
    at.remove(&mut db);
}

fn borrowers_read(tx: &mut Transaction<'_>, at: &Installed) -> i64 {
    count(tx, &format!("SELECT count(*) FROM {}.docs WHERE id LIKE 'd%'", at.rows))
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_change_between_statements_counts_after_every_slot_has_been_taken_and_given_again() {
    let mut db = connect();
    let at = install(&mut db, "rotation", 30, 1);
    let mut tx = db.transaction().expect("a transaction");
    as_caller(&mut tx, ANN, SLOTS);
    for _ in 0..9 {
        assert_eq!(borrowers_read(&mut tx, &at), 30, "ann reads every borrower while she reads the ancestor");
    }
    tx.batch_execute(&format!("RESET ROLE; DELETE FROM {}.doc_shares; SET LOCAL ROLE {CALLER};", at.rows)).expect("the ancestor's share goes");
    for statement in 0..9 {
        assert_eq!(borrowers_read(&mut tx, &at), 0, "statement {statement} after the change: a slot given to a new statement holds nothing of the one before");
    }
    tx.rollback().expect("rollback");
    at.remove(&mut db);
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_statement_whose_ancestors_are_never_shared_stops_asking_the_memo_and_one_that_shares_keeps_it() {
    let mut db = connect();
    for (tag, ancestors, state) in [("shares", 3, "+"), ("never", 500, "-")] {
        let at = install(&mut db, tag, 500, ancestors);
        let mut tx = db.transaction().expect("a transaction");
        as_caller(&mut tx, ANN, SLOTS);
        assert_eq!(borrowers_read(&mut tx, &at), 500);
        let dir: String = tx.query_one(&format!("SELECT coalesce(current_setting('{}', true), '')", at.memo()), &[]).expect("the directory").get(0);
        let marks: Vec<(char, char)> = dir
            .split('\u{2}')
            .filter_map(|before| before.chars().rev().take(2).collect::<Vec<_>>().try_into().ok().map(|[s, d]: [char; 2]| (d, s)))
            .filter(|(_, s)| *s == '+' || *s == '-')
            .collect();
        let [(slot, mark)] = marks[..] else { panic!("{tag}: one token in {dir:?}") };
        let held: String = tx.query_one(&format!("SELECT coalesce(current_setting('{}_{slot}', true), '')", at.memo()), &[]).expect("the slot").get(0);
        tx.rollback().expect("rollback");
        assert_eq!(mark.to_string(), state, "{tag}: the statement's one token is marked {state} in {dir:?}");
        assert_eq!(held.is_empty(), state == "-", "{tag}: a token that stopped keeps nothing, one that shares keeps its answers: {} bytes", held.len());
        at.remove(&mut db);
    }
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_change_between_the_statements_one_function_runs_counts() {
    let mut db = connect();
    let at = install(&mut db, "inner", 30, 1);
    db.batch_execute(&format!(
        "CREATE FUNCTION {rows}.reads_around_a_change() RETURNS text LANGUAGE plpgsql AS $$
         DECLARE before_it bigint; after_it bigint;
         BEGIN
           SELECT count(*) INTO before_it FROM {rows}.docs WHERE id LIKE 'd%';
           DELETE FROM {rows}.doc_shares;
           SELECT count(*) INTO after_it FROM {rows}.docs WHERE id LIKE 'd%';
           RETURN before_it || '/' || after_it;
         END $$;
         GRANT DELETE ON {rows}.doc_shares TO {CALLER}; GRANT EXECUTE ON FUNCTION {rows}.reads_around_a_change() TO {CALLER};",
        rows = at.rows
    ))
    .expect("the function");
    let mut tx = db.transaction().expect("a transaction");
    as_caller(&mut tx, ANN, SLOTS);
    let got: String = tx.query_one(&format!("SELECT {}.reads_around_a_change()", at.rows), &[]).expect("one client statement").get(0);
    tx.rollback().expect("rollback");
    assert_eq!(got, "30/0", "within one client statement, the statement after the change reads it");
    at.remove(&mut db);
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn the_form_9_0_0_called_answers_as_the_one_a_policy_calls() {
    let mut db = connect();
    let at = install(&mut db, "earlier", 30, 3);
    for (claims, reads) in [(ANN, true), (BOB, false)] {
        let mut tx = db.transaction().expect("a transaction");
        as_caller(&mut tx, claims, SLOTS);
        let asked = |tx: &mut Transaction<'_>, args: &str| -> Vec<bool> {
            tx.query(
                &format!(
                    "SELECT {}.doc_composition_lent('d' || lpad(g::text, 6, '0'), 'read', 'f1'{args}) IS TRUE FROM generate_series(1, 30) g ORDER BY g",
                    at.auth
                ),
                &[],
            )
            .expect("the composition asked directly")
            .iter()
            .map(|r| r.get(0))
            .collect()
        };
        let earlier = asked(&mut tx, "");
        let without_a_statement = asked(&mut tx, ", NULL");
        let with_one = asked(&mut tx, ", (SELECT gen_random_uuid()::text)");
        tx.rollback().expect("rollback");
        assert_eq!(earlier.len(), 30);
        assert!(earlier.iter().all(|r| *r == reads), "{claims}: the three-argument form answers {reads} for every borrower: {earlier:?}");
        assert_eq!((&earlier, &earlier), (&without_a_statement, &with_one), "{claims}: every form answers alike");
    }
    at.remove(&mut db);
}
