//! The grid encodes these sentences of GUIDE.md, "A composition in a `require`": the term asks whether some row the composition's
//! table names for this row admits the caller, each such row judged by its own rule for the operation, its requirement included, with
//! the compositions in it cut as "A chain the read rule does not name" says: "the chain's own where it widens the rule, because the
//! closure holds a route on through the ancestor, and every other composition term as a bound would, false in the lower bound and
//! true in the upper, the reverse under a `not`." The requirement is met by whoever any row the table names admits; a chain of routes
//! is not asked as a chain. And from "What an absent claim leaves undecided": where a term widens a rule, "an undecided answer refuses,
//! as a false one would", "a composition's upper bound count[s] it as holding", and "a row's NULL column leave[s] a term undecided in
//! the same way".

use postgres::{Client, NoTls};
use std::collections::BTreeSet;

const ROWS: &str = "demesne_rqc_rows";
const AUTH: &str = "demesne_rqc_auth";
const CALLER: &str = "demesne_rqc_caller";
const CALLERS: [(&str, &str); 3] = [("ann", "e1"), ("bob", "e1"), ("cat", "e1")];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Rel {
    Follow,
    Lent,
}

#[derive(Clone, Copy)]
enum Rule {
    Owner,
    Shared,
    Kind(&'static str),
    Composition(Rel),
    And(&'static [Rule]),
    Or(&'static [Rule]),
    Not(&'static Rule),
}

use Rule::{And, Composition, Kind, Not, Or, Owner, Shared};

struct Doc {
    id: &'static str,
    estate: &'static str,
    owner: &'static str,
    shared: Option<&'static str>,
    kind: &'static str,
}

const fn doc(id: &'static str, owner: &'static str, shared: Option<&'static str>, kind: &'static str) -> Doc {
    Doc { id, estate: "e1", owner, shared, kind }
}

struct Obj {
    name: &'static str,
    permission: (&'static str, Rule),
    requirement: (&'static str, Rule),
    docs: &'static [Doc],
    follows: &'static [(&'static str, &'static str)],
    lends: &'static [(&'static str, &'static str)],
}

const ANN: Option<&str> = Some("ann");

const CHAIN: Obj = Obj {
    name: "chain",
    permission: ("owner + shared", Or(&[Owner, Shared])),
    requirement: ("owner + follow", Or(&[Owner, Composition(Rel::Follow)])),
    docs: &[
        doc("follows_a_passing_row", "bob", ANN, "plain"),
        doc("anns", "ann", None, "plain"),
        doc("follows_a_failing_row", "bob", ANN, "plain"),
        doc("bobs", "bob", None, "plain"),
        doc("follows_itself", "bob", ANN, "plain"),
        doc("follows_its_follower", "bob", ANN, "plain"),
        doc("anns_follower", "ann", None, "plain"),
        doc("loop_one", "bob", ANN, "plain"),
        doc("loop_two", "bob", ANN, "plain"),
        doc("routed_x", "bob", ANN, "plain"),
        doc("routed_y", "bob", None, "plain"),
        doc("routed_z", "ann", None, "plain"),
        doc("hop_x", "bob", ANN, "plain"),
        doc("hop_y", "bob", ANN, "plain"),
        doc("hop_z", "ann", None, "plain"),
    ],
    follows: &[
        ("follows_a_passing_row", "anns"),
        ("follows_a_failing_row", "bobs"),
        ("follows_itself", "follows_itself"),
        ("follows_its_follower", "anns_follower"),
        ("anns_follower", "follows_its_follower"),
        ("loop_one", "loop_two"),
        ("loop_two", "loop_one"),
        ("routed_x", "routed_y"),
        ("routed_y", "routed_z"),
        ("routed_x", "routed_z"),
        ("hop_x", "hop_y"),
        ("hop_y", "hop_z"),
    ],
    lends: &[],
};

const GATE_REQUIREMENT: Rule =
    Or(&[And(&[Kind("gate"), Not(&Composition(Rel::Follow))]), And(&[Kind("chain"), Or(&[Owner, Composition(Rel::Follow)])]), Kind("plain")]);

const GATE: Obj = Obj {
    name: "gate",
    permission: ("owner + shared", Or(&[Owner, Shared])),
    requirement: ("(@row(kind, \"gate\") and not follow) + (@row(kind, \"chain\") and (owner + follow)) + @row(kind, \"plain\")", GATE_REQUIREMENT),
    docs: &[
        doc("gate_short", "bob", ANN, "gate"),
        doc("chain_short", "bob", ANN, "chain"),
        doc("plain_short", "bob", ANN, "plain"),
        doc("gate_closed", "bob", ANN, "gate"),
        doc("chain_closed", "bob", ANN, "chain"),
        doc("plain_closed", "bob", ANN, "plain"),
        doc("gate_on_plain", "bob", ANN, "gate"),
        doc("plain", "bob", ANN, "plain"),
        doc("gate_alone", "bob", ANN, "gate"),
        doc("gate_on_unshared", "bob", ANN, "gate"),
        doc("unshared", "bob", None, "plain"),
    ],
    follows: &[
        ("gate_short", "chain_short"),
        ("chain_short", "plain_short"),
        ("gate_closed", "chain_closed"),
        ("chain_closed", "plain_closed"),
        ("gate_closed", "plain_closed"),
        ("gate_on_plain", "plain"),
        ("gate_on_unshared", "unshared"),
    ],
    lends: &[],
};

const LENT_IN_PERMISSION: Obj = Obj {
    name: "lentperm",
    permission: ("owner + lent", Or(&[Owner, Composition(Rel::Lent)])),
    requirement: ("(@row(kind, \"gate\") and not follow) + @row(kind, \"plain\")", Or(&[And(&[Kind("gate"), Not(&Composition(Rel::Follow))]), Kind("plain")])),
    docs: &[
        doc("gate", "ann", None, "gate"),
        doc("lends_from_ann", "bob", None, "plain"),
        doc("anns", "ann", None, "plain"),
        doc("gate_on_a_row_lending_nothing", "ann", None, "gate"),
        doc("lends_nothing", "bob", None, "plain"),
        doc("gate_alone", "ann", None, "gate"),
        doc("gate_on_a_far_row", "ann", None, "gate"),
        Doc { id: "far", estate: "e2", owner: "bob", shared: None, kind: "plain" },
    ],
    follows: &[("gate", "lends_from_ann"), ("gate_on_a_row_lending_nothing", "lends_nothing"), ("gate_on_a_far_row", "far")],
    lends: &[("lends_from_ann", "anns")],
};

const LENT_IN_REQUIREMENT: Obj = Obj {
    name: "lentreq",
    permission: ("owner + shared", Or(&[Owner, Shared])),
    requirement: (
        "(@row(kind, \"gate\") and not follow) + (@row(kind, \"lends\") and lent) + @row(kind, \"plain\")",
        Or(&[And(&[Kind("gate"), Not(&Composition(Rel::Follow))]), And(&[Kind("lends"), Composition(Rel::Lent)]), Kind("plain")]),
    ),
    docs: &[
        doc("gate", "bob", ANN, "gate"),
        doc("lends_to_ann", "bob", ANN, "lends"),
        doc("shared_lender", "bob", ANN, "plain"),
        doc("gate_on_a_row_lending_in_vain", "bob", ANN, "gate"),
        doc("lends_in_vain", "bob", ANN, "lends"),
        doc("unshared_lender", "bob", None, "plain"),
        doc("gate_on_an_unshared_row", "bob", ANN, "gate"),
        doc("unshared_lending", "bob", None, "lends"),
        doc("gate_on_a_row_shared_elsewhere", "bob", ANN, "gate"),
        doc("lending_shared_elsewhere", "bob", Some("cat"), "lends"),
    ],
    follows: &[
        ("gate", "lends_to_ann"),
        ("gate_on_a_row_lending_in_vain", "lends_in_vain"),
        ("gate_on_an_unshared_row", "unshared_lending"),
        ("gate_on_a_row_shared_elsewhere", "lending_shared_elsewhere"),
    ],
    lends: &[
        ("lends_to_ann", "shared_lender"),
        ("lends_in_vain", "unshared_lender"),
        ("unshared_lending", "shared_lender"),
        ("lending_shared_elsewhere", "shared_lender"),
    ],
};

const OBJECTS: [&Obj; 4] = [&CHAIN, &GATE, &LENT_IN_PERMISSION, &LENT_IN_REQUIREMENT];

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

fn routes(o: &Obj, rel: Rel, id: &str) -> Vec<&'static Doc> {
    let table = match rel {
        Rel::Follow => o.follows,
        Rel::Lent => o.lends,
    };
    table
        .iter()
        .filter(|(child, _)| *child == id)
        .map(|(_, parent)| o.docs.iter().find(|d| d.id == *parent).unwrap_or_else(|| panic!("{}: no doc {parent}", o.name)))
        .collect()
}

fn all_of(values: impl Iterator<Item = Option<bool>>) -> Option<bool> {
    let values: Vec<Option<bool>> = values.collect();
    if values.contains(&Some(false)) {
        Some(false)
    } else if values.contains(&None) {
        None
    } else {
        Some(true)
    }
}

fn any_of(values: impl Iterator<Item = Option<bool>>) -> Option<bool> {
    let values: Vec<Option<bool>> = values.collect();
    if values.contains(&Some(true)) {
        Some(true)
    } else if values.contains(&None) {
        None
    } else {
        Some(false)
    }
}

fn holds(o: &Obj, r: Rule, who: (&str, &str), row: &Doc, judged: Judged, at: Bound) -> Option<bool> {
    match r {
        Owner => Some(row.owner == who.0),
        Shared => row.shared.map(|s| s == who.0),
        Kind(k) => Some(row.kind == k),
        Composition(rel) => Some(match judged {
            Judged::AtTheRow => routes(o, rel, row.id).into_iter().any(|a| admits(o, who, a, Judged::Reached { through: rel, bound: at })),
            Judged::Reached { through, bound } if through == rel && at == bound => false,
            Judged::Reached { .. } => at == Bound::Upper,
        }),
        And(kids) => all_of(kids.iter().map(|k| holds(o, *k, who, row, judged, at))),
        Or(kids) => any_of(kids.iter().map(|k| holds(o, *k, who, row, judged, at))),
        Not(k) => Some(holds(o, *k, who, row, judged, at.flipped()) != Some(true)),
    }
}

fn admits(o: &Obj, who: (&str, &str), row: &Doc, judged: Judged) -> bool {
    let root = match judged {
        Judged::AtTheRow => Bound::Lower,
        Judged::Reached { bound, .. } => bound,
    };
    let rule = all_of([holds(o, o.permission.1, who, row, judged, root), holds(o, o.requirement.1, who, row, judged, root)].into_iter());
    let counted = match root {
        Bound::Lower => rule == Some(true),
        Bound::Upper => rule != Some(false),
    };
    row.estate == who.1 && counted
}

fn reads_column(o: &Obj, column: &str) -> bool {
    match column {
        "shared_id" => o.permission.0.contains("shared") || o.requirement.0.contains("shared"),
        "kind" => o.permission.0.contains("@row(kind") || o.requirement.0.contains("@row(kind"),
        _ => true,
    }
}

fn bound_columns(o: &Obj) -> Vec<&'static str> {
    ["id", "estate_id", "owner_id", "shared_id", "kind"].into_iter().filter(|c| reads_column(o, c)).collect()
}

fn object_spec(o: &Obj) -> String {
    let n = o.name;
    let lent = if o.lends.is_empty() { String::new() } else { format!("  relation lent: member via composition {n}_lends(child_id, parent_id)\n") };
    let shared = if reads_column(o, "shared_id") { "  relation shared: member via shared_id\n" } else { "" };
    let params: Vec<String> = bound_columns(o).iter().map(|c| format!("{c} text")).collect();
    format!(
        "object {n} {{\n  table {n}s\n  scoped estate\n  relation owner: member via owner_id\n{shared}  relation follow: member via composition {n}_follows(child_id, parent_id)\n{lent}  relation granted: member via grant {n}_acl(doc_id, principal_kind, principal_id, access)\n  permission view = {p} @rls maps select\n  permission edit = {p} @rls maps update blind\n  require view = {q}\n  require edit = {q}\n  export view as {n}_may_view({params})\n}}\n",
        p = o.permission.0,
        q = o.requirement.0,
        params = params.join(", ")
    )
}

fn spec() -> String {
    let objects: String = OBJECTS.into_iter().map(object_spec).collect();
    format!(
        "definers schema \"{AUTH}\"\ntables schema \"{ROWS}\"\ntopology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none; binds owner }}\n{objects}"
    )
}

fn install(db: &mut Client) -> demesne_runtime::AppCheckSurface {
    let s = demesne_syntax::parse(&spec()).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    let surface = sql.emit_app_surface().expect("the app surface compiles");
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {ROWS} CASCADE; DROP SCHEMA IF EXISTS {AUTH} CASCADE; CREATE SCHEMA {ROWS}; CREATE SCHEMA {AUTH};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;"
    ))
    .expect("fresh schemas");
    for o in OBJECTS {
        let n = o.name;
        db.batch_execute(&format!(
            "SET search_path = {ROWS};
             CREATE TABLE {n}s (id text PRIMARY KEY, estate_id text, owner_id text, shared_id text, kind text);
             CREATE TABLE {n}_follows (child_id text, parent_id text);
             CREATE TABLE {n}_lends (child_id text, parent_id text);
             CREATE TABLE {n}_acl (doc_id text, principal_kind text, principal_id text, access text);
             RESET search_path;"
        ))
        .expect("tables");
        for d in o.docs {
            db.execute(&format!("INSERT INTO {ROWS}.{n}s VALUES ($1, $2, $3, $4, $5)"), &[&d.id, &d.estate, &d.owner, &d.shared, &d.kind]).expect("a doc");
        }
        for (child, parent) in o.follows {
            db.execute(&format!("INSERT INTO {ROWS}.{n}_follows VALUES ($1, $2)"), &[child, parent]).expect("a follow");
        }
        for (child, parent) in o.lends {
            db.execute(&format!("INSERT INTO {ROWS}.{n}_lends VALUES ($1, $2)"), &[child, parent]).expect("a lend");
        }
    }
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER}; GRANT SELECT, UPDATE ON ALL TABLES IN SCHEMA {ROWS} TO {CALLER};"))
        .expect("grants");
    surface
}

fn claims((who, estate): (&str, &str)) -> String {
    format!("{{\"sub\":\"{who}\",\"estate_id\":\"{estate}\"}}")
}

fn as_caller(db: &mut Client, who: (&str, &str), statement: &str) -> BTreeSet<String> {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller role");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims(who)]).expect("the claims");
    let ids = tx.query(statement, &[]).unwrap_or_else(|e| panic!("{statement}: {e}")).iter().map(|r| r.get(0)).collect();
    tx.rollback().expect("rollback");
    ids
}

fn checked(db: &mut Client, who: (&str, &str), o: &Obj, check: &str) -> BTreeSet<String> {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL search_path = {ROWS}")).expect("the search path");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims(who)]).expect("the claims");
    let mut ids = BTreeSet::new();
    for d in o.docs {
        let yes: bool = tx.query_one(check, &[&d.id]).unwrap_or_else(|e| panic!("{check}: {e}")).get(0);
        if yes {
            ids.insert(d.id.to_string());
        }
    }
    tx.rollback().expect("rollback");
    ids
}

fn with_claims(db: &mut Client, who: (&str, &str), statement: &str) -> BTreeSet<String> {
    let mut tx = db.transaction().expect("a transaction");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims(who)]).expect("the claims");
    let ids = tx.query(statement, &[]).unwrap_or_else(|e| panic!("{statement}: {e}")).iter().map(|r| r.get(0)).collect();
    tx.rollback().expect("rollback");
    ids
}

fn admitted(db: &mut Client, who: (&str, &str), o: &Obj) -> BTreeSet<String> {
    let n = o.name;
    db.query(&format!("SELECT id FROM {ROWS}.{n}s WHERE {AUTH}.{n}s_admits(id, $1::text::jsonb)"), &[&claims(who)])
        .unwrap_or_else(|e| panic!("{n}s_admits: {e}"))
        .iter()
        .map(|r| r.get(0))
        .collect()
}

fn reads(o: &Obj, who: (&str, &str)) -> BTreeSet<String> {
    o.docs.iter().filter(|d| admits(o, who, d, Judged::AtTheRow)).map(|d| d.id.to_string()).collect()
}

fn answers_of(db: &mut Client, surface: &demesne_runtime::AppCheckSurface, o: &Obj, who: (&str, &str)) -> Vec<(&'static str, BTreeSet<String>)> {
    let n = o.name;
    let edit = surface.objects.iter().find(|s| s.object.as_ref() == n).unwrap_or_else(|| panic!("{n} has an app surface")).check_edit_sql().to_string();
    let exported = format!("SELECT id FROM {ROWS}.{n}s WHERE {AUTH}.{n}_may_view({})", bound_columns(o).join(", "));
    vec![
        ("the select policy", as_caller(db, who, &format!("SELECT id FROM {ROWS}.{n}s"))),
        ("the update policy", as_caller(db, who, &format!("UPDATE {ROWS}.{n}s SET kind = kind RETURNING id"))),
        ("the admits function", admitted(db, who, o)),
        ("the export", with_claims(db, who, &exported)),
        ("the edit check", checked(db, who, o, &edit)),
    ]
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_requirement_through_a_composition_is_met_by_whoever_a_row_the_table_names_admits() {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the requirement grid against a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    let surface = install(&mut db);
    let ann = CALLERS[0];
    let cases: [(&Obj, &str, bool, &str); 15] = [
        (&CHAIN, "follows_a_passing_row", true, "the row it follows admits ann by its own rule"),
        (&CHAIN, "follows_a_failing_row", false, "the row it follows admits ann by no arm"),
        (&CHAIN, "follows_itself", false, "the row reached is the row itself, judged with `follow` cut, so its requirement holds only for its owner"),
        (&CHAIN, "follows_its_follower", true, "the row it follows is ann's own, and that row's route back is cut"),
        (&CHAIN, "loop_one", false, "two rows that follow each other admit no one their other arms don't"),
        (&CHAIN, "routed_x", true, "the table names routed_z for routed_x, and routed_z admits ann, though routed_y does not"),
        (
            &CHAIN,
            "hop_x",
            false,
            "the table names only hop_y for hop_x; hop_y, reached, is judged with `follow` cut, so its requirement holds only for its owner",
        ),
        (&CHAIN, "hop_y", true, "hop_y's own route to hop_z admits ann at hop_y"),
        (
            &GATE,
            "gate_short",
            true,
            "the gate follows only chain_short, whose requirement holds for ann only through its own `follow`, cut where it is reached",
        ),
        (&GATE, "gate_closed", false, "the table also names plain_closed for the gate, and plain_closed admits ann"),
        (
            &LENT_IN_PERMISSION,
            "gate",
            false,
            "the followed row admits ann through `lent`, which no `follow` route holds, so the upper bound takes `lent` as holding",
        ),
        (&LENT_IN_PERMISSION, "gate_on_a_row_lending_nothing", false, "the upper bound takes `lent` as holding at the followed row, whether or not it holds"),
        (&LENT_IN_REQUIREMENT, "gate", false, "the followed row meets its requirement for ann through `lent`, taken as holding by the upper bound"),
        (
            &LENT_IN_REQUIREMENT,
            "gate_on_an_unshared_row",
            false,
            "the followed row's shared_id is NULL, so its permission is undecided for ann, and the upper bound counts that as holding",
        ),
        (&LENT_IN_REQUIREMENT, "gate_on_a_row_shared_elsewhere", true, "the followed row's permission refuses ann, so nothing bars ann"),
    ];
    for (o, id, read, why) in cases {
        assert_eq!(as_caller(&mut db, ann, &format!("SELECT id FROM {ROWS}.{}s", o.name)).contains(id), read, "{}.{id}: {why}", o.name);
    }
    let mut cells = 0;
    for o in OBJECTS {
        let mut outcomes = BTreeSet::new();
        for who in CALLERS {
            let want = reads(o, who);
            for (surface_name, got) in answers_of(&mut db, &surface, o, who) {
                assert_eq!(got, want, "{} for {} by {surface_name}", o.name, who.0);
                cells += o.docs.len();
            }
            for d in o.docs {
                outcomes.insert(want.contains(d.id));
            }
        }
        assert_eq!(outcomes.len(), 2, "{} holds rows read and rows refused", o.name);
    }
    eprintln!("requirement grid: {cells} cells");
    db.batch_execute(&format!("DROP SCHEMA {ROWS} CASCADE; DROP SCHEMA {AUTH} CASCADE;")).expect("drop the schemas");
}

const FLOOR_ROWS: &str = "demesne_rqf_rows";
const FLOOR_AUTH: &str = "demesne_rqf_auth";

const FLOOR_DOCS: [(&str, &str, Option<&str>, bool, &str); 10] = [
    ("passes_its_floor", "bob", ANN, true, "the floor's required route reaches a row ann owns, and no excepted route reaches a row that admits ann"),
    ("excepted", "bob", ANN, true, "an excepted route reaches a row that admits ann"),
    ("follows_a_failing_row", "bob", ANN, true, "the required route reaches only a row that admits no one but its owner"),
    ("unconfined", "bob", ANN, false, "an unconfined row asks no floor"),
    ("anns", "ann", None, false, "ann's own unconfined row"),
    ("bobs", "bob", None, false, "bob's own unconfined row"),
    ("excepts_an_undecided_row", "bob", ANN, true, "the excepted route reaches bobs, whose NULL shared_id leaves it undecided for ann, so it bars"),
    ("bobs_shared_with_cat", "bob", Some("cat"), false, "bob's own unconfined row, shared with cat"),
    ("excepts_a_refusing_row", "bob", ANN, true, "the excepted route reaches a row whose rule refuses ann"),
    ("follows_itself", "bob", ANN, true, "the row reached is the row itself, whose floor is judged with `follow` cut where it widens"),
];

const FLOOR_ROUTES: [(&str, &str, &str); 10] = [
    ("passes_its_floor", "anns", "f1"),
    ("excepted", "anns", "f1"),
    ("excepted", "anns", "f2"),
    ("follows_a_failing_row", "bobs", "f1"),
    ("excepts_an_undecided_row", "anns", "f1"),
    ("excepts_an_undecided_row", "bobs", "f2"),
    ("excepts_a_refusing_row", "anns", "f1"),
    ("excepts_a_refusing_row", "bobs_shared_with_cat", "f2"),
    ("follows_itself", "follows_itself", "f1"),
    ("unconfined", "bobs", "f2"),
];

const FLOOR_READS: [(&str, &[&str]); 3] = [
    ("ann", &["passes_its_floor", "unconfined", "anns", "excepts_a_refusing_row"]),
    ("bob", &["follows_a_failing_row", "unconfined", "bobs", "bobs_shared_with_cat"]),
    ("cat", &["bobs_shared_with_cat"]),
];

fn floor_spec() -> String {
    format!(
        "definers schema \"{FLOOR_AUTH}\"\ntables schema \"{FLOOR_ROWS}\"\ntopology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none; binds owner }}\nobject floor {{\n  table floors\n  scoped estate\n  relation owner: member via owner_id\n  relation shared: member via shared_id\n  relation follow: member via composition floor_follows(child_id, parent_id) slot rule from param\n  relation granted: member via grant floor_acl(doc_id, principal_kind, principal_id, access)\n  permission view = owner + shared @rls maps select\n  permission edit = owner + shared @rls maps update blind\n  require view = @row(confined, \"false\") + some r in rules_live (every s in rule_slots(rule) where role = \"require\" (@slot(kind, \"follow\") and follow) and none s in rule_slots(rule) where role = \"except\" (@slot(kind, \"follow\") and follow))\n  require edit = @row(confined, \"false\") + some r in rules_live (every s in rule_slots(rule) where role = \"require\" (@slot(kind, \"follow\") and follow) and none s in rule_slots(rule) where role = \"except\" (@slot(kind, \"follow\") and follow))\n}}\n"
    )
}

fn install_floor(db: &mut Client) -> String {
    let s = demesne_syntax::parse(&floor_spec()).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    let surface = sql.emit_app_surface().expect("the app surface compiles");
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {FLOOR_ROWS} CASCADE; DROP SCHEMA IF EXISTS {FLOOR_AUTH} CASCADE; CREATE SCHEMA {FLOOR_ROWS}; CREATE SCHEMA {FLOOR_AUTH};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {FLOOR_ROWS};
         CREATE TABLE floors (id text PRIMARY KEY, estate_id text, owner_id text, shared_id text, confined text, rules_live text[]);
         CREATE TABLE floor_follows (child_id text, parent_id text, rule text);
         CREATE TABLE floor_acl (doc_id text, principal_kind text, principal_id text, access text);
         CREATE TABLE rule_slots (rule text, role text, kind text, param text);
         INSERT INTO rule_slots VALUES ('read.floor', 'require', 'follow', 'f1'), ('read.floor', 'except', 'follow', 'f2');
         RESET search_path;"
    ))
    .expect("fresh schemas and tables");
    for (id, owner, shared, confined, _) in FLOOR_DOCS {
        let (confined, rules): (&str, Vec<&str>) = if confined { ("true", vec!["read.floor"]) } else { ("false", Vec::new()) };
        db.execute(&format!("INSERT INTO {FLOOR_ROWS}.floors VALUES ($1, 'e1', $2, $3, $4, $5)"), &[&id, &owner, &shared, &confined, &rules]).expect("a row");
    }
    for (child, parent, rule) in FLOOR_ROUTES {
        db.execute(&format!("INSERT INTO {FLOOR_ROWS}.floor_follows VALUES ($1, $2, $3)"), &[&child, &parent, &rule]).expect("a route");
    }
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA {FLOOR_ROWS}, {FLOOR_AUTH} TO {CALLER}; GRANT SELECT, UPDATE ON ALL TABLES IN SCHEMA {FLOOR_ROWS} TO {CALLER};"
    ))
    .expect("grants");
    surface.objects.iter().find(|o| o.object.as_ref() == "floor").expect("the floor has an app surface").check_edit_sql().to_string()
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_floor_takes_its_answer_from_the_rows_its_slotted_routes_name() {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the floor grid against a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    let edit = install_floor(&mut db);
    let all: Vec<&str> = FLOOR_DOCS.iter().map(|d| d.0).collect();
    for (who, reads) in FLOOR_READS {
        let caller = (who, "e1");
        let want: BTreeSet<String> = reads.iter().map(|id| (*id).to_string()).collect();
        let answers = [
            ("the select policy", as_caller(&mut db, caller, &format!("SELECT id FROM {FLOOR_ROWS}.floors"))),
            ("the update policy", as_caller(&mut db, caller, &format!("UPDATE {FLOOR_ROWS}.floors SET confined = confined RETURNING id"))),
            (
                "the admits function",
                db.query(&format!("SELECT id FROM {FLOOR_ROWS}.floors WHERE {FLOOR_AUTH}.floors_admits(id, $1::text::jsonb)"), &[&claims(caller)])
                    .expect("the admitted rows")
                    .iter()
                    .map(|r| r.get(0))
                    .collect(),
            ),
            ("the edit check", {
                let mut tx = db.transaction().expect("a transaction");
                tx.batch_execute(&format!("SET LOCAL search_path = {FLOOR_ROWS}")).expect("the search path");
                tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims(caller)]).expect("the claims");
                let ids: BTreeSet<String> = all
                    .iter()
                    .filter(|id| tx.query_one(edit.as_str(), &[*id]).expect("the edit check").get::<_, bool>(0))
                    .map(|id| (*id).to_string())
                    .collect();
                tx.rollback().expect("rollback");
                ids
            }),
        ];
        for (surface_name, got) in answers {
            for (id, _, _, _, why) in FLOOR_DOCS {
                assert_eq!(got.contains(id), want.contains(id), "{who} at {id} by {surface_name}: {why}");
            }
        }
    }
    db.batch_execute(&format!("DROP SCHEMA {FLOOR_ROWS} CASCADE; DROP SCHEMA {FLOOR_AUTH} CASCADE;")).expect("drop the schemas");
}
