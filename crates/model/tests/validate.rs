use demesne_model::{Structure, validate_structure};

const BASE: &str = r"topology {
  level platform virtual
  level tenant   parent platform
  level project  parent tenant
}

vocabulary app { permission docs:read }

rolestore app {
  assignments role_grants
  subject     grantee_id
  scope       tenant_id project_id
  rolejoin    role_id roles id key
}

subject admin  { anchor tenant; reach descendants; identifies sub; roles configurable app; binds admin }
subject member { anchor project; reach self; identifies member_id; roles none; binds owner }

object doc {
  table  docs
  scoped tenant > project
  relation owner:   member via owner_id
  relation grantee: member via grant doc_acl(doc_id, principal_kind, principal_id, access)
  permission view = owner + grantee:read @rls maps select
}
";

fn messages(src: &str) -> Vec<String> {
    match validate_structure(&demesne_syntax::parse(src).expect("the test spec parses")) {
        Structure::Fatal(e) => panic!("the topology is sound: {e}"),
        Structure::Errors(f) => f.iter().map(|f| f.message().to_string()).collect(),
    }
}

fn with(edit: impl Fn(&str) -> String) -> Vec<String> {
    messages(&edit(BASE))
}

fn has(found: &[String], want: &str) -> bool {
    found.iter().any(|m| m.contains(want))
}

#[test]
fn the_base_spec_is_valid() {
    assert_eq!(messages(BASE), [] as [String; 0]);
}

fn check(cases: Vec<(&str, Vec<String>, &str, bool)>) {
    for (name, found, want, present) in cases {
        assert_eq!(has(&found, want), present, "{name}: expected {want:?} to be {}: {found:#?}", if present { "reported" } else { "absent" });
    }
}

#[test]
fn rules_on_subjects_claims_and_planes() {
    check(vec![
        ("claims cast", with(|b| format!("claims via \"req\" text role app_user\n{b}")), "claims cast \"text\" must be json or jsonb", true),
        (
            "transient subject without roles",
            with(|b| format!("{b}subject delegate {{ anchor project reach self identifies acting_for transient }}\n")),
            "transient subject \"delegate\" must be `roles none`",
            true,
        ),
        (
            "two admin planes",
            with(|b| format!("{b}subject admin2 {{ anchor tenant; reach descendants; identifies sub; roles configurable app; binds admin }}\n")),
            "both `binds admin`",
            true,
        ),
        (
            "a plane above the deepest level names every level below it",
            with(|b| b.replace("  scope       tenant_id project_id\n", "  scope       tenant_id\n  plane       tenant\n")),
            "names only 1 of the 2 non-virtual levels",
            true,
        ),
        (
            "a plane whose scope names every level",
            with(|b| b.replace("  scope       tenant_id project_id\n", "  scope       tenant_id project_id\n  plane       tenant\n")),
            "non-virtual levels in `scope`",
            false,
        ),
    ]);
}

#[test]
fn rules_on_objects_levels_and_terms() {
    check(vec![
        (
            "a level entity's wildcard on its own level",
            with(|b| {
                format!(
                    "{b}object project {{\n  table  projects\n  level  project\n  scoped tenant > project wildcard confers select\n  permission view = @session(admin) @rls maps select\n}}\n"
                )
            }),
            "is its own level",
            true,
        ),
        (
            "a level entity's wildcard on its parent level",
            with(|b| {
                format!(
                    "{b}object project {{\n  table  projects\n  level  project\n  scoped tenant wildcard confers select > project\n  permission view = @session(admin) @rls maps select\n}}\n"
                )
            }),
            "is its own level",
            false,
        ),
        (
            "a level that is not in the topology",
            with(|b| {
                format!(
                    "{b}object galaxy {{\n  table  galaxies\n  level  galaxy\n  scoped tenant > project\n  permission view = @session(admin) @rls maps select\n}}\n"
                )
            }),
            "declares level \"galaxy\" which is not a topology level",
            true,
        ),
        (
            "a level that is in the topology",
            with(|b| {
                format!(
                    "{b}object project {{\n  table  projects\n  level  project\n  scoped tenant > project\n  permission view = @session(admin) @rls maps select\n}}\n"
                )
            }),
            "which is not a topology level",
            false,
        ),
        (
            "an app scope that excludes a grant relation",
            with(|b| {
                b.replace(
                    "permission view = owner + grantee:read @rls maps select",
                    "permission view = @app_scope(exclude grantee) + owner + grantee:read @rls maps select",
                )
            }),
            "@app_scope(exclude \"grantee\") must exclude an owner column relation",
            true,
        ),
    ]);
}

fn crew(memberin: &str) -> Vec<String> {
    with(|b| {
        b.replace(
            "  relation owner:   member via owner_id\n",
            &format!("  relation owner:   member via owner_id\n  relation crew: member via memberin {memberin}\n"),
        )
    })
}

#[test]
fn rules_on_memberin_relations() {
    let both = "via memberin takes both its principal (owner_id) and its scope (tenant_id) from the row";
    check(vec![
        ("a memberin relation at an unknown level", crew("galaxy(id, @galaxy_id) reachedby member"), "via memberin references unknown level \"galaxy\"", true),
        ("a memberin taking its principal and its scope from the row", crew("tenant(owner_id, tenant_id)"), both, true),
        ("a memberin taking both sides from the row and reached by a member", crew("tenant(owner_id, tenant_id) reachedby member"), both, true),
        ("a memberin whose scope is a claim", crew("tenant(owner_id, @tenant_id)"), "via memberin takes both", false),
        ("a memberin whose principal is a claim", crew("tenant(@member_id, tenant_id)"), "via memberin takes both", false),
    ]);
}

const UNDECLARED: &str = "identifies staff_id; roles configurable app";

fn asking(admin: &str, relations: &str, permission: &str) -> Vec<String> {
    with(|b| {
        b.replace(
            "subject admin  { anchor tenant; reach descendants; identifies sub; roles configurable app; binds admin }",
            &format!("subject admin  {{ anchor tenant; reach descendants; {admin} }}"),
        )
        .replace("vocabulary app { permission docs:read }", "vocabulary app {\n  permission docs:read\n  preset reader @ project = docs:read\n}")
        .replace("  rolejoin    role_id roles id key\n", "  rolejoin    role_id roles id key\n  permissions permissions\n")
        .replace("  relation owner:   member via owner_id\n", &format!("  relation owner:   member via owner_id\n{relations}"))
        .replace(
            "  permission view = owner + grantee:read @rls maps select\n",
            &format!("  permission view = owner + grantee:read @rls maps select\n  {permission}\n"),
        ) + "\nobject project {\n  table projects\n  pk    id\n  level project\n  scoped tenant > project\n}\n"
    })
}

#[test]
fn a_construct_that_asks_the_admin_identity_needs_a_subject_that_declares_it() {
    let refusal = "asks about the admin's identity, but no subject binds admin and none is identified by sub, so it would read the claim sub, which no subject declares; add `binds admin` to the subject it asks about";
    let staff = "  relation staff: admin via role\n";
    let cases = [
        ("a role relation", staff, "permission edit = staff @rls maps update", "permission doc.edit term `staff`"),
        ("a role relation through @session", staff, "permission edit = owner + @session(staff) @rls maps update", "permission doc.edit term `@session(staff)`"),
        (
            "a role walk",
            "  relation tenant: tenant via tenant_id\n",
            "permission edit = tenant->owner @rls maps update",
            "permission doc.edit term `tenant->owner`",
        ),
        ("@holds", "", "permission edit = @holds(docs:read) @rls maps update", "permission doc.edit term `@holds("),
        ("@holds every", "", "permission edit = @holds(docs:read every project_ids at project) @rls maps update", "permission doc.edit term `@holds("),
        ("@self", "", "permission edit = @self(owner_id) @rls maps update", "permission doc.edit term `@self(owner_id)`"),
        ("a self check", "", "permission create = owner @rls maps insert selfcheck owner_id", "permission doc.create `selfcheck owner_id`"),
        (
            "a memberin reached by a member",
            "  relation crew: member via memberin tenant(@member_id, tenant_id) reachedby member\n",
            "permission edit = crew @rls maps update",
            "permission doc.edit term `crew`",
        ),
        (
            "a requirement",
            "",
            "permission edit = owner @rls maps update\n  require edit = @self(owner_id)",
            "object \"doc\" require \"edit\" term `@self(owner_id)`",
        ),
        ("an admit arm", "", "admit select = @self(owner_id)", "object \"doc\" admit term `@self(owner_id)`"),
    ];
    for (name, relations, permission, construct) in cases {
        let found = asking(UNDECLARED, relations, permission);
        assert!(found.iter().any(|m| m.contains(construct) && m.contains(refusal)), "{name}: expected {construct:?} refused: {found:#?}");
        for (admin, why) in [
            ("identifies staff_id; roles configurable app; binds admin", "a subject binds admin"),
            ("identifies sub; roles configurable app", "a subject is identified by sub"),
        ] {
            assert_eq!(asking(admin, relations, permission), [] as [String; 0], "{name}, where {why}");
        }
    }
    let unasked = asking(UNDECLARED, "", "permission publish = @holds(docs:read) @pdp");
    assert!(!has(&unasked, "asks about the admin's identity"), "a decision-point check and an owner's rule read no claim for the admin: {unasked:#?}");
}

#[test]
fn rules_on_requirements_and_admit_arms() {
    check(vec![
        (
            "a requirement on a permission with a row predicate",
            with(|b| {
                b.replace(
                    "  permission view = owner + grantee:read @rls maps select\n",
                    "  permission view = owner + grantee:read @rls maps select\n  require view = @self(owner_id)\n",
                )
            }),
            "compiles no row predicate",
            false,
        ),
        (
            "a requirement on an @rls permission with no table operation",
            with(|b| {
                b.replace(
                    "  permission view = owner + grantee:read @rls maps select\n",
                    "  permission view = owner + grantee:read @rls maps select\n  permission share = owner @rls\n  require share = @self(owner_id)\n",
                )
            }),
            "is @rls with no `maps` table-op",
            true,
        ),
        (
            "a requirement on a permission only the kernel layer compiles",
            with(|b| {
                b.replace(
                    "  permission view = owner + grantee:read @rls maps select\n",
                    "  permission view = owner + grantee:read @rls maps select\n  permission share = owner @kernel\n  require share = @self(owner_id)\n",
                )
            }),
            "permission \"share\" compiles no row predicate",
            true,
        ),
        (
            "a requirement on a permission the check layer compiles",
            with(|b| {
                b.replace(
                    "  permission view = owner + grantee:read @rls maps select\n",
                    "  permission view = owner + grantee:read @rls maps select\n  permission share = owner @check\n  require share = @self(owner_id)\n",
                )
            }),
            "compiles no row predicate",
            false,
        ),
        (
            "an admit arm joining only a kernel permission",
            with(|b| {
                b.replace(
                    "  permission view = owner + grantee:read @rls maps select\n",
                    "  permission view = owner + grantee:read @rls maps select\n  permission edit = owner @kernel maps update\n  admit update = owner\n",
                )
            }),
            "admits update, but no @rls permission maps update",
            true,
        ),
    ]);
}

fn with_compositions(require: &str) -> Vec<String> {
    with(|b| {
        b.replace(
            "  permission view = owner + grantee:read @rls maps select\n",
            &format!(
                "  relation lent: member via composition doc_lends(child_id, parent_id)\n  relation itself: member via composition docs(id, id)\n  permission view = owner + grantee:read @rls maps select\n  require view = {require}\n"
            ),
        )
    })
}

#[test]
fn rules_on_compositions_in_requirements() {
    let refused = "names composition relation";
    check(vec![
        ("a composition beside an owner", with_compositions("owner + lent"), refused, false),
        ("a composition under a not", with_compositions("owner and not lent"), refused, false),
        ("a composition alone", with_compositions("lent"), refused, false),
        (
            "a composition reaching only the row itself",
            with_compositions("owner + itself"),
            "\"itself\", which reads one column for both the row and the row it reaches",
            true,
        ),
        ("the same under a not", with_compositions("owner and not itself"), "so it can reach only the row itself", true),
    ]);
}

#[test]
fn rules_on_borrowed_verbs() {
    check(vec![
        (
            "an acyclic chain of borrowed verbs, borrower first",
            with(|b| {
                format!(
                    "{b}object alpha {{\n  table  alphas\n  scoped tenant > project\n  relation up: member via object beta->view on beta_id\n  permission view = up @rls maps select\n}}\nobject beta {{\n  table  betas\n  scoped tenant > project\n  relation owner: member via owner_id\n  permission view = owner @rls maps select\n}}\n"
                )
            }),
            "form a cycle",
            false,
        ),
        (
            "borrowed verbs that form a cycle",
            with(|b| {
                format!(
                    "{}object note {{\n  table  notes\n  scoped tenant > project\n  relation parent: member via object doc->view on doc_id\n  permission view = parent @rls maps select\n}}\n",
                    b.replace(
                        "  relation owner:   member via owner_id\n",
                        "  relation owner:   member via owner_id\n  relation child: member via object note->view on note_id\n"
                    )
                )
            }),
            "form a cycle through",
            true,
        ),
    ]);
}

#[test]
fn a_grant_built_without_its_edge_columns_is_refused() {
    let mut s = demesne_syntax::parse(&format!("{BASE}grant shared at project via edge shares(grantee_id, project_id)\n")).expect("the test spec parses");
    for strip in [0, 1, 2] {
        let mut broken = s.clone();
        let g = broken.grants.iter_mut().find(|g| g.name == "shared").expect("the grant parses");
        match strip {
            0 => g.table = None,
            1 => g.grantee_col = None,
            _ => g.level_col = None,
        }
        let Structure::Errors(found) = validate_structure(&broken) else { panic!("the topology is sound") };
        assert!(found.iter().any(|f| f.message().contains("grant \"shared\" must name an edge table, grantee column and level column")), "{strip}: {found:#?}");
    }
    s.grants.retain(|g| g.name != "shared");
}

fn admitting(clause: &str) -> Vec<String> {
    with(|b| b.replace("principal_id, access)\n", &format!("principal_id, access) {clause}\n")))
}

#[test]
fn rules_on_what_a_grant_term_admits() {
    check(vec![
        ("a class admitting others", admitting("read admits write, delete"), "admits", false),
        ("a class admitting itself", admitting("read admits read"), "says \"read\" admits itself", true),
        ("a class admitting one class twice", admitting("read admits write, write"), "says \"read\" admits \"write\" twice", true),
        ("a class with two clauses", admitting("read admits write read admits delete"), "says what \"read\" admits twice", true),
        ("a chain", admitting("read admits write write admits delete"), "says \"read\" admits \"write\", which admits classes of its own", true),
        ("two classes admitting one", admitting("read admits delete write admits delete"), "admits", false),
    ]);
}
