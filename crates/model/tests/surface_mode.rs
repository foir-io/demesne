use demesne_model::SurfaceExt;
use demesne_runtime::ResourceAccessSurface;

fn surface(view: &str) -> ResourceAccessSurface {
    let src = format!(
        "topology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject doc {{\n  table docs\n  scoped estate\n  relation owner: member via owner_id\n  relation grantee: member via grant doc_acl(doc_id, principal_kind, principal_id, access)\n  permission view = {view} @rls maps select\n}}\n"
    );
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("the spec parses: {e}\n{src}"));
    s.conditional_resource_access_surface("doc").unwrap_or_else(|e| panic!("the surface builds: {e}\n{src}"))
}

fn mode(s: &ResourceAccessSurface) -> (String, String, bool, bool) {
    (s.mode_sql(), s.set_visibility_sql(), s.is_read_mode("public"), s.is_read_mode("yes"))
}

#[test]
fn a_mode_term_inside_a_some_gives_the_surface_the_mode_one_at_the_top_gives() {
    let top = mode(&surface(r#"owner + grantee:read + mode visibility = "public""#));
    assert_eq!(top, ("SELECT visibility FROM docs WHERE id = $1".into(), "UPDATE docs SET visibility = $1 WHERE id = $2".into(), true, false));
    for view in [
        r#"owner + grantee:read + some r in tags prefix "read.s." (mode visibility = "public")"#,
        r#"owner + some r in tags prefix "read." ((@element prefix "read.s." and (mode visibility = "public" + grantee:read)) + (@element prefix "read.k." and owner))"#,
    ] {
        assert_eq!(mode(&surface(view)), top, "{view}");
    }
}

#[test]
fn a_mode_term_at_the_top_is_the_surfaces_before_one_inside_a_some() {
    for view in [
        r#"owner + some r in tags prefix "read." (mode shown = "yes") + mode visibility = "public""#,
        r#"owner + mode visibility = "public" + some r in tags prefix "read." (mode shown = "yes")"#,
    ] {
        let (read, set, public, yes) = mode(&surface(view));
        assert!(read.contains("SELECT visibility ") && set.contains("SET visibility ") && public && !yes, "{view}: {read} / {set}");
    }
}

#[test]
fn a_mode_term_inside_every_or_none_brackets_gives_the_surface_no_mode() {
    let view = r#"owner + some r in tags (every s in setting slots where role = "require" nonempty (@slot(kind, "open") and mode visibility = "public" and grantee:read))"#;
    let (read, _, public, _) = mode(&surface(view));
    assert!(read.starts_with("SELECT  FROM") && !public, "{read}");
}
