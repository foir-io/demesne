use demesne_model::ConditionalExt;

fn rows(view: &str) -> Vec<(String, String)> {
    let src = format!(
        "topology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject doc {{\n  table docs\n  scoped estate\n  relation owner: member via owner_id\n  relation grantee: member via grant doc_acl(doc_id, principal_kind, principal_id, access)\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule\n  permission view = {view} @rls maps select\n}}\n"
    );
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("the spec parses: {e}\n{src}"));
    let obj = s.objects.iter().find(|o| o.name == "doc").expect("the object");
    s.conditional_accessors(obj).into_iter().map(|a| (a.source, a.row_cond)).collect()
}

const S_ELEMENT: &str = "EXISTS (SELECT 1 FROM unnest(tags) AS demesne_element(v) WHERE starts_with(demesne_element.v, 'read.s.'))";
const ANY_ELEMENT: &str = "EXISTS (SELECT 1 FROM unnest(tags) AS demesne_element(v) WHERE starts_with(demesne_element.v, 'read.'))";

#[test]
fn a_guarded_disjunct_that_names_readers_carries_its_element_test_as_a_gate() {
    let merged = rows(
        r#"some r in tags prefix "read." ((@element prefix "read.s." and (mode visibility = "public" + owner)) + (@element prefix "read.k." and shared))"#,
    );
    assert_eq!(
        merged,
        [("mode".to_string(), format!("{ANY_ELEMENT} AND {S_ELEMENT} AND visibility = 'public'")), ("some".to_string(), "cardinality(tags) > 0".to_string())],
        "{merged:#?}"
    );
    let apart = rows(r#"some r in tags prefix "read.s." (mode visibility = "public" + owner) + some r in tags prefix "read.k." (shared)"#);
    assert_eq!(
        apart,
        [("mode".to_string(), format!("{S_ELEMENT} AND visibility = 'public'")), ("some".to_string(), "cardinality(tags) > 0".to_string())],
        "{apart:#?}"
    );
}

#[test]
fn a_guarded_disjunct_that_names_no_reader_stays_the_one_row_it_was() {
    let listed =
        rows(r#"some r in tags prefix "read." ((@element prefix "read.s." and shared) + (@element prefix "read.k." and mode visibility = "public") + owner)"#);
    assert_eq!(listed, [("some".to_string(), "cardinality(tags) > 0".to_string())], "{listed:#?}");
}
