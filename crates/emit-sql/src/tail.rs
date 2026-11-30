use crate::Sql;
use crate::chains::OWN_STATEMENT;
use crate::genfn::{Execute, GenFn, Language, Param, Security};
use crate::hoist::Hoist;
use demesne_runtime::quote_literal;
use std::collections::BTreeSet;
use std::sync::Mutex;

pub(crate) const TABLE: &str = "p_tableoid";
pub(crate) const ROW: &str = "p_ctid";
const NAME_BYTES: usize = 63;
const NAMES_TRIED: usize = 64;
// Postgres starts every sub-select of a statement whether or not it is reached, about half a microsecond each, and a
// call to the tail's function costs about two and a half when it is reached: a tail with fewer sub-selects stays inline.
const SUB_SELECTS_WORTH_A_CALL: usize = 5;

type R<T> = Result<T, String>;

#[derive(Debug)]
pub(crate) struct Tail {
    table: String,
    schema: String,
    claims_read: String,
    names: Vec<String>,
    known: Vec<(String, String)>,
    taken: BTreeSet<String>,
    hoist: Hoist,
    made: Mutex<Option<(String, String)>>,
}

impl Tail {
    pub(crate) fn new<'k>(sql: &Sql<'_>, table: &str, base: &str, known: impl IntoIterator<Item = &'k GenFn>, taken: impl Fn(&str) -> bool) -> Self {
        let names: Vec<String> = (1..=NAMES_TRIED).map(|n| if n == 1 { base.to_string() } else { format!("{base}_{n}") }).collect();
        Tail {
            table: table.to_string(),
            schema: sql.s.definer_schema().to_string(),
            claims_read: format!("current_setting({}, true)", quote_literal(sql.claims_setting().0)),
            known: known.into_iter().filter(|f| names.contains(&f.name)).map(|f| (f.name.clone(), f.body.clone())).collect(),
            taken: names.iter().filter(|name| taken(name)).cloned().collect(),
            names,
            hoist: Hoist::default(),
            made: Mutex::new(None),
        }
    }

    pub(crate) fn split(&self, judge: Sql<'_>, render: impl Fn(Sql<'_>) -> R<Vec<String>>) -> R<Vec<String>> {
        let frags = render(judge.unhoisted())?;
        let inline = frags.iter().take_while(|frag| stays_inline(frag, &self.claims_read, &self.schema)).count();
        let starts = frags.iter().skip(inline).map(|frag| frag.matches("SELECT").count()).sum::<usize>();
        let tail = if inline == 0 || inline == frags.len() || starts < SUB_SELECTS_WORTH_A_CALL {
            None
        } else {
            let query = self.hoist.once_a_query(|| {
                let all = render(judge.hoisting(&self.hoist))?;
                assert_eq!(all.len(), frags.len(), "a judgment renders the same branches with and without its reads kept");
                Ok::<_, String>(format!("({}) FROM {t} WHERE {t}.tableoid = {TABLE} AND {t}.ctid = {ROW}", all[inline..].join(" OR "), t = self.table))
            })?;
            self.name_for(&rest_body(&query)).map(|name| (name, query))
        };
        let mut made = self.made.lock().expect("the tail's split lock poisoned");
        let Some((name, query)) = tail else {
            *made = None;
            drop(made);
            return render(judge);
        };
        let call = format!("{}.{name}({t}.tableoid, {t}.ctid, {OWN_STATEMENT})", self.schema, t = self.table);
        *made = Some((name, rest_body(&query)));
        Ok(frags.into_iter().take(inline).chain([call]).collect())
    }

    pub(crate) fn made(&self) -> Option<(String, String)> {
        self.made.lock().expect("the tail's split lock poisoned").clone()
    }

    fn name_for(&self, body: &str) -> Option<String> {
        if let Some((name, _)) = self.known.iter().find(|(_, known)| known == body) {
            return Some(name.clone());
        }
        self.names.iter().find(|name| !self.taken.contains(*name)).filter(|name| name.len() <= NAME_BYTES).cloned()
    }
}

fn stays_inline(frag: &str, claims_read: &str, schema: &str) -> bool {
    let rest = without_claim_reads(frag, claims_read);
    !rest.contains("SELECT") && !rest.contains("current_setting(") && !calls_into(&rest, schema)
}

pub(crate) fn rest_body(query: &str) -> String {
    format!("#variable_conflict use_column\nBEGIN\n  RETURN {query};\nEND")
}

pub(crate) fn rest_fn(name: String, body: String) -> GenFn {
    GenFn {
        name,
        params: vec![Param::typed(TABLE, "oid"), Param::typed(ROW, "tid"), Param::typed(OWN_STATEMENT, "text")],
        body,
        raw_body: true,
        language: Language::Plpgsql,
        execute: Execute::Revoked,
        security: Security::Invoker,
        ..Default::default()
    }
}

fn group_len(text: &str) -> Option<usize> {
    let (mut depth, mut quoted) = (0usize, false);
    for (at, c) in text.char_indices() {
        match c {
            '\'' => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(at + 1);
                }
            }
            _ => {}
        }
    }
    None
}

fn reads_a_claim_only(inner: &str, claims_read: &str) -> bool {
    let Some(after) = inner.strip_prefix("SELECT ") else { return false };
    !after.contains("SELECT") && !after.contains(" FROM ") && after.matches("current_setting(").count() == 1 && after.contains(claims_read)
}

fn without_claim_reads(frag: &str, claims_read: &str) -> String {
    let (mut out, mut rest) = (String::new(), frag);
    while let Some(at) = rest.find("(SELECT ") {
        let Some(len) = group_len(&rest[at..]) else { break };
        let group = &rest[at..at + len];
        out.push_str(&rest[..at]);
        out.push_str(if reads_a_claim_only(&group[1..len - 1], claims_read) { "NULL" } else { group });
        rest = &rest[at + len..];
    }
    out.push_str(rest);
    out
}

fn calls_into(text: &str, schema: &str) -> bool {
    let prefix = format!("{schema}.");
    text.match_indices(&prefix).any(|(at, _)| !text[..at].chars().next_back().is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '"' | '$')))
}

#[cfg(test)]
mod tests {
    use super::{calls_into, stays_inline, without_claim_reads};

    const CLAIMS: &str = "current_setting('request.jwt.claims', true)";

    #[test]
    fn a_read_of_one_claim_is_taken_out_and_anything_else_that_selects_is_kept() {
        let owner = "owner_id = (SELECT current_setting('request.jwt.claims', true)::json ->> 'sub')";
        assert_eq!(without_claim_reads(owner, CLAIMS), "owner_id = NULL");
        let object = "jsonb_typeof((SELECT (NULLIF(current_setting('request.jwt.claims', true), '')::json -> 'k')::jsonb)) = 'array'";
        assert_eq!(without_claim_reads(object, CLAIMS), "jsonb_typeof(NULL) = 'array'");
        for kept in [
            "v = ANY(ARRAY(SELECT e FROM jsonb_array_elements_text((SELECT current_setting('request.jwt.claims', true)::json ->> 'held')::jsonb) e))",
            "x = (SELECT current_setting('request.other', true)::json ->> 'sub')",
            "x = (SELECT a.f((SELECT current_setting('request.jwt.claims', true)::json ->> 'sub')))",
            "x = (SELECT current_setting('request.jwt.claims', true)::json ->> 'sub' FROM t)",
            "x = (SELECT current_setting('request.jwt.claims', true)::json ->> (SELECT current_setting('request.jwt.claims', true)::json ->> 'k'))",
        ] {
            assert!(without_claim_reads(kept, CLAIMS).contains("SELECT"), "{kept}");
        }
        let quoted = "x = ')' AND y = (SELECT current_setting('request.jwt.claims', true)::json ->> 'it''s')";
        assert_eq!(without_claim_reads(quoted, CLAIMS), "x = ')' AND y = NULL");
    }

    #[test]
    fn a_branch_stays_inline_only_when_it_reads_nothing_but_the_callers_claims() {
        for kept in ["owner_id = (SELECT current_setting('request.jwt.claims', true)::json ->> 'sub')", "kind = 'x' AND n IS NULL", "starts_with(v, 'x.')"] {
            assert!(stays_inline(kept, CLAIMS, "a"), "{kept}");
        }
        for moved in [
            "EXISTS (SELECT 1 FROM t WHERE t.id = docs.id)",
            "x = (SELECT NULLIF(current_setting('request.slots', true), '')::jsonb ->> 'k')",
            "a.f(docs.id)",
            "jsonb_typeof(current_setting('request.jwt.claims', true)::jsonb) = 'object'",
        ] {
            assert!(!stays_inline(moved, CLAIMS, "a"), "{moved}");
        }
    }

    #[test]
    fn a_call_into_the_schema_counts_only_where_the_schema_name_starts() {
        assert!(calls_into("a.f(x)", "a"));
        assert!(calls_into("x OR (a.f(x))", "a"));
        for not in ["docs.a.f", "ba.f(x)", "x_a.f", "'a'"] {
            assert!(!calls_into(not, "a"), "{not}");
        }
    }
}
