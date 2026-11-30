use crate::Sql;
use crate::chains::OWN_STATEMENT;
use crate::genfn::{Execute, GenFn, Language, Param, Security};
use crate::hoist::Hoist;
use std::collections::BTreeSet;
use std::ops::Range;
use std::sync::Mutex;

pub(crate) const TABLE: &str = "p_tableoid";
pub(crate) const ROW: &str = "p_ctid";
const NAME_BYTES: usize = 63;
const NAMES_TRIED: usize = 64;
// Postgres starts every sub-select of a statement whether or not it is reached, about half a microsecond each, and a
// call to the tail's function costs about two and a half when it is reached. The head keeps, in the order they compile,
// the arms light enough to judge before the call (at most LIGHT_ARM sub-selects each, HEAD in all), and a tail with
// fewer than WORTH_A_CALL stays inline.
const LIGHT_ARM: usize = 8;
const HEAD: usize = 24;
const WORTH_A_CALL: usize = 5;

type R<T> = Result<T, String>;

#[derive(Debug)]
pub(crate) struct Tail {
    table: String,
    schema: String,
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
            known: known.into_iter().filter(|f| names.contains(&f.name)).map(|f| (f.name.clone(), f.body.clone())).collect(),
            taken: names.iter().filter(|name| taken(name)).cloned().collect(),
            names,
            hoist: Hoist::default(),
            made: Mutex::new(None),
        }
    }

    pub(crate) fn split(&self, judge: Sql<'_>, arms: usize, render: impl Fn(Sql<'_>, Range<usize>) -> R<Vec<String>>) -> R<Vec<String>> {
        let (mut head, mut starts) = (0, 0);
        while head < arms {
            let light = sub_selects(&render(judge.unhoisted(), head..head + 1)?);
            if light > LIGHT_ARM || starts + light > HEAD {
                break;
            }
            (head, starts) = (head + 1, starts + light);
        }
        let tail = if head == 0 || head == arms || sub_selects(&render(judge.unhoisted(), head..arms)?) < WORTH_A_CALL {
            None
        } else {
            let query = self.hoist.once_a_query(|| {
                let tail = render(judge.hoisting(&self.hoist), head..arms)?;
                Ok::<_, String>(format!("({}) FROM {t} WHERE {t}.tableoid = {TABLE} AND {t}.ctid = {ROW}", tail.join(" OR "), t = self.table))
            })?;
            self.name_for(&rest_body(&query)).map(|name| (name, query))
        };
        let mut made = self.made.lock().expect("the tail's split lock poisoned");
        let Some((name, query)) = tail else {
            *made = None;
            drop(made);
            return render(judge, 0..arms);
        };
        let call = format!("{}.{name}({t}.tableoid, {t}.ctid, {OWN_STATEMENT})", self.schema, t = self.table);
        *made = Some((name, rest_body(&query)));
        drop(made);
        Ok(render(judge, 0..head)?.into_iter().chain([call]).collect())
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

fn sub_selects(frags: &[String]) -> usize {
    frags.iter().map(|frag| frag.matches("SELECT").count()).sum()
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
