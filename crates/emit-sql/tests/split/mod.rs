use crate::hoisted::{closing, plain};
use demesne_emit_sql::GenFn;

pub(crate) struct Rest {
    pub(crate) call: String,
    pub(crate) query: String,
}

pub(crate) fn row_read(read: &str) -> Option<String> {
    let (judged, from) = read.rsplit_once(" FROM ")?;
    let (table, located) = from.split_once(' ')?;
    (located == format!("WHERE {table}.tableoid = p_tableoid AND {table}.ctid = p_ctid")).then(|| judged.to_string())
}

impl Rest {
    pub(crate) fn tail(&self) -> String {
        let read = if self.query.starts_with("(WITH ") {
            plain(&self.query)
        } else {
            let inner = self.query.strip_prefix("(SELECT ").and_then(|q| q.strip_suffix(')'));
            inner.unwrap_or_else(|| panic!("a rest's query is a scalar query: {:.200}", self.query)).to_string()
        };
        row_read(&read).unwrap_or_else(|| panic!("a rest's query reads the row it is passed: {read:.300}"))
    }
}

pub(crate) fn query_of(body: &str) -> String {
    let returned = body.split_once("\n  RETURN ").and_then(|(_, r)| r.strip_suffix(";\nEND"));
    returned.unwrap_or_else(|| panic!("a rest's body returns one query: {body:.300}")).to_string()
}

pub(crate) fn inlined(text: &str, rests: &[Rest]) -> String {
    let mut out = text.to_string();
    for rest in rests {
        let tail = rest.tail();
        while let Some(at) = out.find(&rest.call) {
            let open = at + rest.call.len() - 1;
            let close = open + closing(&out[open..]);
            out.replace_range(at..=close, &tail);
        }
    }
    out
}

pub(crate) fn rests_of(defs: &[GenFn]) -> Vec<Rest> {
    defs.iter()
        .filter(|f| f.params.first().is_some_and(|p| p.name == "p_tableoid"))
        .map(|f| Rest { call: format!("{}.{}(", f.schema(), f.name), query: query_of(&f.body) })
        .collect()
}

pub(crate) fn whole(defs: &[GenFn], name: &str) -> String {
    let f = defs.iter().find(|f| f.name == name).unwrap_or_else(|| panic!("no {name}"));
    inlined(&f.body, &rests_of(defs))
}
