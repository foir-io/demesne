use crate::hoisted::{closing, plain};
use demesne_emit_sql::{GenFn, ParamKind};

pub(crate) struct Rest {
    pub(crate) call: String,
    pub(crate) query: String,
    pub(crate) table: String,
}

impl Rest {
    pub(crate) fn tail(&self) -> String {
        let read = if self.query.starts_with("(WITH ") {
            plain(&self.query)
        } else {
            let inner = self.query.strip_prefix("(SELECT ").and_then(|q| q.strip_suffix(')'));
            inner.unwrap_or_else(|| panic!("a rest's query is a scalar query: {:.200}", self.query)).to_string()
        };
        let from = format!(" FROM (SELECT (p_row).*) AS {}", self.table);
        read.strip_suffix(&from).unwrap_or_else(|| panic!("a rest's query reads the row it is passed: {read:.300}")).to_string()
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
        .filter(|f| f.params.first().is_some_and(|p| p.name == "p_row"))
        .map(|f| {
            let ParamKind::Typed(row) = &f.params[0].kind else { panic!("{}: a rest takes the row as its table's type", f.name) };
            let table = row.rsplit('.').next().expect("split yields at least one part").to_string();
            Rest { call: format!("{}.{}(", f.schema(), f.name), query: query_of(&f.body), table }
        })
        .collect()
}

pub(crate) fn whole(defs: &[GenFn], name: &str) -> String {
    let f = defs.iter().find(|f| f.name == name).unwrap_or_else(|| panic!("no {name}"));
    inlined(&f.body, &rests_of(defs))
}
