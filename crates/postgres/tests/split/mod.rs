use crate::hoisted::{closing, plain};

struct Rest {
    call: String,
    tail: String,
}

fn rest_of(block: &str) -> Option<Rest> {
    let head = block.strip_prefix("CREATE OR REPLACE FUNCTION ")?;
    let (name, params) = head.split_once('(')?;
    let row = params.strip_prefix("p_row ")?.split_once(',')?.0;
    let table = row.rsplit('.').next()?;
    let body = block.split_once("AS $$\n")?.1.split_once("\n$$;")?.0;
    let query = body.split_once("\n  RETURN ")?.1.strip_suffix(";\nEND")?;
    let read = if query.starts_with("(WITH ") { plain(query) } else { query.strip_prefix("(SELECT ")?.strip_suffix(')')?.to_string() };
    let tail = read.strip_suffix(&format!(" FROM (SELECT (p_row).*) AS {table}"))?.to_string();
    Some(Rest { call: format!("{name}("), tail })
}

pub(crate) fn unsplit(sql: &str) -> String {
    let (mut rests, mut kept) = (Vec::new(), Vec::new());
    for block in sql.split("\n\n") {
        match rest_of(block) {
            Some(rest) => rests.push(rest),
            None => kept.push(block),
        }
    }
    let mut out = kept.join("\n\n");
    for rest in &rests {
        while let Some(at) = out.find(&rest.call) {
            let open = at + rest.call.len() - 1;
            let close = open + closing(&out[open..]);
            out.replace_range(at..=close, &rest.tail);
        }
    }
    out
}
