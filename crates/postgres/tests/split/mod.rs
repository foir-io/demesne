use crate::hoisted::{closing, plain};

struct Rest {
    call: String,
    tail: String,
}

fn rest_of(block: &str) -> Option<Rest> {
    let head = block.strip_prefix("CREATE OR REPLACE FUNCTION ")?;
    let (name, params) = head.split_once('(')?;
    params.strip_prefix("p_tableoid oid, p_ctid tid, p_statement text)")?;
    let body = block.split_once("AS $$\n")?.1.split_once("\n$$;")?.0;
    let query = body.split_once("\n  RETURN ")?.1.strip_suffix(";\nEND")?;
    let read = if query.starts_with("(WITH ") { plain(query) } else { query.strip_prefix("(SELECT ")?.strip_suffix(')')?.to_string() };
    let (tail, from) = read.rsplit_once(" FROM ")?;
    let (table, located) = from.split_once(' ')?;
    (located == format!("WHERE {table}.tableoid = p_tableoid AND {table}.ctid = p_ctid")).then(|| Rest { call: format!("{name}("), tail: tail.to_string() })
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

pub(crate) fn without_partial_heads(sql: &str) -> (String, usize) {
    let calls: Vec<String> = sql.split("\n\n").filter_map(rest_of).map(|rest| rest.call).collect();
    let (mut out, mut stripped) = (sql.to_string(), 0);
    for call in &calls {
        let mut from = 0;
        while let Some(found) = out[from..].find(call.as_str()) {
            let at = from + found;
            let partial = out[..at].strip_suffix(" OR ").filter(|before| before.ends_with(" IS TRUE)")).map(opening);
            match partial {
                Some(open) => {
                    out.replace_range(open..at, "");
                    stripped += 1;
                    from = open + call.len();
                }
                None => from = at + call.len(),
            }
        }
    }
    (out, stripped)
}

fn opening(text: &str) -> usize {
    let (mut depth, mut quoted) = (0usize, false);
    for (at, c) in text.char_indices().rev() {
        match c {
            '\'' => quoted = !quoted,
            ')' if !quoted => depth += 1,
            '(' if !quoted => {
                depth = depth.checked_sub(1).unwrap_or_else(|| panic!("balanced: {text:.200}"));
                if depth == 0 {
                    return at;
                }
            }
            _ => {}
        }
    }
    panic!("a closing parenthesis opens: {text:.200}")
}
