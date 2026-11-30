const WITH: &str = "(WITH demesne_read_";

pub(crate) fn closing(text: &str) -> usize {
    let (mut depth, mut quoted) = (0usize, false);
    for (at, c) in text.char_indices() {
        match c {
            '\'' => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted => {
                depth = depth.checked_sub(1).unwrap_or_else(|| panic!("balanced: {text:.200}"));
                if depth == 0 {
                    return at;
                }
            }
            _ => {}
        }
    }
    panic!("an opening parenthesis closes: {text:.200}")
}

pub(crate) struct Kept {
    pub(crate) reads: Vec<(String, String)>,
    pub(crate) expr: String,
}

pub(crate) fn kept(statement: &str) -> Option<Kept> {
    let rest = statement.strip_prefix("(WITH ")?;
    let end = closing(statement);
    let (mut list, mut reads) = (&rest[..end - "(WITH ".len()], Vec::new());
    loop {
        let (name, after) = list.split_once(" AS MATERIALIZED ")?;
        let close = closing(after);
        let sql = after[..=close].strip_prefix("(SELECT ")?.strip_suffix(" AS v)")?;
        reads.push((name.to_string(), sql.to_string()));
        list = &after[close + 1..];
        if let Some(more) = list.strip_prefix(", ") {
            list = more;
        } else {
            return Some(Kept { reads, expr: list.strip_prefix(" SELECT ")?.to_string() });
        }
    }
}

fn expanded(expr: &str, name: &str, sql: &str) -> String {
    let mention = format!("(SELECT v FROM {name})");
    ["::jsonb", "::text[]"].iter().fold(expr.to_string(), |e, ty| e.replace(&format!("{mention}{ty}"), sql)).replace(&mention, sql)
}

pub(crate) fn plain(body: &str) -> String {
    let (mut out, mut rest) = (String::new(), body);
    while let Some(at) = rest.find(WITH) {
        out.push_str(&rest[..at]);
        let end = at + closing(&rest[at..]);
        let k = kept(&rest[at..=end]).unwrap_or_else(|| panic!("a statement's reads are a WITH list: {:.200}", &rest[at..]));
        let expr = k.reads.iter().fold(k.expr, |expr, (name, sql)| expanded(&expr, name, sql));
        out.push_str(&expr);
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    out
}
