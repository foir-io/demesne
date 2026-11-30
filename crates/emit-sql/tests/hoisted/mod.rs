const REFERENCE: &str = "(CASE WHEN demesne_read_";
const GUARD_LINES: usize = 8;

fn inline_end(rest: &str) -> usize {
    let (mut depth, mut quoted) = (0usize, false);
    for (at, c) in rest.char_indices() {
        match c {
            '\'' => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted => depth = depth.checked_sub(1).unwrap_or_else(|| panic!("a read's inline form is balanced: {rest:.200}")),
            _ if !quoted && depth == 0 && rest[at..].starts_with(" END)") => return at,
            _ => {}
        }
    }
    panic!("a read's inline form ends with its CASE: {rest:.200}")
}

pub(crate) fn plain(body: &str) -> String {
    let mut kept = Vec::new();
    let mut lines = body.lines();
    while let Some(line) = lines.next() {
        let t = line.trim_start();
        if t.starts_with("IF demesne_read_") && t.ends_with("_at = 0 THEN") {
            lines.by_ref().take(GUARD_LINES - 1).for_each(drop);
        } else if !t.starts_with("demesne_read_") {
            kept.push(line);
        }
    }
    let mut text = kept.join("\n");
    if body.ends_with('\n') {
        text.push('\n');
    }
    let mut out = String::new();
    let mut rest = text.as_str();
    while let Some(at) = rest.find(REFERENCE) {
        out.push_str(&rest[..at]);
        let after = &rest[at..];
        let open = after.find(" ELSE ").expect("a read's reference names its inline form") + " ELSE ".len();
        let end = open + inline_end(&after[open..]);
        out.push_str(&after[open..end]);
        rest = &after[end + " END)".len()..];
    }
    out.push_str(rest);
    out
}
