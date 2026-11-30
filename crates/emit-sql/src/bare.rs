#[derive(Clone, Copy, PartialEq, Eq)]
enum Before {
    Nothing,
    Dot,
    Cast,
    As,
    Other,
}

pub(crate) fn bare_names(sql: &str) -> Vec<&str> {
    let bytes = sql.as_bytes();
    let (mut names, mut at, mut before) = (Vec::new(), 0, Before::Nothing);
    while let Some(&c) = bytes.get(at) {
        match c {
            b'\'' | b'"' => {
                at = quoted_end(bytes, at, c);
                before = Before::Other;
            }
            b'.' => {
                at += 1;
                before = Before::Dot;
            }
            b':' if bytes.get(at + 1) == Some(&b':') => {
                at += 2;
                before = Before::Cast;
            }
            c if c.is_ascii_whitespace() => at += 1,
            c if c == b'_' || c.is_ascii_alphabetic() => {
                let start = at;
                while bytes.get(at).is_some_and(|c| *c == b'_' || *c == b'$' || c.is_ascii_alphanumeric()) {
                    at += 1;
                }
                let name = &sql[start..at];
                let next = skip_space(bytes, at);
                let (called, qualifier) = (bytes.get(next) == Some(&b'('), bytes.get(next) == Some(&b'.'));
                match before {
                    Before::As if called => at = group_end(bytes, next),
                    Before::Nothing | Before::Other if !called && !qualifier && !name.eq_ignore_ascii_case("as") => names.push(name),
                    _ => {}
                }
                before = if name.eq_ignore_ascii_case("as") { Before::As } else { Before::Other };
            }
            _ => {
                at += 1;
                before = Before::Other;
            }
        }
    }
    names
}

fn quoted_end(bytes: &[u8], open: usize, quote: u8) -> usize {
    let mut at = open + 1;
    while let Some(&c) = bytes.get(at) {
        at += 1;
        if c == quote {
            if bytes.get(at) == Some(&quote) {
                at += 1;
            } else {
                return at;
            }
        }
    }
    at
}

fn skip_space(bytes: &[u8], mut at: usize) -> usize {
    while bytes.get(at).is_some_and(u8::is_ascii_whitespace) {
        at += 1;
    }
    at
}

fn group_end(bytes: &[u8], open: usize) -> usize {
    let (mut at, mut depth) = (open, 0usize);
    while let Some(&c) = bytes.get(at) {
        match c {
            b'\'' | b'"' => {
                at = quoted_end(bytes, at, c);
                continue;
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return at + 1;
                }
            }
            _ => {}
        }
        at += 1;
    }
    at
}

#[cfg(test)]
mod tests {
    use super::bare_names;

    #[test]
    fn a_name_is_bare_unless_qualified_a_qualifier_cast_called_quoted_or_defined_by_as() {
        let sql = "EXISTS (SELECT 1 FROM unnest(docs.tags) AS demesne_element(v) WHERE starts_with(demesne_element.v, 'v') AND (v = 'x') AND kind::text = \"v\" AND x IS NULL)";
        assert_eq!(bare_names(sql), ["SELECT", "FROM", "WHERE", "v", "AND", "kind", "AND", "x", "IS", "NULL"]);
    }

    #[test]
    fn an_alias_list_after_as_is_a_definition_however_it_nests() {
        let sql = "(VALUES ('a'), ('b')) AS demesne_pass(v), LATERAL (SELECT * FROM t WHERE r = demesne_pass.v) AS demesne_slot WHERE jsonb_to_recordset(s) AS demesne_slot(kind text, \"x)\" text) OR q";
        assert_eq!(bare_names(sql), ["SELECT", "FROM", "t", "WHERE", "r", "WHERE", "s", "OR", "q"]);
    }

    #[test]
    fn a_doubled_quote_stays_inside_its_literal() {
        assert_eq!(bare_names("a = 'it''s v' OR v"), ["a", "OR", "v"]);
        assert_eq!(bare_names("a = 'unclosed v"), ["a"]);
    }
}
