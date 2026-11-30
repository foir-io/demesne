use std::fmt::Write as _;
use std::sync::Mutex;

const READ: &str = "demesne_read";

#[derive(Debug, Default)]
pub(crate) struct Hoist {
    reads: Mutex<Vec<Read>>,
}

#[derive(Debug)]
struct Read {
    sql: String,
    ty: String,
}

impl Hoist {
    pub(crate) fn read(&self, sql: String, ty: &str) -> String {
        let mut reads = self.reads.lock().expect("the reads lock poisoned");
        let i = if let Some(i) = reads.iter().position(|r| r.sql == sql) {
            i
        } else {
            reads.push(Read { sql, ty: ty.to_string() });
            reads.len() - 1
        };
        format!("(CASE WHEN {} {READ}_{i} ELSE {} END)", taken(i), reads[i].sql)
    }

    pub(crate) fn declared(&self) -> String {
        let mut b = String::new();
        for (i, r) in self.reads.lock().expect("the reads lock poisoned").iter().enumerate() {
            write!(b, "  {READ}_{i} {};\n  {READ}_{i}_at smallint := 0;\n", r.ty).expect("fmt::Write for String never fails");
        }
        b
    }

    pub(crate) fn taken_before(&self, judged: &str, pad: &str) -> String {
        let mut b = String::new();
        for (i, r) in self.reads.lock().expect("the reads lock poisoned").iter().enumerate().filter(|(i, _)| judged.contains(&taken(*i))) {
            write!(
                b,
                "{pad}IF {READ}_{i}_at = 0 THEN
{pad}  BEGIN
{pad}    {READ}_{i} := {};
{pad}    {READ}_{i}_at := 1;
{pad}  EXCEPTION WHEN OTHERS THEN
{pad}    {READ}_{i}_at := 2;
{pad}  END;
{pad}END IF;
",
                bare(&r.sql)
            )
            .expect("fmt::Write for String never fails");
        }
        b
    }
}

pub(crate) fn inline_of(arg: &str) -> Option<&str> {
    let rest = arg.strip_prefix("(CASE WHEN ")?.strip_prefix(READ)?.strip_prefix('_')?;
    let digits = rest.find(|c: char| !c.is_ascii_digit()).filter(|&n| n > 0)?;
    let i = &rest[..digits];
    let inline = rest[digits..].strip_prefix(&format!("_at = 1 THEN {READ}_{i} ELSE "))?.strip_suffix(" END)")?;
    Some(inline)
}

fn bare(sql: &str) -> &str {
    let Some(inner) = sql.strip_prefix("(SELECT ").and_then(|s| s.strip_suffix(')')) else { return sql };
    let (mut depth, mut quoted) = (0usize, false);
    for c in inner.chars() {
        match c {
            '\'' => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted => match depth.checked_sub(1) {
                Some(d) => depth = d,
                None => return sql,
            },
            _ => {}
        }
    }
    if depth == 0 && !quoted && !inner.contains(" FROM ") { inner } else { sql }
}

fn taken(i: usize) -> String {
    format!("{READ}_{i}_at = 1 THEN")
}

#[cfg(test)]
mod tests {
    use super::bare;

    #[test]
    fn a_read_is_taken_bare_only_when_its_sub_select_is_the_whole_of_it() {
        assert_eq!(bare("(SELECT current_setting('c', true)::json ->> 'sub')"), "current_setting('c', true)::json ->> 'sub'");
        assert_eq!(bare("(SELECT NULLIF(current_setting('r.s', true), '')::jsonb)"), "NULLIF(current_setting('r.s', true), '')::jsonb");
        assert_eq!(bare("(SELECT current_setting('c', true)::json ->> ')(')"), "current_setting('c', true)::json ->> ')('");
        for kept in [
            "ARRAY(SELECT e FROM jsonb_array_elements_text((SELECT current_setting('c', true)::json ->> 'held')::jsonb) e)",
            "(SELECT a) || (SELECT b)",
            "(SELECT x FROM t)",
            "(SELECT current_setting('c', true)::json ->> 'k'",
            "(NULLIF(current_setting('c', true), '')::json ->> 'sub')",
        ] {
            assert_eq!(bare(kept), kept, "{kept}");
        }
    }
}
