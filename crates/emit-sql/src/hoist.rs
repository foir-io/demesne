use std::fmt::Write as _;
use std::sync::Mutex;

const READ: &str = "demesne_read";

#[derive(Debug, Default)]
pub(crate) struct Hoist {
    statement: Mutex<Statement>,
}

#[derive(Debug, Default)]
struct Statement {
    reads: Vec<Read>,
    kept: Option<Vec<usize>>,
}

#[derive(Debug)]
struct Read {
    sql: String,
    ty: String,
    named: usize,
}

impl Hoist {
    pub(crate) fn read(&self, sql: String, ty: &str) -> String {
        let mut st = self.statement.lock().expect("the statement's reads lock poisoned");
        let i = if let Some(i) = st.reads.iter().position(|r| r.sql == sql) {
            i
        } else {
            st.reads.push(Read { sql, ty: ty.to_string(), named: 0 });
            st.reads.len() - 1
        };
        match &st.kept {
            None => {
                st.reads[i].named += 1;
                st.reads[i].sql.clone()
            }
            Some(kept) if kept.contains(&i) => format!("(SELECT v FROM {READ}_{i})::{}", st.reads[i].ty),
            Some(_) => st.reads[i].sql.clone(),
        }
    }

    pub(crate) fn once_a_statement<E>(&self, render: impl FnMut() -> Result<String, E>) -> Result<String, E> {
        let (with, text) = self.kept_once(render)?;
        Ok(if with.is_empty() { text } else { format!("(WITH {with} SELECT {text})") })
    }

    pub(crate) fn once_a_query<E>(&self, render: impl FnMut() -> Result<String, E>) -> Result<String, E> {
        let (with, text) = self.kept_once(render)?;
        Ok(if with.is_empty() { format!("(SELECT {text})") } else { format!("(WITH {with} SELECT {text})") })
    }

    fn kept_once<E>(&self, mut render: impl FnMut() -> Result<String, E>) -> Result<(String, String), E> {
        *self.statement.lock().expect("the statement's reads lock poisoned") = Statement::default();
        render()?;
        let mut st = self.statement.lock().expect("the statement's reads lock poisoned");
        st.kept = Some(st.reads.iter().enumerate().filter(|(_, r)| r.named > 1).map(|(i, _)| i).collect());
        drop(st);
        let text = render()?;
        let st = self.statement.lock().expect("the statement's reads lock poisoned");
        let mut with = String::new();
        for i in st.kept.iter().flatten() {
            let sep = if with.is_empty() { "" } else { ", " };
            write!(with, "{sep}{READ}_{i} AS MATERIALIZED (SELECT {} AS v)", st.reads[*i].sql).expect("fmt::Write for String never fails");
        }
        Ok((with, text))
    }
}

#[cfg(test)]
mod tests {
    use super::Hoist;

    const SLOTS: &str = "(SELECT NULLIF(current_setting('r.s', true), '')::jsonb)";
    const HELD: &str = "ARRAY(SELECT e FROM x e)";

    #[test]
    fn a_read_named_twice_in_a_statement_is_read_once_for_it_and_one_named_once_stays_inline() {
        let hoist = Hoist::default();
        let judged = hoist
            .once_a_statement(|| -> Result<String, ()> {
                let (slots, held) = (hoist.read(SLOTS.into(), "jsonb"), hoist.read(HELD.into(), "text[]"));
                Ok(format!("a = ANY({held}) AND jsonb_typeof({slots}) = 'object' AND {} -> k", hoist.read(SLOTS.into(), "jsonb")))
            })
            .expect("the statement renders");
        assert_eq!(
            judged,
            format!(
                "(WITH demesne_read_0 AS MATERIALIZED (SELECT {SLOTS} AS v) SELECT a = ANY({HELD}) AND jsonb_typeof((SELECT v FROM demesne_read_0)::jsonb) = 'object' AND (SELECT v FROM demesne_read_0)::jsonb -> k)"
            )
        );
        let alone = hoist.once_a_statement(|| -> Result<String, ()> { Ok(format!("{} -> k", hoist.read(SLOTS.into(), "jsonb"))) }).expect("renders");
        assert_eq!(alone, format!("{SLOTS} -> k"), "each statement counts afresh, and a read it names once stays inline");
        let query = hoist.once_a_query(|| -> Result<String, ()> { Ok(format!("{} -> k FROM t", hoist.read(SLOTS.into(), "jsonb"))) }).expect("renders");
        assert_eq!(query, format!("(SELECT {SLOTS} -> k FROM t)"), "a query that keeps no read is still a query");
    }
}
