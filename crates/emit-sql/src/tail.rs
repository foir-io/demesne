use crate::Sql;
use crate::chains::OWN_STATEMENT;
use crate::genfn::{Execute, GenFn, Language, Param, Security};
use crate::hoist::Hoist;
use crate::rls::{Judged, flat_arms};
use demesne_model::SpecExt;
use demesne_model::analysis::Rels;
use demesne_syntax::{Object, Perm, PermNode};
use std::collections::BTreeSet;
use std::ops::Range;
use std::sync::Mutex;

pub(crate) const TABLE: &str = "p_tableoid";
pub(crate) const ROW: &str = "p_ctid";
const NAME_BYTES: usize = 63;
const NAMES_TRIED: usize = 64;
// Postgres starts every sub-select of a statement whether or not it is reached, about half a microsecond each, and a
// call to the tail's function costs about two and a half when it is reached. The head keeps, in the order they compile,
// the terms light enough to judge before the call (at most LIGHT_ARM sub-selects each, HEAD in all), and a tail with
// fewer than WORTH_A_CALL stays inline. An arm the head cannot hold whole leaves its own head before the call, and the
// tail judges that arm again from its start, so the head answers only where the arm would already have answered.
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

    pub(crate) fn split(
        &self,
        judge: Sql<'_>,
        arms: usize,
        render: impl Fn(Sql<'_>, Range<usize>) -> R<Vec<String>>,
        head_of: impl Fn(Sql<'_>, usize, usize) -> R<Option<Head>>,
    ) -> R<Vec<String>> {
        let (mut head, mut starts, mut part) = (0, 0, false);
        while head < arms {
            match head_of(judge.unhoisted(), head, HEAD - starts)? {
                Some(Head { whole: true, starts: light, .. }) => (head, starts) = (head + 1, starts + light),
                Some(_) => {
                    part = true;
                    break;
                }
                None => break,
            }
        }
        let tail = if (head == 0 && !part) || head == arms || sub_selects(&render(judge.unhoisted(), head..arms)?) < WORTH_A_CALL {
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
        let partial = if part { head_of(judge, head, HEAD - starts)?.map(|h| h.frags).unwrap_or_default() } else { Vec::new() };
        Ok(render(judge, 0..head)?.into_iter().chain(partial).chain([call]).collect())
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

#[derive(Debug)]
pub(crate) struct Head {
    frags: Vec<String>,
    starts: usize,
    whole: bool,
}

#[derive(Debug)]
enum Plan {
    Whole,
    Arms(usize, Option<Box<Plan>>),
    Each(Vec<Plan>),
}

impl Sql<'_> {
    pub(crate) fn head_of(&self, at: Judged<'_>, room: usize) -> R<Option<Head>> {
        let Some((plan, starts)) = self.unhoisted().head_plan(at, room)? else { return Ok(None) };
        let frags = self.head_frags(at, &plan)?;
        Ok(Some(Head { whole: matches!(plan, Plan::Whole), frags, starts }))
    }

    fn head_plan(&self, (obj, pm, n, rels, cust_claim): Judged<'_>, room: usize) -> R<Option<(Plan, usize)>> {
        match n {
            PermNode::Leaf(_) | PermNode::Not(_) => Ok(light(&self.node_frags(obj, pm, n, rels, cust_claim)?, room)),
            PermNode::Or(_) => self.arms_head((obj, pm, n, rels, cust_claim), room),
            PermNode::And(kids) => self.parts_head((obj, pm, kids, rels, cust_claim), room),
        }
    }

    fn arms_head(&self, (obj, pm, n, rels, cust_claim): Judged<'_>, room: usize) -> R<Option<(Plan, usize)>> {
        let arms = flat_arms(n);
        let (mut whole, mut used, mut judged) = (0, 0, false);
        while whole < arms.len() {
            let Some((plan, starts)) = self.head_plan((obj, pm, arms[whole], rels, cust_claim), room - used)? else { break };
            if !matches!(plan, Plan::Whole) {
                return Ok(Some((Plan::Arms(whole, Some(Box::new(plan))), used + starts)));
            }
            judged |= !self.node_frags(obj, pm, arms[whole], rels, cust_claim)?.is_empty();
            (whole, used) = (whole + 1, used + starts);
        }
        Ok(match whole {
            _ if whole == arms.len() => Some((Plan::Whole, used)),
            _ if !judged => None,
            _ => Some((Plan::Arms(whole, None), used)),
        })
    }

    fn parts_head(&self, (obj, pm, kids, rels, cust_claim): (&Object, &Perm, &[PermNode], &Rels<'_>, &str), room: usize) -> R<Option<(Plan, usize)>> {
        let (mut planned, mut used) = (Vec::new(), 0);
        for (kid, part) in self.and_parts(obj, pm, kids, rels, cust_claim)? {
            let head = match kid {
                Some(at) => self.head_plan((obj, pm, &kids[at], rels, cust_claim), room - used)?,
                None => light(&[part], room - used),
            };
            let Some((plan, starts)) = head else { return Ok(None) };
            planned.push((kid, plan, starts));
            used += starts;
        }
        if planned.iter().all(|(_, plan, _)| matches!(plan, Plan::Whole)) {
            return Ok(Some((Plan::Whole, used)));
        }
        let (mut plans, mut used) = (Vec::with_capacity(planned.len()), 0);
        for (kid, plan, starts) in planned {
            let Some(at) = kid else {
                plans.push(plan);
                used += starts;
                continue;
            };
            let Some(plan) = self.first_named(&kids[at], plan, rels) else { return Ok(None) };
            used += sub_selects(&self.head_frags((obj, pm, &kids[at], rels, cust_claim), &plan)?);
            plans.push(plan);
        }
        Ok(Some((Plan::Each(plans), used)))
    }

    fn first_named(&self, n: &PermNode, plan: Plan, rels: &Rels<'_>) -> Option<Plan> {
        let arms = flat_arms(n);
        let (whole, part) = match plan {
            Plan::Whole => (arms.len(), None),
            Plan::Arms(whole, part) => (whole, part),
            Plan::Each(plans) => return Some(Plan::Each(plans)),
        };
        match arms[..whole].iter().position(|arm| !self.bulk(arm, rels)) {
            Some(at) if at + 1 == arms.len() => Some(Plan::Whole),
            Some(at) => Some(Plan::Arms(at + 1, None)),
            None => part.map(|part| Plan::Arms(whole, Some(part))),
        }
    }

    fn bulk(&self, n: &PermNode, rels: &Rels<'_>) -> bool {
        match n {
            PermNode::Leaf(t) => t.builtin() == "claim" || rels.get(t.ident()).is_some_and(|r| self.s.transient_set(Some(r))),
            PermNode::Not(_) => false,
            PermNode::Or(kids) => kids.iter().all(|kid| self.bulk(kid, rels)),
            PermNode::And(kids) => kids.iter().any(|kid| self.bulk(kid, rels)),
        }
    }

    fn head_frags(&self, (obj, pm, n, rels, cust_claim): Judged<'_>, plan: &Plan) -> R<Vec<String>> {
        match (plan, n) {
            (Plan::Whole, _) => self.node_frags(obj, pm, n, rels, cust_claim),
            (Plan::Arms(whole, part), _) => {
                let arms = flat_arms(n);
                let mut frags = Vec::new();
                for arm in &arms[..*whole] {
                    frags.extend(self.node_frags(obj, pm, arm, rels, cust_claim)?);
                }
                if let Some(part) = part {
                    frags.extend(self.head_frags((obj, pm, arms[*whole], rels, cust_claim), part)?);
                }
                Ok(frags)
            }
            (Plan::Each(plans), PermNode::And(kids)) => {
                let parts = self.and_parts(obj, pm, kids, rels, cust_claim)?;
                let mut tested = Vec::with_capacity(parts.len());
                for ((kid, part), plan) in parts.into_iter().zip(plans) {
                    let held = match (kid, plan) {
                        (_, Plan::Whole) | (None, _) => part,
                        (Some(at), plan) => self.held_part((obj, pm, &kids[at], rels, cust_claim), plan)?,
                    };
                    tested.push(format!("{held} IS TRUE"));
                }
                Ok(vec![format!("({})", tested.join(" AND "))])
            }
            (Plan::Each(_), _) => unreachable!("only a conjunction's head tests each of its parts"),
        }
    }

    fn held_part(&self, at: Judged<'_>, plan: &Plan) -> R<String> {
        Ok(format!("({})", self.head_frags(at, plan)?.join(" OR ")))
    }
}

fn light(frags: &[String], room: usize) -> Option<(Plan, usize)> {
    let starts = sub_selects(frags);
    (starts <= LIGHT_ARM && starts <= room).then_some((Plan::Whole, starts))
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
