use crate::Sql;
use demesne_gocompat::quote;
use demesne_model::SpecExt;
use demesne_model::analysis::{Cut, CutAt, access_for, composition_cut};
use demesne_syntax::{Builtin, Finding, Object, PermNode, Quantifier, Repr, Term, TermKind};
use std::collections::BTreeSet;

#[derive(Clone, Copy)]
struct At {
    narrows: bool,
    holds: bool,
    opens: bool,
}

impl At {
    const TOP: At = At { narrows: false, holds: false, opens: false };
    const UPPER_BOUND: At = At { narrows: true, holds: true, opens: false };

    fn negated(self) -> At {
        At { narrows: !self.narrows, holds: false, opens: !self.narrows }
    }

    fn inside(self, quantifier: Option<Quantifier>) -> At {
        match quantifier {
            Some(Quantifier::None) => At { narrows: !self.narrows, holds: !self.narrows, opens: false },
            Some(Quantifier::Every) | None => At { narrows: self.narrows, holds: self.narrows, opens: false },
        }
    }
}

struct Asked {
    site: String,
    via: Option<(String, usize)>,
}

#[derive(Clone, Copy)]
enum Reading {
    Refuses,
    Admits,
}

fn arm_op(access: &str) -> &'static str {
    match access {
        "read" => "select",
        "delete" => "delete",
        _ => "update",
    }
}

struct Walk<'w> {
    sql: &'w Sql<'w>,
    carried: &'w BTreeSet<String>,
    out: Vec<Finding>,
}

impl Sql<'_> {
    pub(crate) fn undecided(&self, carried: &BTreeSet<String>) -> Vec<Finding> {
        let mut walk = Walk { sql: self, carried, out: Vec::new() };
        for obj in &self.s.objects {
            for (site, access, tree) in enforced(obj) {
                walk.node(obj, access, tree, At::TOP, &Asked { site, via: None });
            }
        }
        walk.out
    }
}

impl Walk<'_> {
    fn node(&mut self, obj: &Object, access: &str, n: &PermNode, at: At, asked: &Asked) {
        match n {
            PermNode::Leaf(t) => self.leaf(obj, access, t, at, asked),
            PermNode::Not(k) => self.node(obj, access, k, at.negated(), asked),
            PermNode::And(kids) | PermNode::Or(kids) => {
                for k in kids {
                    self.node(obj, access, k, at, asked);
                }
            }
        }
    }

    fn leaf(&mut self, obj: &Object, access: &str, t: &Term, at: At, asked: &Asked) {
        if let Some(scope) = t.some_scope() {
            return self.node(obj, access, &scope.body, at.inside(None), asked);
        }
        if let Some(scope) = t.declared_scope() {
            return self.node(obj, access, &scope.body, at.inside(Some(scope.quantifier)), asked);
        }
        if let Some(claim) = self.undecided_without(obj, t) {
            let reading = match (at.holds, at.opens) {
                _ if self.carried.contains(&claim) => None,
                (true, _) => Some(Reading::Refuses),
                (false, true) => Some(Reading::Admits),
                (false, false) => None,
            };
            if let Some(f) = reading.map(|reading| finding(asked, t, &claim, reading)).filter(|f| !self.out.contains(f)) {
                self.out.push(f);
            }
            return;
        }
        if asked.via.is_some() || !at.narrows {
            return;
        }
        let Some(Repr::Composition(vc)) = obj.relations.iter().find(|r| r.name == t.ident()).map(|r| &r.repr) else { return };
        let follows = vc.path.is_some() && obj.nested.unwrap_or(0) > 0;
        let base = composition_cut(obj, Cut { upper: true, positive: CutAt::Never, negative: if follows { CutAt::Keep } else { CutAt::Unknown }, given: None });
        let op = arm_op(access);
        let Some(pm) = base.perms.iter().find(|pm| pm.has_layer("rls") && pm.maps() == op) else { return };
        let inlined = Asked { site: asked.site.clone(), via: Some((t.display(), t.pos.line)) };
        self.node(&base, access, &pm.tree, At::UPPER_BOUND, &inlined);
    }

    fn undecided_without(&self, obj: &Object, t: &Term) -> Option<String> {
        match &t.kind {
            TermKind::Builtin(Builtin::Claim { key, .. }) => Some(key.clone()),
            TermKind::Ref { ident, walk_verb: None } => {
                let r = obj.relations.iter().find(|r| &r.name == ident)?;
                let Repr::Column(_) = &r.repr else { return None };
                let sub = self.sql.s.subject_by_name(r.types.first()?)?;
                (sub.transient && !sub.transient_set && !sub.identifies().is_empty()).then(|| sub.identifies().to_string())
            }
            TermKind::Ref { .. } | TermKind::Mode { .. } | TermKind::Grant(_) | TermKind::Builtin(_) => None,
        }
    }
}

fn enforced(obj: &Object) -> Vec<(String, &'static str, &PermNode)> {
    let mut rules: Vec<(String, &'static str, &PermNode)> =
        obj.perms.iter().filter(|pm| pm.has_layer("rls")).map(|pm| (format!("permission {}.{}", obj.name, pm.verb), access_for(pm.maps()), &pm.tree)).collect();
    for rq in &obj.requires {
        if let Some(pm) = obj.perms.iter().find(|pm| pm.has_layer("rls") && pm.verb == rq.verb) {
            rules.push((format!("require {}.{}", obj.name, rq.verb), access_for(pm.maps()), &rq.tree));
        }
    }
    rules
}

fn finding(asked: &Asked, t: &Term, claim: &str, reading: Reading) -> Finding {
    let what = format!("{} is undecided for a request that carries no {} claim", t.display(), quote(claim));
    let message = match (&asked.via, reading) {
        (None, Reading::Refuses) => format!("{}: {what}, and here an undecided term counts as holding, so it refuses such a request", asked.site),
        (None, Reading::Admits) => {
            format!("{}: {what}, and the `not` over it reads an undecided term as false, so it admits such a request as if the term were false", asked.site)
        }
        (Some((via, _)), Reading::Refuses) => format!(
            "{}: {via} is asked by its upper bound, and in the rule it follows, {what} (line {}): such a request counts as reaching every row it names, so it refuses the request",
            asked.site, t.pos.line
        ),
        (Some((via, _)), Reading::Admits) => format!(
            "{}: {via} is asked by its upper bound, and in the rule it follows, {what} (line {}): the `not` over it reads an undecided term as false, so it admits such a request",
            asked.site, t.pos.line
        ),
    };
    Finding::at(asked.via.as_ref().map_or(t.pos.line, |(_, line)| *line), message)
}
