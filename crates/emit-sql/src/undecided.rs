use crate::Sql;
use demesne_gocompat::quote;
use demesne_model::SpecExt;
use demesne_model::analysis::{Cut, CutAt, access_for, composition_cut};
use demesne_syntax::{Builtin, Finding, Object, PermNode, Quantifier, Repr, Term, TermKind};

#[derive(Clone, Copy)]
struct At {
    above: bool,
    holds: bool,
}

impl At {
    const TOP: At = At { above: false, holds: false };
    const UPPER_BOUND: At = At { above: true, holds: true };

    fn negated(self) -> At {
        At { above: !self.above, holds: false }
    }

    fn inside(self, quantifier: Option<Quantifier>) -> At {
        match quantifier {
            Some(Quantifier::None) => At { above: !self.above, holds: !self.above },
            Some(Quantifier::Every) | None => At { above: self.above, holds: self.above },
        }
    }
}

struct Asked {
    site: String,
    via: Option<(String, usize)>,
}

fn arm_op(access: &str) -> &'static str {
    match access {
        "read" => "select",
        "delete" => "delete",
        _ => "update",
    }
}

impl Sql<'_> {
    pub(crate) fn undecided(&self) -> Vec<Finding> {
        let mut out = Vec::new();
        for obj in &self.s.objects {
            for (site, access, tree) in enforced(obj) {
                self.walk(obj, access, tree, At::TOP, &Asked { site, via: None }, &mut out);
            }
        }
        out
    }

    fn walk(&self, obj: &Object, access: &str, n: &PermNode, at: At, asked: &Asked, out: &mut Vec<Finding>) {
        match n {
            PermNode::Leaf(t) => self.walk_leaf(obj, access, t, at, asked, out),
            PermNode::Not(k) => self.walk(obj, access, k, at.negated(), asked, out),
            PermNode::And(kids) | PermNode::Or(kids) => {
                for k in kids {
                    self.walk(obj, access, k, at, asked, out);
                }
            }
        }
    }

    fn walk_leaf(&self, obj: &Object, access: &str, t: &Term, at: At, asked: &Asked, out: &mut Vec<Finding>) {
        if let Some(scope) = t.some_scope() {
            return self.walk(obj, access, &scope.body, at.inside(None), asked, out);
        }
        if let Some(scope) = t.declared_scope() {
            return self.walk(obj, access, &scope.body, at.inside(Some(scope.quantifier)), asked, out);
        }
        if let Some(claim) = self.undecided_without(obj, t) {
            if at.holds {
                push_once(out, finding(asked, t, &claim));
            }
            return;
        }
        if asked.via.is_some() || !at.above {
            return;
        }
        let Some(Repr::Composition(vc)) = obj.relations.iter().find(|r| r.name == t.ident()).map(|r| &r.repr) else { return };
        let follows = vc.path.is_some() && obj.nested.unwrap_or(0) > 0;
        let base = composition_cut(obj, Cut { upper: true, positive: CutAt::Never, negative: if follows { CutAt::Keep } else { CutAt::Unknown }, given: None });
        let op = arm_op(access);
        let Some(pm) = base.perms.iter().find(|pm| pm.has_layer("rls") && pm.maps() == op) else { return };
        let inlined = Asked { site: asked.site.clone(), via: Some((t.display(), t.pos.line)) };
        self.walk(&base, access, &pm.tree, At::UPPER_BOUND, &inlined, out);
    }

    fn undecided_without(&self, obj: &Object, t: &Term) -> Option<String> {
        match &t.kind {
            TermKind::Builtin(Builtin::Claim { key, .. }) => Some(key.clone()),
            TermKind::Ref { ident, walk_verb: None } => {
                let r = obj.relations.iter().find(|r| &r.name == ident)?;
                let Repr::Column(_) = &r.repr else { return None };
                let sub = self.s.subject_by_name(r.types.first()?)?;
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

fn push_once(out: &mut Vec<Finding>, f: Finding) {
    if !out.contains(&f) {
        out.push(f);
    }
}

fn finding(asked: &Asked, t: &Term, claim: &str) -> Finding {
    let what = format!("{} is undecided for a request that carries no {} claim", t.display(), quote(claim));
    match &asked.via {
        None => Finding::at(t.pos.line, format!("{}: {what}, and here an undecided term counts as holding, so it refuses such a request", asked.site)),
        Some((via, line)) => Finding::at(
            *line,
            format!(
                "{}: {via} is asked by its upper bound, and in the rule it follows, {what} (line {}): such a request counts as reaching every row it names, so it refuses the request",
                asked.site, t.pos.line
            ),
        ),
    }
}
