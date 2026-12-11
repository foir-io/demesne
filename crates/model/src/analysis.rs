use demesne_syntax::{Builtin, DeclaredScope, Object, Perm, PermNode, Pos, Quantifier, Relation, Repr, Require, Term, TermKind, ViaGrant};
use std::collections::HashMap;

pub const ORDERED_TABLE_OPS: [&str; 4] = ["select", "insert", "update", "delete"];

#[must_use]
pub fn op_to_cmd(op: &str) -> &'static str {
    match op {
        "select" => "SELECT",
        "insert" => "INSERT",
        "update" => "UPDATE",
        "delete" => "DELETE",
        _ => "",
    }
}

#[must_use]
pub fn access_for(op: &str) -> &'static str {
    match op {
        "select" => "read",
        "delete" => "delete",
        _ => "write",
    }
}

#[must_use]
pub fn contains(ss: &[String], want: &str) -> bool {
    ss.iter().any(|s| s == want)
}

#[must_use]
pub fn is_perm_key_lit(s: &str) -> bool {
    s.contains(':')
}

#[must_use]
pub fn go_type_name(r: &Repr) -> &'static str {
    match r {
        Repr::Column(_) => "demesne.ViaColumn",
        Repr::Edge(_) => "demesne.ViaEdge",
        Repr::Role => "demesne.ViaRole",
        Repr::Composition(_) => "demesne.ViaComposition",
        Repr::Closure(_) => "demesne.ViaClosure",
        Repr::Group(_) => "demesne.ViaGroup",
        Repr::Object(_) => "demesne.ViaObject",
        Repr::MemberIn(_) => "demesne.ViaMemberIn",
        Repr::Grant(_) => "demesne.ViaGrant",
        Repr::Conditions(_) => "demesne.ViaConditions",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CostClass {
    Inline,
    Definer,
    Closure,
}

impl CostClass {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            CostClass::Inline => "inline",
            CostClass::Definer => "definer",
            CostClass::Closure => "closure",
        }
    }
}

#[must_use]
pub fn cost_class(r: &Relation) -> CostClass {
    match r.repr {
        Repr::Column(_) => CostClass::Inline,
        Repr::Group(_) | Repr::Closure(_) => CostClass::Closure,
        _ => CostClass::Definer,
    }
}

pub type Rels<'a> = HashMap<&'a str, &'a Relation>;

#[must_use]
pub fn rels_of(o: &Object) -> Rels<'_> {
    let mut m = HashMap::new();
    for r in &o.relations {
        m.insert(r.name.as_str(), r);
    }
    m
}

#[must_use]
pub fn grant_relation(o: &Object) -> Option<(&Relation, &ViaGrant)> {
    o.relations.iter().find_map(|r| match &r.repr {
        Repr::Grant(vg) => Some((r, vg)),
        _ => None,
    })
}

#[must_use]
pub fn object_grant_edge(o: &Object) -> Option<&ViaGrant> {
    grant_relation(o).map(|(_, vg)| vg)
}

#[must_use]
pub fn object_uses_store_manage(o: &Object) -> bool {
    o.perms.iter().any(|pm| pm.tree.leaves().iter().any(|t| t.builtin() == "store_manage"))
}

#[must_use]
pub fn object_select_perm(o: &Object) -> Option<&Perm> {
    o.perms.iter().find(|pm| pm.maps() == "select")
}

#[must_use]
pub fn object_select_policy_perm(o: &Object) -> Option<&Perm> {
    object_select_perm(o).filter(|pm| pm.has_layer("rls") && !pm.predicate_only)
}

#[must_use]
pub fn mapped_perm<'a>(o: &'a Object, verb: &str) -> Option<&'a Perm> {
    o.perms.iter().find(|pm| pm.verb == verb && pm.has_layer("rls") && !pm.predicate_only && !op_to_cmd(pm.maps()).is_empty())
}

#[must_use]
pub fn grant_selector<'a>(ident: &'a str, rels: &Rels) -> Option<(&'a str, &'a str)> {
    let i = ident.find(':')?;
    let (rel_name, access) = (&ident[..i], &ident[i + 1..]);
    let r = rels.get(rel_name)?;
    match r.repr {
        Repr::Grant(_) => Some((rel_name, access)),
        _ => None,
    }
}

#[must_use]
pub fn is_grant_selector_term(ident: &str, rels: &Rels) -> bool {
    grant_selector(ident, rels).is_some()
}

#[must_use]
pub fn grant_rel_definer_base(o: &Object, vg: &ViaGrant) -> String {
    if vg.discrim_col.is_some() { format!("{}_grants_{}", vg.table, o.name) } else { format!("{}_grants", vg.table) }
}

#[must_use]
pub fn store_manage_name(table: &str) -> String {
    format!("{table}_manage")
}

#[must_use]
pub fn relation_is_async(r: &Relation) -> bool {
    matches!(&r.repr, Repr::Grant(g) if g.is_async)
}

#[must_use]
pub fn without_composition(o: &Object) -> Object {
    composition_cut(o, Cut { upper: false, positive: CutAt::Never, negative: CutAt::Unknown, given: None })
}

/// What a composition term becomes when an object's rule is judged without following it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CutAt {
    /// The term stays, to be followed.
    Keep,
    /// The term is false: the rule is the row's own.
    Never,
    /// The term cannot be decided: false in a lower bound, true in an upper bound, and the reverse under a `not` or a `none`.
    Unknown,
}

/// How [`composition_cut`] treats the composition terms of an object's rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cut<'a> {
    /// The cut rule is an upper bound of the rule, where it otherwise is a lower bound.
    pub upper: bool,
    /// A composition term that widens the rule.
    pub positive: CutAt,
    /// A composition term under a `not` or inside a `none`, which narrows the rule.
    pub negative: CutAt,
    /// A composition relation whose terms stay whatever the rest says: the one a hop is being followed on.
    pub given: Option<&'a str>,
}

impl Cut<'_> {
    fn root(self) -> Bound {
        if self.upper { Bound::AtLeast } else { Bound::AtMost }
    }

    fn keeps(self) -> bool {
        self.positive == CutAt::Keep || self.negative == CutAt::Keep
    }
}

/// Returns the object with its composition terms cut from every permission and requirement as `cut` says, so the rule bounds the
/// object's own.
///
/// A requirement that names no composition is kept as written. One that the cut leaves always holding is dropped, and one that the
/// cut leaves never holding empties the permission of its verb, so that verb admits nothing.
#[must_use]
pub fn composition_cut(o: &Object, cut: Cut<'_>) -> Object {
    composition_cut_following(o, cut, &[])
}

/// Returns the object with its composition terms cut as [`composition_cut`] cuts them, except the terms of the compositions named in
/// `followed`, which stay to be followed wherever they are.
#[must_use]
pub fn composition_cut_following(o: &Object, cut: Cut<'_>, followed: &[&str]) -> Object {
    cut_object(o, cut, followed, None)
}

/// Returns the object as a row reached through the composition `through` judges it.
///
/// The terms of `through` are cut as `cut` says, since its table holds every route on from the row. Those of each other composition
/// are cut as a bound would cut them, false in a lower bound and true in an upper one, except the compositions named in `followed`,
/// which stay to be followed.
#[must_use]
pub fn reached_through(o: &Object, through: &str, cut: Cut<'_>, followed: &[&str]) -> Object {
    cut_object(o, cut, followed, Some(through))
}

fn cut_object(o: &Object, cut: Cut<'_>, followed: &[&str], through: Option<&str>) -> Object {
    let comp: Vec<&str> = cut_relations(o, cut).into_iter().filter(|name| !followed.contains(name)).collect();
    let pruning = Pruning { comp: &comp, cut, through };
    let mut cp = o.clone();
    if !cut.keeps() && cut.given.is_none() && followed.is_empty() {
        cp.relations = o.relations.iter().filter(|r| !matches!(r.repr, Repr::Composition(_))).cloned().collect();
    }
    cp.perms = o
        .perms
        .iter()
        .map(|pm| {
            let mut pc = pm.clone();
            pc.tree = match pruned_branches(&pm.tree, pruning, cut.root()) {
                Pruned::Kept(body) => body,
                Pruned::Never => PermNode::nil(),
                Pruned::Always => PermNode::Leaf(Term { kind: TermKind::Builtin(Builtin::Other("scoped".to_string())), pos: pm.pos }),
            };
            pc
        })
        .collect();
    let mut never_held = Vec::new();
    cp.requires = o
        .requires
        .iter()
        .filter_map(|rq| {
            if !rq.tree.leaves_deep().iter().any(|t| comp.contains(&t.ident())) {
                return Some(rq.clone());
            }
            match pruned_branches(&rq.tree, pruning, cut.root()) {
                Pruned::Kept(tree) => Some(Require { verb: rq.verb.clone(), tree, pos: rq.pos }),
                Pruned::Always => None,
                Pruned::Never => {
                    never_held.push(rq.verb.as_str());
                    None
                }
            }
        })
        .collect();
    for pm in cp.perms.iter_mut().filter(|pm| never_held.contains(&pm.verb.as_str())) {
        pm.tree = PermNode::nil();
    }
    cp
}

/// An expression after its composition terms are cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bounded {
    Kept(PermNode),
    Never,
    Always,
}

/// Returns `n`, an expression of `o` that widens its rule, with its composition terms cut as `cut` says.
#[must_use]
pub fn cut_tree(o: &Object, n: &PermNode, cut: Cut<'_>) -> Bounded {
    cut_tree_following(o, n, cut, &[])
}

/// Returns `n` cut as [`cut_tree`] cuts it, except the terms of the compositions named in `followed`, which stay to be followed.
#[must_use]
pub fn cut_tree_following(o: &Object, n: &PermNode, cut: Cut<'_>, followed: &[&str]) -> Bounded {
    let comp: Vec<&str> = cut_relations(o, cut).into_iter().filter(|name| !followed.contains(name)).collect();
    match pruned_branches(n, Pruning { comp: &comp, cut, through: None }, cut.root()) {
        Pruned::Kept(body) => Bounded::Kept(body),
        Pruned::Never => Bounded::Never,
        Pruned::Always => Bounded::Always,
    }
}

fn cut_relations<'a>(o: &'a Object, cut: Cut<'_>) -> Vec<&'a str> {
    let composed = o.relations.iter().filter(|r| matches!(r.repr, Repr::Composition(_))).map(|r| r.name.as_str());
    composed.filter(|name| cut.given != Some(*name)).collect()
}

#[derive(Clone, Copy)]
struct Pruning<'a> {
    comp: &'a [&'a str],
    cut: Cut<'a>,
    through: Option<&'a str>,
}

impl Pruning<'_> {
    fn widening(self, relation: &str) -> CutAt {
        match self.through {
            Some(through) if through != relation => CutAt::Unknown,
            Some(_) | None => self.cut.positive,
        }
    }
}

enum Pruned {
    Kept(PermNode),
    Never,
    Always,
}

fn rebuilt(t: &Term, b: Builtin) -> Pruned {
    Pruned::Kept(PermNode::Leaf(Term { kind: TermKind::Builtin(b), pos: t.pos }))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Bound {
    AtMost,
    AtLeast,
}

impl Bound {
    fn unknown(self) -> Pruned {
        match self {
            Bound::AtMost => Pruned::Never,
            Bound::AtLeast => Pruned::Always,
        }
    }

    fn flipped(self) -> Bound {
        match self {
            Bound::AtMost => Bound::AtLeast,
            Bound::AtLeast => Bound::AtMost,
        }
    }
}

fn pruned_leaf(t: &Term, comp: Pruning<'_>, bound: Bound) -> Pruned {
    if comp.comp.contains(&t.ident()) {
        let at = if bound == comp.cut.root() { comp.widening(t.ident()) } else { comp.cut.negative };
        return match at {
            CutAt::Keep => Pruned::Kept(PermNode::Leaf(t.clone())),
            CutAt::Never => Pruned::Never,
            CutAt::Unknown => bound.unknown(),
        };
    }
    if let Some(scope) = t.some_scope() {
        return match pruned_branches(&scope.body, comp, bound) {
            Pruned::Kept(body) => rebuilt(t, Builtin::Some(Box::new(scope.with_body(body)))),
            Pruned::Never => Pruned::Never,
            Pruned::Always => bound.unknown(),
        };
    }
    let Some(scope) = t.declared_scope() else { return Pruned::Kept(PermNode::Leaf(t.clone())) };
    let rows_decide = |scope: &DeclaredScope, body: PermNode| rebuilt(t, Builtin::Declared(Box::new(scope.with_body(body))));
    match scope.quantifier {
        Quantifier::Every => match pruned_branches(&scope.body, comp, bound) {
            Pruned::Kept(body) => rows_decide(scope, body),
            Pruned::Always => Pruned::Always,
            Pruned::Never => bound.unknown(),
        },
        Quantifier::None => match pruned_branches(&scope.body, comp, bound.flipped()) {
            Pruned::Kept(body) => rows_decide(scope, body),
            Pruned::Never => Pruned::Always,
            Pruned::Always => bound.unknown(),
        },
    }
}

fn pruned_branches(n: &PermNode, comp: Pruning<'_>, bound: Bound) -> Pruned {
    match n {
        PermNode::Leaf(t) => pruned_leaf(t, comp, bound),
        PermNode::Not(k) => match pruned_branches(k, comp, bound.flipped()) {
            Pruned::Kept(pk) => Pruned::Kept(PermNode::Not(Box::new(pk))),
            Pruned::Never => Pruned::Always,
            Pruned::Always => Pruned::Never,
        },
        PermNode::And(kids) => {
            let mut kept = Vec::new();
            for k in kids {
                match pruned_branches(k, comp, bound) {
                    Pruned::Never => return Pruned::Never,
                    Pruned::Always => {}
                    Pruned::Kept(pk) => kept.push(pk),
                }
            }
            if kept.is_empty() { Pruned::Always } else { Pruned::Kept(PermNode::And(kept)) }
        }
        PermNode::Or(kids) => {
            let mut kept = Vec::new();
            for k in kids {
                match pruned_branches(k, comp, bound) {
                    Pruned::Never => {}
                    Pruned::Always => return Pruned::Always,
                    Pruned::Kept(pk) => kept.push(pk),
                }
            }
            match kept.len() {
                0 => Pruned::Never,
                1 => Pruned::Kept(kept.remove(0)),
                _ => Pruned::Kept(PermNode::Or(kept)),
            }
        }
    }
}

#[must_use]
pub fn term_ref(ident: &str) -> Term {
    Term { kind: TermKind::Ref { ident: ident.to_string(), walk_verb: None }, pos: Pos::default() }
}
