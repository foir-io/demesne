use crate::SpecExt;
use crate::analysis::{Rels, grant_selector, rels_of};
use crate::conditional::{accessor_tree_op, is_row_leaf, mode_row_sql, narrowing_accessor_leaf, not_kid, row_term_sql, some_row_sql, without_slot_tests};
use demesne_runtime::quote_literal;
use demesne_syntax::{Builtin, Object, PermNode, Quantifier, Relation, Repr, SomeScope, Term, TermKind, ViaColumn};

/// The value a claim must have for a conditional row to admit a caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimValue {
    /// A value written in the spec.
    Literal(String),
    /// The value of a column on the row.
    Column(String),
}

/// A claim a caller's request must carry, with the value it must have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimMatch {
    pub key: String,
    pub value: ClaimValue,
}

impl ClaimMatch {
    fn literal(key: impl Into<String>, value: impl Into<String>) -> Self {
        ClaimMatch { key: key.into(), value: ClaimValue::Literal(value.into()) }
    }

    fn column(key: impl Into<String>, column: impl Into<String>) -> Self {
        ClaimMatch { key: key.into(), value: ClaimValue::Column(column.into()) }
    }
}

/// One row of an object's conditional reader listing: callers it admits without naming them.
///
/// A caller is admitted when the row's `row_cond` holds and their request carries every claim in
/// `claims`, each with its value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConditionalAdmission {
    pub source: String,
    pub principal_kind: String,
    pub claims: Vec<ClaimMatch>,
    pub row_cond: String,
}

/// Lists the readers a select permission admits on a condition rather than by name.
///
/// It is implemented for every [`SpecExt`] type, so it is sealed with [`SpecExt`].
pub trait ConditionalExt: SpecExt {
    fn transient_column<'a>(&self, r: Option<&'a Relation>) -> Option<&'a ViaColumn> {
        let r = r?;
        if r.types.is_empty() {
            return None;
        }
        for t in &r.types {
            match self.subject_by_name(t) {
                Some(st) if st.transient => {}
                _ => return None,
            }
        }
        match &r.repr {
            Repr::Column(vc) => Some(vc),
            _ => None,
        }
    }

    fn transient_admission(&self, r: Option<&Relation>) -> Option<ConditionalAdmission> {
        let r = r?;
        let vc = self.transient_column(Some(r))?;
        let mut conds = vec![format!("{} IS NOT NULL", vc.column)];
        if let Some(d) = &vc.discrim_col {
            conds.push(format!("{} = {}", d, quote_literal(vc.discrim_val.as_deref().unwrap_or(""))));
        }
        let key = self.subject_by_name(&r.types[0]).map(|s| s.identifies().to_string()).unwrap_or_default();
        Some(ConditionalAdmission {
            source: "claim".into(),
            claims: vec![ClaimMatch::column(key, vc.column.clone())],
            row_cond: conds.join(" AND "),
            ..Default::default()
        })
    }

    fn conditional_term(&self, t: &Term, rels: &Rels) -> Option<ConditionalAdmission> {
        if t.builtin() == "holds" && self.holds_role_store(t.holds_perm()).is_ok_and(|rs| rs.held_claim.is_some()) {
            return Some(ConditionalAdmission { source: "held".into(), ..Default::default() });
        }
        if let Some(scope) = t.some_scope() {
            if self.some_listing(t, rels).is_some_and(|listing| !listing.rest) {
                return None;
            }
            return Some(bare_some(scope));
        }
        if t.builtin() == "claim" {
            return Some(ConditionalAdmission {
                source: "claim".into(),
                claims: vec![ClaimMatch::literal(t.claim_key(), t.claim_val())],
                ..Default::default()
            });
        }
        if let Some(row_cond) = mode_row_sql(t) {
            return Some(ConditionalAdmission { source: "mode".into(), principal_kind: t.mode_scope().into(), row_cond, ..Default::default() });
        }
        if t.builtin() == "app_scope" {
            return Some(ConditionalAdmission { source: "app_scope".into(), row_cond: app_scope_exclusions(t, rels), ..Default::default() });
        }
        if !t.ident().is_empty() {
            return self.transient_admission(rels.get(t.ident()).copied());
        }
        None
    }

    /// Returns the conditional rows a term contributes where it widens a union of readers.
    ///
    /// Beyond what [`ConditionalExt::conditional_term`] names, a union lists `@public`, `@kind`, `@self`,
    /// `@session` and `@within` as conditions: none names a principal, but each admits callers.
    fn union_admissions(&self, obj: &Object, t: &Term, rels: &Rels) -> Vec<ConditionalAdmission> {
        if let Some(listing) = self.some_listing(t, rels) {
            let bound = some_row_sql(listing.scope);
            let mut rows: Vec<ConditionalAdmission> =
                self.adding_conditional_terms(obj, &listing.body, rels).into_iter().map(|a| on_bound_rows(&bound, a)).collect();
            if listing.rest {
                rows.push(bare_some(listing.scope));
            }
            return rows;
        }
        if let Some(a) = self.conditional_term(t, rels) {
            return vec![a];
        }
        let claim = |m: ClaimMatch| ConditionalAdmission { source: "claim".into(), claims: vec![m], ..Default::default() };
        match t.builtin() {
            "public" => vec![ConditionalAdmission { source: "public".into(), ..Default::default() }],
            "kind" => vec![claim(ClaimMatch::literal("kind", t.kind_val()))],
            "self" => vec![claim(ClaimMatch::column(self.admin_identify(), t.self_col()))],
            "session" if t.session_rel().is_empty() => self.level_admissions(obj, obj.scoped.last().map_or("", String::as_str), false),
            "within" => self.level_admissions(obj, t.within_level(), t.within_nullable()),
            _ => Vec::new(),
        }
    }

    /// Returns the rows for a term that admits callers whose scope claim at `level` matches the row.
    fn level_admissions(&self, obj: &Object, level: &str, nullable: bool) -> Vec<ConditionalAdmission> {
        let col = self.scope_col(obj, level);
        let matched = ConditionalAdmission {
            source: "claim".into(),
            claims: vec![ClaimMatch::column(self.claim_key_for_level(level), col.clone())],
            row_cond: if nullable { format!("{col} IS NOT NULL") } else { String::new() },
            ..Default::default()
        };
        if !nullable {
            return vec![matched];
        }
        vec![matched, ConditionalAdmission { source: "scope".into(), row_cond: format!("{col} IS NULL"), ..Default::default() }]
    }

    /// Returns the scope of `t` when it is a `some` term the reader listing names through.
    ///
    /// Returns what a reader listing names through a `some` term, or `None` when it names no principal through it.
    ///
    /// Each branch of its brackets that is a relation naming principals (a column, a grant, a group, or a closure no
    /// claim confines), alone or with conditions on the request, the row or its mode beside it, or a condition on the
    /// request or the row's mode alone, is named on the rows whose column holds an element the term binds by its
    /// prefix, and its conditions are listed as conditional rows on those rows. A branch one `@element prefix` test guards
    /// is named as a `some` term with that prefix would be, when the listing names principals through it. An `every` over
    /// declared rows is named through its body, its `@slot` tests set aside, and a `none` beside it bars no one the
    /// listing names. Any other branch stays as one conditional row admitting every caller on a row whose column holds an
    /// element. Nothing named carries the `held` claim, the declared rows' tests or a `none`'s bars, which
    /// `<table>_admits` decides, so the listing may name more callers than the policy admits, never fewer.
    fn some_listing<'a>(&self, t: &'a Term, rels: &Rels) -> Option<SomeListing<'a>> {
        let scope = t.some_scope()?;
        let pruned = listed_part_in(self, &scope.body, rels, Some(scope));
        let body = pruned.body?;
        names_principals(&body, &|n| names_listed(self, n, rels)).then_some(SomeListing { scope, body, rest: pruned.rest })
    }

    /// Returns the scope of a `some` term a reader listing names principals through.
    fn listed_some<'a>(&self, t: &'a Term, rels: &Rels) -> Option<&'a SomeScope> {
        self.some_listing(t, rels).map(|listing| listing.scope)
    }

    /// Returns whether one branch of a `some` term's brackets names principals the reader listing names, or `None`
    /// when the listing can't name through all of it.
    fn listed_branch(&self, branch: &PermNode, rels: &Rels) -> Option<bool> {
        let part = listed_part(self, branch, rels);
        if part.rest {
            return None;
        }
        part.body.map(|body| names_principals(&body, &|n| self.listed_relation(n, rels)))
    }

    /// Returns whether `n` is a relation whose principals the reader listing names inside a `some` term's brackets.
    fn listed_relation(&self, n: &PermNode, rels: &Rels) -> bool {
        let PermNode::Leaf(t) = n else { return false };
        if !t.walk_verb().is_empty() {
            return false;
        }
        let name = grant_selector(t.ident(), rels).map_or(t.ident(), |(rel, _)| rel);
        let Some(r) = rels.get(name).copied() else { return false };
        if self.transient_admission(Some(r)).is_some() {
            return false;
        }
        match &r.repr {
            Repr::Column(_) | Repr::Grant(_) | Repr::Group(_) => true,
            Repr::Closure(c) => c.claim.is_none(),
            _ => false,
        }
    }

    fn is_conditional_leaf(&self, obj: &Object, n: &PermNode, rels: &Rels) -> bool {
        match n {
            PermNode::Leaf(t) => self.listed_some(t, rels).is_none() && !self.union_admissions(obj, t, rels).is_empty(),
            _ => false,
        }
    }

    /// Returns the single conditional row a conjunction lists, carrying every claim it requires.
    ///
    /// The row takes its source from the conjunction's first admission, or is a `claim` row when
    /// the conjunction is claims alone. A conjunct no row can state exactly, such as a negation,
    /// `@scoped`, a nullable `@within` or `@holds`, is left out, so the row may admit more callers
    /// than the policy does, never fewer. A conjunct naming principals makes the conjunction
    /// relational, and it has no conditional row.
    fn conditional_conjunction(&self, obj: &Object, n: &PermNode, rels: &Rels) -> Option<ConditionalAdmission> {
        let PermNode::And(kids) = n else { return None };
        fold_conjunction(self, obj, kids, rels, Unstated::Refuse)
    }

    /// Returns one conditional row for each select `admit` arm, or for each branch of an arm that is a union.
    ///
    /// An arm names nobody the listing could enumerate, so each row has a NULL principal and the `admit` source. It carries
    /// the claims and row conditions the arm states; a conjunct no row can state, such as a relation confined by a claim,
    /// is left out, so the row may admit more callers than the arm does, never fewer.
    fn admit_admissions(&self, obj: &Object, rels: &Rels) -> Vec<ConditionalAdmission> {
        obj.admits.iter().filter(|a| a.ops.iter().any(|op| op == "select")).flat_map(|a| arm_admissions(self, obj, &a.tree, rels)).collect()
    }

    /// Returns every conditional row an object's reader listing carries: its select permission's and its select `admit` arms'.
    fn conditional_accessors(&self, obj: &Object) -> Vec<ConditionalAdmission> {
        if crate::analysis::object_select_perm(obj).is_none() {
            return Vec::new();
        }
        let mut out = self.permission_admissions(obj);
        out.extend(self.admit_admissions(obj, &rels_of(obj)));
        out
    }

    /// Returns the conditional rows an object's select permission lists, leaving out its select `admit` arms.
    ///
    /// A `via object` borrow of the select verb reaches the permission and never the arms, so these are the only rows a
    /// borrow would have to carry.
    fn permission_admissions(&self, obj: &Object) -> Vec<ConditionalAdmission> {
        let Some(sel) = crate::analysis::object_select_perm(obj) else { return Vec::new() };
        let rels = rels_of(obj);
        if accessor_tree_op(&sel.tree).is_empty() {
            sel.tree.leaves().iter().flat_map(|t| self.union_admissions(obj, t, &rels)).collect()
        } else {
            self.adding_conditional_terms(obj, &sel.tree, &rels)
        }
    }

    fn adding_conditional_terms(&self, obj: &Object, n: &PermNode, rels: &Rels) -> Vec<ConditionalAdmission> {
        match n {
            PermNode::Leaf(t) => self.union_admissions(obj, t, rels),
            PermNode::Not(_) => Vec::new(),
            PermNode::And(kids) => match self.conditional_conjunction(obj, n, rels) {
                Some(a) => vec![a],
                None => kids.iter().filter(|k| !narrowing_accessor_leaf(k)).flat_map(|k| self.adding_conditional_terms(obj, k, rels)).collect(),
            },
            PermNode::Or(kids) => kids.iter().flat_map(|k| self.adding_conditional_terms(obj, k, rels)).collect(),
        }
    }
}

impl<T: SpecExt + ?Sized> ConditionalExt for T {}

fn app_scope_exclusions(t: &Term, rels: &Rels) -> String {
    let conds: Vec<String> = t
        .exclude_rels()
        .iter()
        .filter_map(|ex| rels.get(ex.as_str()))
        .filter_map(|r| match &r.repr {
            Repr::Column(vc) => Some(vc),
            _ => None,
        })
        .map(|vc| match &vc.discrim_col {
            Some(d) => format!("{} IS DISTINCT FROM {}", d, quote_literal(vc.discrim_val.as_deref().unwrap_or(""))),
            None => format!("{} IS NULL", vc.column),
        })
        .collect();
    conds.join(" AND ")
}

/// Returns the part of `n` a reader listing names through, and whether any of it is left out.
fn listed_part<S: ConditionalExt + ?Sized>(s: &S, n: &PermNode, rels: &Rels) -> Listed {
    listed_part_in(s, n, rels, None)
}

/// Returns the part of `n` a reader listing names through, inside the brackets of `within` when it is a `some` term's.
fn listed_part_in<S: ConditionalExt + ?Sized>(s: &S, n: &PermNode, rels: &Rels, within: Option<&SomeScope>) -> Listed {
    match n {
        PermNode::Or(kids) => {
            let parts: Vec<Listed> = kids.iter().map(|k| listed_part_in(s, k, rels, within)).collect();
            let rest = parts.iter().any(|p| p.rest || p.body.is_none());
            let kept: Vec<PermNode> = parts.into_iter().filter_map(|p| p.body).collect();
            Listed { body: joined(kept, PermNode::Or), rest }
        }
        PermNode::Leaf(t) if let Some(scope) = t.declared_scope() => match scope.quantifier {
            Quantifier::Every => without_slot_tests(&scope.body).map_or(Listed { body: None, rest: true }, |body| listed_part_in(s, &body, rels, within)),
            Quantifier::None => Listed { body: None, rest: true },
        },
        PermNode::Leaf(_) if s.listed_relation(n, rels) => Listed { body: Some(n.clone()), rest: false },
        PermNode::Leaf(_) if listed_condition(n) && !is_row_leaf(n) => Listed { body: Some(n.clone()), rest: false },
        PermNode::And(kids) => match within.and_then(|scope| guarded_some(s, scope, kids, rels)) {
            Some(nested) => Listed { body: Some(PermNode::Leaf(nested)), rest: false },
            None => listed_conjunction(s, kids, rels),
        },
        _ => Listed { body: None, rest: true },
    }
}

/// Returns a conjunction guarded by one `@element prefix` test as the `some` term it amounts to, binding only the
/// elements with that prefix to the rest of the conjunction, when the listing names principals through that rest.
fn guarded_some<S: ConditionalExt + ?Sized>(s: &S, scope: &SomeScope, kids: &[PermNode], rels: &Rels) -> Option<Term> {
    let guards: Vec<&Term> = kids.iter().filter_map(PermNode::term).filter(|t| t.element_prefix().is_some()).collect();
    let [guard] = guards.as_slice() else { return None };
    let rest: Vec<PermNode> = kids.iter().filter(|k| k.term().is_none_or(|t| t.element_prefix().is_none())).cloned().collect();
    let mut narrowed = scope.clone();
    narrowed.prefix = guard.element_prefix().map(str::to_string);
    narrowed.body = joined(rest, PermNode::And)?;
    let listed = listed_part_in(s, &narrowed.body, rels, Some(&narrowed)).body?;
    names_principals(&listed, &|n| names_listed(s, n, rels)).then(|| Term { kind: TermKind::Builtin(Builtin::Some(Box::new(narrowed))), pos: guard.pos })
}

/// Whether the listing names principals through `n`: a relation it names, or a `some` it lists.
fn names_listed<S: ConditionalExt + ?Sized>(s: &S, n: &PermNode, rels: &Rels) -> bool {
    s.listed_relation(n, rels) || matches!(n, PermNode::Leaf(t) if s.some_listing(t, rels).is_some())
}

/// Returns the part of a conjunction a reader listing names through: every conjunct a relation, a condition, an
/// `every` it names through or a `none`, which bars only, and at least one that admits someone.
fn listed_conjunction<S: ConditionalExt + ?Sized>(s: &S, kids: &[PermNode], rels: &Rels) -> Listed {
    let mut kept = Vec::new();
    let mut rest = false;
    for k in kids {
        match k {
            PermNode::Leaf(t) if t.declared_scope().is_some_and(|s| s.quantifier == Quantifier::None) => {}
            PermNode::Leaf(t) if t.declared_scope().is_some() => {
                let part = listed_part(s, k, rels);
                let Some(body) = part.body else { return Listed { body: None, rest: true } };
                rest |= part.rest;
                kept.push(body);
            }
            _ if s.listed_relation(k, rels) || listed_condition(k) => kept.push(k.clone()),
            _ => return Listed { body: None, rest: true },
        }
    }
    if kept.iter().all(is_row_leaf) {
        return Listed { body: None, rest: true };
    }
    Listed { body: joined(kept, PermNode::And), rest }
}

/// What a reader listing names through a `some` term.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SomeListing<'a> {
    /// The term's scope.
    pub scope: &'a SomeScope,
    /// The part of its brackets the listing names through, `every` bodies in place of their terms.
    pub body: PermNode,
    /// Whether a branch is left out, so the term also lists one conditional row admitting every caller it binds.
    pub rest: bool,
}

/// The part of a permission node a reader listing names through.
struct Listed {
    body: Option<PermNode>,
    rest: bool,
}

/// One conditional row admitting every caller on a row whose `some` column holds an element.
fn bare_some(scope: &SomeScope) -> ConditionalAdmission {
    ConditionalAdmission { source: "some".into(), row_cond: format!("cardinality({}) > 0", scope.col), ..Default::default() }
}

/// The node of `kept`, joined by `join` when there are several.
fn joined(mut kept: Vec<PermNode>, join: fn(Vec<PermNode>) -> PermNode) -> Option<PermNode> {
    match kept.len() {
        0 => None,
        1 => kept.pop(),
        _ => Some(join(kept)),
    }
}

/// Whether `n` holds a relation `names` says names principals.
fn names_principals(n: &PermNode, names: &dyn Fn(&PermNode) -> bool) -> bool {
    match n {
        PermNode::Or(kids) | PermNode::And(kids) => kids.iter().any(|k| names_principals(k, names)),
        PermNode::Not(_) => false,
        PermNode::Leaf(_) => names(n),
    }
}

fn on_bound_rows(bound: &str, a: ConditionalAdmission) -> ConditionalAdmission {
    let row_cond = if a.row_cond.is_empty() { bound.to_owned() } else { format!("{bound} AND {}", a.row_cond) };
    ConditionalAdmission { row_cond, ..a }
}

fn listed_condition(n: &PermNode) -> bool {
    matches!(n, PermNode::Leaf(t) if matches!(t.builtin(), "claim" | "kind" | "row") || t.mode_col().is_some())
}

#[derive(Clone, Copy)]
enum Unstated {
    Refuse,
    Drop,
}

fn arm_admissions<S: ConditionalExt + ?Sized>(s: &S, obj: &Object, n: &PermNode, rels: &Rels) -> Vec<ConditionalAdmission> {
    let row = match n {
        PermNode::Or(kids) => return kids.iter().flat_map(|k| arm_admissions(s, obj, k, rels)).collect(),
        PermNode::And(kids) => fold_conjunction(s, obj, kids, rels, Unstated::Drop),
        other => fold_conjunction(s, obj, std::slice::from_ref(other), rels, Unstated::Drop),
    };
    row.into_iter().map(|a| ConditionalAdmission { source: "admit".into(), ..a }).collect()
}

fn fold_conjunction<S: ConditionalExt + ?Sized>(s: &S, obj: &Object, kids: &[PermNode], rels: &Rels, unstated: Unstated) -> Option<ConditionalAdmission> {
    let mut admit: Option<ConditionalAdmission> = None;
    let mut conds: Vec<String> = Vec::new();
    let mut claims: Vec<ClaimMatch> = Vec::new();
    for k in kids {
        match conjunction_kid(s, obj, k, rels) {
            ConjunctionKid::Unenumerable => match unstated {
                Unstated::Refuse => return None,
                Unstated::Drop => {}
            },
            ConjunctionKid::Narrowing => {}
            ConjunctionKid::RowCond(c) => conds.push(c),
            ConjunctionKid::Claims(c) => claims.extend(c),
            ConjunctionKid::Admission(mut a) => {
                claims.append(&mut a.claims);
                match &admit {
                    None => admit = Some(a),
                    Some(_) => conds.extend((!a.row_cond.is_empty()).then_some(a.row_cond)),
                }
            }
        }
    }
    let mut admit = match (admit, unstated) {
        (Some(a), _) => a,
        (None, _) if !claims.is_empty() => ConditionalAdmission { source: "claim".into(), ..Default::default() },
        (None, Unstated::Refuse) => return None,
        (None, Unstated::Drop) => ConditionalAdmission::default(),
    };
    if !admit.row_cond.is_empty() {
        conds.insert(0, std::mem::take(&mut admit.row_cond));
    }
    admit.row_cond = conds.join(" AND ");
    admit.claims = claims;
    Some(admit)
}

enum ConjunctionKid {
    RowCond(String),
    Claims(Vec<ClaimMatch>),
    Admission(ConditionalAdmission),
    Narrowing,
    Unenumerable,
}

fn conjunct_claims<S: ConditionalExt + ?Sized>(s: &S, obj: &Object, t: &Term) -> Option<Vec<ClaimMatch>> {
    let at_level = |level: &str| vec![ClaimMatch::column(s.claim_key_for_level(level), s.scope_col(obj, level))];
    match t.builtin() {
        "kind" => Some(vec![ClaimMatch::literal("kind", t.kind_val())]),
        "session" => obj.scoped.last().map(|leaf| at_level(leaf)),
        "within" if !t.within_nullable() => Some(at_level(t.within_level())),
        _ => None,
    }
}

fn conjunction_kid<S: ConditionalExt + ?Sized>(s: &S, obj: &Object, k: &PermNode, rels: &Rels) -> ConjunctionKid {
    if let Some(inner) = not_kid(k) {
        if let Some(t) = inner.term().filter(|_| is_row_leaf(inner)) {
            return ConjunctionKid::RowCond(format!("({}) IS NOT TRUE", row_term_sql(t)));
        }
        if narrowing_accessor_leaf(inner) || inner.term().is_some_and(|t| s.conditional_term(t, rels).is_some()) {
            return ConjunctionKid::Narrowing;
        }
    }
    let PermNode::Leaf(t) = k else { return ConjunctionKid::Unenumerable };
    if is_row_leaf(k) {
        return ConjunctionKid::RowCond(row_term_sql(t));
    }
    if let Some(a) = s.conditional_term(t, rels) {
        return ConjunctionKid::Admission(a);
    }
    if let Some(c) = conjunct_claims(s, obj, t) {
        return ConjunctionKid::Claims(c);
    }
    if narrowing_accessor_leaf(k) { ConjunctionKid::Narrowing } else { ConjunctionKid::Unenumerable }
}
