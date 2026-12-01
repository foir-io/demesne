use crate::chains::HOP;
use crate::error::Error;
use crate::genfn::{Arg, definer_call};
use crate::{Asks, BORROWED, Binds, Borrow, CALL, Reads, Sql};
use demesne_gocompat::{fmt_slice, quote};
use demesne_model::SpecExt;
use demesne_model::analysis::{
    Rels, access_for, contains, grant_selector, is_perm_key_lit, object_grant_edge, op_to_cmd, rels_of, store_manage_name, term_ref,
};
use demesne_model::closure::{self, Direction};
use demesne_model::conditional::{ELEMENT, SLOT, declared_columns, mode_row_sql, row_term_sql};
use demesne_model::topology;
use demesne_runtime::quote_literal;
use demesne_syntax::{
    Admit, ArgSrc, Counted, DeclaredSource, Grant, Guard, GuardOp, Level, Membership, Object, Perm, PermNode, Quantifier, Relation, Repr, Require, Subject,
    Term, ViaClosure, ViaColumn, ViaComposition, ViaGrant, ViaGroup, ViaObject,
};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;

pub(crate) type Virtual = HashSet<String>;
const CLAIMS: &str = "claims";
const DECLARED_SETTINGS: &str = "request";
type Inject = BTreeMap<String, Vec<String>>;
type R<T> = Result<T, String>;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    pub object: String,
    pub table: String,
    pub name: String,
    pub cmd: String,
    pub using: String,
    pub check: String,
    pub restrictive: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RlsResult {
    pub policies: Vec<Policy>,
    pub unsupported: Vec<String>,
    pub table_schema: String,
}

impl RlsResult {
    fn schema(&self) -> &str {
        if self.table_schema.is_empty() { "public" } else { &self.table_schema }
    }

    pub fn governed_tables(&self) -> Vec<String> {
        let set: BTreeSet<&str> = self.policies.iter().map(|p| p.table.as_str()).collect();
        set.into_iter().map(String::from).collect()
    }

    #[must_use]
    pub fn enablement_sql(&self) -> String {
        let sch = self.schema();
        let mut b = String::new();
        for t in self.governed_tables() {
            writeln!(b, "ALTER TABLE {sch}.{t} ENABLE ROW LEVEL SECURITY;").expect("fmt::Write for String never fails");
            writeln!(b, "ALTER TABLE {sch}.{t} FORCE ROW LEVEL SECURITY;").expect("fmt::Write for String never fails");
        }
        b
    }

    #[must_use]
    pub fn policy_sql(&self, role: &str) -> String {
        let mut pols = self.policies.clone();
        pols.sort_by(|a, b| {
            (&a.table, &a.name, &a.object, &a.cmd, a.restrictive, &a.using, &a.check).cmp(&(
                &b.table,
                &b.name,
                &b.object,
                &b.cmd,
                b.restrictive,
                &b.using,
                &b.check,
            ))
        });
        let sch = self.schema();
        let mut b = String::new();
        for p in &pols {
            let kind = if p.restrictive { " AS RESTRICTIVE" } else { "" };
            writeln!(b, "DROP POLICY IF EXISTS {} ON {}.{};", p.name, sch, p.table).expect("fmt::Write for String never fails");
            write!(b, "CREATE POLICY {} ON {}.{}{} FOR {} TO {}", p.name, sch, p.table, kind, p.cmd, role).expect("fmt::Write for String never fails");
            if !p.using.is_empty() {
                write!(b, "\n    USING ({})", p.using).expect("fmt::Write for String never fails");
            }
            if !p.check.is_empty() {
                write!(b, "\n    WITH CHECK ({})", p.check).expect("fmt::Write for String never fails");
            }
            b.push_str(";\n\n");
        }
        b
    }
}

fn op_policy(obj: &Object, op: &str, name: String, pred: &str, restrictive: bool) -> Policy {
    let mut pol = Policy { object: obj.name.clone(), table: obj.table.clone(), name, cmd: op_to_cmd(op).to_string(), restrictive, ..Default::default() };
    match op {
        "select" | "delete" => pol.using = pred.to_string(),
        "insert" => pol.check = pred.to_string(),
        "update" => {
            pol.using = pred.to_string();
            pol.check = pred.to_string();
        }
        _ => {}
    }
    pol
}

#[must_use]
pub fn scan_definers(sql: &str, schema: &str) -> Vec<String> {
    let mut out = Vec::new();
    let marker = format!("{schema}.");
    let bytes = sql.as_bytes();
    let mut i = 0;
    while i + marker.len() <= sql.len() {
        let Some(idx) = sql[i..].find(&marker) else { break };
        let start = i + idx + marker.len();
        let mut j = start;
        while j < bytes.len() && (bytes[j] == b'_' || bytes[j].is_ascii_alphanumeric()) {
            j += 1;
        }
        if j < bytes.len() && bytes[j] == b'(' {
            out.push(format!("{marker}{}", &sql[start..j]));
        }
        i = j;
    }
    out
}

pub(crate) fn guard_sql(g: &Guard) -> String {
    match g.op {
        GuardOp::Ne => format!("({} IS NULL OR {} <> {})", g.col, g.col, quote_literal(&g.val)),
        GuardOp::Eq => format!("{} = {}", g.col, quote_literal(&g.val)),
    }
}

fn req_claim(cust_claim: &str, obj: &Object, what: &str) -> R<()> {
    if cust_claim.is_empty() {
        return Err(format!(
            "object {}: {} references the owner axis, but no owner subject (a subject `binds owner` at level {}) resolves a claim — refusing to emit an empty-claim predicate",
            quote(&obj.name),
            what,
            quote(obj.scoped.last().map_or("", String::as_str))
        ));
    }
    Ok(())
}

pub(crate) fn membership_fn(m: &Membership) -> &str {
    &m.flag_col
}

pub(crate) fn platform_role_fn(anchor: &str) -> String {
    format!("has_{anchor}_role")
}

fn owner_col_present(vc: &ViaColumn) -> String {
    let base = format!("{} IS NOT NULL", vc.column);
    match &vc.discrim_col {
        None => base,
        Some(d) => format!("{base} AND {d} = {}", quote_literal(vc.discrim_val.as_deref().unwrap_or(""))),
    }
}

pub(crate) fn owner_col_present_pub(vc: &ViaColumn) -> String {
    owner_col_present(vc)
}

#[derive(Debug)]
enum GrantReach {
    Contained { level: String, predicate: String },
    Top(String),
    Beside(String),
}

#[derive(Debug, Default)]
pub(crate) struct Branches {
    pub(crate) top: Vec<String>,
    pub(crate) inject: Inject,
    beside: Vec<String>,
    claim_only: Vec<String>,
}

impl Branches {
    fn claim_only(&mut self, arm: String) {
        self.claim_only.push(arm.clone());
        self.top.push(arm);
    }

    fn place(&mut self, reach: GrantReach) {
        match reach {
            GrantReach::Contained { level, predicate } => self.inject.entry(level).or_default().push(predicate),
            GrantReach::Top(predicate) => self.top.push(predicate),
            GrantReach::Beside(predicate) => {
                self.top.push(predicate.clone());
                self.beside.push(predicate);
            }
        }
    }

    pub(crate) fn beside_the_scope(&self, block: String) -> String {
        if self.beside.is_empty() || block.is_empty() {
            return block;
        }
        format!("({} OR ({block}))", self.beside.join(" OR "))
    }

    fn bound_by_terms(&mut self, named: &[String], block: &str, terms: &[String], bears_containment: bool) -> String {
        let beside: Vec<String> = self.beside.iter().filter(|reach| !named.contains(reach)).cloned().collect();
        if beside.is_empty() || (terms.is_empty() && bears_containment) {
            return joined_with_terms(block.to_string(), terms);
        }
        self.top.retain(|arm| !beside.contains(arm));
        if block.is_empty() || !bears_containment {
            return joined_with_terms(block.to_string(), terms);
        }
        joined_with_terms(format!("({} OR ({block}))", beside.join(" OR ")), terms)
    }
}

fn joined_with_terms(block: String, terms: &[String]) -> String {
    match (block.is_empty(), terms.is_empty()) {
        (_, true) => block,
        (true, false) => terms.join(" OR "),
        (false, false) => format!("{block} AND ({})", terms.join(" OR ")),
    }
}

fn bound_claim(op: &str, key: &str) -> String {
    format!("({CALL}.{CLAIMS} {op} {})", quote_literal(key))
}

pub(crate) fn leaf(obj: &Object) -> &str {
    obj.scoped.last().map_or("", String::as_str)
}

pub(crate) fn scopes_its_level(obj: &Object) -> bool {
    obj.is_level_entity() && leaf(obj) == obj.level()
}

impl Sql<'_> {
    /// Returns the SQL that reads the caller's claim `key`: an uncorrelated scalar subquery,
    /// which Postgres evaluates once per statement rather than once per row.
    ///
    /// In the body of a definer that answers one row a call, it reads the claims that call parsed once, as `jsonb`,
    /// reading an unset or empty claims setting as no claims.
    #[must_use]
    pub fn claim(&self, key: &str) -> String {
        if self.reads_per_call() {
            return bound_claim("->>", key);
        }
        let (setting, cast) = self.claims_setting();
        format!("(SELECT current_setting({}, true)::{cast} ->> {})", quote_literal(setting), quote_literal(key))
    }

    pub(crate) fn call_body(&self, select: &str, from: Option<&str>) -> String {
        let binding = format!("(SELECT NULLIF(current_setting({}, true), '')::jsonb AS {CLAIMS} OFFSET 0) AS {CALL}", quote_literal(self.claims_setting().0));
        match from {
            None => format!("{select} FROM {binding}"),
            Some(from) => format!("{select} FROM {from}, {binding}"),
        }
    }

    pub(crate) fn claims_setting(&self) -> (&str, &str) {
        match &self.s.claims {
            Some(c) => (c.setting.as_str(), c.cast.as_str()),
            None => ("request.jwt.claims", "json"),
        }
    }

    /// Returns the SQL that reads the caller's claim `key` as JSON, once per statement as [`Sql::claim`] does, or
    /// from the call's own claims in a definer that answers one row a call.
    #[must_use]
    pub fn claim_object(&self, key: &str) -> String {
        if self.reads_per_call() {
            return bound_claim("->", key);
        }
        let (setting, cast) = self.claims_setting();
        format!("(SELECT (current_setting({}, true)::{cast} -> {})::jsonb)", quote_literal(setting), quote_literal(key))
    }

    pub(crate) fn session_claim_object(&self, key: &str) -> String {
        if self.reads_per_call() {
            return bound_claim("->", key);
        }
        let (setting, cast) = self.claims_setting();
        format!("(SELECT (NULLIF(current_setting({}, true), '')::{cast} -> {})::jsonb)", quote_literal(setting), quote_literal(key))
    }

    pub(crate) fn session_claim_object_inline(&self, key: &str) -> String {
        if self.reads_per_call() {
            return bound_claim("->", key);
        }
        let (setting, cast) = self.claims_setting();
        format!("(NULLIF(current_setting({}, true), '')::{cast} -> {})::jsonb", quote_literal(setting), quote_literal(key))
    }

    pub(crate) fn session_claim_inline(&self, key: &str) -> String {
        if self.reads_per_call() {
            return bound_claim("->>", key) + &self.s.id_cast();
        }
        let (setting, cast) = self.claims_setting();
        format!("(NULLIF(current_setting({}, true), '')::{cast} ->> {})", quote_literal(setting), quote_literal(key)) + &self.s.id_cast()
    }

    #[must_use]
    pub fn id_claim(&self, key: &str) -> String {
        self.claim(key) + &self.s.id_cast()
    }

    #[must_use]
    pub fn id_claim_set(&self, key: &str) -> String {
        let set = format!("ARRAY(SELECT e{} FROM jsonb_array_elements_text({}::jsonb) e)", self.s.id_cast(), self.claim(key));
        self.taken(set, &format!("{}[]", self.s.id_type()))
    }

    /// Returns the SQL that reads the caller's claim `key` as an identifier, reading an unset or
    /// empty claims setting as no claims, once per statement as [`Sql::claim`] does, or from the call's own claims
    /// in a definer that answers one row a call.
    #[must_use]
    pub fn session_claim(&self, key: &str) -> String {
        if self.reads_per_call() {
            return bound_claim("->>", key) + &self.s.id_cast();
        }
        let (setting, cast) = self.claims_setting();
        format!("(SELECT NULLIF(current_setting({}, true), '')::{cast} ->> {})", quote_literal(setting), quote_literal(key)) + &self.s.id_cast()
    }

    pub(crate) fn virtual_levels(&self) -> R<Virtual> {
        Ok(topology::chain(self.s).map_err(|e| e.to_string())?.into_iter().filter(|l| l.is_virtual).map(|l| l.name.clone()).collect())
    }

    /// Compiles the row-level security policies for every `@rls` permission.
    ///
    /// # Errors
    ///
    /// The topology is invalid, or a permission cannot be compiled to a policy predicate.
    pub fn emit_rls(&self) -> Result<RlsResult, Error> {
        self.rls_result().map_err(Error::unplaced)
    }

    fn rls_result(&self) -> R<RlsResult> {
        let policy = Sql { borrow: Borrow::ByRows, asks: Asks::OncePerStatement, ..*self };
        policy.rls_policies()
    }

    fn rls_policies(&self) -> R<RlsResult> {
        let virt = self.virtual_levels()?;
        let mut res = RlsResult { table_schema: self.s.table_schema().to_string(), ..Default::default() };
        for obj in &self.s.objects {
            let cust = self.s.owner_subject(leaf(obj));
            for pm in obj.perms.iter().filter(|pm| pm.has_layer("rls") && !pm.predicate_only) {
                self.rls_perm_policies(&mut res, obj, pm, cust, &virt);
            }
        }
        Ok(res)
    }

    fn rls_perm_policies(&self, res: &mut RlsResult, obj: &Object, pm: &Perm, cust: Option<&Subject>, virt: &Virtual) {
        let pred = match self.admission_predicate(obj, pm, cust, virt) {
            Ok(p) => p,
            Err(e) => {
                res.unsupported.push(format!("{}.{}: {}", obj.name, pm.verb, e));
                return;
            }
        };
        let op = pm.maps();
        if op_to_cmd(op).is_empty() {
            res.unsupported.push(format!("{}.{}: @rls permission has no table-op maps", obj.name, pm.verb));
            return;
        }
        res.policies.push(op_policy(obj, op, format!("{}_{}", obj.table, op), &pred, false));
        match self.perm_require_sql(obj, pm, cust) {
            Err(e) => res.unsupported.push(format!("{}.{}: {}", obj.name, pm.verb, e)),
            Ok(req) if !req.is_empty() => res.policies.push(op_policy(obj, op, format!("{}_{}_require", obj.table, op), &req, true)),
            Ok(_) => {}
        }
    }

    pub(crate) fn edit_point_check_sql(&self, o: &Object) -> R<String> {
        match o.perms.iter().find(|pm| pm.has_layer("rls") && pm.maps() == "update") {
            Some(upd) => self.perm_point_check_sql(o, upd),
            None => Ok(String::new()),
        }
    }

    pub(crate) fn perm_point_check_sql(&self, o: &Object, pm: &Perm) -> R<String> {
        let virt = self.virtual_levels()?;
        let cust = self.s.owner_subject(leaf(o));
        let pred = self.admission_with_require(o, pm, cust, &virt)?;
        if pred.is_empty() {
            return Ok(String::new());
        }
        Ok(format!("SELECT EXISTS (SELECT 1 FROM {} WHERE {} = $1 AND ({}))", o.table, o.pk(), pred))
    }

    pub(crate) fn admission_predicate(&self, obj: &Object, pm: &Perm, cust: Option<&Subject>, virt: &Virtual) -> R<String> {
        let pred = self.rls_predicate(obj, pm, cust, virt)?;
        let arms = self.admit_arms(obj, pm.maps(), cust, virt)?;
        if arms.is_empty() {
            return Ok(pred);
        }
        Ok(format!("({}) OR {}", pred, arms.join(" OR ")))
    }

    fn admit_arms(&self, obj: &Object, op: &str, cust: Option<&Subject>, virt: &Virtual) -> R<Vec<String>> {
        let mut arms = Vec::new();
        for a in &obj.admits {
            if !contains(&a.ops, op) {
                continue;
            }
            arms.push(format!("({})", self.admit_arm_predicate(obj, a, op, cust, virt)?));
        }
        Ok(arms)
    }

    pub(crate) fn admit_arm_predicate(&self, obj: &Object, a: &Admit, op: &str, cust: Option<&Subject>, virt: &Virtual) -> R<String> {
        let cust_claim = cust.map_or("", demesne_syntax::Subject::identifies);
        let rels = rels_of(obj);
        let obj_leaf = leaf(obj);
        let branches = self.rls_subject_branches(obj, virt, obj_leaf, virt.contains(obj_leaf), self.s.object_references_staff(obj), op);
        let perm = a.perm(op);
        let terms = self.node_frags(obj, &perm, &a.tree, &rels, cust_claim)?;
        if terms.is_empty() {
            return Err(format!("object {} admit {}: no emittable term", quote(&obj.name), op));
        }
        let block = branches.beside_the_scope(self.rls_containment_block(obj, obj_leaf, &branches.inject, op)?);
        if block.is_empty() {
            return Ok(terms.join(" OR "));
        }
        Ok(format!("{} AND ({})", block, terms.join(" OR ")))
    }

    pub(crate) fn admission_with_require(&self, obj: &Object, pm: &Perm, cust: Option<&Subject>, virt: &Virtual) -> R<String> {
        let pred = self.admission_predicate(obj, pm, cust, virt)?;
        let req = self.perm_require_sql(obj, pm, cust)?;
        if req.is_empty() {
            return Ok(pred);
        }
        Ok(format!("({pred}) AND ({req})"))
    }

    pub(crate) fn rls_predicate(&self, obj: &Object, pm: &Perm, cust: Option<&Subject>, virt: &Virtual) -> R<String> {
        self.whole().rls_predicate_split(obj, pm, cust, virt, self.tail)
    }

    fn rls_predicate_split(&self, obj: &Object, pm: &Perm, cust: Option<&Subject>, virt: &Virtual, tail: Option<&crate::tail::Tail>) -> R<String> {
        let cust_claim = cust.map_or("", demesne_syntax::Subject::identifies);
        let rels = rels_of(obj);
        let obj_leaf = leaf(obj);
        let obj_is_global = virt.contains(obj_leaf);
        let has_staff = self.s.object_references_staff(obj);
        let mut branches = self.rls_subject_branches(obj, virt, obj_leaf, obj_is_global, has_staff, pm.maps());
        let (named, scoped_grant) = self.rls_expr_top_branches(obj, pm, &mut branches)?;
        let block_terms = match tail {
            Some(tail) => {
                let arms = flat_arms(&pm.tree);
                let render = |judge: Sql<'_>, at: std::ops::Range<usize>| -> R<Vec<String>> {
                    Ok(arms[at].iter().map(|arm| judge.node_frags(obj, pm, arm, &rels, cust_claim)).collect::<R<Vec<_>>>()?.concat())
                };
                let head_of = |judge: Sql<'_>, at: usize, room: usize| judge.head_of((obj, pm, arms[at], &rels, cust_claim), room);
                tail.split(*self, arms.len(), render, head_of)?
            }
            None => self.node_frags(obj, pm, &pm.tree, &rels, cust_claim)?,
        };
        let containment = self.rls_containment_block(obj, obj_leaf, &branches.inject, pm.maps())?;
        let containment_bearing = scoped_grant || !block_terms.is_empty();
        let block = branches.bound_by_terms(&named, &containment, &block_terms, containment_bearing);
        let top = branches.top;
        if top.is_empty() && !containment_bearing {
            return Err("no emittable grant terms".into());
        }
        let mut branches = top;
        if !block.is_empty() && containment_bearing {
            branches.push(format!("({block})"));
        }
        if branches.is_empty() {
            return Err(format!(
                "object {} permission {}: no emittable grant — a global object needs a platform-role subject",
                quote(&obj.name),
                quote(&pm.verb)
            ));
        }
        let mut pred = branches.join(" OR ");
        if let Some(sc) = &pm.self_check {
            let guard = format!("({sc} IS NULL OR {sc} = {})", self.id_claim(self.s.admin_identify()));
            pred = format!("{guard} AND ({pred})");
        }
        Ok(pred)
    }

    pub(crate) fn structural_branches(&self, obj: &Object, virt: &Virtual, op: &str) -> Vec<String> {
        let obj_leaf = leaf(obj);
        let obj_is_global = virt.contains(obj_leaf);
        let has_staff = self.s.object_references_staff(obj);
        let branches = self.rls_subject_branches(obj, virt, obj_leaf, obj_is_global, has_staff, op);
        branches.top.into_iter().filter(|arm| !branches.beside.contains(arm)).collect()
    }

    pub(crate) fn rls_subject_branches(&self, obj: &Object, virt: &Virtual, obj_leaf: &str, obj_is_global: bool, has_staff: bool, op: &str) -> Branches {
        let mut branches = Branches::default();
        let schema = self.s.definer_schema();
        for sub in &self.s.subjects {
            if let Some(m) = &sub.membership
                && virt.contains(sub.anchor())
            {
                branches.claim_only(self.membership_branch(obj, sub, m, obj_leaf, obj_is_global));
            } else if self.s.is_platform_role_subject(sub) && (has_staff || (obj_is_global && sub.anchor() == obj_leaf)) {
                branches.claim_only(definer_call(&format!("{schema}.{}", platform_role_fn(sub.anchor())), &[Arg::Fixed(self.id_claim(sub.identifies()))]));
            } else if sub.reach() == "grant"
                && let Some(reach) = self.grant_reach_for_subject(obj, sub, obj_leaf, obj_is_global, op)
            {
                branches.place(reach);
            }
        }
        self.rls_apply_claim_reach(obj, obj_is_global, &mut branches.inject, op);
        branches
    }

    fn membership_branch(&self, obj: &Object, sub: &Subject, m: &Membership, obj_leaf: &str, obj_is_global: bool) -> String {
        let f = definer_call(&format!("{}.{}", self.s.definer_schema(), membership_fn(m)), &[Arg::Fixed(self.id_claim(sub.identifies()))]);
        if scopes_its_level(obj) || obj_is_global {
            return f;
        }
        format!("({} AND {} IS NULL)", f, self.claim(&self.s.claim_key_for_level(obj_leaf)))
    }

    fn rls_apply_claim_reach(&self, obj: &Object, obj_is_global: bool, inject: &mut Inject, op: &str) {
        if obj_is_global {
            return;
        }
        for g in &self.s.grants {
            if g.claim_key.is_none() || !g.confers(op) || !contains(&obj.scoped, &g.level) {
                continue;
            }
            inject.entry(g.level.clone()).or_default().push(self.claim_reach_predicate(g));
        }
    }

    fn grant_reach_for_subject(&self, obj: &Object, sub: &Subject, obj_leaf: &str, obj_is_global: bool, op: &str) -> Option<GrantReach> {
        let g = self.s.grant_by_name(sub.reach_grant())?;
        if !contains(&obj.scoped, &g.level) || !g.confers(op) || g.table() == obj.table {
            return None;
        }
        let predicate = self.grant_reach_predicate(obj, g, sub.identifies(), op)?;
        Some(if Self::grant_reach_is_contained(obj, sub, g, obj_leaf, obj_is_global) {
            GrantReach::Contained { level: g.level.clone(), predicate }
        } else if obj_is_global || obj.grant_use(&g.name, op).is_some() {
            GrantReach::Top(predicate)
        } else {
            GrantReach::Beside(predicate)
        })
    }

    fn grant_reach_is_contained(obj: &Object, sub: &Subject, g: &Grant, obj_leaf: &str, obj_is_global: bool) -> bool {
        if scopes_its_level(obj) || obj_is_global {
            return false;
        }
        if g.level != obj_leaf {
            return true;
        }
        sub.anchor() == g.level
    }

    fn rls_expr_top_branches(&self, obj: &Object, pm: &Perm, branches: &mut Branches) -> R<(Vec<String>, bool)> {
        let Branches { top, inject, .. } = branches;
        let mut named = Vec::new();
        let leaves = pm.tree.leaves();
        let scoped_grant = leaves.iter().any(|t| t.builtin() == "scoped");
        for t in &leaves {
            if t.grant_ref().is_empty() {
                continue;
            }
            if let Some(g) = self.s.grant_by_name(t.grant_ref())
                && !g.confers(pm.maps())
            {
                continue;
            }
            let added = self.reaches_a_named_grant_adds(obj, pm, t.grant_ref(), top, inject)?;
            let fresh: Vec<String> = added.iter().filter(|reach| !top.contains(*reach)).cloned().collect();
            top.extend(fresh);
            named.extend(added);
        }
        for t in &leaves {
            if t.builtin() == "public" && !top.iter().any(|x| x == "true") {
                top.push("true".into());
            }
        }
        for t in &leaves {
            if t.builtin() != "self" {
                continue;
            }
            let frag = format!("{} = {}", t.self_col(), self.id_claim(self.s.admin_identify()));
            if !top.contains(&frag) {
                top.push(frag);
            }
        }
        Ok((named, scoped_grant))
    }

    pub(crate) fn rls_containment_block(&self, obj: &Object, obj_leaf: &str, inject: &Inject, op: &str) -> R<String> {
        let paths = topology::ancestor_paths(self.s, obj_leaf).map_err(|e| e.to_string())?;
        let mut path_preds = Vec::new();
        for path in &paths {
            let cols: Vec<String> = path
                .iter()
                .filter(|lvl| !(lvl.is_virtual || (obj.is_level_entity() && lvl.name == obj.level())))
                .map(|lvl| self.containment_col_pred(obj, lvl, inject, op))
                .collect();
            path_preds.push(cols.join(" AND "));
        }
        if path_preds.len() == 1
            && let Some(only) = path_preds.pop()
        {
            return Ok(only);
        }
        Ok(path_preds.iter().map(|p| format!("({p})")).collect::<Vec<_>>().join(" OR "))
    }

    fn containment_col_pred(&self, obj: &Object, lvl: &Level, inject: &Inject, op: &str) -> String {
        let col = self.s.scope_col(obj, &lvl.name);
        let mut col_pred = format!("{} = {}", col, self.id_claim(&lvl.claim_key()));
        if obj.scope_is_wildcard_for(&lvl.name, op) {
            col_pred = format!("({col} IS NULL OR {col_pred})");
        } else if obj.scope_is_wildcard(&lvl.name) {
            col_pred = format!("{} IS NOT DISTINCT FROM {}", col, self.id_claim(&lvl.claim_key()));
        }
        if let Some(reaches) = inject.get(&lvl.name).filter(|r| !r.is_empty()) {
            col_pred = format!("({} OR {})", col_pred, reaches.join(" OR "));
        }
        col_pred
    }

    fn reaches_a_named_grant_adds(&self, obj: &Object, pm: &Perm, grant: &str, placed: &[String], inject: &Inject) -> R<Vec<String>> {
        let within = |reach: &String| inject.iter().find(|(_, reaches)| reaches.contains(reach)).map(|(level, _)| level.clone());
        let (widened, beside): (Vec<String>, Vec<String>) =
            self.grant_ref_reaches(obj, grant, pm.maps(), placed)?.into_iter().partition(|reach| within(reach).is_some());
        if beside.is_empty()
            && let Some(level) = widened.first().and_then(within)
        {
            return Err(format!(
                "object {} permission {}: `via grant {}` adds nothing here: the grant already widens level {} for the callers it reaches, and the permission's other terms still bind them; remove the term",
                quote(&obj.name),
                quote(&pm.verb),
                grant,
                quote(&level)
            ));
        }
        Ok(beside)
    }

    fn grant_ref_reaches(&self, obj: &Object, grant_name: &str, op: &str, placed: &[String]) -> R<Vec<String>> {
        let Some(g) = self.s.grant_by_name(grant_name) else {
            return Err(format!("object {}: permission references unknown grant {} (via grant)", quote(&obj.name), quote(grant_name)));
        };
        if !contains(&obj.scoped, &g.level) {
            return Err(format!(
                "object {}: `via grant {}` confers reach at level {}, not in the object's scope {}",
                quote(&obj.name),
                grant_name,
                quote(&g.level),
                fmt_slice(&obj.scoped)
            ));
        }
        let mut claims = self.s.subjects.iter().filter(|sub| sub.reach() == "grant" && sub.reach_grant() == grant_name).map(Subject::identifies);
        let Some(first) = claims.next().filter(|claim| !claim.is_empty()) else {
            return Err(format!(
                "object {}: grant {} has no reaching subject (a `subject … reach via grant {}`) to supply a claim",
                quote(&obj.name),
                quote(grant_name),
                grant_name
            ));
        };
        let mut reaches: Vec<String> = self.grant_reach_predicate(obj, g, first, op).into_iter().collect();
        for claim in claims {
            if let Some(reach) = self.grant_reach_predicate(obj, g, claim, op)
                && placed.contains(&reach)
                && !reaches.contains(&reach)
            {
                reaches.push(reach);
            }
        }
        Ok(reaches)
    }

    fn grant_reach_predicate(&self, obj: &Object, g: &Grant, claim: &str, op: &str) -> Option<String> {
        let col = self.s.scope_col(obj, &g.level);
        let schema = self.s.definer_schema();
        let member = |f: String| format!("{} IN (SELECT {}.{}({}))", col, schema, f, self.id_claim(claim));
        match obj.grant_use(&g.name, op) {
            None => Some(member(format!("{}_reach_set", g.definer_base()))),
            Some(u) if !u.via.is_empty() => {
                let vias = u.via.iter().map(|name| self.s.grant_by_name(name).filter(|via| via.confers(op))).collect::<Option<Vec<_>>>()?;
                let members: Vec<String> = vias.iter().map(|via| member(format!("{}_reach_set", via.definer_base()))).collect();
                match members.as_slice() {
                    [only] => Some(only.clone()),
                    _ => Some(format!("({})", members.join(" OR "))),
                }
            }
            Some(u) if u.unscoped => Some(member(format!("{}_reach_unscoped_set", g.definer_base()))),
            Some(u) => {
                let bound = u.bound.as_deref().unwrap_or("");
                Some(format!(
                    "({} OR ({} AND {} = {}))",
                    member(format!("{}_reach_unscoped_set", g.definer_base())),
                    member(format!("{}_reach_set", g.definer_base())),
                    self.s.scope_col(obj, bound),
                    self.id_claim(&self.s.claim_key_for_level(bound))
                ))
            }
        }
    }

    fn claim_reach_predicate(&self, g: &Grant) -> String {
        format!("{} = {}", self.claim(g.claim_key()), quote_literal(g.claim_value()))
    }

    pub(crate) fn object_verb_predicate(&self, obj: &Object, verb: &str, virt: &Virtual) -> R<String> {
        self.object_verb_predicate_for(obj, verb, "", virt)
    }

    pub(crate) fn object_verb_predicate_for(&self, obj: &Object, verb: &str, op: &str, virt: &Virtual) -> R<String> {
        let Some(pm) = obj.perms.iter().find(|pm| pm.verb == verb && pm.has_layer("rls")) else {
            return Err(format!("object {} has no @rls permission {} for a cross-object reference", quote(&obj.name), quote(verb)));
        };
        let cust = self.s.owner_subject(leaf(obj));
        if op.is_empty() {
            return self.perm_predicate(obj, pm, cust, virt);
        }
        let mut borrowed = pm.clone();
        borrowed.maps = Some(op.to_string());
        self.perm_predicate(obj, &borrowed, cust, virt)
    }

    fn arg_src(&self, a: &ArgSrc) -> Arg {
        match a {
            ArgSrc::Claim(c) if !c.is_empty() => Arg::Fixed(self.id_claim(c)),
            _ => Arg::Row(a.col().to_string()),
        }
    }

    fn mode_plane_scope(&self, scope: &str, cust_claim: &str) -> String {
        if self.s.subject_by_name(scope).is_some_and(|sub| sub.identifies() == cust_claim) {
            return format!("{} IS NOT NULL", self.claim(cust_claim));
        }
        format!("{} IS NULL", self.claim(cust_claim))
    }

    fn guardable(&self, t: &Term, rels: &Rels) -> bool {
        if t.builtin() == "session" {
            return true;
        }
        if !t.walk_verb().is_empty() {
            return false;
        }
        match rels.get(t.ident()) {
            Some(r) => match &r.repr {
                Repr::Role => !r.types.first().and_then(|t| self.s.subject_by_name(t)).is_some_and(|st| self.s.is_platform_role_subject(st)),
                Repr::MemberIn(_) => true,
                _ => false,
            },
            None => false,
        }
    }

    fn rls_leaf_frags(&self, obj: &Object, pm: &Perm, t: &Term, rels: &Rels, cust_claim: &str) -> R<Vec<String>> {
        let b = t.builtin();
        if b == "scoped" || !t.grant_ref().is_empty() || b == "public" || b == "self" {
            return Ok(Vec::new());
        }
        let frags = self.emit_term(obj, pm, t, rels, cust_claim)?;
        Ok(frags
            .into_iter()
            .map(|f| match &pm.guard {
                Some(g) if self.guardable(t, rels) => format!("({} AND {})", f, guard_sql(g)),
                _ => f,
            })
            .collect())
    }

    pub(crate) fn node_frags(&self, obj: &Object, pm: &Perm, n: &PermNode, rels: &Rels, cust_claim: &str) -> R<Vec<String>> {
        self.node_frags_mode(obj, pm, n, rels, cust_claim, false)
    }

    fn node_frags_mode(&self, obj: &Object, pm: &Perm, n: &PermNode, rels: &Rels, cust_claim: &str, require: bool) -> R<Vec<String>> {
        match n {
            PermNode::Leaf(t) => match self.required_row {
                None => self.leaf_frags((obj, pm, t), rels, cust_claim, require),
                Some(required) => self.leaf_frags_by_row(required, (obj, pm, t), rels, cust_claim, require),
            },
            PermNode::Or(kids) => {
                let mut out = Vec::new();
                for k in compiled_order(kids) {
                    out.extend(self.node_frags_mode(obj, pm, k, rels, cust_claim, require)?);
                }
                Ok(out)
            }
            PermNode::And(kids) => {
                let parts = self.and_parts_mode(obj, pm, kids, rels, cust_claim, require)?;
                if parts.is_empty() {
                    return Ok(Vec::new());
                }
                Ok(vec![parts.into_iter().map(|(_, part)| part).collect::<Vec<_>>().join(" AND ")])
            }
            PermNode::Not(k) => {
                let kf = self.flipped().node_frags_mode(obj, pm, k, rels, cust_claim, require)?;
                if kf.is_empty() {
                    return Ok(Vec::new());
                }
                Ok(vec![format!("({}) IS NOT TRUE", kf.join(" OR "))])
            }
        }
    }

    pub(crate) fn and_parts(&self, obj: &Object, pm: &Perm, kids: &[PermNode], rels: &Rels, cust_claim: &str) -> R<Vec<(Option<usize>, String)>> {
        self.and_parts_mode(obj, pm, kids, rels, cust_claim, false)
    }

    fn and_parts_mode(&self, obj: &Object, pm: &Perm, kids: &[PermNode], rels: &Rels, cust_claim: &str, require: bool) -> R<Vec<(Option<usize>, String)>> {
        let mut frags = Vec::with_capacity(kids.len());
        while frags.len() < kids.len() {
            let at = frags.len();
            let pair = kids.get(at + 1).and_then(|next| barred_beside(&kids[at], next)).filter(|_| !require);
            match pair.map(|pair| self.declared_pair(obj, pm, pair, rels, cust_claim)).transpose()?.flatten() {
                Some(fused) => frags.extend([vec![fused], Vec::new()]),
                None => frags.push(self.node_frags_mode(obj, pm, &kids[at], rels, cust_claim, require)?),
            }
        }
        Ok(conjuncts(kids, &frags))
    }

    fn leaf_frags(&self, (obj, pm, t): (&Object, &Perm, &Term), rels: &Rels, cust_claim: &str, require: bool) -> R<Vec<String>> {
        if require { self.require_leaf_frags(obj, pm, t, rels, cust_claim) } else { self.rls_leaf_frags(obj, pm, t, rels, cust_claim) }
    }

    fn leaf_frags_by_row(&self, required: &str, at: (&Object, &Perm, &Term), rels: &Rels, cust_claim: &str, require: bool) -> R<Vec<String>> {
        let judge = Sql { required_row: None, ..*self };
        if judge.unhoisted().leaf_frags(at, rels, cust_claim, require)? == judge.flipped().unhoisted().leaf_frags(at, rels, cust_claim, require)? {
            return judge.leaf_frags(at, rels, cust_claim, require);
        }
        let (kept, barred) = (judge.leaf_frags(at, rels, cust_claim, require)?, judge.flipped().leaf_frags(at, rels, cust_claim, require)?);
        Ok(vec![format!("CASE WHEN {required} THEN ({}) ELSE ({}) END", kept.join(" OR "), barred.join(" OR "))])
    }

    fn emit_term(&self, obj: &Object, pm: &Perm, t: &Term, rels: &Rels, cust_claim: &str) -> R<Vec<String>> {
        if let Some(mut frag) = mode_row_sql(t) {
            if !t.mode_scope().is_empty() {
                frag = format!("{} AND {}", frag, self.mode_plane_scope(t.mode_scope(), cust_claim));
            }
            return Ok(vec![frag]);
        }
        if !t.walk_verb().is_empty() {
            return self.rls_emit_walk(obj, t, rels);
        }
        if let Some((rel_name, access)) = grant_selector(t.ident(), rels) {
            let r = rels[rel_name];
            let Repr::Grant(vg) = &r.repr else { unreachable!() };
            return self.emit_grant_frags(obj, r, vg, access, cust_claim);
        }
        if let Some(res) = self.rls_emit_builtin(obj, pm, t, rels, cust_claim) {
            return res;
        }
        self.rls_emit_relation(obj, pm, t, rels, cust_claim)
    }

    fn rls_emit_walk(&self, obj: &Object, t: &Term, rels: &Rels) -> R<Vec<String>> {
        let Some(parent) = rels.get(t.ident()) else {
            return Err(format!("role-walk references unknown relation {}", quote(t.ident())));
        };
        let Repr::Column(col) = &parent.repr else {
            return Err(format!("role-walk parent {} must be a column relation", quote(t.ident())));
        };
        let level = &parent.types[0];
        let path = topology::ancestor_path(self.s, level).map_err(|e| format!("role-walk {}->{}: {e}", quote(t.ident()), t.walk_verb()))?;
        let non_virtual: Vec<&Level> = path.into_iter().filter(|l| !l.is_virtual).collect();
        let mut args = vec![Arg::Fixed(self.id_claim(self.s.admin_identify()))];
        for (i, lvl) in non_virtual.iter().enumerate() {
            if i == non_virtual.len() - 1 {
                args.push(Arg::Row(col.column.clone()));
            } else {
                args.push(Arg::Row(self.s.scope_col(obj, &lvl.name)));
            }
        }
        Ok(vec![definer_call(&format!("{}.is_{}_{}", self.s.definer_schema(), level, self.s.admin_name()), &args)])
    }

    fn memberin_reach_frag(&self, level: &str, member: bool) -> R<String> {
        let schema = self.s.definer_schema();
        if member {
            let name = format!("{}_memberin_{}", self.s.admin_name(), level);
            let args = [Arg::Fixed(self.id_claim(self.s.admin_identify())), Arg::Fixed(self.id_claim(&self.s.claim_key_for_level(level)))];
            return Ok(definer_call(&format!("{schema}.{name}"), &args));
        }
        let path = topology::ancestor_path(self.s, level).map_err(|e| format!("memberin {level} reachedby: {e}"))?;
        let mut args = vec![Arg::Fixed(self.id_claim(self.s.admin_identify()))];
        for lvl in path {
            if lvl.is_virtual {
                continue;
            }
            args.push(Arg::Fixed(self.id_claim(&self.s.claim_key_for_level(&lvl.name))));
        }
        Ok(definer_call(&format!("{}.is_{}_{}", schema, level, self.s.admin_name()), &args))
    }

    fn rls_emit_builtin(&self, obj: &Object, pm: &Perm, t: &Term, rels: &Rels, cust_claim: &str) -> Option<R<Vec<String>>> {
        let b = t.builtin();
        Some(match b {
            "open" => Ok(vec!["true".into()]),
            "app_scope" => self.rls_emit_app_scope(obj, t, rels, cust_claim),
            "store_manage" => self.rls_emit_store_manage(obj),
            "session" => self.rls_emit_session(obj, pm, t, rels, cust_claim),
            "kind" => Ok(vec![format!("{} = {}", self.claim("kind"), quote_literal(t.kind_val()))]),
            "claim" if t.claim_absent() => Ok(vec![format!("{} IS NULL", self.claim(t.claim_key()))]),
            "claim" => Ok(vec![format!("{} = {}", self.claim(t.claim_key()), quote_literal(t.claim_val()))]),
            "row" | "element" | "slot" | "clock" => Ok(vec![row_term_sql(t)]),
            "slot_held" => {
                let (col, claim) = t.slot_held().expect("a slot_held term carries its column and claim");
                Ok(vec![self.held_sql(&format!("{SLOT}.{col}"), claim)])
            }
            "element_held" => Ok(vec![self.held_sql(ELEMENT, t.element_held().expect("an element_held term carries its claim"))]),
            "holds_at" => Err(format!("{} on {}: it reads the rows a composition's `path` declares, and is written only there", t.display(), quote(&obj.name))),
            "within" => {
                let col = self.s.scope_col(obj, t.within_level());
                let claim = self.id_claim(&self.s.claim_key_for_level(t.within_level()));
                if t.within_exact() {
                    Ok(vec![format!("{col} IS NOT DISTINCT FROM {claim}")])
                } else if t.within_nullable() {
                    Ok(vec![format!("({col} IS NULL OR {col} = {claim})")])
                } else {
                    Ok(vec![format!("{col} = {claim}")])
                }
            }
            "holds" => self.rls_emit_holds(obj, t),
            "holds_every" => self.rls_emit_holds_every(obj, t),
            "some" => self.rls_emit_some(obj, pm, t, rels, cust_claim),
            "declared" => self.rls_emit_declared(obj, pm, t, rels, cust_claim),
            "" => {
                if is_perm_key_lit(t.ident()) {
                    Err(format!("capability term {} belongs to the PDP, not RLS", quote(t.ident())))
                } else {
                    return None;
                }
            }
            other => Err(format!("builtin @{other} is not emittable in RLS")),
        })
    }

    fn rls_emit_holds(&self, obj: &Object, t: &Term) -> R<Vec<String>> {
        let perm = t.holds_perm();
        let rs = self.s.holds_role_store(perm).map_err(|e| format!("@holds({}) on {}: {e}", quote(perm), quote(&obj.name)))?;
        if rs.perms_col.is_none() {
            return Err(format!("@holds({}) on {}: rolestore {} declares no `permissions` column", quote(perm), quote(&obj.name), quote(&rs.name)));
        }
        let chain = topology::chain(self.s).map_err(|e| e.to_string())?;
        let plane_depth = self.s.rolestore_plane_depth(rs);
        let mut args = vec![Arg::Fixed(self.id_claim(self.s.admin_identify()))];
        let mut stands = Vec::new();
        for l in chain.into_iter().filter(|l| !l.is_virtual).take(rs.scope_cols.len().min(plane_depth)) {
            let claim = self.id_claim(&l.claim_key());
            let top = stands.is_empty();
            let col = contains(&obj.scoped, &l.name).then(|| self.s.scope_col(obj, &l.name));
            stands.push(session_stands(top, &claim, col.as_deref()));
            args.push(col.map_or_else(|| Arg::Fixed("NULL".into()), Arg::Row));
        }
        args.push(Arg::Fixed(quote_literal(perm)));
        let schema = self.s.definer_schema();
        let assigned = definer_call(&format!("{schema}.{}", self.s.holds_perm_fn(rs)), &args);
        if rs.held_claim.is_none() {
            return Ok(vec![assigned]);
        }
        let held = definer_call(&format!("{schema}.{}", held_fn(&self.s.holds_perm_fn(rs))), &[Arg::Fixed(quote_literal(perm))]);
        Ok(vec![format!("({assigned} OR ({held} AND {}))", stands.join(" AND "))])
    }

    fn rls_emit_declared(&self, obj: &Object, pm: &Perm, t: &Term, rels: &Rels, cust_claim: &str) -> R<Vec<String>> {
        let scope = t.declared_scope().ok_or_else(|| format!("{} is no `every` or `none` term", t.display()))?;
        let judge = if scope.quantifier == Quantifier::None { self.flipped() } else { *self };
        let body = judge.node_frags(obj, pm, &scope.body, rels, cust_claim)?;
        if body.is_empty() {
            return Err(format!("`{}` on {}: its brackets compile to no predicate", t.display(), quote(&obj.name)));
        }
        judge.refuse_declared_columns(&body, (obj, pm, &scope.body, rels, cust_claim), scope, &t.display())?;
        let decided = self.declared_rows_sql(&self.declared_rows(scope, rels), scope, &body.join(" OR "));
        Ok(vec![match &scope.source {
            DeclaredSource::Table { .. } => decided,
            DeclaredSource::Setting(name) if self.bounds_above() => {
                format!("(jsonb_typeof({}) IS DISTINCT FROM 'object' OR {decided})", self.declared_setting(name))
            }
            DeclaredSource::Setting(name) => format!("jsonb_typeof({}) IS NOT DISTINCT FROM 'object' AND {decided}", self.declared_setting(name)),
        }])
    }

    fn declared_pair(
        &self,
        obj: &Object,
        pm: &Perm,
        (every, none): (&demesne_syntax::DeclaredScope, &demesne_syntax::DeclaredScope),
        rels: &Rels,
        cust_claim: &str,
    ) -> R<Option<String>> {
        let (Some((col, required)), Some((_, barred))) = (&every.filter, &none.filter) else { return Ok(None) };
        if !self.bounds_agree_at_every_leaf(obj, pm, &every.body, rels, cust_claim)? {
            return Ok(None);
        }
        let role = format!("{SLOT}.{col}");
        let is_required = format!("{role} = {}", quote_literal(required));
        let body = if self.unhoisted().node_frags(obj, pm, &every.body, rels, cust_claim)?
            == self.flipped().unhoisted().node_frags(obj, pm, &every.body, rels, cust_claim)?
        {
            self.node_frags(obj, pm, &every.body, rels, cust_claim)?
        } else {
            Sql { required_row: Some(&is_required), ..*self }.node_frags(obj, pm, &every.body, rels, cust_claim)?
        };
        if body.is_empty() {
            return Err(format!("`every {}` on {}: its brackets compile to no predicate", every.var, quote(&obj.name)));
        }
        self.refuse_declared_columns(&body, (obj, pm, &every.body, rels, cust_claim), every, &format!("every {} … and none where …", every.var))?;
        let rows = self.declared_rows(every, rels);
        let passes = format!(
            "(VALUES ({}), ({})) AS {PASS}(v), LATERAL (SELECT * FROM {rows} WHERE {role} = {PASS}.v OFFSET 0) AS {SLOT}",
            quote_literal(required),
            quote_literal(barred)
        );
        let fails = if self.bounds_above() {
            format!("({}) IS NOT DISTINCT FROM ({role} <> {})", body.join(" OR "), quote_literal(required))
        } else {
            format!("({}) IS DISTINCT FROM ({is_required})", body.join(" OR "))
        };
        let decided = format!("NOT EXISTS (SELECT 1 FROM {passes} WHERE {fails})");
        let decided = match every.counted {
            Counted::AnyNumber => decided,
            Counted::AtLeastOne => format!("(EXISTS (SELECT 1 FROM {rows} WHERE {is_required}) AND {decided})"),
        };
        Ok(Some(match &every.source {
            DeclaredSource::Table { .. } => decided,
            DeclaredSource::Setting(name) if self.bounds_above() => {
                format!("(jsonb_typeof({}) IS DISTINCT FROM 'object' OR {decided})", self.declared_setting(name))
            }
            DeclaredSource::Setting(name) => {
                format!("CASE WHEN jsonb_typeof({}) IS NOT DISTINCT FROM 'object' THEN {decided} ELSE false END", self.declared_setting(name))
            }
        }))
    }

    fn bounds_agree_at_every_leaf(&self, obj: &Object, pm: &Perm, n: &PermNode, rels: &Rels, cust_claim: &str) -> R<bool> {
        match n {
            PermNode::Leaf(t) => {
                let (kept, barred) =
                    (self.unhoisted().rls_leaf_frags(obj, pm, t, rels, cust_claim)?, self.flipped().unhoisted().rls_leaf_frags(obj, pm, t, rels, cust_claim)?);
                Ok(kept.is_empty() == barred.is_empty())
            }
            PermNode::Not(k) => self.flipped().bounds_agree_at_every_leaf(obj, pm, k, rels, cust_claim),
            PermNode::And(kids) | PermNode::Or(kids) => {
                let agree = kids.iter().map(|k| self.bounds_agree_at_every_leaf(obj, pm, k, rels, cust_claim)).collect::<R<Vec<bool>>>()?;
                Ok(agree.into_iter().all(|kid| kid))
            }
        }
    }

    fn declared_rows(&self, scope: &demesne_syntax::DeclaredScope, rels: &Rels) -> String {
        let columns: BTreeSet<String> = declared_columns(scope, rels).into_iter().collect();
        match &scope.source {
            DeclaredSource::Setting(name) => {
                let fields: Vec<String> = columns.iter().map(|c| format!("{c} text")).collect();
                format!("jsonb_to_recordset({} -> {ELEMENT}) AS {SLOT}({})", self.declared_setting(name), fields.join(", "))
            }
            DeclaredSource::Table { table, key_col } if !self.reads_per_call() => {
                format!("{}.{}({ELEMENT}) AS {SLOT}", self.s.definer_schema(), declared_fn(table, key_col))
            }
            DeclaredSource::Table { table, key_col } => {
                let selected: Vec<String> = columns.iter().map(|c| format!("{table}.{c}::text AS {c}")).collect();
                format!("(SELECT {} FROM {table} WHERE {table}.{key_col} = {ELEMENT}::text) AS {SLOT}", selected.join(", "))
            }
        }
    }

    pub(crate) fn declared_rows_sql(&self, from: &str, scope: &demesne_syntax::DeclaredScope, body: &str) -> String {
        let mut conds = Vec::new();
        if let Some((col, val)) = &scope.filter {
            conds.push(format!("{SLOT}.{col} = {}", quote_literal(val)));
        }
        let fails = match (scope.quantifier, self.bounds_above()) {
            (Quantifier::Every, false) => "IS NOT TRUE",
            (Quantifier::Every, true) => "IS FALSE",
            (Quantifier::None, false) => "IS NOT FALSE",
            (Quantifier::None, true) => "IS TRUE",
        };
        let counted = conds.clone();
        conds.push(format!("({body}) {fails}"));
        let decided = format!("NOT EXISTS (SELECT 1 FROM {from} WHERE {})", conds.join(" AND "));
        match scope.counted {
            Counted::AnyNumber => decided,
            Counted::AtLeastOne if counted.is_empty() => format!("(EXISTS (SELECT 1 FROM {from}) AND {decided})"),
            Counted::AtLeastOne => format!("(EXISTS (SELECT 1 FROM {from} WHERE {}) AND {decided})", counted.join(" AND ")),
        }
    }

    pub(crate) fn flipped(&self) -> Self {
        Sql { negated: !self.negated, ..*self }
    }

    pub(crate) fn bounds_above(&self) -> bool {
        self.upper != self.negated
    }

    pub(crate) fn hop_arg(&self, name: &str) -> String {
        if self.binds == Binds::HopRow { format!("{HOP}.{name}") } else { format!("p_{name}") }
    }

    pub(crate) fn judged(&self, nest: Option<usize>, upper: bool) -> Self {
        Sql {
            s: self.s,
            definer_body: false,
            nest,
            upper,
            negated: false,
            given: None,
            binds: Binds::Parameters,
            reads: Reads::PerStatement,
            borrow: Borrow::ByDefiner,
            asks: if self.asks == Asks::WithinStatement { Asks::WithinStatement } else { Asks::PerCall },
            hoist: self.hoist,
            tail: None,
            required_row: None,
        }
    }

    pub(crate) fn composition_fn(&self, obj: &Object, r: &Relation) -> String {
        let level = match (&r.repr, self.nest) {
            (Repr::Composition(vc), Some(k)) if vc.path.is_some() => format!("_{k}"),
            _ => String::new(),
        };
        format!("{}_composition_{}{level}{}", obj.name, r.name, if self.bounds_above() { "_upper" } else { "" })
    }

    pub(crate) fn held_sql(&self, value: &str, claim: &str) -> String {
        let held = format!("ARRAY(SELECT e FROM jsonb_array_elements_text({}::jsonb) e)", self.claim(claim));
        format!("{value} = ANY({})", self.taken(held, "text[]"))
    }

    fn declared_setting(&self, name: &str) -> String {
        self.taken(format!("(SELECT NULLIF(current_setting({}, true), '')::jsonb)", quote_literal(&format!("{DECLARED_SETTINGS}.{name}"))), "jsonb")
    }

    pub(crate) fn clear_of_sql(&self, value: &str, claim: &str) -> String {
        let list = self.claim_object(claim);
        format!("jsonb_typeof({list}) = 'array' AND {value} <> ALL(ARRAY(SELECT e FROM jsonb_array_elements_text({list}) e))")
    }

    pub(crate) fn some_bounds(&self, scope: &demesne_syntax::SomeScope) -> Vec<String> {
        let mut bound = Vec::new();
        if let Some(prefix) = &scope.prefix {
            bound.push(format!("starts_with({ELEMENT}, {})", quote_literal(prefix)));
        }
        if let Some(held) = &scope.held {
            bound.push(self.held_sql(ELEMENT, held));
        }
        if let Some(clear) = &scope.clear_of {
            bound.push(self.clear_of_sql(ELEMENT, clear));
        }
        bound
    }

    pub(crate) fn some_body(&self, body: &[String]) -> String {
        format!("({}){}", body.join(" OR "), if self.bounds_above() { " IS NOT FALSE" } else { "" })
    }

    fn rls_emit_some(&self, obj: &Object, pm: &Perm, t: &Term, rels: &Rels, cust_claim: &str) -> R<Vec<String>> {
        let scope = t.some_scope().ok_or_else(|| format!("{} is no `some` term", t.display()))?;
        let body = self.node_frags(obj, pm, &scope.body, rels, cust_claim)?;
        if body.is_empty() {
            return Err(format!("`some {}` on {}: its brackets compile to no predicate", scope.var, quote(&obj.name)));
        }
        let elements = format!("unnest({}.{}) AS demesne_element({ELEMENT_COLUMN})", obj.table, scope.col);
        let mut bound = self.some_bounds(scope);
        if body.iter().any(|frag| frag.contains(ELEMENT)) {
            self.refuse_the_element_column(&body, (obj, pm, &scope.body, rels, cust_claim), &t.display())?;
            bound.push(self.some_body(&body));
            return Ok(vec![format!("EXISTS (SELECT 1 FROM {elements} WHERE {})", bound.join(" AND "))]);
        }
        let bounded = if bound.is_empty() {
            format!("EXISTS (SELECT 1 FROM {elements})")
        } else {
            format!("EXISTS (SELECT 1 FROM {elements} WHERE {})", bound.join(" AND "))
        };
        Ok(vec![format!("CASE WHEN {bounded} THEN {} ELSE false END", self.some_body_beside(&body))])
    }

    pub(crate) fn refuse_the_element_column(&self, rendered: &[String], at: Judged<'_>, term: &str) -> R<()> {
        match self.bare_name(rendered, at, |name| name.eq_ignore_ascii_case(ELEMENT_COLUMN))? {
            Some(name) => Err(format!(
                "`{term}` on {}: its brackets read a column named `{name}`, and inside the scan of the elements that name is the element's: rename the column, or test it outside the `some`",
                quote(&at.0.name)
            )),
            None => Ok(()),
        }
    }

    fn refuse_declared_columns(&self, rendered: &[String], at: Judged<'_>, scope: &demesne_syntax::DeclaredScope, term: &str) -> R<()> {
        let fields = declared_columns(scope, at.3);
        match self.bare_name(rendered, at, |name| fields.iter().any(|field| field.eq_ignore_ascii_case(name)))? {
            Some(name) => Err(format!(
                "`{term}` on {}: its brackets read a column named `{name}`, and inside them that name is the declared rows' field: rename the column or the field",
                quote(&at.0.name)
            )),
            None => Ok(()),
        }
    }

    fn bare_name(&self, rendered: &[String], (obj, pm, n, rels, cust_claim): Judged<'_>, taken: impl Fn(&str) -> bool) -> R<Option<String>> {
        let unhoisted;
        let frags = if self.hoist.is_some() {
            unhoisted = self.unhoisted().node_frags(obj, pm, n, rels, cust_claim)?;
            &unhoisted
        } else {
            rendered
        };
        Ok(frags.iter().flat_map(|frag| crate::bare::bare_names(frag)).find(|name| taken(name)).map(str::to_string))
    }

    fn some_body_beside(&self, body: &[String]) -> String {
        format!("({}) {}", body.join(" OR "), if self.bounds_above() { "IS NOT FALSE" } else { "IS TRUE" })
    }

    pub(crate) fn holds_every_fn(&self, rs: &demesne_syntax::RoleStore, level: &str) -> String {
        format!("{}_every_{level}", self.s.holds_perm_fn(rs))
    }

    pub(crate) fn holds_every_levels(&self, obj: &Object, t: &Term) -> R<(&demesne_syntax::RoleStore, Vec<String>)> {
        let (perm, _, level) = t.holds_every().ok_or_else(|| format!("{} is no `@holds … every` term", t.display()))?;
        let refuse = |why: String| format!("{} on {}: {why}", t.display(), quote(&obj.name));
        let rs = self.s.holds_role_store(perm).map_err(|e| refuse(e.to_string()))?;
        if rs.perms_col.is_none() {
            return Err(refuse(format!("rolestore {} declares no `permissions` column", quote(&rs.name))));
        }
        let depth = self.s.rolestore_plane_depth(rs).min(rs.scope_cols.len());
        let levels: Vec<String> =
            topology::chain(self.s).map_err(|e| e.to_string())?.into_iter().filter(|l| !l.is_virtual).take(depth).map(|l| l.name.clone()).collect();
        if !levels.iter().any(|l| l == level) {
            return Err(refuse(format!("rolestore {} holds no assignment at level {}", quote(&rs.name), quote(level))));
        }
        Ok((rs, levels))
    }

    fn rls_emit_holds_every(&self, obj: &Object, t: &Term) -> R<Vec<String>> {
        let (rs, levels) = self.holds_every_levels(obj, t)?;
        let (perm, col, level) = t.holds_every().expect("holds_every_levels accepted the term");
        let mut args = vec![self.id_claim(self.s.admin_identify())];
        for l in &levels {
            if l == level {
                args.push(col.to_string());
            } else if contains(&obj.scoped, l) {
                args.push(self.s.scope_col(obj, l));
            } else {
                args.push("NULL".into());
            }
        }
        args.push(quote_literal(perm));
        Ok(vec![format!("{}.{}({})", self.s.definer_schema(), self.holds_every_fn(rs, level), args.join(", "))])
    }

    fn rls_emit_app_scope(&self, obj: &Object, t: &Term, rels: &Rels, cust_claim: &str) -> R<Vec<String>> {
        req_claim(cust_claim, obj, "@app_scope")?;
        let mut base = format!("{} IS NULL", self.claim(cust_claim));
        for ex in t.exclude_rels() {
            let Some(r) = rels.get(ex.as_str()) else {
                return Err(format!("@app_scope(exclude {}): unknown relation", quote(ex)));
            };
            let Repr::Column(vc) = &r.repr else {
                return Err(format!("@app_scope(exclude {}): excluded relation must be an owner column", quote(ex)));
            };
            base = match &vc.discrim_col {
                Some(d) => format!("({} AND {} IS DISTINCT FROM {})", base, d, quote_literal(vc.discrim_val.as_deref().unwrap_or(""))),
                None => format!("({} AND {} IS NULL)", base, vc.column),
            };
        }
        Ok(vec![base])
    }

    fn rls_emit_store_manage(&self, obj: &Object) -> R<Vec<String>> {
        let descs = self.s.store_descriptors(&obj.table);
        let Some(first) = descs.first() else {
            return Err(format!("@store_manage on {}: no object uses table {} as a grant store", quote(&obj.name), quote(&obj.table)));
        };
        let g = object_grant_edge(first).expect("a store descriptor is an object with a grant edge on this table");
        let Some(d) = &g.discrim_col else {
            return Err(format!(
                "@store_manage on {}: store {} is not discriminated (a single-kind store uses `via object <kind>->edit`)",
                quote(&obj.name),
                quote(&obj.table)
            ));
        };
        Ok(vec![format!("{}.{}({}, {})", self.s.definer_schema(), store_manage_name(&obj.table), d, g.record_col)])
    }

    fn session_frags(&self, obj: &Object, pm: &Perm, t: &Term, rels: &Rels, cust_claim: &str) -> R<Vec<String>> {
        let rel = t.session_rel();
        let Some(r) = rels.get(rel).copied() else {
            return Err(format!("unknown relation {}", quote(rel)));
        };
        let named = t.session_subjects();
        if let Some(stray) = named.iter().find(|n| !r.types.contains(n)) {
            return Err(format!(
                "object {}: `@session({rel} as {})`: relation {} names no subject {}",
                quote(&obj.name),
                named.join(" | "),
                quote(rel),
                quote(stray)
            ));
        }
        let all: Vec<&str> = r.types.iter().map(String::as_str).collect();
        let tagged: Vec<(Vec<&str>, String)> = match &r.repr {
            Repr::Group(g) => self
                .group_calls(obj, r, g, cust_claim)?
                .into_iter()
                .map(|(claim, frag)| (all.iter().copied().filter(|t| self.s.subject_by_name(t).is_some_and(|sub| sub.identifies() == claim)).collect(), frag))
                .collect(),
            Repr::Grant(_) => {
                let frags = self.emit_term(obj, pm, &term_ref(rel), rels, cust_claim)?;
                if frags.len() != all.len() {
                    return Err(format!("object {}: grant relation {} emitted {} calls for {} subjects", quote(&obj.name), quote(rel), frags.len(), all.len()));
                }
                all.iter().map(|t| vec![*t]).zip(frags).collect()
            }
            _ => self.emit_term(obj, pm, &term_ref(rel), rels, cust_claim)?.into_iter().map(|frag| (all.clone(), frag)).collect(),
        };
        if named.is_empty() {
            if tagged.len() > 1 {
                return Err(format!(
                    "object {}: `@session({rel})` admits through relation {}, which names {} and is judged by one call for each; v4.0.0 used only the first, {}'s. Write `@session({rel} as {})` to keep that, or `@session({rel} as {})` to admit each",
                    quote(&obj.name),
                    quote(rel),
                    all.join(" | "),
                    all[0],
                    all[0],
                    all.join(" | ")
                ));
            }
            return Ok(tagged.into_iter().map(|(_, frag)| frag).collect());
        }
        let chosen: Vec<String> =
            tagged.into_iter().filter(|(subjects, _)| subjects.iter().any(|s| named.iter().any(|n| n == s))).map(|(_, frag)| frag).collect();
        if chosen.is_empty() {
            return Err(format!(
                "object {}: `@session({rel} as {})` selects no call relation {} is judged by",
                quote(&obj.name),
                named.join(" | "),
                quote(rel)
            ));
        }
        Ok(chosen)
    }

    fn rls_emit_session(&self, obj: &Object, pm: &Perm, t: &Term, rels: &Rels, cust_claim: &str) -> R<Vec<String>> {
        let lf = leaf(obj);
        let me = format!("{} = {}", self.s.scope_col(obj, lf), self.id_claim(&self.s.claim_key_for_level(lf)));
        if t.session_rel().is_empty() {
            return Ok(vec![me]);
        }
        let role_frags = self.session_frags(obj, pm, t, rels, cust_claim)?;
        Ok(vec![match role_frags.as_slice() {
            [one] => format!("{me} AND {one}"),
            many => format!("{me} AND ({})", many.join(" OR ")),
        }])
    }

    fn closure_lookup(&self, c: &ViaClosure, caller: &str) -> R<String> {
        let schema = self.s.definer_schema();
        let edge = closure::edge(self.s, &c.closure).ok_or_else(|| format!("closure {} has no edge", quote(&c.closure)))?;
        let direction = edge.relation_direction(c).ok_or_else(|| {
            format!(
                "closure {}({}, {}) matches no edge of the closure, which is ({}, {})",
                c.closure, c.ancestor_col, c.descendant_col, edge.ancestor_col, edge.descendant_col
            )
        })?;
        let base = edge.definer_base();
        Ok(match (edge.declared, direction) {
            (Some(_), Direction::Down) => format!("{} IN (SELECT {schema}.{base}_descendants({caller}))", c.col),
            (Some(_), Direction::Up) => format!("{} IN (SELECT {schema}.{base}_ancestors({caller}))", c.col),
            (None, Direction::Down) => format!("{schema}.{base}_reachable({caller}, {})", c.col),
            (None, Direction::Up) => format!("{schema}.{base}_reachable({}, {caller})", c.col),
        })
    }

    fn member_claims<'a>(
        &'a self,
        obj: &Object,
        r: &'a Relation,
        (explicit, matched): (&'a [String], &str),
        cust_claim: &'a str,
        form: &dyn Fn(&[&str]) -> String,
    ) -> R<Vec<&'a str>> {
        let named: Vec<(&str, &str)> =
            r.types.iter().filter_map(|t| self.s.subject_by_name(t).map(|sub| (t.as_str(), sub.identifies()))).filter(|(_, key)| !key.is_empty()).collect();
        let mut identities: Vec<&str> = Vec::new();
        for (_, key) in &named {
            if !identities.contains(key) {
                identities.push(key);
            }
        }
        if !explicit.is_empty() {
            if let Some(key) = explicit.iter().find(|key| !identities.contains(&key.as_str())) {
                return Err(format!(
                    "object {}: relation {}: `from claim {key}` names no subject's identity claim; the subjects it names are identified by {}",
                    quote(&obj.name),
                    quote(&r.name),
                    fmt_slice(&identities)
                ));
            }
            return Ok(explicit.iter().map(String::as_str).collect());
        }
        if let Some((subject, key)) = named.iter().find(|(_, key)| *key != cust_claim) {
            let shown = form(&identities);
            return Err(if cust_claim.is_empty() {
                format!(
                    "object {}: relation {} names {subject}, identified by {}, and the object has no owner subject whose claim {matched}. To match each subject by its own claim, write `{shown}`",
                    quote(&obj.name),
                    quote(&r.name),
                    quote(key)
                )
            } else {
                format!(
                    "object {}: relation {} names {subject}, identified by {}, but {matched} the owner's claim {}, as in v4.0.0, which admits no {subject}. To match each subject by its own claim, write `{shown}`; to keep the rows v4.0.0 admitted, name the owner subject alone",
                    quote(&obj.name),
                    quote(&r.name),
                    quote(key),
                    quote(cust_claim)
                )
            });
        }
        req_claim(cust_claim, obj, &format!("relation {}", r.name))?;
        Ok(vec![cust_claim])
    }

    fn group_calls<'a>(&'a self, obj: &Object, r: &'a Relation, g: &'a ViaGroup, cust_claim: &'a str) -> R<Vec<(&'a str, String)>> {
        let form = |keys: &[&str]| {
            format!(
                "relation {}: {} via group {}({}, {}) edge {}({}, {}) on {} from claim {}{}",
                r.name,
                r.types.join(" | "),
                g.closure,
                g.group_col,
                g.member_col,
                g.edge,
                g.edge_member,
                g.edge_group,
                g.col,
                keys.join(" | "),
                if g.materialized { " materialized" } else { "" }
            )
        };
        let pk = format!("{}.{}", obj.table, obj.pk());
        let schema = self.s.definer_schema();
        Ok(self
            .member_claims(obj, r, (&g.claims, "its members are matched against"), cust_claim, &form)?
            .into_iter()
            .map(|claim| {
                let call = if g.materialized {
                    format!("{}_member({}, {})", self.group_flat_name(obj, r, g), pk, self.id_claim(claim))
                } else {
                    format!("{}.{}_member({}, {})", schema, g.closure, g.col, self.id_claim(claim))
                };
                let frag = if cust_claim.is_empty() || claim == cust_claim { call } else { format!("({call} AND {} IS NULL)", self.claim(cust_claim)) };
                (claim, frag)
            })
            .collect())
    }

    fn rls_closure_frag(&self, obj: &Object, r: &Relation, c: &ViaClosure, cust_claim: &str) -> R<Vec<String>> {
        let Some(claim) = &c.claim else {
            let form = |keys: &[&str]| {
                let base = c
                    .base
                    .as_ref()
                    .map(|b| format!(" base {b}({}, {})", c.base_id.as_deref().unwrap_or("id"), c.base_parent.as_deref().unwrap_or("parent")))
                    .unwrap_or_default();
                let key = keys.iter().find(|key| **key != cust_claim).or_else(|| keys.first()).copied().unwrap_or_default();
                format!(
                    "relation {}: {} via closure {}({}, {}){base} on {} from claim {key} missing deny",
                    r.name,
                    r.types.join(" | "),
                    c.closure,
                    c.ancestor_col,
                    c.descendant_col,
                    c.col
                )
            };
            return self
                .member_claims(obj, r, (&[], "the caller's node is read from"), cust_claim, &form)?
                .into_iter()
                .map(|claim| self.closure_lookup(c, &self.id_claim(claim)))
                .collect();
        };
        let call = self.closure_lookup(c, &self.id_claim(claim))?;
        if c.missing.as_deref() == Some("allow") {
            return Ok(vec![format!("({} IS NULL OR {})", self.claim(claim), call)]);
        }
        Ok(vec![call])
    }

    fn rls_emit_relation(&self, obj: &Object, pm: &Perm, t: &Term, rels: &Rels, cust_claim: &str) -> R<Vec<String>> {
        let Some(r) = rels.get(t.ident()).copied() else {
            return Err(format!("unknown relation {}", quote(t.ident())));
        };
        let access = access_for(pm.maps());
        let pk = format!("{}.{}", obj.table, obj.pk());
        let schema = self.s.definer_schema();
        match &r.repr {
            Repr::Column(vc) => {
                let claim_key = self.s.relation_claim(Some(r), cust_claim);
                req_claim(claim_key, obj, &format!("owner relation {}", t.ident()))?;
                let mut base = format!("{} = {}", vc.column, self.id_claim(claim_key));
                if self.s.transient_set(Some(r)) {
                    base = format!("{} = ANY({})", vc.column, self.id_claim_set(claim_key));
                }
                if let Some(d) = &vc.discrim_col {
                    base = format!("({} AND {} = {})", base, d, quote_literal(vc.discrim_val.as_deref().unwrap_or("")));
                }
                Ok(vec![base])
            }
            Repr::Edge(e) if e.key.is_some() => {
                let claim_key = self.s.relation_claim(Some(r), cust_claim);
                req_claim(claim_key, obj, &format!("keyed relation {}", t.ident()))?;
                let object = e.on.as_ref().map_or(pk, |col| format!("{}.{col}", obj.table));
                let slot = e.slot.as_ref().map(|(_, from)| format!(", {SLOT}.{from}")).unwrap_or_default();
                Ok(vec![format!("{}.{}({}, {}, {ELEMENT}{slot})", schema, keyed_edge_fn(obj, r), self.id_claim(claim_key), object)])
            }
            Repr::Edge(e) => {
                req_claim(cust_claim, obj, &format!("edge relation {}", t.ident()))?;
                Ok(vec![format!("{}.{}({}, {}, {})", schema, e.table, self.id_claim(cust_claim), pk, quote_literal(access))])
            }
            Repr::Composition(vc) => {
                let call = self.composition_call(obj, r, vc, (schema, &pk, access));
                let followed = self.given.is_some_and(|(given, _)| given == r.name);
                let floor = self.given.is_some_and(|(_, floor)| floor);
                Ok(vec![match (&vc.slot, followed) {
                    (_, false) => self.probed(&composition_probe(obj, vc), call),
                    (Some((_, from)), true) if floor && !self.bounds_above() => format!("{SLOT}.{from} = {}", self.hop_arg("slot")),
                    (Some((_, from)), true) if !floor => format!("({SLOT}.{from} = {} OR {call})", self.hop_arg("slot")),
                    (_, true) => "true".into(),
                }])
            }
            Repr::Closure(c) => self.rls_closure_frag(obj, r, c, cust_claim),
            Repr::Group(g) => Ok(self.group_calls(obj, r, g, cust_claim)?.into_iter().map(|(_, frag)| frag).collect()),
            Repr::MemberIn(mi) => {
                let name = format!("{}_memberin_{}", self.s.admin_name(), mi.level);
                let mut frag = definer_call(&format!("{schema}.{name}"), &[self.arg_src(&mi.principal), self.arg_src(&mi.scope)]);
                if mi.reached_by {
                    let reach = self.memberin_reach_frag(&mi.level, mi.reach_member)?;
                    frag = format!("({frag} AND {reach})");
                }
                Ok(vec![frag])
            }
            Repr::Object(vo) if vo.pinned => {
                let claim = self.pinned_claim(obj, r, vo, pm)?;
                Ok(vec![definer_call(&format!("{schema}.{}", vo.function_name()), &[Arg::Fixed(claim)])])
            }
            Repr::Object(vo) => {
                if let Some(other) = self.borrowed_by_its_rows(vo) {
                    return Ok(vec![format!(
                        "EXISTS (SELECT 1 FROM {}.{} AS {BORROWED} WHERE {BORROWED}.{} = {}.{})",
                        self.s.table_schema(),
                        other.table,
                        other.pk(),
                        obj.table,
                        vo.col
                    )]);
                }
                let call = format!("{}.{}({})", schema, vo.function_name(), vo.col);
                Ok(vec![self.probed(&self.object_probe(obj, vo), call)])
            }
            Repr::Grant(vg) => self.emit_grant_frags(obj, r, vg, access_for(pm.maps()), cust_claim),
            Repr::Conditions(c) => {
                let element = if c.key.is_some() { format!("{ELEMENT}, ") } else { String::new() };
                Ok(vec![format!("{}.{}({}.{}, {element}{})", schema, conditions_fn(obj, r), obj.table, c.on, self.claim_object(&c.claim))])
            }
            Repr::Role => Ok(self.rls_emit_role(obj, r)),
        }
    }

    fn named_reaches(&self, obj: &Object, pm: &Perm, placed: &[String]) -> R<Vec<String>> {
        let mut named = Vec::new();
        for t in pm.tree.leaves().into_iter().filter(|t| !t.grant_ref().is_empty()) {
            if self.s.grant_by_name(t.grant_ref()).is_some_and(|g| !g.confers(pm.maps())) {
                continue;
            }
            named.extend(self.grant_ref_reaches(obj, t.grant_ref(), pm.maps(), placed)?);
        }
        Ok(named)
    }

    fn pinned_claim(&self, obj: &Object, r: &Relation, vo: &ViaObject, pm: &Perm) -> R<String> {
        let op = pm.maps();
        let refuse = |why: String| format!("relation {} is `pinned` on {}, but {why}", quote(&r.name), quote(&vo.col));
        let obj_leaf = leaf(obj);
        let virt = self.virtual_levels()?;
        let own_level = |l: &String| obj.is_level_entity() && l == obj.level();
        let Some(level) = obj.scoped.iter().find(|l| !virt.contains(*l) && !own_level(l) && self.s.scope_col(obj, l) == vo.col) else {
            return Err(refuse(format!("that is not a column object {} is contained by", quote(&obj.name))));
        };
        if obj.scope_is_wildcard(level) {
            return Err(refuse(format!("level {} admits a NULL column there, so containment does not hold it equal to the caller's claim", quote(level))));
        }
        let paths = topology::ancestor_paths(self.s, obj_leaf).map_err(|e| e.to_string())?;
        if !paths.iter().all(|path| path.iter().any(|l| &l.name == level)) {
            return Err(refuse(format!("level {} is not on every path to {}", quote(level), quote(obj_leaf))));
        }
        let branches = self.rls_subject_branches(obj, &virt, obj_leaf, virt.contains(obj_leaf), self.s.object_references_staff(obj), op);
        let named = self.named_reaches(obj, pm, &branches.top)?;
        if branches.beside.iter().any(|reach| !named.contains(reach)) {
            let unnamed: BTreeSet<String> = self
                .s
                .subjects
                .iter()
                .filter(|sub| sub.reach() == "grant")
                .filter(|sub| {
                    matches!(self.grant_reach_for_subject(obj, sub, obj_leaf, virt.contains(obj_leaf), op), Some(GrantReach::Beside(reach)) if !named.contains(&reach))
                })
                .map(|sub| format!("+ via grant {}", sub.reach_grant()))
                .collect();
            return Err(refuse(format!(
                "a grant reaches rows of this object outside its containment for this operation, and the permission's terms bind those callers too, so the column is not always the caller's claim. Drop `pinned`, or name the grant in the permission: `{}`",
                unnamed.into_iter().collect::<Vec<_>>().join(" ")
            )));
        }
        let inject = branches.inject;
        if inject.get(level).is_some_and(|reaches| !reaches.is_empty()) {
            return Err(refuse(format!(
                "a grant reaches rows at other values of {} for this operation, so the column is not always the caller's claim",
                quote(level)
            )));
        }
        Ok(self.id_claim(&self.s.claim_key_for_level(level)))
    }

    fn probed(&self, probe: &str, call: String) -> String {
        if !self.definer_body || probe.is_empty() {
            return call;
        }
        format!("({probe} AND {call})")
    }

    fn composition_call(&self, obj: &Object, r: &Relation, vc: &ViaComposition, (schema, pk, access): (&str, &str, &str)) -> String {
        let slot = vc.slot.as_ref().map(|(_, from)| format!(", {SLOT}.{from}")).unwrap_or_default();
        let (name, args) = (self.composition_fn(obj, r), format!("{pk}, {}{slot}", quote_literal(access)));
        match (vc.path.is_some() && self.nest.is_some(), self.asked_once_per_statement(), self.asks) {
            (true, _, _) => format!("{schema}.{name}({args})"),
            (false, true, _) => crate::chains::statement_call(schema, &name, &args),
            (false, false, Asks::WithinStatement) => format!("{schema}.{name}({args}, {})", crate::chains::OWN_STATEMENT),
            (false, false, Asks::PerCall | Asks::OncePerStatement) => format!("{schema}.{name}({args}, NULL)"),
        }
    }

    pub(crate) fn asked_once_per_statement(&self) -> bool {
        self.asks == Asks::OncePerStatement && !self.definer_body && self.given.is_none()
    }

    pub(crate) fn statement_asking(&self) -> Self {
        Sql { asks: Asks::OncePerStatement, ..*self }
    }

    pub(crate) fn asking_within_its_statement(&self) -> Self {
        Sql { asks: Asks::WithinStatement, ..*self }
    }

    pub(crate) fn borrowed_by_its_rows(&self, vo: &ViaObject) -> Option<&Object> {
        if self.borrow != Borrow::ByRows || self.definer_body || self.reads_per_call() {
            return None;
        }
        let other = self.s.object_by_name(&vo.object)?;
        if self.s.objects.iter().filter(|o| o.table == other.table).count() != 1 || other.admits.iter().any(|a| contains(&a.ops, "select")) {
            return None;
        }
        let reads: Vec<&Perm> = other.perms.iter().filter(|pm| pm.has_layer("rls") && !pm.predicate_only && matches!(pm.maps(), "select" | "all")).collect();
        let op = vo.op.as_deref().unwrap_or("");
        match reads.as_slice() {
            [only] if only.verb == vo.verb && only.maps() == "select" && (op.is_empty() || op == "select") => Some(other),
            _ => None,
        }
    }

    fn object_probe(&self, obj: &Object, vo: &ViaObject) -> String {
        match self.s.object_by_name(&vo.object) {
            None => String::new(),
            Some(other) => format!("EXISTS (SELECT 1 FROM {} hop WHERE hop.{} = {}.{})", other.table, other.pk(), obj.table, vo.col),
        }
    }

    fn rls_emit_role(&self, obj: &Object, r: &Relation) -> Vec<String> {
        if let Some(st) = self.s.subject_by_name(&r.types[0])
            && self.s.is_platform_role_subject(st)
        {
            return vec![definer_call(
                &format!("{}.{}", self.s.definer_schema(), platform_role_fn(st.anchor())),
                &[Arg::Fixed(self.id_claim(st.identifies()))],
            )];
        }
        let mut args = vec![Arg::Fixed(self.id_claim(self.s.admin_identify()))];
        args.extend(obj.scoped.iter().map(|l| Arg::Row(self.s.scope_col(obj, l))));
        vec![definer_call(&format!("{}.{}_has_{}_role", self.s.definer_schema(), self.s.admin_name(), obj.name), &args)]
    }

    fn emit_grant_frags(&self, obj: &Object, r: &Relation, vg: &ViaGrant, access: &str, cust_claim: &str) -> R<Vec<String>> {
        let mut frags = Vec::new();
        for i in 0..r.types.len() {
            let (name, _, _, claim) = self.s.grant_rel_binding(obj, vg, r, i);
            if claim.is_empty() {
                return Err(format!("grant relation {} kind {}: no subject resolves a claim", quote(&r.name), quote(&r.types[i])));
            }
            let mut frag = format!(
                "{}.{}({}, {}, {})",
                self.s.definer_schema(),
                name,
                self.id_claim(&claim),
                format_args!("{}.{}", obj.table, obj.pk()),
                quote_literal(access)
            );
            if !cust_claim.is_empty() && claim != cust_claim {
                frag = format!("({} AND {} IS NULL)", frag, self.claim(cust_claim));
            }
            frags.push(frag);
        }
        Ok(frags)
    }

    #[must_use]
    pub fn group_flat_name(&self, obj: &Object, r: &Relation, g: &ViaGroup) -> String {
        if !g.materialized {
            return String::new();
        }
        format!("{}.{}_{}_flat", self.s.definer_schema(), obj.table, r.name)
    }

    fn external_call_sql(&self, t: &Term) -> R<String> {
        let f = t.external_fn();
        let Some(ext) = self.s.external_by_name(f) else {
            return Err(format!(
                "@external({f}): no `external predicate {f}(...)` declaration — an adopter-supplied predicate must be declared before it can be required"
            ));
        };
        if ext.arg_types.len() != t.external_args().len() {
            return Err(format!("@external({f}): declared with {} argument(s), called with {}", ext.arg_types.len(), t.external_args().len()));
        }
        let args: Vec<String> = t
            .external_args()
            .iter()
            .map(|a| {
                if !a.claim().is_empty() {
                    self.id_claim(a.claim())
                } else if !a.lit().is_empty() {
                    quote_literal(a.lit())
                } else {
                    a.col().to_string()
                }
            })
            .collect();
        Ok(format!("{}.{}({})", self.s.definer_schema(), ext.name, args.join(", ")))
    }

    fn require_leaf_frags(&self, obj: &Object, pm: &Perm, t: &Term, rels: &Rels, cust_claim: &str) -> R<Vec<String>> {
        let b = t.builtin();
        if b == "external" {
            let frag = self.external_call_sql(t).map_err(|e| format!("object {} require {}: {e}", quote(&obj.name), quote(&pm.verb)))?;
            return Ok(vec![frag]);
        }
        if b == "self" {
            return Ok(vec![format!("{} = {}", t.self_col(), self.id_claim(self.s.admin_identify()))]);
        }
        if let Some((lookup, col, claim)) = t.nearest() {
            return Ok(vec![format!(
                "{col} = {}",
                definer_call(&format!("{}.{}", self.s.definer_schema(), nearest_own_fn(lookup)), &[Arg::Fixed(self.id_claim(claim))])
            )]);
        }
        if rels.get(t.ident()).is_some_and(|r| matches!(&r.repr, Repr::Object(vo) if vo.pinned)) {
            return Err(format!(
                "object {} require {}: relation {} is `pinned` — a pinned borrow is asked at the caller's claim, which equals the row's column only under the permission's containment; a `require` stands outside it, so borrow there without `pinned`",
                quote(&obj.name),
                quote(&pm.verb),
                quote(t.ident())
            ));
        }
        if !t.grant_ref().is_empty() || matches!(b, "scoped" | "public" | "open") {
            return Err(format!(
                "object {} require {}: term {} widens — a `require` compiles to a RESTRICTIVE policy and can only narrow; a term that confers reach belongs in the `permission` line",
                quote(&obj.name),
                quote(&pm.verb),
                t.display()
            ));
        }
        self.emit_term(obj, pm, t, rels, cust_claim)
    }

    fn require_predicate(&self, obj: &Object, pm: &Perm, rq: &Require, cust: Option<&Subject>) -> R<String> {
        let cust_claim = cust.map_or("", demesne_syntax::Subject::identifies);
        let rels = rels_of(obj);
        let frags = self.node_frags_mode(obj, pm, &rq.tree, &rels, cust_claim, true)?;
        if frags.is_empty() {
            return Err(format!(
                "object {} require {}: compiles to no predicate — a RESTRICTIVE policy with an empty predicate denies every write",
                quote(&obj.name),
                quote(&rq.verb)
            ));
        }
        Ok(frags.join(" OR "))
    }

    pub(crate) fn perm_require_sql(&self, obj: &Object, pm: &Perm, cust: Option<&Subject>) -> R<String> {
        let own = match obj.require_for(&pm.verb) {
            None => String::new(),
            Some(rq) => self.require_predicate(obj, pm, rq, cust)?,
        };
        let marked = self.marker_conditions(obj, pm.maps());
        if marked.is_empty() {
            return Ok(own);
        }
        if own.is_empty() {
            return Ok(marked.join(" AND "));
        }
        Ok(format!("({own}) AND {}", marked.join(" AND ")))
    }

    pub(crate) fn marker_fn(container: &Object, m: &demesne_syntax::Marker) -> String {
        format!("{}_{}_marker_admits", container.table, m.col)
    }

    fn marker_conditions(&self, obj: &Object, op: &str) -> Vec<String> {
        let mut out = Vec::new();
        let beneath = |level: &str| contains(&obj.scoped, level) || obj.beneath.as_ref().is_some_and(|b| b.level == level);
        for container in self.s.objects.iter().filter(|c| c.is_level_entity() && c.table != obj.table && beneath(c.level())) {
            let col = self.s.scope_col(obj, container.level());
            for m in container.markers.iter().filter(|m| m.ops.iter().any(|o| o == op)) {
                out.push(format!("({col} IS NULL OR {}.{}({col}, {}))", self.s.definer_schema(), Self::marker_fn(container, m), self.claim(&m.claim)));
            }
        }
        out
    }

    pub(crate) fn marker_hold(&self, container: &Object, m: &demesne_syntax::Marker) -> R<String> {
        let virt = self.virtual_levels()?;
        let at = leaf(container);
        let level = self.s.level_by_name(container.level()).filter(|l| !l.is_virtual);
        let callers: Vec<&Object> = self.s.objects.iter().filter(|o| o.table != container.table && contains(&o.scoped, container.level())).collect();
        let (mut claim_only, mut reach, mut held) = (Vec::new(), Vec::new(), Vec::new());
        for op in &m.ops {
            let own = self.rls_subject_branches(container, &virt, at, virt.contains(at), self.s.object_references_staff(container), op);
            claim_only.extend(own.claim_only.iter().cloned());
            for o in &callers {
                claim_only.extend(self.rls_subject_branches(o, &virt, leaf(o), virt.contains(leaf(o)), self.s.object_references_staff(o), op).claim_only);
            }
            reach.extend(own.top.iter().filter(|arm| !own.claim_only.contains(arm)).cloned());
            let above = self.rls_containment_block(container, at, &own.inject, op)?;
            let mut within: Vec<String> = Vec::new();
            if !above.is_empty() {
                within.push(format!("({above})"));
            }
            if let Some(l) = level.filter(|_| scopes_its_level(container)) {
                within.push(self.containment_col_pred(container, l, &own.inject, op));
            }
            if !within.is_empty() {
                held.push(within.join(" AND "));
            }
        }
        let mut arms: Vec<String> = Vec::new();
        for arm in [claim_only, reach, held].concat() {
            if !arms.contains(&arm) {
                arms.push(arm);
            }
        }
        if arms.is_empty() {
            return Ok("false".into());
        }
        Ok(arms.join(" OR "))
    }

    pub(crate) fn perm_predicate(&self, obj: &Object, pm: &Perm, cust: Option<&Subject>, virt: &Virtual) -> R<String> {
        let pred = self.rls_predicate(obj, pm, cust, virt)?;
        let req = self.whole().perm_require_sql(obj, pm, cust)?;
        if req.is_empty() {
            return Ok(pred);
        }
        Ok(format!("({pred}) AND ({req})"))
    }

    /// Returns the sorted names of every definer function the compiled policies call.
    ///
    /// # Errors
    ///
    /// Any error from [`Sql::emit_rls`].
    pub fn definer_names(&self) -> Result<Vec<String>, Error> {
        let res = self.emit_rls()?;
        let mut set = BTreeSet::new();
        for p in &res.policies {
            for body in [&p.using, &p.check] {
                set.extend(scan_definers(body, self.s.definer_schema()));
            }
        }
        Ok(set.into_iter().collect())
    }
}

fn session_stands(top: bool, claim: &str, col: Option<&str>) -> String {
    match (top, col) {
        (true, Some(col)) => format!("{col} = {claim}"),
        (true, None) => "false".to_string(),
        (false, Some(col)) => format!("({claim} IS NULL OR {col} = {claim})"),
        (false, None) => format!("{claim} IS NULL"),
    }
}

pub(crate) fn held_fn(holds_perm_fn: &str) -> String {
    holds_perm_fn.strip_suffix("_has_perm").map_or_else(|| format!("{holds_perm_fn}_held"), |base| format!("{base}_holds_by_claim"))
}

pub(crate) fn conditions_fn(obj: &Object, r: &Relation) -> String {
    format!("{}_{}_hold", obj.name, r.name)
}

pub(crate) fn nearest_own_fn(lookup: &str) -> String {
    format!("{lookup}_own")
}

const PASS: &str = "demesne_pass";
pub(crate) const ELEMENT_COLUMN: &str = "v";

pub(crate) type Judged<'j> = (&'j Object, &'j Perm, &'j PermNode, &'j Rels<'j>, &'j str);

pub(crate) fn compiled_order(kids: &[PermNode]) -> Vec<&PermNode> {
    let is_some = |k: &&PermNode| k.term().is_some_and(|t| t.some_scope().is_some());
    kids.iter().filter(|k| !is_some(k)).chain(kids.iter().filter(is_some)).collect()
}

pub(crate) fn flat_arms(n: &PermNode) -> Vec<&PermNode> {
    match n {
        PermNode::Or(kids) => compiled_order(kids).into_iter().flat_map(flat_arms).collect(),
        arm => vec![arm],
    }
}

fn barred_beside<'n>(every: &'n PermNode, none: &'n PermNode) -> Option<(&'n demesne_syntax::DeclaredScope, &'n demesne_syntax::DeclaredScope)> {
    let (every, none) = (every.term()?.declared_scope()?, none.term()?.declared_scope()?);
    let (Some((col, required)), Some((none_col, barred))) = (&every.filter, &none.filter) else { return None };
    let paired = every.quantifier == Quantifier::Every
        && none.quantifier == Quantifier::None
        && every.source == none.source
        && col == none_col
        && required != barred
        && same_tree(&every.body, &none.body);
    paired.then_some((every, none))
}

fn same_tree(a: &PermNode, b: &PermNode) -> bool {
    match (a, b) {
        (PermNode::Leaf(a), PermNode::Leaf(b)) => a.kind == b.kind,
        (PermNode::Not(a), PermNode::Not(b)) => same_tree(a, b),
        (PermNode::And(a), PermNode::And(b)) | (PermNode::Or(a), PermNode::Or(b)) => a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same_tree(a, b)),
        _ => false,
    }
}

fn conjuncts(kids: &[PermNode], frags: &[Vec<String>]) -> Vec<(Option<usize>, String)> {
    let mut parts = Vec::new();
    let (mut scopes, mut scopes_at) = (Vec::new(), None);
    for (at, (k, kf)) in kids.iter().zip(frags).enumerate().filter(|(_, (_, kf))| !kf.is_empty()) {
        let part = format!("({})", kf.join(" OR "));
        if k.term().is_some_and(|t| t.declared_scope().is_some()) {
            scopes_at.get_or_insert(parts.len());
            scopes.push(part);
        } else {
            parts.push((Some(at), part));
        }
    }
    if let Some(at) = scopes_at {
        parts.insert(at, (None, in_written_order(scopes)));
    }
    parts
}

fn in_written_order(mut scopes: Vec<String>) -> String {
    let last = scopes.pop().expect("a conjunction holds a scope where one is recorded");
    if scopes.is_empty() {
        return last;
    }
    let chained = scopes.iter().rev().fold(last, |then, test| format!("CASE WHEN {test} THEN {then} ELSE false END"));
    format!("({chained})")
}

pub(crate) fn declared_fn(table: &str, key_col: &str) -> String {
    format!("{table}_declared_by_{key_col}")
}

pub(crate) fn along_fn(table: &str, key_col: &str) -> String {
    format!("{table}_along_{key_col}")
}

pub(crate) fn keyed_edge_fn(obj: &Object, r: &Relation) -> String {
    format!("{}_{}_keyed", obj.name, r.name)
}

pub(crate) fn composition_probe(obj: &Object, vc: &ViaComposition) -> String {
    if vc.table == obj.table && vc.child_col == obj.pk() {
        return format!("{}.{} IS NOT NULL", obj.table, vc.parent_col);
    }
    let mut conds = vec![format!("hop.{} = {}.{}", vc.child_col, obj.table, obj.pk())];
    if let Some(k) = &vc.kind_col {
        conds.push(format!("hop.{} = {}", k, quote_literal(vc.kind_val.as_deref().unwrap_or(""))));
    }
    conds.push(format!("hop.{} IS NOT NULL", vc.parent_col));
    format!("EXISTS (SELECT 1 FROM {} hop WHERE {})", vc.table, conds.join(" AND "))
}
