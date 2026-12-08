use demesne_gocompat::quote;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pos {
    pub line: usize,
}

fn or_empty(s: Option<&str>) -> &str {
    s.unwrap_or("")
}

#[derive(Debug, Clone, Default)]
pub struct Spec {
    pub topology: Option<Topology>,
    pub vocabs: Vec<Vocabulary>,
    pub subjects: Vec<Subject>,
    pub objects: Vec<Object>,
    pub procedures: Vec<Procedures>,
    pub ungoverned: Vec<Ungoverned>,
    pub field_scopes: Vec<FieldScopes>,
    pub role_stores: Vec<RoleStore>,
    pub grants: Vec<Grant>,
    pub templates: Vec<Template>,
    pub externals: Vec<External>,
    pub closures: Vec<Closure>,
    pub claims: Option<ClaimsAccessor>,
    pub definer_schema: Option<String>,
    pub table_schema: Option<String>,
    pub identifiers: Option<String>,
    pub changelog: Option<Changelog>,
    /// Extensions the spec says its database has.
    pub extensions: Vec<Extension>,
}

impl Spec {
    /// Every relation in the spec with the object that declares it, in declaration order.
    pub fn relations(&self) -> impl Iterator<Item = (&Object, &Relation)> {
        self.objects.iter().flat_map(|o| o.relations.iter().map(move |r| (o, r)))
    }

    /// Every leaf term of every permission, with its object and permission, in declaration order.
    pub fn perm_terms(&self) -> impl Iterator<Item = (&Object, &Perm, &Term)> {
        self.objects.iter().flat_map(|o| o.perm_terms().map(move |(pm, t)| (o, pm, t)))
    }

    #[must_use]
    pub fn id_type(&self) -> &str {
        self.identifiers.as_deref().unwrap_or("text")
    }

    #[must_use]
    pub fn id_cast(&self) -> String {
        match self.id_type() {
            "text" => String::new(),
            t => format!("::{t}"),
        }
    }

    #[must_use]
    pub fn definer_schema(&self) -> &str {
        self.definer_schema.as_deref().unwrap_or("auth")
    }

    #[must_use]
    pub fn table_schema(&self) -> &str {
        self.table_schema.as_deref().unwrap_or("public")
    }

    #[must_use]
    pub fn levels(&self) -> &[Level] {
        self.topology.as_ref().map_or(&[], |t| t.levels.as_slice())
    }

    #[must_use]
    pub fn external_by_name(&self, name: &str) -> Option<&External> {
        self.externals.iter().find(|e| e.name == name)
    }

    /// Returns the `closure` declaration over `table`, when the spec has one.
    #[must_use]
    pub fn closure_by_table(&self, table: &str) -> Option<&Closure> {
        self.closures.iter().find(|c| c.table == table)
    }
}

/// An `extension` declaration: an extension the database has, and the schema its functions are in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    pub name: String,
    pub schema: Option<String>,
}

impl Extension {
    /// Returns the schema the extension's functions are called in, `public` when none is named.
    #[must_use]
    pub fn schema(&self) -> &str {
        self.schema.as_deref().unwrap_or("public")
    }
}

/// Who writes the rows of the access changelog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Changelog {
    /// `changelog checked`: the application writes each row, and a commit that changes a tracked source without its row is refused.
    Checked,
}

/// Which relation `track owner` records a row's owner through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrackOwner {
    /// `track owner`: the object's first relation `via <id> where <kind> = "<value>"`.
    Discriminated,
    /// `track owner via <relation>`: the named `via <column>` relation.
    Relation(String),
}

/// The principal kind the access changelog writes beside an owner's id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerKind<'a> {
    /// The row's own kind column, from a relation `via <id> where <kind> = "<value>"`.
    Column(&'a str),
    /// The one subject type a relation `via <column>` with no kind column names.
    Subject(&'a str),
}

/// The owner column `track owner` records and the principal kind written beside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerChangelog<'a> {
    /// The column that holds the owner's id.
    pub id: &'a str,
    /// Where the owner's principal kind comes from.
    pub kind: OwnerKind<'a>,
}

/// A `closure` declaration: a transitive-closure table, its edge, and how it is maintained.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Closure {
    pub table: String,
    pub ancestor_col: String,
    pub descendant_col: String,
    pub base: Option<ClosureBase>,
    pub scope_col: Option<String>,
    pub depth_col: Option<String>,
    pub named: Option<String>,
    pub pos: Pos,
}

impl Closure {
    /// Returns the name the closure's generated functions and triggers start with.
    #[must_use]
    pub fn definer_base(&self) -> &str {
        self.named.as_deref().unwrap_or(&self.table)
    }
}

/// The table a declared closure is maintained from: one row per node, naming its parent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClosureBase {
    pub table: String,
    pub id_col: String,
    pub parent_col: String,
}

#[derive(Debug, Clone)]
pub struct ClaimsAccessor {
    pub setting: String,
    pub cast: String,
    pub role: Option<String>,
    pub pos: Pos,
}

#[derive(Debug, Clone, Default)]
pub struct Grant {
    pub name: String,
    pub level: String,
    pub table: Option<String>,
    pub grantee_col: Option<String>,
    pub level_col: Option<String>,
    pub active_col: Option<String>,
    pub expires_col: Option<String>,
    pub id_col: Option<String>,
    pub granted_by_col: Option<String>,
    pub revoked_by_col: Option<String>,
    pub created_at_col: Option<String>,
    pub verbs: Vec<String>,
    pub extra_cols: Vec<String>,
    pub named: Option<String>,
    pub scopes: Vec<GrantScope>,
    pub claim_key: Option<String>,
    pub claim_value: Option<String>,
    pub pos: Pos,
}

impl Grant {
    #[must_use]
    pub fn confers(&self, op: &str) -> bool {
        self.verbs.is_empty() || self.verbs.iter().any(|v| v == op)
    }

    #[must_use]
    pub fn grant_pk(&self) -> &str {
        self.id_col.as_deref().unwrap_or("id")
    }

    #[must_use]
    pub fn definer_base(&self) -> &str {
        self.named.as_deref().unwrap_or_else(|| self.table())
    }

    #[must_use]
    pub fn table(&self) -> &str {
        or_empty(self.table.as_deref())
    }

    #[must_use]
    pub fn grantee_col(&self) -> &str {
        or_empty(self.grantee_col.as_deref())
    }

    #[must_use]
    pub fn level_col(&self) -> &str {
        or_empty(self.level_col.as_deref())
    }

    #[must_use]
    pub fn claim_key(&self) -> &str {
        or_empty(self.claim_key.as_deref())
    }

    #[must_use]
    pub fn claim_value(&self) -> &str {
        or_empty(self.claim_value.as_deref())
    }

    #[must_use]
    pub fn has_scope(&self, level: &str) -> bool {
        self.scopes.iter().any(|s| s.level == level)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantScope {
    pub level: String,
    pub column: String,
    pub missing: String,
}

#[derive(Debug, Clone, Default)]
pub struct GrantUse {
    pub grant: String,
    /// The grants whose reach replaces this one's, in the order written; empty when the use names none.
    pub via: Vec<String>,
    pub bound: Option<String>,
    pub unscoped: bool,
    pub ops: Vec<String>,
    pub pos: Pos,
}

#[derive(Debug, Clone, Default)]
pub struct RoleStore {
    pub name: String,
    pub assignments: Option<String>,
    pub kind_col: Option<String>,
    pub kind_val: Option<String>,
    pub subject_col: Option<String>,
    pub scope_cols: Vec<String>,
    pub plane: Option<String>,
    pub role_col: Option<String>,
    pub roles_table: Option<String>,
    pub roles_id: Option<String>,
    pub key_col: Option<String>,
    pub revoked_col: Option<String>,
    pub perms_col: Option<String>,
    /// `held claim <key>`: a claim holding a JSON array of permissions the session's credential carries.
    pub held_claim: Option<String>,
    /// `form claim <key> = "<value>" …`: the forms a role's definition has, each picked by a value of one claim.
    pub forms: Vec<RoleForm>,
    /// `absent claim reads "<value>"`: the form a session with no value for the claim takes.
    pub absent_form: Option<String>,
    /// `unversioned <column> …`: tests of a role's row, any of which marks a role that has the base form only.
    pub unversioned: Vec<(String, Option<String>)>,
    /// `active <column> …`: tests of a role's row, all of which a role in force passes.
    pub active: Vec<(String, Option<String>)>,
    pub id_col: Option<String>,
    pub granted_at_col: Option<String>,
    pub granted_by_col: Option<String>,
    pub revoked_by_col: Option<String>,
    pub extra_cols: Vec<String>,
    pub pos: Pos,
}

/// One form of a role's definition, picked by a claim value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoleForm {
    pub claim: String,
    pub value: String,
    /// The column holding the form's permissions; `None` for the `base` form.
    pub perms_col: Option<String>,
    /// The column holding the form's name; `None` reads the base key.
    pub key_col: Option<String>,
}

impl RoleStore {
    #[must_use]
    pub fn assignment_pk(&self) -> &str {
        self.id_col.as_deref().unwrap_or("id")
    }
}

#[derive(Debug, Clone, Default)]
pub struct Topology {
    pub levels: Vec<Level>,
    pub pos: Pos,
}

#[derive(Debug, Clone, Default)]
pub struct Level {
    pub name: String,
    pub parents: Vec<String>,
    pub is_virtual: bool,
    pub scope_col: Option<String>,
    pub claim_key: Option<String>,
    pub pos: Pos,
}

impl Level {
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.parents.is_empty()
    }

    #[must_use]
    pub fn scope_column(&self) -> String {
        self.scope_col.clone().unwrap_or_else(|| format!("{}_id", self.name))
    }

    #[must_use]
    pub fn claim_key(&self) -> String {
        self.claim_key.clone().unwrap_or_else(|| format!("{}_id", self.name))
    }
}

#[derive(Debug, Clone, Default)]
pub struct Vocabulary {
    pub name: String,
    pub permissions: Vec<String>,
    pub implications: Vec<Implication>,
    pub presets: Vec<Preset>,
    pub rank: Vec<String>,
    pub pos: Pos,
}

#[derive(Debug, Clone, Default)]
pub struct Implication {
    pub perm: String,
    pub set: Vec<String>,
    pub star: bool,
    pub pos: Pos,
}

#[derive(Debug, Clone, Default)]
pub struct Preset {
    pub name: String,
    pub level: Option<String>,
    pub set: Vec<String>,
    pub star: bool,
    pub pos: Pos,
}

#[derive(Debug, Clone, Default)]
pub struct Subject {
    pub name: String,
    pub anchor: Option<String>,
    pub reach: Option<String>,
    pub identifies: Option<String>,
    pub membership: Option<Membership>,
    pub roles: Option<String>,
    pub roles_none: bool,
    pub reach_grant: Option<String>,
    pub binds: Option<String>,
    pub transient: bool,
    pub transient_set: bool,
    pub pos: Pos,
}

impl Subject {
    #[must_use]
    pub fn anchor(&self) -> &str {
        or_empty(self.anchor.as_deref())
    }

    #[must_use]
    pub fn reach(&self) -> &str {
        or_empty(self.reach.as_deref())
    }

    #[must_use]
    pub fn identifies(&self) -> &str {
        or_empty(self.identifies.as_deref())
    }

    #[must_use]
    pub fn roles(&self) -> &str {
        or_empty(self.roles.as_deref())
    }

    #[must_use]
    pub fn reach_grant(&self) -> &str {
        or_empty(self.reach_grant.as_deref())
    }

    #[must_use]
    pub fn binds(&self) -> &str {
        or_empty(self.binds.as_deref())
    }
}

#[derive(Debug, Clone, Default)]
pub struct Membership {
    pub table: String,
    pub id_col: String,
    pub flag_col: String,
    pub active_col: Option<String>,
    pub active_val: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Template {
    pub name: String,
    pub perms: Vec<Perm>,
    pub pos: Pos,
}

#[derive(Debug, Clone, Default)]
pub struct Gate {
    pub verb: String,
    pub relation: String,
    pub perm: String,
    pub pos: Pos,
}

#[derive(Debug, Clone, Default)]
pub struct FieldRule {
    pub name: String,
    pub read: Vec<String>,
    pub write: Vec<String>,
    pub column: Option<String>,
    pub pos: Pos,
}

#[derive(Debug, Clone, Default)]
pub struct Object {
    pub name: String,
    pub table: String,
    pub pk: Option<String>,
    pub pk_cols: Vec<String>,
    pub level: Option<String>,
    pub scoped: Vec<String>,
    pub scope_wildcards: Vec<String>,
    pub scope_wildcard_verbs: BTreeMap<String, Vec<String>>,
    pub scope_exact: Vec<String>,
    pub reach_uses: Vec<GrantUse>,
    pub admits: Vec<Admit>,
    pub exports: Vec<PermissionExport>,
    pub probes: Vec<Probe>,
    pub nearests: Vec<Nearest>,
    pub projections: Vec<Projection>,
    pub point_checks: Vec<PointCheck>,
    pub markers: Vec<Marker>,
    /// `beneath <level>`: the level whose containers the object's rows sit beneath, by the level's column, though the object is scoped only above it.
    pub beneath: Option<Beneath>,
    /// `nested <n>`: how many compositions deep an element is judged at another row of the object.
    pub nested: Option<usize>,
    pub relations: Vec<Relation>,
    pub perms: Vec<Perm>,
    pub requires: Vec<Require>,
    pub gates: Vec<Gate>,
    pub field_principals: Vec<String>,
    pub fields: Vec<FieldRule>,
    pub use_template: Option<String>,
    pub omit: Vec<String>,
    /// `track owner`: the owner the access changelog records, if any.
    pub track_owner: Option<TrackOwner>,
    pub track_visibility: bool,
    pub pos: Pos,
}

impl Object {
    /// Every leaf term of this object's permissions, with its permission, in declaration order.
    pub fn perm_terms(&self) -> impl Iterator<Item = (&Perm, &Term)> {
        self.perms.iter().flat_map(|pm| pm.tree.leaves().into_iter().map(move |t| (pm, t)))
    }

    #[must_use]
    pub fn is_level_entity(&self) -> bool {
        self.level.is_some()
    }

    #[must_use]
    pub fn level(&self) -> &str {
        or_empty(self.level.as_deref())
    }

    /// Reports whether the scope column at `level` may be NULL: the level is `wildcard` or `exact`.
    #[must_use]
    pub fn scope_is_wildcard(&self, level: &str) -> bool {
        self.scope_wildcards.iter().any(|w| w == level) || self.scope_is_exact(level)
    }

    /// Reports whether `level` is `exact`: a row belongs to the requests whose claim there is not distinct from its column.
    #[must_use]
    pub fn scope_is_exact(&self, level: &str) -> bool {
        self.scope_exact.iter().any(|w| w == level)
    }

    #[must_use]
    pub fn scope_is_wildcard_for(&self, level: &str, op: &str) -> bool {
        if self.scope_is_exact(level) || !self.scope_is_wildcard(level) {
            return false;
        }
        match self.scope_wildcard_verbs.get(level) {
            Some(verbs) if !verbs.is_empty() => verbs.iter().any(|v| v == op),
            _ => true,
        }
    }

    #[must_use]
    pub fn pk(&self) -> &str {
        self.pk.as_deref().unwrap_or("id")
    }

    #[must_use]
    pub fn point_checkable(&self) -> bool {
        self.pk_cols.is_empty()
    }

    #[must_use]
    pub fn require_for(&self, verb: &str) -> Option<&Require> {
        self.requires.iter().find(|r| r.verb == verb)
    }

    #[must_use]
    pub fn grant_use(&self, grant: &str, op: &str) -> Option<&GrantUse> {
        self.reach_uses.iter().find(|u| u.grant == grant && (u.ops.is_empty() || u.ops.iter().any(|o| o == op)))
    }

    #[must_use]
    pub fn owner_changelog_cols(&self) -> Option<(&str, &str)> {
        self.relations.iter().find_map(|r| match &r.repr {
            Repr::Column(vc) => vc.discrim_col.as_deref().map(|d| (vc.column.as_str(), d)),
            _ => None,
        })
    }

    /// Returns what `track owner` records: the owner column of the relation it names, or of the first relation
    /// `via <id> where <kind> = "<value>"` when it names none, and where the principal kind comes from. The kind is
    /// the relation's kind column where it has one, else its subject type, which it then names alone.
    ///
    /// `None` when the object tracks no owner, or the relation it names cannot say an owner's kind.
    #[must_use]
    pub fn owner_changelog(&self) -> Option<OwnerChangelog<'_>> {
        match self.track_owner.as_ref()? {
            TrackOwner::Discriminated => self.owner_changelog_cols().map(|(id, kind)| OwnerChangelog { id, kind: OwnerKind::Column(kind) }),
            TrackOwner::Relation(name) => {
                let relation = self.relations.iter().find(|r| &r.name == name)?;
                let Repr::Column(vc) = &relation.repr else {
                    return None;
                };
                let kind = match (vc.discrim_col.as_deref(), relation.types.as_slice()) {
                    (Some(col), _) => OwnerKind::Column(col),
                    (None, [subject]) => OwnerKind::Subject(subject),
                    (None, _) => return None,
                };
                Some(OwnerChangelog { id: &vc.column, kind })
            }
        }
    }

    /// Returns the column `track visibility` records: that of the first `mode` term at the top of a permission, else
    /// of the first one inside a `some` term's brackets.
    ///
    /// A `mode` term inside `every` or `none` brackets is not looked at: a declared row's field of the same name would
    /// be the column it reads there.
    #[must_use]
    pub fn mode_changelog_col(&self) -> Option<&str> {
        let first = |leaves: fn(&PermNode) -> Vec<&Term>| self.perms.iter().find_map(|pm| leaves(&pm.tree).into_iter().find_map(Term::mode_col));
        first(PermNode::leaves).or_else(|| first(PermNode::leaves_in_somes))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelationKind {
    Composition,
    Association,
}

impl RelationKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            RelationKind::Composition => "composition",
            RelationKind::Association => "association",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Relation {
    pub name: String,
    pub types: Vec<String>,
    pub repr: Repr,
    pub kind: Option<RelationKind>,
    pub pos: Pos,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Repr {
    Column(ViaColumn),
    Edge(ViaEdge),
    Role,
    Composition(ViaComposition),
    Closure(ViaClosure),
    Group(ViaGroup),
    Object(ViaObject),
    MemberIn(ViaMemberIn),
    Grant(ViaGrant),
    Conditions(ViaConditions),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ViaColumn {
    pub column: String,
    pub discrim_col: Option<String>,
    pub discrim_val: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ViaEdge {
    pub table: String,
    pub cols: Vec<String>,
    /// `key <column>`: the edge column that must equal the element a `some` has bound.
    pub key: Option<String>,
    /// `on <column>` on a keyed edge: the row column the edge's object must equal, the primary key when absent.
    pub on: Option<String>,
    /// `where <column> = "<value>"` on a keyed edge: a literal the edge must also hold.
    pub filter: Option<(String, String)>,
    /// `slot <column> [from <declared column>]`: the edge column that must equal a column of the declared row an `every` or `none` has bound.
    pub slot: Option<(String, String)>,
}

/// Whether a `every` or `none` scope asks that all declared rows satisfy its expression, or that none does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quantifier {
    Every,
    None,
}

/// How many rows an `every` or a `via conditions` asks for before the rows decide.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Counted {
    /// Any number, none included: an `every` or a `via conditions` over no rows holds.
    #[default]
    AnyNumber,
    /// `nonempty`: at least one row is counted. An `every` over no rows fails, and a `via conditions` over no rows
    /// cannot be decided.
    AtLeastOne,
}

/// Where an `every` or `none` scope reads the rows declared for the element a `some` has bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeclaredSource {
    /// `<table>(<key column>)`: the table's rows whose key column equals the element.
    Table { table: String, key_col: String },
    /// `setting <name>`: the JSON objects the setting `request.<name>` lists under the element, a setting that the caller
    /// sets to a JSON object of arrays.
    Setting(String),
}

/// An `every` or `none` scope inside a `some`: the rows declared for the bound element.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeclaredScope {
    pub quantifier: Quantifier,
    /// How many counted rows an `every` needs: `nonempty` for at least one.
    pub counted: Counted,
    pub var: String,
    pub source: DeclaredSource,
    /// `where <column> = "<value>"`: only declared rows holding the value are counted.
    pub filter: Option<(String, String)>,
    pub body: PermNode,
}

impl DeclaredScope {
    /// The same scope over `body`: its quantifier, source and filter kept.
    #[must_use]
    pub fn with_body(&self, body: PermNode) -> Self {
        Self { body, ..self.clone() }
    }

    /// Returns the table and key column the scope reads its rows from, or `None` for a setting.
    #[must_use]
    pub fn table(&self) -> Option<(&str, &str)> {
        match &self.source {
            DeclaredSource::Table { table, key_col } => Some((table, key_col)),
            DeclaredSource::Setting(_) => None,
        }
    }
}

/// `via conditions`: conditions stored for a row, each compared with a value the caller's claim carries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ViaConditions {
    pub table: String,
    pub object_col: String,
    pub term_col: String,
    pub op_col: String,
    pub num_col: String,
    pub txt_col: String,
    pub at_col: String,
    /// The column holding a stored list of text, for `includes`.
    pub list_col: Option<String>,
    /// The latitude and longitude columns, for `within_km`.
    pub point_cols: Option<(String, String)>,
    /// `key <column>`: the conditions belong to the element a `some` has bound.
    pub key: Option<String>,
    /// The row column the conditions are stored against.
    pub on: String,
    /// The claim holding the caller's values, a JSON object keyed by term.
    pub claim: String,
    /// `nonempty`: for a row, or a bound element, that stores no condition the answer is unknown rather than true.
    pub counted: Counted,
}

/// A `some` scope: one element of a row's array column, and the expression that must hold for it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SomeScope {
    pub var: String,
    pub col: String,
    /// `prefix "<text>"`: only elements that start with the text are bound.
    pub prefix: Option<String>,
    /// `held <claim>`: only elements the claim's JSON array also holds are bound.
    pub held: Option<String>,
    /// `clear of <claim>`: only elements the claim's JSON array does not hold
    /// are bound, and none when the claims carry no such array.
    pub clear_of: Option<String>,
    pub body: PermNode,
}

impl SomeScope {
    /// The same scope over `body`: its element, column and bounds kept.
    #[must_use]
    pub fn with_body(&self, body: PermNode) -> Self {
        Self { body, ..self.clone() }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ViaComposition {
    pub table: String,
    pub child_col: String,
    pub parent_col: String,
    pub kind_col: Option<String>,
    pub kind_val: Option<String>,
    /// `slot <column> from <declared column>`: only hops whose column equals the bound declared row's are followed.
    pub slot: Option<(String, String)>,
    /// `path <column> along ( <expression> )`: a hop counts only when the expression holds of the rows declared for its path key.
    pub path: Option<CompPath>,
}

/// `path <column> along ( <expression> )` on `via composition`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompPath {
    /// The column holding the path key for each operation; one entry with an empty operation serves every operation.
    pub cols: Vec<(String, String)>,
    pub along: PermNode,
}

impl CompPath {
    /// Returns the column that holds the path key when the composition is followed for `op`.
    #[must_use]
    pub fn col_for(&self, op: &str) -> Option<&str> {
        self.cols.iter().find(|(o, _)| o.is_empty() || o == op).map(|(_, col)| col.as_str())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ViaClosure {
    pub closure: String,
    pub ancestor_col: String,
    pub descendant_col: String,
    pub base: Option<String>,
    pub base_id: Option<String>,
    pub base_parent: Option<String>,
    pub col: String,
    pub claim: Option<String>,
    pub missing: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ViaGroup {
    pub closure: String,
    pub group_col: String,
    pub member_col: String,
    pub edge: String,
    pub edge_member: String,
    pub edge_group: String,
    pub col: String,
    pub materialized: bool,
    /// `from claim <key> [| <key>]`: the claims the group's members are matched by, each the identity claim of a subject the relation names.
    pub claims: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ViaObject {
    pub object: String,
    pub verb: String,
    pub col: String,
    pub op: Option<String>,
    /// `pinned`: the object's containment holds `col` equal to the caller's claim, so the borrow is asked once, at the claim.
    pub pinned: bool,
}

impl ViaObject {
    #[must_use]
    pub fn function_name(&self) -> String {
        match &self.op {
            Some(op) => format!("{}_can_{}_for_{}", self.object, self.verb, op),
            None => format!("{}_can_{}", self.object, self.verb),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ViaGrant {
    pub table: String,
    pub record_col: String,
    pub kind_col: String,
    pub principal_col: String,
    pub access_col: String,
    pub discrim_col: Option<String>,
    pub discrim_val: Option<String>,
    pub group_kind_val: Option<String>,
    pub group_closure: Option<String>,
    pub group_group_col: Option<String>,
    pub group_member_col: Option<String>,
    pub group_edge: Option<String>,
    pub group_edge_member: Option<String>,
    pub group_edge_group: Option<String>,
    pub admits: Vec<GrantAdmits>,
    pub tracked: bool,
    pub is_async: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantAdmits {
    pub access: String,
    pub also: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgSrc {
    Claim(String),
    Col(String),
}

impl ArgSrc {
    #[must_use]
    pub fn claim(&self) -> &str {
        match self {
            ArgSrc::Claim(c) => c,
            ArgSrc::Col(_) => "",
        }
    }

    #[must_use]
    pub fn col(&self) -> &str {
        match self {
            ArgSrc::Col(c) => c,
            ArgSrc::Claim(_) => "",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViaMemberIn {
    pub level: String,
    pub principal: ArgSrc,
    pub scope: ArgSrc,
    pub reached_by: bool,
    pub reach_member: bool,
}

#[derive(Debug, Clone)]
pub struct Perm {
    pub verb: String,
    pub tree: PermNode,
    pub layers: Vec<String>,
    pub maps: Option<String>,
    pub guard: Option<Guard>,
    pub self_check: Option<String>,
    pub predicate_only: bool,
    pub blind: bool,
    pub pos: Pos,
}

impl Perm {
    #[must_use]
    pub fn expr(&self) -> Vec<&Term> {
        self.tree.leaves()
    }

    #[must_use]
    pub fn layer_tag(&self) -> String {
        format!("@{}", self.layers.join(","))
    }

    #[must_use]
    pub fn maps(&self) -> &str {
        or_empty(self.maps.as_deref())
    }

    #[must_use]
    pub fn has_layer(&self, layer: &str) -> bool {
        self.layers.iter().any(|l| l == layer)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermNode {
    Leaf(Term),
    Or(Vec<PermNode>),
    And(Vec<PermNode>),
    Not(Box<PermNode>),
}

impl PermNode {
    /// Renders the expression as it is written in a spec, bracketing a union inside `and` or `not`.
    #[must_use]
    pub fn display(&self) -> String {
        let operand = |n: &PermNode| if matches!(n, PermNode::Or(_)) { format!("({})", n.display()) } else { n.display() };
        match self {
            PermNode::Leaf(t) => t.display(),
            PermNode::Not(k) => format!("not {}", operand(k)),
            PermNode::And(kids) => kids.iter().map(operand).collect::<Vec<_>>().join(" and "),
            PermNode::Or(kids) => kids.iter().map(PermNode::display).collect::<Vec<_>>().join(" + "),
        }
    }

    #[must_use]
    pub fn op(&self) -> &'static str {
        match self {
            PermNode::Leaf(_) => "leaf",
            PermNode::Or(_) => "or",
            PermNode::And(_) => "and",
            PermNode::Not(_) => "not",
        }
    }

    #[must_use]
    pub fn leaves(&self) -> Vec<&Term> {
        let mut out = Vec::new();
        self.collect_leaves(&mut out);
        out
    }

    /// Returns every leaf term, and the leaves inside each `some`, `every` or `none` term's brackets after it.
    #[must_use]
    pub fn leaves_deep(&self) -> Vec<&Term> {
        let mut out = Vec::new();
        for t in self.leaves() {
            out.push(t);
            if let Some(body) = t.bracketed() {
                out.extend(body.leaves_deep());
            }
        }
        out
    }

    fn leaves_in_somes(&self) -> Vec<&Term> {
        let mut out = Vec::new();
        for t in self.leaves() {
            out.push(t);
            if let Some(scope) = t.some_scope() {
                out.extend(scope.body.leaves_in_somes());
            }
        }
        out
    }

    fn collect_leaves<'a>(&'a self, out: &mut Vec<&'a Term>) {
        match self {
            PermNode::Leaf(t) => out.push(t),
            PermNode::Or(kids) | PermNode::And(kids) => kids.iter().for_each(|k| k.collect_leaves(out)),
            PermNode::Not(k) => k.collect_leaves(out),
        }
    }

    #[must_use]
    pub fn kids(&self) -> Vec<&PermNode> {
        match self {
            PermNode::Leaf(_) => Vec::new(),
            PermNode::Or(kids) | PermNode::And(kids) => kids.iter().collect(),
            PermNode::Not(k) => vec![k.as_ref()],
        }
    }

    #[must_use]
    pub fn nil() -> PermNode {
        PermNode::Or(Vec::new())
    }

    #[must_use]
    pub fn is_nil(&self) -> bool {
        matches!(self, PermNode::Or(kids) if kids.is_empty())
    }

    #[must_use]
    pub fn term(&self) -> Option<&Term> {
        match self {
            PermNode::Leaf(t) => Some(t),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct External {
    pub name: String,
    pub arg_types: Vec<String>,
    pub pos: Pos,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalArg {
    Col(String),
    Claim(String),
    Lit(String),
}

impl ExternalArg {
    #[must_use]
    pub fn col(&self) -> &str {
        match self {
            ExternalArg::Col(c) => c,
            _ => "",
        }
    }

    #[must_use]
    pub fn claim(&self) -> &str {
        match self {
            ExternalArg::Claim(c) => c,
            _ => "",
        }
    }

    #[must_use]
    pub fn lit(&self) -> &str {
        match self {
            ExternalArg::Lit(l) => l,
            _ => "",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Require {
    pub verb: String,
    pub tree: PermNode,
    pub pos: Pos,
}

impl Require {
    #[must_use]
    pub fn expr(&self) -> Vec<&Term> {
        self.tree.leaves()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardOp {
    Eq,
    Ne,
}

impl GuardOp {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            GuardOp::Eq => "=",
            GuardOp::Ne => "<>",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Guard {
    pub col: String,
    pub op: GuardOp,
    pub val: String,
    pub pos: Pos,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Term {
    pub kind: TermKind,
    pub pos: Pos,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TermKind {
    Ref { ident: String, walk_verb: Option<String> },
    Mode { col: String, val: String, scope: Option<String> },
    Grant(String),
    Builtin(Builtin),
}

/// `@session(<relation> [as <subject> | <subject>])`: the relation the session holds, and the subjects whose calls it admits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRel {
    pub rel: String,
    pub subjects: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Builtin {
    Session(Option<SessionRel>),
    AppScope(Vec<String>),
    Kind(String),
    Claim {
        key: String,
        val: String,
    },
    SelfCol(String),
    Within {
        level: String,
        nullable: bool,
    },
    External {
        func: String,
        args: Vec<ExternalArg>,
    },
    Holds(String),
    /// `some <name> in <column> … ( <expression> )`.
    Some(Box<SomeScope>),
    /// `@element prefix "<text>"`: the element a `some` has bound starts with the text.
    ElementPrefix(String),
    /// `@element held <claim>`: the element a `some` has bound is one of the claim's JSON array.
    ElementHeld(String),
    /// `@clock(<column> reached)`: the row's instant is not in the future.
    Clock(String),
    /// `every <name> in <table>(<key column>) … ( <expression> )`, or `none …`.
    Declared(Box<DeclaredScope>),
    /// `@slot(<column>, "<value>")`: the declared row an `every` or `none` has bound holds the value.
    Slot {
        col: String,
        val: String,
    },
    /// `@slot(<column> held <claim>)`: the bound declared row's column is one of the claim's JSON array.
    SlotHeld {
        col: String,
        claim: String,
    },
    /// `@holds_at(<record column>, <element column> [slot <column>] [for <operation>])`: the element the bound declared row names holds at
    /// the row it names, with the composition the path is on taken as followed there.
    HoldsAt {
        record: String,
        element: String,
        slot: Option<String>,
        op: Option<String>,
    },
    /// `@holds_at(<record column>, <element column> [slot <column>] given <relation> [for <operation>])`: as [`Builtin::HoldsAt`], with
    /// the composition `<relation>` taken as followed at the row instead of the one the path is on.
    #[non_exhaustive]
    HoldsAtGiven {
        record: String,
        element: String,
        slot: Option<String>,
        given: String,
        op: Option<String>,
    },
    /// `@holds(<perm> every <column> at <level>)`: the permission is held at every value an array column names at a level.
    HoldsEvery {
        perm: String,
        col: String,
        level: String,
    },
    Row {
        col: String,
        val: String,
    },
    /// `@row(<column>, null)`: true of a row whose column is NULL.
    RowNull(String),
    /// `@claim("<key>", null)`: true of a request that carries no value for the claim.
    ClaimAbsent(String),
    /// `@within(<level> exact)`: true when the row's column at the level is not distinct from the request's claim.
    WithinExact(String),
    /// `@nearest(<lookup>, <column> from claim <key>)`: the row's column equals what a `nearest` lookup answers at the node the claim names.
    Nearest {
        lookup: String,
        col: String,
        claim: String,
    },
    Other(String),
}

impl Builtin {
    /// Renders the builtin as it is written in a spec, with its arguments.
    #[must_use]
    pub fn display(&self) -> String {
        match self {
            Builtin::Session(Some(SessionRel { rel, subjects })) if subjects.is_empty() => format!("@session({rel})"),
            Builtin::Session(Some(SessionRel { rel, subjects })) => format!("@session({rel} as {})", subjects.join(" | ")),
            Builtin::AppScope(rels) if !rels.is_empty() => format!("@app_scope(exclude {})", rels.join(", ")),
            Builtin::Kind(v) => format!("@kind({})", quote(v)),
            Builtin::Claim { key, val } => format!("@claim({}, {})", quote(key), quote(val)),
            Builtin::SelfCol(c) => format!("@self({c})"),
            Builtin::Within { level, nullable: true } => format!("@within({level} nullable)"),
            Builtin::Within { level, nullable: false } => format!("@within({level})"),
            Builtin::Holds(p) => format!("@holds({p})"),
            Builtin::Some(scope) => {
                let prefix = scope.prefix.as_ref().map(|p| format!(" prefix {}", quote(p))).unwrap_or_default();
                let held = scope.held.as_ref().map(|h| format!(" held {h}")).unwrap_or_default();
                let clear = scope.clear_of.as_ref().map(|c| format!(" clear of {c}")).unwrap_or_default();
                format!("some {} in {}{prefix}{held}{clear} ({})", scope.var, scope.col, scope.body.display())
            }
            Builtin::ElementPrefix(p) => format!("@element prefix {}", quote(p)),
            Builtin::ElementHeld(claim) => format!("@element held {claim}"),
            Builtin::Clock(col) => format!("@clock({col} reached)"),
            Builtin::Declared(scope) => {
                let word = match scope.quantifier {
                    Quantifier::Every => "every",
                    Quantifier::None => "none",
                };
                let filter = scope.filter.as_ref().map(|(c, v)| format!(" where {c} = {}", quote(v))).unwrap_or_default();
                let counted = match scope.counted {
                    Counted::AnyNumber => "",
                    Counted::AtLeastOne => " nonempty",
                };
                let source = match &scope.source {
                    DeclaredSource::Table { table, key_col } => format!("{table}({key_col})"),
                    DeclaredSource::Setting(name) => format!("setting {name}"),
                };
                format!("{word} {} in {source}{filter}{counted} ({})", scope.var, scope.body.display())
            }
            Builtin::Slot { col, val } => format!("@slot({col}, {})", quote(val)),
            Builtin::SlotHeld { col, claim } => format!("@slot({col} held {claim})"),
            Builtin::HoldsAt { record, element, slot, op } => {
                let slot = slot.as_ref().map(|slot| format!(" slot {slot}")).unwrap_or_default();
                let op = op.as_ref().map(|op| format!(" for {op}")).unwrap_or_default();
                format!("@holds_at({record}, {element}{slot}{op})")
            }
            Builtin::HoldsAtGiven { record, element, slot, given, op } => {
                let slot = slot.as_ref().map(|slot| format!(" slot {slot}")).unwrap_or_default();
                let op = op.as_ref().map(|op| format!(" for {op}")).unwrap_or_default();
                format!("@holds_at({record}, {element}{slot} given {given}{op})")
            }
            Builtin::HoldsEvery { perm, col, level } => format!("@holds({perm} every {col} at {level})"),
            Builtin::External { func, .. } => format!("@external({func})"),
            Builtin::Row { col, val } => format!("@row({col}, {})", quote(val)),
            Builtin::RowNull(col) => format!("@row({col}, null)"),
            Builtin::ClaimAbsent(key) => format!("@claim({}, null)", quote(key)),
            Builtin::WithinExact(level) => format!("@within({level} exact)"),
            Builtin::Nearest { lookup, col, claim } => format!("@nearest({lookup}, {col} from claim {claim})"),
            Builtin::Session(None) | Builtin::AppScope(_) | Builtin::Other(_) => format!("@{}", self.name()),
        }
    }

    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Builtin::Session(_) => "session",
            Builtin::AppScope(_) => "app_scope",
            Builtin::Kind(_) => "kind",
            Builtin::Claim { .. } | Builtin::ClaimAbsent(_) => "claim",
            Builtin::SelfCol(_) => "self",
            Builtin::Within { .. } | Builtin::WithinExact(_) => "within",
            Builtin::External { .. } => "external",
            Builtin::Holds(_) => "holds",
            Builtin::Some(_) => "some",
            Builtin::ElementPrefix(_) => "element",
            Builtin::ElementHeld(_) => "element_held",
            Builtin::Clock(_) => "clock",
            Builtin::Declared(_) => "declared",
            Builtin::Slot { .. } => "slot",
            Builtin::SlotHeld { .. } => "slot_held",
            Builtin::HoldsAt { .. } | Builtin::HoldsAtGiven { .. } => "holds_at",
            Builtin::HoldsEvery { .. } => "holds_every",
            Builtin::Row { .. } | Builtin::RowNull(_) => "row",
            Builtin::Nearest { .. } => "nearest",
            Builtin::Other(name) => name,
        }
    }
}

impl Term {
    fn builtin_ref(&self) -> Option<&Builtin> {
        match &self.kind {
            TermKind::Builtin(b) => Some(b),
            _ => None,
        }
    }

    #[must_use]
    pub fn ident(&self) -> &str {
        match &self.kind {
            TermKind::Ref { ident, .. } => ident,
            _ => "",
        }
    }

    #[must_use]
    pub fn walk_verb(&self) -> &str {
        match &self.kind {
            TermKind::Ref { walk_verb: Some(v), .. } => v,
            _ => "",
        }
    }

    pub fn builtin(&self) -> &str {
        self.builtin_ref().map_or("", Builtin::name)
    }

    #[must_use]
    pub fn session_rel(&self) -> &str {
        match self.builtin_ref() {
            Some(Builtin::Session(Some(r))) => &r.rel,
            _ => "",
        }
    }

    /// Returns the subjects `@session(<relation> as …)` names, empty when it names none.
    #[must_use]
    pub fn session_subjects(&self) -> &[String] {
        match self.builtin_ref() {
            Some(Builtin::Session(Some(r))) => &r.subjects,
            _ => &[],
        }
    }

    #[must_use]
    pub fn exclude_rels(&self) -> &[String] {
        match self.builtin_ref() {
            Some(Builtin::AppScope(rels)) => rels,
            _ => &[],
        }
    }

    #[must_use]
    pub fn mode_col(&self) -> Option<&str> {
        match &self.kind {
            TermKind::Mode { col, .. } => Some(col),
            _ => None,
        }
    }

    #[must_use]
    pub fn mode_val(&self) -> &str {
        match &self.kind {
            TermKind::Mode { val, .. } => val,
            _ => "",
        }
    }

    #[must_use]
    pub fn mode_scope(&self) -> &str {
        match &self.kind {
            TermKind::Mode { scope: Some(s), .. } => s,
            _ => "",
        }
    }

    #[must_use]
    pub fn grant_ref(&self) -> &str {
        match &self.kind {
            TermKind::Grant(g) => g,
            _ => "",
        }
    }

    #[must_use]
    pub fn kind_val(&self) -> &str {
        match self.builtin_ref() {
            Some(Builtin::Kind(v)) => v,
            _ => "",
        }
    }

    #[must_use]
    pub fn self_col(&self) -> &str {
        match self.builtin_ref() {
            Some(Builtin::SelfCol(c)) => c,
            _ => "",
        }
    }

    #[must_use]
    pub fn claim_key(&self) -> &str {
        match self.builtin_ref() {
            Some(Builtin::Claim { key, .. } | Builtin::ClaimAbsent(key)) => key,
            _ => "",
        }
    }

    #[must_use]
    pub fn claim_val(&self) -> &str {
        match self.builtin_ref() {
            Some(Builtin::Claim { val, .. }) => val,
            _ => "",
        }
    }

    #[must_use]
    pub fn row_col(&self) -> &str {
        match self.builtin_ref() {
            Some(Builtin::Row { col, .. } | Builtin::RowNull(col) | Builtin::Clock(col)) => col,
            _ => "",
        }
    }

    #[must_use]
    pub fn row_val(&self) -> &str {
        match self.builtin_ref() {
            Some(Builtin::Row { val, .. }) => val,
            _ => "",
        }
    }

    #[must_use]
    pub fn within_level(&self) -> &str {
        match self.builtin_ref() {
            Some(Builtin::Within { level, .. } | Builtin::WithinExact(level)) => level,
            _ => "",
        }
    }

    /// Reports whether the term is `@within(<level> exact)`.
    #[must_use]
    pub fn within_exact(&self) -> bool {
        matches!(self.builtin_ref(), Some(Builtin::WithinExact(_)))
    }

    /// Reports whether the term is `@row(<column>, null)`.
    #[must_use]
    pub fn row_null(&self) -> bool {
        matches!(self.builtin_ref(), Some(Builtin::RowNull(_)))
    }

    /// Reports whether the term is `@claim("<key>", null)`.
    #[must_use]
    pub fn claim_absent(&self) -> bool {
        matches!(self.builtin_ref(), Some(Builtin::ClaimAbsent(_)))
    }

    #[must_use]
    pub fn within_nullable(&self) -> bool {
        matches!(self.builtin_ref(), Some(Builtin::Within { nullable: true, .. }))
    }

    #[must_use]
    pub fn holds_perm(&self) -> &str {
        match self.builtin_ref() {
            Some(Builtin::Holds(p)) => p,
            _ => "",
        }
    }

    /// Returns the scope of a `some` term.
    #[must_use]
    pub fn some_scope(&self) -> Option<&SomeScope> {
        match self.builtin_ref() {
            Some(Builtin::Some(scope)) => Some(scope),
            _ => None,
        }
    }

    /// Returns the scope of an `every` or `none` term.
    #[must_use]
    pub fn declared_scope(&self) -> Option<&DeclaredScope> {
        match self.builtin_ref() {
            Some(Builtin::Declared(scope)) => Some(scope),
            _ => None,
        }
    }

    /// Returns the column and value of `@slot(<column>, "<value>")`.
    #[must_use]
    pub fn slot_test(&self) -> Option<(&str, &str)> {
        match self.builtin_ref() {
            Some(Builtin::Slot { col, val }) => Some((col, val)),
            _ => None,
        }
    }

    /// Returns the column and claim of `@slot(<column> held <claim>)`.
    #[must_use]
    pub fn slot_held(&self) -> Option<(&str, &str)> {
        match self.builtin_ref() {
            Some(Builtin::SlotHeld { col, claim }) => Some((col, claim)),
            _ => None,
        }
    }

    /// Returns the record column, the element column and the operation of `@holds_at(…)`.
    #[must_use]
    pub fn holds_at(&self) -> Option<(&str, &str, Option<&str>)> {
        match self.builtin_ref() {
            Some(Builtin::HoldsAt { record, element, op, .. } | Builtin::HoldsAtGiven { record, element, op, .. }) => Some((record, element, op.as_deref())),
            _ => None,
        }
    }

    /// Returns the column of `@holds_at(… slot <column>)` that says which of the composition's slots a hop follows.
    #[must_use]
    pub fn holds_at_slot(&self) -> Option<&str> {
        match self.builtin_ref() {
            Some(Builtin::HoldsAt { slot, .. } | Builtin::HoldsAtGiven { slot, .. }) => slot.as_deref(),
            _ => None,
        }
    }

    /// Returns the composition relation of `@holds_at(… given <relation>)` that a hop takes as followed at its row.
    #[must_use]
    pub fn holds_at_given(&self) -> Option<&str> {
        match self.builtin_ref() {
            Some(Builtin::HoldsAtGiven { given, .. }) => Some(given),
            _ => None,
        }
    }

    /// Returns the expression in the brackets of a `some`, `every` or `none` term.
    #[must_use]
    pub fn bracketed(&self) -> Option<&PermNode> {
        self.some_scope().map(|s| &s.body).or_else(|| self.declared_scope().map(|d| &d.body))
    }

    /// Returns the column of `@clock(<column> reached)`.
    #[must_use]
    pub fn clock_col(&self) -> Option<&str> {
        match self.builtin_ref() {
            Some(Builtin::Clock(col)) => Some(col),
            _ => None,
        }
    }

    /// Returns the text of `@element prefix "<text>"`.
    #[must_use]
    pub fn element_prefix(&self) -> Option<&str> {
        match self.builtin_ref() {
            Some(Builtin::ElementPrefix(p)) => Some(p),
            _ => None,
        }
    }

    /// Returns the claim of `@element held <claim>`.
    #[must_use]
    pub fn element_held(&self) -> Option<&str> {
        match self.builtin_ref() {
            Some(Builtin::ElementHeld(claim)) => Some(claim),
            _ => None,
        }
    }

    /// Returns the permission, array column and level of `@holds(<perm> every <column> at <level>)`.
    #[must_use]
    pub fn holds_every(&self) -> Option<(&str, &str, &str)> {
        match self.builtin_ref() {
            Some(Builtin::HoldsEvery { perm, col, level }) => Some((perm, col, level)),
            _ => None,
        }
    }

    /// Returns the lookup, the row column and the claim key of an `@nearest` term.
    #[must_use]
    pub fn nearest(&self) -> Option<(&str, &str, &str)> {
        match self.builtin_ref() {
            Some(Builtin::Nearest { lookup, col, claim }) => Some((lookup, col, claim)),
            _ => None,
        }
    }

    #[must_use]
    pub fn external_fn(&self) -> &str {
        match self.builtin_ref() {
            Some(Builtin::External { func, .. }) => func,
            _ => "",
        }
    }

    #[must_use]
    pub fn external_args(&self) -> &[ExternalArg] {
        match self.builtin_ref() {
            Some(Builtin::External { args, .. }) => args,
            _ => &[],
        }
    }

    /// Renders the term as it is written in a spec, with its arguments.
    #[must_use]
    pub fn display(&self) -> String {
        match &self.kind {
            TermKind::Grant(g) => format!("via grant {g}"),
            TermKind::Builtin(b) => b.display(),
            TermKind::Ref { ident, walk_verb: Some(v) } => format!("{ident}->{v}"),
            TermKind::Ref { ident, walk_verb: None } => ident.clone(),
            TermKind::Mode { col, val, scope: None } => format!("mode {col} = {}", quote(val)),
            TermKind::Mode { col, val, scope: Some(s) } => format!("mode {col} = {} for {s}", quote(val)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Admit {
    pub ops: Vec<String>,
    pub tree: PermNode,
    pub pos: Pos,
}

impl Admit {
    #[must_use]
    pub fn perm(&self, op: &str) -> Perm {
        Perm {
            verb: "admit".to_string(),
            tree: self.tree.clone(),
            layers: vec!["rls".to_string()],
            maps: Some(op.to_string()),
            guard: None,
            self_check: None,
            predicate_only: false,
            blind: false,
            pos: self.pos,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PermissionExport {
    pub verb: String,
    pub name: String,
    pub params: Vec<ExportParameter>,
    pub pos: Pos,
}

/// A `marker` on a level's object: rows beneath a marked row are written only by a session whose claim equals the marker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marker {
    pub col: String,
    pub claim: String,
    pub ops: Vec<String>,
    /// `through [nearest] closure <table>`: which marked rows above the row's own container confine too.
    pub closure: Option<MarkerClosure>,
    pub pos: Pos,
}

/// The closure a `marker` reads above a row's own container, and which of the marked containers there confine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkerClosure {
    /// `through closure <table>`: every marked container above confines.
    Every(String),
    /// `through nearest closure <table>`: the nearest container at or above that carries any of its object's nearest markers decides, and those above it don't confine.
    Nearest(String),
}

impl MarkerClosure {
    /// The closure's table.
    #[must_use]
    pub fn table(&self) -> &str {
        match self {
            Self::Every(table) | Self::Nearest(table) => table,
        }
    }
}

/// A `beneath` clause: an object scoped only above a level whose rows still name one of the level's containers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Beneath {
    pub level: String,
    pub pos: Pos,
}

/// A `projection`: named columns of the rows an expression admits, read without the object's own permission.
#[derive(Debug, Clone)]
pub struct Projection {
    pub name: String,
    pub columns: Vec<ExportParameter>,
    pub tree: PermNode,
    pub pos: Pos,
}

impl Projection {
    /// Returns the projection's expression as the select arm it is compiled as.
    #[must_use]
    pub fn admit(&self) -> Admit {
        Admit { ops: vec!["select".to_string()], tree: self.tree.clone(), pos: self.pos }
    }
}

/// A `check`: whether the caller passes a predicate-only permission on one row, named by its key.
#[derive(Debug, Clone)]
pub struct PointCheck {
    /// The predicate-only permission it answers.
    pub verb: String,
    /// `for <op>`: the operation the permission is answered for, as a borrow's `for` chooses it.
    pub op: Option<String>,
    pub name: String,
    /// The arguments as written; a valid check takes exactly one, the object's key.
    pub params: Vec<ExportParameter>,
    pub pos: Pos,
}

/// A `nearest` lookup: the value a column holds on the nearest row at or above a node of a closure.
#[derive(Debug, Clone)]
pub struct Nearest {
    pub name: String,
    pub value_col: String,
    pub ty: String,
    pub closure: String,
    pub node_col: String,
    /// `where <column> = "<value>"`: only rows whose column holds the value are counted.
    pub filter: Option<(String, String)>,
    pub pos: Pos,
}

/// What a `probe` answers about the rows that match its parameters inside the caller's containment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ProbeAnswer {
    /// Whether any row matches.
    #[default]
    Exists,
    /// How many rows match.
    Count,
    /// The key of a matching row, the least when several match.
    Key,
}

/// A `probe`: a question about rows inside the caller's containment that the caller may be unable to read.
#[derive(Debug, Clone)]
pub struct Probe {
    pub name: String,
    pub params: Vec<ExportParameter>,
    pub answer: ProbeAnswer,
    pub pos: Pos,
}

#[derive(Debug, Clone)]
pub struct ExportParameter {
    pub column: String,
    pub ty: String,
    pub name: Option<String>,
}

impl ExportParameter {
    #[must_use]
    pub fn name(&self) -> String {
        self.name.clone().unwrap_or_else(|| format!("p_{}", self.column))
    }
}

#[derive(Debug, Clone)]
pub struct Procedures {
    pub emit_site: String,
    pub entries: Vec<ProcEntry>,
    pub pos: Pos,
}

#[derive(Debug, Clone)]
pub struct ProcEntry {
    pub proc_: String,
    pub perm: String,
    pub pos: Pos,
}

#[derive(Debug, Clone)]
pub struct Ungoverned {
    pub emit_site: String,
    pub entries: Vec<UngovEntry>,
    pub pos: Pos,
}

#[derive(Debug, Clone)]
pub struct UngovEntry {
    pub proc_: String,
    pub reason: String,
    pub pos: Pos,
}

#[derive(Debug, Clone)]
pub struct FieldScopes {
    pub site: String,
    pub entries: Vec<FieldScopeEntry>,
    pub pos: Pos,
}

#[derive(Debug, Clone)]
pub struct FieldScopeEntry {
    pub field: String,
    pub scope: String,
    pub pos: Pos,
}
