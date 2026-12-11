# Adopting Demesne on your Postgres app

This guide walks you through putting Demesne on an existing Postgres database, from a starter spec to enforced policies. It assumes you know your own schema and nothing about any particular deployment.

Demesne compiles one authorization spec into four things:

- a Postgres Row-Level Security policy set;
- the SECURITY DEFINER kernel those policies call;
- a verb-level PDP, the capability map RLS can't express;
- the JWT claims contract your sessions present.

Enforcement lives in the database, not in a separate authorization service. A row is provably invisible to the wrong tenant at the storage layer, not just in your app code.

It borrows Zanzibar's declarative schema but drops its runtime: there is no Check service and no parallel reachability evaluator. The trade is deliberate. Demesne fits multi-tenant Postgres apps that have a hierarchical tenancy plus an ACL grant tail.

---

## The workflow

```
introspect → scaffold → edit the spec → validate → check → emit → apply → verify
```

1. Introspect your database and scaffold a starter spec:

   ```
   demesne scaffold "$DATABASE_URL" > authz.demesne
   ```

   The starter infers your tenancy hierarchy from the foreign-key graph and emits
   one containment-only object per scoped table. Treat it as a draft and review
   every line. The schema can't tell a tenancy level from an owner principal:

   - A tenancy level is a container every row lives in.
   - An owner principal is a customer or user a row belongs to.

   Both look the same in the schema: a table that many rows reference.

2. Edit `authz.demesne` to express your real policy. Mark which inferred "levels"
   are actually owner principals, then add owner axes, roles, descriptors
   (per-record ACLs), and subjects. See the language reference below.

3. Validate the spec, and check it binds to your live schema:

   ```
   demesne validate authz.demesne
   demesne check    authz.demesne "$DATABASE_URL"
   ```

   `check` fails loudly if the spec references a table or column your database
   doesn't have — a typo, a missing migration, or drift.

   It also looks for schema traps around the tables the spec governs:

   - A view over a governed table without `security_invoker = true` reads as
     its owner, at any depth of views over views, and so does a materialized
     view. If the owner bypasses RLS, every reader sees every row, so `check`
     fails. Otherwise it warns, because the policies judge the owner, not the
     reader.
   - A unique index over a nullable topology or scope column, without
     `NULLS NOT DISTINCT`, lets rows where that column is NULL repeat. That is
     the shared tier. A partial unique index on the other columns, `WHERE col IS
     NULL`, covers it instead.
   - A policy that compares a row column through COALESCE, NULLIF, CASE, a
     cast, a function or an operator can't use an index on the column, so it
     runs row by row.

4. Emit the generated SQL and apply it as a normal migration, and record what it
   creates:

   ```
   demesne emit authz.demesne all      > 0001_authz.sql        # definers + policies + triggers
   demesne emit authz.demesne manifest > authz.manifest.json   # every object that SQL creates, and who may run each function
   # review it, run it in your migration tool, and commit the manifest beside it
   ```

   Demesne owns one layer: the idempotent policies, definers, closure triggers,
   and RLS enablement. `emit … all` includes `ENABLE`/`FORCE ROW LEVEL SECURITY`
   for each governed table. Both are required:

   - A policy is inert on a table where RLS isn't enabled.
   - A non-`FORCE`d table lets the table owner read past the policy.

   Tables, columns, indexes, and `GRANT`s stay in your own migrations.

   When the spec changes, write the next migration from the last manifest:

   ```
   demesne emit authz.demesne migrate authz.manifest.json > 0002_authz.sql
   demesne emit authz.demesne manifest > authz.manifest.json
   ```

   `CREATE OR REPLACE` alone never removes anything, so a definer, policy or
   trigger the spec renamed or removed would stay live and keep answering.
   `migrate` writes, as one transaction, the objects that changed since the
   manifest (each object's digest is in it), then drops each object the
   manifest records and the spec no longer emits. An object that didn't change
   is not written again, so its table isn't locked. If your migration runner
   wraps each file in a transaction of its own, as sqlx does, give
   `--no-transaction`: a `COMMIT` inside its transaction would end it early.
   Otherwise apply the file as it is, so that no reader ever sees a table
   between a policy's drop and its creation. `migrate` also drops first a
   function whose parameters changed, with the policies that call it, since
   `CREATE OR REPLACE` cannot rename a parameter. It writes only what changed,
   so it doesn't undo a hand edit to an unchanged object: `diff` reports one,
   and applying the whole SQL (`demesne emit authz.demesne all`) restores it.

   - Each drop names the object exactly. A function is named by its argument
     types, because `DROP FUNCTION IF EXISTS f(text)` succeeds, doing nothing,
     when the live function is `f(text, text)`.
   - It ends by re-querying the catalogs. If anything it dropped is still there,
     under another signature say, the migration raises and changes nothing.
   - It never drops a table, since tables hold data. It never disables RLS on a
     table that is no longer governed, so that table fails closed. A comment
     names each one for you to act on.

   No manifest yet? Make one from the spec your database was last migrated with:
   `demesne emit old.demesne manifest`.

5. Verify drift any time:

   ```
   demesne diff authz.demesne "$DATABASE_URL"
   ```

   `diff` compares the spec's SQL with the live database in both directions:

   - `MISSING`: a generated policy, definer, trigger or governed table that isn't
     live.
   - `CHANGED`: a live policy whose command, roles, permissive or restrictive
     kind, `USING` or `WITH CHECK` differs from the generated one, or a definer
     or trigger whose definition differs.
   - `INVALID`: a generated statement that doesn't compile against the live
     database, for example one calling a function that isn't there.
   - `ORPHAN`: a policy live on a governed table, a function live in a definer
     schema, or a trigger calling one, that the spec doesn't generate.

   A permissive orphan is an open path. A missing or changed `_require` policy
   is a floor that has quietly stopped being enforced.

   Postgres stores a policy's expression in its own form, so `diff` creates each
   generated object as a temporary copy, reads both sides back as Postgres
   prints them, and rolls back. It needs the `TEMP` privilege and a primary, not
   a hot standby, and it takes no lock on your tables.

   For definers you write by hand in a definer schema, list each one in a file,
   one per line, exactly as its `ORPHAN` line names it (`function
   auth.my_helper(text)`), and pass `--allow <file>`. An entry that matches
   nothing live is reported as `STALE`, so the list can't outlive what it
   excuses. `--exit-code` fails on any of these.

   A role you grant the manifest's `grantable` functions to, such as a
   worker's, holds them by design. Pass `--grantee <role>` once for each such
   role, and `diff` accepts its grants of those functions. Its grant of any
   other function the SQL revokes, and every default privilege, are still
   reported. `--grantee PUBLIC` is refused, since PUBLIC holds exactly what the
   SQL grants it, and so is `--grantee authenticated`, the role every policy is
   written for: a grantable function answers for any id, so it is never a
   grantee.

---

## The CLI

| command | needs a DB | what it does |
|---|---|---|
| `demesne validate <spec>` | no | parse + validate the spec |
| `demesne emit <spec> [rls\|definers\|enablement\|triggers\|pdp\|all]` | no | print the generated SQL; `--target ts` prints TypeScript, `--target go` Go |
| `demesne introspect <dsn>` | yes | summarise the live schema |
| `demesne scaffold [-i] <dsn>` | yes | generate a starter spec from the schema (`-i`: interactive — asks for the RLS role + definer/table schemas, lists ungoverned tables as TODO stubs) |
| `demesne check <spec> <dsn>` | yes | validate, bind to the live schema, verify the RLS role is not `BYPASSRLS`, and look for schema traps |
| `demesne diff <spec> <dsn>` | yes | generated-vs-live drift both ways: policies, definers, triggers, orphans, and any role or default privilege granted a function the SQL revokes; `--grantee <role>` accepts that role's grants of the grantable functions |
| `demesne coverage <spec> <dsn>` | yes | list live tables with NO governing object (ungoverned → no RLS) — the drift/gap check |

`<dsn>` defaults to `$DATABASE_URL`. Every `<spec>` may be several files, given in
order; see [A spec in several files](#a-spec-in-several-files). The engine package
never touches a database; only the CLI links a Postgres driver, for the
live-database subcommands.

Editor support: a VS Code syntax-highlighting extension for `.demesne` lives in
`editors/vscode/` (a TextMate grammar, no build step).

---

## The spec language, briefly

```demesne
// How a claim is read from the session, and the RLS connection role a session
// assumes (defaults shown; omit the block to use them). `role` is optional.
claims via "request.jwt.claims" json role authenticated

// The tenancy shape: a DAG of levels. One parent = a chain/tree; `parents A, B`
// = a multi-parent DAG; `virtual` = a synthetic root with no scope column.
topology {
  level tenant
  level project parent tenant
}

// A verb grammar → the capability PDP. Presets bind at a @level; rank delegates.
vocabulary admin {
  permission content:read   permission content:write
  preset viewer @ project = content:read
  preset owner  @ tenant  = *
  rank owner > viewer
}

// Where role assignments live, so the compiler GENERATES the role definers.
rolestore admin {
  assignments role_assignments
  kind        principal_kind = "admin"
  subject     principal_id
  scope       tenant_id project_id
  rolejoin    role_id roles id key
  revoked     revoked_at
}

// Actors. `binds owner|admin` declares a subject's plane explicitly.
subject admin    { anchor tenant  reach descendants identifies sub          roles configurable admin    binds admin }
subject customer { anchor project reach self        identifies customer_id  roles configurable customer binds owner }

// A named, reusable permission set the APP defines and applies with `use` — the
// generic way to name an access pattern (containment-only here) and reuse it.
template contained {
  permission view   = @scoped @rls maps select
  permission create = @scoped @rls maps insert
  permission edit   = @scoped @rls maps update
  permission delete = @scoped @rls maps delete
}

// A containment-only config table: inherits the template; supplies its own scope.
object configs { table configs; scoped tenant > project; use contained }

// A governed content table — composed from plain relations + terms (owner-
// origination, a per-record visibility mode, an app-managed grant store / ACL).
// owner is the unified (owner_id, owner_kind) principal reference.
object record {
  table  records
  scoped tenant > project
  relation owner:   customer via owner_id where owner_kind = "customer"
  relation grantee: customer via grant record_acl(record_id, principal_kind, principal_id, access)
  permission view = @app_scope + owner + mode access_mode = "public" + grantee:read   @rls maps select
  permission edit = @app_scope + owner + grantee:write                                @rls maps update
}
```

The subject that `binds admin` is the one a rule asks about when it checks a
role. A role relation (`via role`), a role walk (`tenant->owner`), `@holds`,
`@session` over a role relation, a `memberin … reachedby`, `@self` and
`selfcheck` all pass that subject's claim. Validation refuses them in a spec
where no subject binds admin and none is identified by `sub`, since they would
read `sub`, a claim nothing declares. It refuses them in a permission, a
requirement, an `admit` arm or a relation's path alike. Add `binds admin` to
the subject they ask about.

Permission expressions are a boolean algebra over the grant terms: union (`a + b`
/ `a or b`), intersection (`a and b`), exclusion/negation (`a and not b`), and
parentheses, with precedence union < intersection < `not`. So `viewer and member`,
`viewer and not banned`, and `(owner + shared) and not banned` all compile to RLS.
A bare `not` reads a condition it can't determine (a NULL claim) as false, so
the negation holds, and where it widens the rule that fails open. An exclusion
written as `none`, or a `some` or `every` under a `not`, denies instead. "What
an absent claim leaves undecided" below says which, and `validate` names the
terms in both directions. A union-only expression is unchanged.

A grant term names the class of grant it admits: `grantee:read` admits a grant
whose access is `read`, and no other. A grant relation can say that one class
admits others:

```demesne
relation grantee: customer via grant record_acl(record_id, principal_kind, principal_id, access) read admits write, delete
```

Now `grantee:read` admits write and delete grants too, so a customer granted
write reads the record it may write. Postgres checks an UPDATE's or a DELETE's
WHERE against the select policy, so without the clause a write-only or
delete-only grant changes nothing. Each class lists every class it admits on one
clause, because admitting is not transitive. The clause changes only the body of
the grant's definer, which still answers in one call; no policy that calls it
changes.

### `require` — the clause that narrows

Every term in a `permission` line is a **disjunct**, and Postgres ORs permissive
policies together, so a `permission` can only ever say "you may *also*…". A
`require` clause says "…but only if":

```demesne
object invitation {
  table  invitations
  scoped tenant
  relation sender: admin via invited_by

  permission create = @holds(invitations:write)          @rls maps insert
  permission edit   = @holds(invitations:write) + sender @rls maps update

  require create = @external(invitation_projects_in_tenant, tenant_id, project_ids)
  require edit   = @self(invited_by)
}
```

`require <verb> = <expr>` compiles to a second policy on the same table and the
same command, emitted `AS RESTRICTIVE` and named `<table>_<op>_require`. Postgres
**ANDs** the restrictive set with the permissive one, so the require is a floor
under the permission rather than another branch beside it. Above, a tenant-wide
`invitations:write` holder is still admitted by `invitations_insert` — which
never reads `project_ids` — and is still refused by `invitations_insert_require`
if the row names a project outside its tenant.

Four properties are worth knowing before you reach for it:

- **It is per-verb.** `require create` restricts INSERT and nothing else. That
  matters: a containment rule applied to SELECT would *hide* rows that violate
  it, and a row you cannot see is a row you cannot revoke.
- **It only narrows.** The widening terms — `@scoped`, `@public`, `@open`, and
  `via grant` — are rejected in a `require`. The rest of the term vocabulary
  (relations, `@holds`, `@within`, `@kind`, `@self`, `@session`, `mode`, and the
  boolean algebra above) composes as usual.
  Three tests are written only here: `@row(<column>, null)` as a branch of its
  own, `@claim("<key>", null)` and `@within(<level> exact)`. See "Tests of the
  row and the request in a `require`" below.
- **It reaches every surface.** The narrowing is ANDed into the same compiled
  predicate the app surface runs, so `CanEdit` / `canEdit`, `@check`
  point-checks, and a verb borrowed through `via object <Other>-><verb>` all
  carry it. There is no second evaluator to keep in step.
- **A `require` with no matching `permission` is a compile error.** A restrictive
  policy with no permissive policy beside it denies everyone, so the compiler
  refuses rather than emitting a silent lockout.

#### `external predicate` — the one thing the compiler does not own

Every demesne term relates one row to one principal. Some constraints are not of
that shape — "every element of this array column satisfies P" is the common one —
and rather than invent a quantifier syntax, a `require` may call a predicate you
supply:

```demesne
external predicate invitation_projects_in_tenant(text, text[])
```

The declaration is the whole surface: name and argument types, returning
`boolean`, living in the definer schema. `@external(<name>, <arg>, …)` calls it
with row columns, `@claim` keys, or `"string"` literals, and the compiler checks
arity, emits the call, and counts the name as satisfying the definer-closure
check (V11). You write the function body — as `SECURITY DEFINER` with a pinned
`search_path`, like every generated definer — and ship it in your own migration.

An `@external` term is legal **only inside a `require`**. That is the point of
the restriction: an adopter-supplied predicate can subtract authority and can
never add it, so the worst a wrong one can do is lock people out. A declared
external that no `require` calls is a compile error too — an unused escape hatch
is an unaudited one.

`examples/require.demesne` is the worked spec, with its live-Postgres proof in
`ts/packages/example-app/test/require.test.ts`.

#### Tests of the row and the request in a `require`

A floor often has to say which rows it applies to, or which requests. Three
tests do that. Each names nobody, so none could admit a caller from a
`permission`, and in a `require` each can only exempt a row or a request from
the floor.

```demesne
object draft {
  table drafts
  scoped estate > space
  permission view = @scoped @rls maps select
  require view    = @claim("folder_id", null) + not @row(visibility, "private")
}

object ledger {
  table ledgers
  scoped estate
  permission view = @scoped @rls maps select
  permission edit = @scoped @rls maps update
  require edit    = @within(space exact)
}
```

- `@row(<column>, null)` is true of a row whose column is NULL, and compiles to
  `<column> IS NULL`. Negated, it is true of a row whose column holds a value.
  It follows the rules of `@row`, so in a `permission` it narrows another term
  and never stands alone.
- `@claim("<key>", null)` is true of a request that carries no value for the
  claim: the key is missing from the claims, or is JSON `null`. It compiles to
  `<claim> IS NULL`. Above, a request confined to a folder never reads a private
  draft, and a request confined to none reads them all.
- `@within(<level> exact)` is true when the row's column at the level is not
  distinct from the request's claim there. A row with a NULL column passes for a
  request that names nothing at the level, and for no other. It compiles to
  `<column> IS NOT DISTINCT FROM <claim>`. Above, a ledger row is changed from
  the space it names, and a row naming no space is changed only by a request
  standing at the estate.

In a `require`, a row test may be a branch of a union by itself, negated or not:
`require view = owner + @row(folder_id, null)` exempts the rows that name no
folder from the floor. A `permission` still refuses that shape, because there
the branch would admit every caller. `@claim("<key>", null)` and
`@within(<level> exact)` are refused in a `permission` and in an `admit` arm for
the same reason. To contain a whole object by the exact rule, scope it
`<level> exact` instead.

#### A composition in a `require`

A `require` may name a composition relation: at the top, under `and` and
`not`, and inside `some`, `every` and `none` brackets. The term asks what it asks
in a permission, whether some row the composition's table names for this row
admits the caller. Each such row is judged by its own rule for the operation,
its requirement included, with the compositions in it cut as "A chain the read
rule does not name" says.

```demesne
object doc {
  table docs
  scoped estate
  relation owner:  member via owner_id
  relation shared: member via shared_id
  relation follow: member via composition doc_follows(child_id, parent_id)
  permission view = owner + shared @rls maps select
  require view    = owner + follow
}
```

A row is read by its owner, and by a caller it is shared with whom some row it
follows admits.

**The table is the route, not the chain.** The requirement is met by whoever
any row the table names admits. Take x, which follows y, which follows z, with
all three routes in the table: x to y, y to z and x to z. A caller x is shared
with, who owns z, reads x through z, though y does not admit them: y and z are
each a row of x's, each judged by its own rule, and the chain x, y, z is not
asked as a chain. Without the route x to z, the same caller does not read x: y
is judged with its own `follow` cut, since the table would hold any route on
from y that x is meant to have. In a permission that names the composition the
two readings agree, as a caller z admits is admitted at y by y's own arm; a
requirement makes them differ wherever the permission does not name it. demesne
does not write a composition's table. The application writes every route it
means, x to z included, or keeps the table closed with a trigger of its own.

A route from a row to itself, or two rows that name each other, admit no one
the rows' other arms don't: each row reached is judged once, by its cut rule.
A composition over the object's own table whose two columns are the same
column, `docs(id, id)`, is refused: it reaches only the row itself, and a
requirement asks a composition of another row.

#### `require` does not replace a trigger

**`BYPASSRLS` skips policies. It does not skip triggers.** If any lane in your
system writes on a pooled connection whose role carries `BYPASSRLS` — an
operator console, an MCP or agent lane, a migration job, a psql session — then
no policy demesne emits is consulted on that lane at all, permissive or
restrictive. "The moat holds even when application code is wrong" is only true
of lanes that go through policies.

So the durable arrangement for an invariant you actually depend on is both:

- **`require`** for the RLS floor — declared in the spec, compiled into every
  surface, drift-checked by `demesne diff`.
- **a trigger** for the bypass lanes — the same invariant, enforced where
  policies are not.

A trigger also reaches two things a policy cannot. RLS `WITH CHECK` sees only the
NEW row, so any rule about **OLD versus NEW** — "this column is immutable after
insert" — has to be a trigger. And a trigger can be conditioned on `TG_OP`, so an
invariant can be enforced on INSERT without also being enforced on the UPDATE
path that cleans up rows which predate it.

Claim-side builtins (`@kind`, `@session`, `@app_scope`, `@within`, `@scoped`,
`@holds`, `@claim`) compose inside intersections: `(@kind("admin") and grantee:read)`
enforces both in the emitted policy. Beside a relational term, the reverse
accessor enumeration lists the relation's principals as candidates and leaves a
claim-side conjunct to `<table>_admits` (below), which decides which of them a
given request admits. A row-side conjunct, `@row`, `not @row` or a `mode`, tests
the row rather than the request, so the listing applies it: the relation's
principals are listed only on rows where it holds. `@holds` narrows the listing
too, but only the principals of its own store's kind, so a request carrying more
than one subject's claims is never left out. A conjunction with no relational
term is one conditional row instead (below), which carries every claim it
requires, and the enumeration refuses, fail-closed, only a conjunction in which
no term can be listed at all. A
`@public`, `@open`, or `@self` conjunct still refuses: the first two would mean
"everyone", and `@self` binds a row column to the caller's claim, which the
enumerator cannot reverse.

`@app_scope(exclude a, b)` may name more than one owner plane. Each is ANDed
on, so the app plane admits a subject-less caller minus every plane named — a
table owned on two planes (an admin owner column and a customer owner column)
subtracts both, and a caller with no subject of its own reads neither.

A permission can also gate on what the caller *holds*: `@holds(docs:publish)`
means "the caller's admin role confers `docs:publish` at this row's scope" and
compiles to a generated `<admin>_has_perm` definer matching the verb against the
rolestore's materialized `permissions` array (`p_perm = ANY(...)`). It scopes
like the runtime's holds resolver: an assignment left NULL at a scope level is a
wildcard at that level, so a tenant-wide assignment reaches every project and an
assignment left NULL at the *root* level is global — it reaches every tenant.
That root NULL is how a platform-wide scope is expressed; there is no separate
level for it.

### `@claim` — a condition on the request, in a permission

```demesne
permission view = owner + grantee:read + @claim("view_all", "true")   @rls maps select
```

The caller's request carries `view_all = "true"`, and that alone admits them.
The term compiles to the obvious test against the claims accessor and nothing
else: no edge, no subject, no definer. Like `@kind`, the claim is minted by your
session code, so what it means and who may be given it is yours to decide.

It takes two arguments rather than an infix `=` because a permission expression
has no comparison operator — it is terms combined with `and`, `or` and `not` —
and introducing one would raise a precedence question against `and`/`or` that
every existing expression would silently inherit. The two-argument form is the
shape `@kind` and `@external` already use.

A `@claim` is legal only in an `@rls` permission. A claim is read at the row
layer; a permission that compiles to no policy has no row layer to read it in,
so the term would be quietly ignored. That is a refusal, not a warning.

#### Which side it lands on is the whole story

On a **conjunct** a claim narrows. Beside a relational term, the listing names
the relation's principals as candidates and leaves the claim to
`<table>_admits`, like its claim-side siblings. Beside only other conditions, it
joins their conditional row as one more claim the caller must carry.

On a **disjunct** it does the opposite. It admits callers no other branch
admits, and unlike a relational term it names no subject that can be read back
off a row. An owner is a column, a grantee is a row in the grant table, a member
is a row in the membership table — a claim is a condition on the request, and
nothing in the database records who satisfies it. Drop it from the listing and
the answer is not shorter but wrong: it says "these are the people who can read
this row" when the truth is "these, plus anyone whose request carries this
claim".

`@claim` is not alone in this, and the rule is about the POSITION rather than
about which terms are special. Two others admit readers no query can name, and
both are covered the same way:

| disjunct | who it admits that cannot be named |
| -- | -- |
| `@claim("k", "v")` | anyone whose request carries the claim |
| `@app_scope` | anyone presenting no subject claim at all |
| `mode <col> = "<v>"` | anyone, when the row carries that mode |

`@app_scope` is the subtle one, because part of it IS nameable: where a
rolestore exists, the role branch enumerates the assignments, and that branch
still stands. The conditional row is the REMAINDER — a trusted caller holding no
assignment anywhere satisfies the term and appears in no table.

So an object whose read carries one of these does not get a plain enumerator. It
gets

```
auth.<table>_accessors_conditional(p_id)
  → (source, principal_kind, principal_id, access, via_claim_keys text[], via_claim_values text[])
```

which is the identity rows it always had, widened with two NULL array columns,
plus one row per admission that names nobody. Each carries a **NULL principal
id**, the `source` that admitted it, and the claims a caller's request must
carry to be admitted: every one of them, the i-th key with the i-th value. A
value read from the row, such as a scope column under `@within`, is that column's
value. A row that needs no claim, such as `@public` or a `mode` on its own, has
NULL arrays.

Where the term carries a test against the **row**, the row is anchored on it and
appears only when it actually holds — a `mode` row shows up on a public row and
not on a private one, and `@app_scope(exclude admin_owner)` contributes nothing
to an admin-owned row. Where the term narrows to one kind of caller —
`mode … for admin` — `principal_kind` is filled, because only the id was ever
unknowable.

`auth.<table>_accessors` is not emitted for that object. That is the load-bearing
part. A caller that has not been updated asks for a function that is not there
and fails loudly, rather than being handed a confident and incomplete list. The
NULL principal is deliberate for the same reason: a sentinel principal would
render as a person in any caller that did not know to look for it, and a boolean
beside the function is something a caller can ignore without writing a line of
code that acknowledges it. A NULL in the column you were going to read is neither.

A conjunction of ONLY such terms — `(@app_scope(exclude admin_owner) and
@kind("service"))` — is one conditional admission rather than a refusal. The
`source` comes from the term that admits, or is `claim` when every term is a
claim. The others qualify it: each `@claim`, `@kind`, `@session` and
non-nullable `@within` is one more entry in the row's claims, and every
row-side condition is ANDed into the anchor. A conjunct no single row can
state, such as a negated claim, `@scoped`, a nullable `@within` or `@holds`, is
dropped: the row admits more callers than the conjunction does, never fewer, and
`<table>_admits` decides the rest. A conjunction carrying a
*relational* term is untouched: it is enumerable, and folding it would lose the
subjects it can name.

A **negated** claim is the mirror case and is simply dropped. `and not
@claim(…)` narrows, and dropping any conjunct can only add names to the listing,
so the listing names candidates the claim may refuse, and `<table>_admits`
refuses them. Reversing it would be meaningless anyway — "everyone who does not
carry the claim" is no more enumerable than everyone who does. This is not
extended to the other claim-side builtins: `@app_scope` *gates* the role branch,
so negating it is not a conjunct that lifts out cleanly, and `not @app_scope`
still fails closed.

Two consequences follow. A `via object` **borrow** of a permission that lists
conditionally is refused at validation: the borrow compiles to a call to the
other object's plain enumerator, and taking the identity half while losing the
claim is the failure this is meant to prevent. And in the runtime, `resource_access_surface` refuses
a conditional object and names the alternative,
`conditional_resource_access_surface`, which returns the same surface over the
conditional function, reports `is_conditional()`, and whose `accessors_sql()`
selects the claim columns. A caller written against the conditional constructor
stays correct if a claim is added to the spec later.

A union whose every arm is conditional, such as `@kind("auditor") + (mode
visibility = "open" and @claim("tier", "gold"))`, names nobody, so its own
branch lists no row and its listing is its conditional rows alone. Each arm is
one of them, so no caller an arm admits is left out.

A **`some`** whose brackets name principals is listed through rather than as one
condition, branch by branch. Each branch of its brackets that is a relation
naming principals (a column, a grant, a group, or a closure no claim confines),
alone or beside conditions on the request, the row or its mode, or such a
condition alone, is listed on the rows whose column holds an element the term
binds by its prefix: the principals by name, the conditions as conditional rows
on the same rows. An `every` over declared rows in the brackets is listed
through its body, its `@slot` tests set aside, and a `none` beside it bars no
one the listing names. A branch one `@element prefix` test guards, `@element
prefix "read.s." and (owner + mode access = "open")`, is listed as a `some` of
its own with that prefix would be: what it names, on the rows whose column
holds an element with the guard's prefix. Any other branch, one that tests the
bound element otherwise, uses a keyed relation, a composition or a borrow, or
is guarded but names nobody, adds one conditional row with the `some` source,
admitting every caller on a row whose column holds an element, beside the
principals the other branches name. The `held` claim, the declared
rows' tests and a `none`'s bars are no row's to state, so they are left to
`<table>_admits` as a claim conjunct is: the listing names candidates they may
refuse, and never fewer callers than the policy admits.

#### One tail, two shapes

A permission carrying `and`/`not` composes into a single SQL expression; a pure
`+` chain is a union of per-relation branches. They differ there and nowhere
else: the **role branch** and **composition**'s `<table>_direct_accessors` split
belong to the object rather than to the expression, so both shapes pick them up
from the same tail. A composition on a disjunct is added by that tail; one
nested inside an `and` refuses, because a union arm added afterwards is not an
intersection.

#### The listing names candidates; `<table>_admits` decides

The listing answers "who could read this row?", and it never names fewer
principals than the policy admits. It can't state every condition a policy puts
on the request: the containment every scoped policy starts with, a reach set
from a grant or a closure, an `@external` predicate that takes a claim, a claim
beside a relation. So for every object with a listing and a select policy, the
definers also include

```
auth.<table>_admits(p_id, p_claims jsonb) → boolean
```

It answers whether a request carrying `p_claims` would see the row. It runs the
table's own select policy, `admit` arms included, and its `require view`
policy, with `p_claims` set as the request's claims for the length of the call;
the caller's own claims are back in place when it returns. It runs the compiled
predicate itself, so its answer is the database's, and there is no second
evaluator to drift from it. It is `STRICT`: a NULL id or NULL claims returns
NULL.

Use the two together. List the candidates, build each one's claims the way your
session code mints them, and ask `_admits` about each. In the runtime,
`ResourceAccessSurface::admits_sql()` (`admitsSQL` in `@foir/demesne`) returns
`SELECT auth.<table>_admits($1, $2::jsonb)`: bind the row's key and the claims
as JSON text.

`_admits` answers for any claims, so it can probe a row its caller can't read:
whether the row exists, and whatever its policy tests. It is emitted with
`EXECUTE` revoked from PUBLIC; grant it only to the role your trusted server
code uses. If your definer schema has default privileges that grant execute on
new functions, as an exposed schema on Supabase often does, revoke it from
those roles too. `demesne diff` reports it as changed when PUBLIC may execute
it live.

The enumerators are emitted the same way. `<table>_accessors`,
`<table>_accessors_conditional`, `<table>_direct_accessors` and
`<table>_<verb>_accessors` name the principals that reach whatever row id they
are given, so PUBLIC cannot run them either: grant them to the role that lists
accessors.

**A generated function is the policies' tool, not an API for your code.**
Code of your own that needs to know who reaches what, or what lies beneath a
node, reads the tables itself (the closure, the grant table, the role store)
under a role that may. Only the functions listed below are yours to call.

**A generated function is PUBLIC only where something must run it as the
caller.** Each but the `_inside` copies (below) is `SECURITY DEFINER`. A
policy runs as the caller, and so do the generated application checks (a
`@check` permission's point check, the edit check and the async check), so a
function either calls must be one the caller may run. So must a function a
spec line makes yours to call:

- `export <verb> as <name>(…)`: the permission, judged for the caller at the
  values you pass;
- `probe <name>(…)`: a fact about rows inside the caller's containment;
- `projection <name>`: the columns of the rows the caller's select admits;
- `check <verb> as <name>(<key> …)`: whether the caller passes a
  predicate-only permission on the row the key names;
- `<principal>_can_access_<object>`, for a `@kernel` permission;
- `<flat>_resources()`, which the generated app surface reads to list an
  object whose select is one materialized group;
- a grant's `<table>_reach_in_<level>`, which answers whether the caller holds
  the grant at the selection you pass (see the reach ladder below).

A function meant for a role you grant, such as a listing of accessors, is
emitted with `EXECUTE` revoked from PUBLIC and listed `grantable` (below).
Every other generated function is called only by other generated functions,
which run as their owner, so it is revoked too. That includes the closure
functions a relation reads (`_descendants`, `_ancestors`, `_reachable`) and a
role helper such as `has_<role>_role` that only other functions call, so SQL
of your own that calls one as the caller role gets `permission denied`.

A generated function nothing calls, that no spec line makes yours and that is
not meant for a role you grant, is not emitted at all: a grant's `_reach` or
`_reach_unscoped` no policy calls, the functions of a closure no relation
reads, or a role check, membership, borrow or grant check that no permission
uses.

**The SQL states the right of PUBLIC and of `authenticated` to every
function it creates.** Each `CREATE OR REPLACE FUNCTION` is followed by
`GRANT EXECUTE … TO PUBLIC` or `REVOKE EXECUTE … FROM PUBLIC, authenticated`.
`CREATE OR REPLACE` keeps the privileges a function already has, so without
the statement a function an earlier release revoked would stay revoked after a
release that makes it PUBLIC. A revoke also names `authenticated`, the role
every policy is written for, so a grant made to it by name, by a grant over
the whole schema or by default privileges does not outlast applying the SQL.
Applying the SQL leaves PUBLIC and `authenticated` exactly the right it
states, and undoes a revoke or a grant to PUBLIC made by hand. A grant to any
other role stays. `demesne diff` reports a function whose right for PUBLIC
differs live, in either direction, and, as `GRANTED`, each other role that may
run a function the SQL revokes (see `diff` above).

**The manifest says who may run each function.** `demesne emit … manifest`
puts every function the SQL creates in exactly one of four lists:

- `callable`: a spec line makes it yours to call, as listed above;
- `grantable`: PUBLIC may not run it, and it is yours to grant to a role of
  your own. These are the listings of accessors, `<table>_admits`,
  `<closure>_path`, a `nearest` lookup for any node, and the maintenance a
  worker runs: the async tier's `<index>_apply()`, `_rebuild()` and
  `_watermark()`, and a materialized group's `<flat>_reconcile()`. They answer
  for any id they are given, so grant them only to a server-side role you
  trust, such as a worker's, never to a role your API's callers run as. Each
  is an interface, and a release changes one only as it changes a `callable`
  one;
- `internal`: PUBLIC may run it, and no spec line makes it yours to call. Each
  is one a policy or a generated check calls as the caller, or a trigger's
  function, whose `EXECUTE` Postgres checks when the trigger is created, not
  when it fires;
- `revoked`: PUBLIC may not run it, and only the generated functions call it.

Code of your own calls what `callable` lists, and what `grantable` lists from a
role you granted it to. The compiler refuses a spec whose policy or generated
check would call a `grantable` function, and names both. A manifest written before
these lists existed has none of them; it still reads, as one that does not
record who may run its functions, and `migrate` uses it as before.

**A function PUBLIC may run answers only about the caller.** One that takes a
principal answers only when that argument is one of the caller's own identity
claims, and returns false for any other. Which argument is the principal is
decided where the function is generated, not by its name, so a parameter of an
export or a probe is never taken for one. A policy always passes the claim, so
nothing a rule decides depends on this; it stops a caller running the function
directly to ask about someone else. A statement of your own that must ask
about another principal reads the tables itself, under a role that may.

All of this rests on the claims setting being the door's alone to set. A
caller who can run arbitrary SQL as the caller role can call `set_config` and
so write any claims it likes, and the settings a helper remembers its check
in, and read whatever those claims reach. **Never let a caller run arbitrary
SQL as the caller role.** Expose tables, and functions you wrote, through an
API that sets the claims itself.

One function has a second side. A rule on the admin table itself may pass a
row's column as the principal and a claim as the scope
(`via memberin tenant(id, @tenant_id)`), so `<admin>_memberin_<level>` then
also answers for the scope that claim names, and for no other scope. A spec
with no such rule gets the principal binding alone. A `memberin` that takes
both sides from the row, `via memberin <level>(<column>, <column>)`, is
refused: it passes no claim, so it would admit no one but the row's own
principal.

A select `admit` arm adds a conditional row to the listing, with the `admit`
source and the claims and row conditions the arm states. A conjunct no row can
state, such as a relation confined by a claim, is left out of that row, so the
row admits more callers than the arm does, never fewer.

An arm belongs to the select policy, not to the select permission, so a
`via object` borrow of the permission never reaches it. When the arms are all
that make an object's listing conditional, the object also gets

```
auth.<table>_<verb>_accessors(p_id)
  → (source, principal_kind, principal_id, access)
```

which lists the permission's readers alone, and a borrow of the permission
lists through it. `<table>_accessors_conditional` reads it and adds the arm
rows, and `<table>_accessors` is still not emitted.

### `@row`: narrow a term to rows with a value

```demesne
permission view = owner + (member and not @row(owner_kind, "customer"))   @rls maps select
```

`@row(<column>, "<value>")` is true of a row whose column holds the value. It
tests the row and names nobody, so it never admits a caller by itself: it is
written inside an `and`, beside a term that grants, and narrows that term to
the rows it is true of. Above, a member reaches every row except one a
customer owns.

It compiles to `<column> = '<value>'`. Negated, it compiles to `(<column> =
'<value>') IS NOT TRUE`, so `not @row(...)` is true of a row whose column is
NULL: "this row is not a customer's" holds for a row nobody owns.

`@row(<column>, null)` tests for NULL instead of a value: it compiles to
`<column> IS NULL`, and negated to `(<column> IS NULL) IS NOT TRUE`.

Validation refuses a row term anywhere it would be the reason a caller is
admitted: as a branch of a union, as the only term, and inside an `and` whose
other terms are all negations or row terms. A `require` is different. Nothing in
it admits anyone, so there a row term may stand as a branch by itself.

It is not `mode`. A `mode` term is the object's visibility: a row carrying
that mode is open to everyone the term is scoped to, the mode column is what
`track visibility` records, and its values are the visibilities the access
surface lets a row be set to. `@row` is none of those. It reads any column,
changes nothing about how the object is tracked or shared, and only narrows.

The column `track visibility` records is that of the first `mode` term at the
top of a permission, or, where no permission has one there, of the first one
inside a `some` term's brackets: `some r in tags prefix "read.s." ((mode
visibility = "public") + owner)` names `visibility` as `mode visibility =
"public"` at the top would. A `mode` term inside `every` or `none` brackets
names none: those brackets are about the declared rows, whose fields can share
a column's name. The access surface reads and sets a row's visibility through
the same terms: its column, and the visibilities it accepts, are those of the
`mode` terms at the top of the permissions, or of those inside `some` brackets
where none is at the top.

In the accessor listing a row term beside a relation narrows it exactly, as a
`mode` conjunct does: the relation's principals are listed only on rows where
the term holds. Beside a claim or another term that makes the listing
conditional, it is exact the same way: the conditional row appears only where
the row term holds.

### `transient`: a subject that stands for one request

A subject is usually a principal that exists between requests: a customer, an
operator, a service. Sometimes the application decides, for one request, that
the caller may act on rows belonging to someone else: a job writing a record it
attributes to a customer, a collaborator adding a child under a parent they may
edit. Bypassing RLS for that write takes every read beside it out of the
containment too. A transient subject keeps the write under RLS instead:

```demesne
subject delegate { anchor tenant reach self identifies acting_for roles none transient }

object doc {
  table docs
  scoped tenant
  relation owner:      member via owner_id where owner_kind = "member"
  relation acting_for: delegate via owner_id where owner_kind = "member"
  permission view   = owner + acting_for   @rls maps select
  permission create = owner + acting_for   @rls maps insert
}
```

The session code sets `acting_for` only after deciding the caller may act for
that owner, and only for that transaction. The relation compiles like any
column relation, `owner_id = <acting_for claim> AND owner_kind = 'member'`, and
sits inside the object's containment, so the write and every read in the same
transaction stay in the caller's scope.

It differs in the accessor listing. The claim is carried by whichever request
the application gave it to, so nobody can be named: the relation contributes a
conditional row, `('claim', NULL, NULL, 'read', 'acting_for', owner_id)`, and
the object enumerates through `<table>_accessors_conditional`.

A transient subject is `reach self` and `roles none`, binds no plane, and is
identified by its claim directly rather than via a membership. A relation to
one is a column relation and names no standing subject beside it.

#### `transient set`: a claim that lists several values

One request can be given the same standing over several values of a column:
every row of two categories, say, and of no other. Declared `transient set`, a
subject's claim holds a JSON array, and a relation to it admits a row whose
column is any element:

```demesne
subject curator { anchor tenant reach self identifies curates roles none transient set }

object doc {
  table docs
  scoped tenant
  relation owner:   member via owner_id where owner_kind = "member"
  relation curated: curator via category
  permission view = owner + curated   @rls maps select
}
```

The relation compiles to a membership test, `category = ANY(ARRAY(SELECT e FROM
jsonb_array_elements_text(<curates claim>::jsonb) e))`. The array is read once
for a statement, not once for a row. It reads the claim as an array whether the
session minted one or minted its text as a string, so a claims type whose
values are strings carries a set as `["a","b"]`.

Three cases are worth knowing:

- **No claim, or an empty array, admits nothing.** The relation is false, not
  an error.
- **A claim that is not an array is an error.** One bare value, or an object,
  fails the statement. A set that was minted wrongly refuses loudly; it is
  never read as empty or as everything.
- **A `null` element matches no row,** and a row whose column is NULL is in no
  set.

It is listed as a transient subject is: a conditional row keyed on the claim
and valued from the row's column, which reads "a request whose claim lists this
value". A set names one subject, so a relation cannot put it beside another,
transient or standing.

#### What an absent claim leaves undecided

A relation to a transient subject compiles to `<column> = <claim>`, and
`@claim("<key>", "<value>")` to `<claim> = '<value>'`. For a request that
carries no such claim, either one is NULL: undecided, neither true nor false.
Where the term widens a rule, an undecided answer refuses, as a false one
would. Where it narrows, what happens depends on what holds the term:

- **A bare `not` reads it as false.** `not acting_for` compiles to
  `(…) IS NOT TRUE`, so a request with no `acting_for` claim passes it. Where
  the `not` widens the rule, that fails open: a request that should carry the
  claim, and lost it on the way, is admitted as one the term doesn't name.
- **A `none`, a `some` or `every` under a `not`, and a composition's upper
  bound count it as holding,** so the request is refused. An exception
  `none s in … (@slot(kind, "delegate") and acting_for)` bars every request
  that carries no `acting_for` claim. So does an exception by a composition
  whose rule holds `acting_for` anywhere, since a composition that narrows is
  asked by its upper bound, which counts what cannot be decided as reached
  (see "Chains whose hops depend on the caller").

`validate` warns of each such term, in both directions: where the undecided
answer refuses the request, and where a bare `not` that widens the rule admits
it. It gives the line, the claim, and, when the term is inside a
composition's rule, the composition that asks for it:

```text
warning: docs.demesne: line 12: permission doc.view: borrowed is asked by its upper bound, and in the rule it follows, acting_for is undecided for a request that carries no "acting_for" claim (line 12): such a request counts as reaching every row it names, so it refuses the request
warning: docs.demesne: line 9: permission doc.view: acting_for is undecided for a request that carries no "acting_for" claim, and the `not` over it reads an undecided term as false, so it admits such a request as if the term were false
```

The first is an exception by a composition, the second `view = owner and not
acting_for`.

The warning changes nothing that is emitted. To decide the term, give every
request the claim, with a value no row holds when the request acts for nobody,
or restate the rule so the term no longer narrows. A claim your sessions mint
on every request cannot be missing, so name it with `--carries <key>,…` on
`validate`, `emit`, `check`, `diff` or `coverage`, or in the set
`validate_warnings_carrying` takes, and neither direction is named for it.

What the warning cannot know:

- **Which claims every request carries,** unless `--carries` says so. It names
  only a transient subject's claim, which the session sets only for the
  requests it decides on, and an `@claim` test. A standing subject's claim
  (`sub`, say), the facts a `via conditions` relation compares (where an
  undecided answer is meant to bar; see `nonempty`), and a row's NULL column
  leave a term undecided in the same way, and are not named. Nor is a
  `transient set`, which a missing claim makes an empty set, decided.
- **Whether another term decides the rule first.** `@row(locked, "yes") and
  acting_for` is false for every unlocked row, whatever the claim. The warning
  names a term wherever it could leave the rule undecided.
- **What lies past the one rule an upper bound follows.** For a composition,
  it reads the rule the composition's upper bound inlines, and not that
  rule's own compositions.

### `wildcard` — a NULL scope column on the *row* side

The rule above is about a role assignment: NULL at a scope level means "every
value at that level". A row can want to say the same thing. A role definition
that belongs to the whole workspace rather than to one project stores
`project_id = NULL` and means *all* projects, not *no* project.

Containment does not read it that way by default, and it must not: `scoped
tenant > project` emits

```sql
tenant_id = <tenant claim> AND project_id = <project claim>
```

and `NULL = anything` is NULL, so a workspace-wide row is invisible to every
session — including the one that owns it. Mark the level to opt that column into
the assignment-side reading:

```demesne
object role {
  table  roles
  scoped tenant > project wildcard
  permission view = @holds(members:read) @rls maps select
}
```

The marked level's conjunct becomes

```sql
tenant_id = <tenant claim> AND (project_id IS NULL OR project_id = <project claim>)
```

Three things to know before using it:

- **It is additive on the marked level and nothing else.** The emitted predicate
  gains exactly one disjunct, `<col> IS NULL`. Every row that was visible before
  is still visible, on the same terms; the only rows whose visibility changes are
  the NULL ones, which no session could reach at all. Unmarked levels — including
  the parent, and including the same level on a different object — keep the bare
  equality, so a project-scoped row stays invisible to another project's session.
- **It says "everywhere below the parent", not "nowhere".** A row with a NULL
  project is reachable from any session in its tenant, which is what a
  tenant-wide row means. If you want a partition instead — workspace sessions see
  only workspace rows — do not mark the level; store a real value.
- **It is containment, not permission.** The authority conjunct is untouched, and
  it is what decides who may write such a row. `@holds` passes the *row's* scope
  columns to the definer, so a NULL project is checked at tenant scope: an
  assignment pinned to one project does not satisfy it. On a containment-only
  object (`@scoped` alone) there is no such check, and any session in the tenant
  can write a wildcard row — mark the level there only if that is what you mean.

The marker is rejected where it could not bind: on a virtual level, which emits
no containment conjunct at all, and on a level entity's own level, whose scope
column is the primary key. Both would be silent no-ops otherwise.

#### Bounding the wildcard, and `exact`

`wildcard` admits a NULL row to every session beneath the parent, for every
operation. `confers` bounds it to the operations that should see such a row:

```demesne
scoped tenant > project wildcard confers select
```

The named operations keep `(project_id IS NULL OR project_id = <claim>)`. Every
other operation gets

```sql
project_id IS NOT DISTINCT FROM <project claim>
```

which a NULL row passes only for a session that carries no project claim. So
with `confers select`, a session standing in one project reads the shared rows
and cannot insert, change or delete one. Leave `insert` out of the list unless a
session standing in a project is meant to write rows that every project sees:
with `insert` conferred, the check on a new row is the widened form, and nothing
stops such a session from leaving the column unset.

`exact` is the partition the wildcard is not. It gives every operation the
`IS NOT DISTINCT FROM` form:

```demesne
object notice {
  table notices
  scoped estate > space exact
  permission view   = @scoped @rls maps select
  permission create = @scoped @rls maps insert
}
```

A notice with no space is the estate's own. A session standing at the estate,
with no space claim, reads and writes those rows and no space's. A session
standing in a space reads and writes that space's rows and never the estate's.
The column is nullable, as a wildcard's is, and the marker is rejected on a
virtual level and on a level entity's own level for the same reasons.

Because the check keys on the permission verb at query time,
editing a role's permissions array changes the floor immediately, with no
re-emit — unlike preset-key grants, whose key sets are baked into definer
bodies. `@holds` needs a rolestore with a `permissions` column and a verb from
its vocabulary, and rides the @rls and @check layers; in a @pdp permission,
write the permission key as a bare term.

A vocabulary permission can **imply** others, so one held verb confers a set:

```
vocabulary admin {
  permission platform:manage implies *
  permission tenant:manage   implies project:manage, billing:*, invitations:*
  permission project:manage  implies records:*, content:*
  permission records:read
  permission records:write
  …
}
```

An implication item is a permission of the same vocabulary, a `<domain>:*`
wildcard standing for every permission in that domain, or a bare `*` for the
whole vocabulary. Implication is transitive (`tenant:manage` reaches
`records:read` through `project:manage`) and cycles are a compile error. The two
axes are independent and both bind: the **key** is the ceiling — what level of
authority the role carries, fixed by the vocabulary, not by where it is
assigned — and the **scope** is the subtree it carries that authority over. A
`project:manage` role assigned at tenant scope therefore reaches every project
in that tenant but still confers no `billing:*`.

The closure is compiled into every surface from the one declaration: the
runtime's `resolve` (Rust, and TypeScript through WebAssembly) expands a held permission into its closure, and the
SQL definer tests the role's array against a generated
`<admin>_perm_implied_by(p_perm)` reverse closure with an array overlap. A NULL
`permissions` column fails closed.

### A permission held at every value of an array

`@holds` asks whether the caller holds a permission at the row's scope. Some
rows name several places at once. An invitation to three spaces should be
written only by someone who may invite to all three:

```demesne
object invite {
  table invites
  scoped estate
  permission view   = @holds(invites:read)  + @holds(invites:read every space_ids at space)  @rls maps select
  permission create = @holds(invites:write) + @holds(invites:write every space_ids at space) @rls maps insert
}
```

`@holds(<permission> every <column> at <level>)` reads an array column of the
row. It is true when the array is not empty and the caller holds the permission
at every value in it, each taken as the scope at `<level>`, beside the row's own
scope columns at the levels above. An assignment pinned to one space satisfies
its space and no other, and an estate-wide assignment satisfies them all.

Every value must also be a real place inside the row's own scope. The compiler
finds the object that declares `level <level>` and requires each value to be a
row of it whose parent columns equal the row's. A value from another estate, an
id that names nothing, and a NULL element each make the term false. So does a
NULL array.

The term compiles to one generated function, `<admin>_has_perm_every_<level>`,
which the policy calls with the array. The object must be scoped at every level
above `<level>`, and the rolestore must hold assignments at `<level>`. A reader
listing cannot name these callers, so an object whose listing would need to is
refused, as with any term the listing cannot state.

### A rolestore's role relation may be a view

`rolejoin <fk> <relation> <id> <key>` names a **relation**, not specifically a
table. It is interpolated verbatim as a bare relation into every read that joins
it — the emitted definers, `AssignmentsSQL`, `ListForPrincipalSQL` — so a view
serves exactly as a table does, and `ValidateAgainst` binds it from whatever
`information_schema` reports, which does not distinguish the two.

That is the supported way to apply an admission rule the **database** must also
honour. The `assignmentsSQL` + `resolveHeld` seam is an application read path; the
emitted definers run inside Postgres, where no application filter reaches. A rule applied
only in the application therefore holds in the session and the PDP while every RLS branch ignores it —
the two planes disagree, and nothing in the generated artefacts says so. Naming a
filtered relation here applies the rule to both at once, and to any definer a
later spec change adds:

```
rolejoin role_id roles_active id key
```

with `roles_active` a view over the role table carrying whatever the adopter's
policy is — a `disabled_at IS NULL`, a tenant partition, an RP scope. Demesne
still bakes in none of it; it just stops being an application-only choice where to put it.

**If the underlying table has RLS, create the view `WITH (security_invoker =
true)`.** A view otherwise runs with its *owner's* rights, and a migration role is
usually a superuser or carries `BYPASSRLS` — so a default view reads the base
table with RLS switched off, and anything granted `SELECT` on it reads across
every tenant. Under `security_invoker` the view is exactly as reachable as the
table it wraps, and a SECURITY DEFINER function still sees every row, because
inside one the querying role is the function's owner. `demesne check` finds the
views that miss it.

A spec can declare more than one rolestore, and `@holds` resolves to **the
rolestore whose vocabulary declares the permission** — not to whichever
rolestore was declared first. With exactly one rolestore nothing changes. With
several, a permission declared in two vocabularies, or a vocabulary backing two
rolestores, is a compile error rather than a silent pick; there is no `via`
selector, because a selector could disagree with the vocabulary and the
vocabulary is what the delegation guard already enforces. The default (first)
rolestore keeps the `<admin>_has_perm` / `<admin>_perm_implied_by` definer
names; every other rolestore gets `<rolestore>_has_perm` /
`<rolestore>_perm_implied_by`.

That is what lets a **plane** exist alongside the tenant hierarchy. A rolestore
whose assignments live at a level *above* the ones its scope columns name
declares `plane <level>`:

```
rolestore platform {
  assignments role_assignments
  kind        principal_kind = "admin"
  subject     principal_id
  scope       tenant_id project_id
  plane       platform
  rolejoin    role_id roles id key
  revoked     revoked_at
  permissions permissions
}
```

`plane` names the deepest level an assignment in this rolestore may carry.
Levels at or above it keep the wildcard-on-NULL matching described above; every
scope column *below* it is **pinned `IS NULL`**, in the emitted definer, in the
assignment fetch, and in the runtime's `resolve`. Pinning is not the
same as omitting the columns: with `plane platform` (the virtual root) the
generated check takes no scope argument at all and reads

```
EXISTS (SELECT 1 FROM role_assignments ra JOIN roles r ON r.id = ra.role_id
  WHERE ra.principal_kind = 'admin' AND ra.principal_id = user_id
    AND ra.tenant_id IS NULL AND ra.project_id IS NULL
    AND ra.revoked_at IS NULL AND p_perm = ANY(r.permissions))
```

so a `platform:manage` row written at a tenant scope satisfies nothing. Because
the plane is a rolestore and not a vocabulary entry, `preset tenant_owner @
tenant = *` still star-expands only its own vocabulary and can never reach a
permission that lives on another plane. A `plane` that leaves a level below it
unnamed in `scope` is rejected: an unnamed level cannot be pinned, and the check
would accept an assignment scoped there. `examples/planes.demesne` is the
worked two-plane spec.

The language adds five more constructs on top of that:

- **Permission templates.** A named, reusable permission set. Declare it with
  `template <name> { … }` and apply it with `object … use <name>`. A using object
  can `omit` a verb or override one with its own permission line.
- **Level-scoped grants.** Scoped, revocable operator or impersonation reach,
  declared with `grant … at <level> via edge …`. A subject reaches through it with
  `reach via grant <name>`. A permission can also be conferred by it directly:
  `permission create = via grant <name>` grants only the grant's holders and
  suppresses the containment branch. That gives, for example, an operator-only
  write that excludes a tenant's own admins. A grant gives reach, not the
  verb: see "A grant widens where the caller stands" under "Shaping reach".
- **Unbounded-depth hierarchies.** `relation … via closure <C>(anc,desc) base
  <B>(id,parent) on <col>`. The compiler generates a trigger-maintained
  transitive-closure table plus an indexed reachability lookup. The cost is write
  amplification. A `closure` declaration says the same once for every relation
  over the table, and adds reads in both directions, an ordered path, and
  maintenance with a partition, a depth and a lock. See "A tree read in both
  directions" under "Shaping reach".
- **Nested groups.** `relation … via group <C>(group,member) edge <E>(member,group)
  on <col>`. Group-in-group membership over a many-to-many edge — a userset of
  usersets. The compiler maintains the membership closure, and the RLS term tests
  transitive membership.
- **Cross-object references.** `relation … via object <Other>-><verb> on <col>`.
  The general tuple-to-userset. This object's grant is "the caller passes the
  related object's `<verb>` permission," borrowing whatever that object's policy
  expresses, evaluated at the related row.

It also lets the spec name two deployment schemas. `definers schema "<name>"` is
where the generated SECURITY DEFINER kernel lives; `tables schema "<name>"` is
where your governed tables live. The table schema qualifies the emitted
ENABLE/FORCE, policy, and trigger DDL. Both default to `auth`/`public`, so a spec
that omits them emits byte-identically.

A word on `virtual`, because it is the one keyword whose name undersells what it
does. A virtual level is the operator plane *above* tenancy: the place platform
staff live. It carries no scope column, so a subject anchored there is not
scoped to anything and reaches every row of every object beneath it. That reach
is disjoined into each policy, which is what makes platform staff platform
staff.

The consequence is that a virtual level cannot host graded access. An `@holds`
gate on a global object compiles correctly and is then never consulted, because
the plane-wide reach beside it is already true for anyone holding any preset. It
is rejected at validate rather than compiled into a policy that looks graded and
is not.

So `virtual` does not mean "I have no tenancy." A single-tenant deployment still
wants a real level with a scope column, even if exactly one row ever occupies
it; that column is what `@holds` keys on. Reach for `virtual` only when you
genuinely want a plane whose members outrank the whole tree.

Row-layer gating is by capability, not by role identity. `via role` asks "does
this principal hold any role here", and `@holds(<domain>:<verb>)` asks "does the
role it holds grant this verb". There is deliberately no way to gate a policy on
which preset someone holds: matching role keys as string literals cannot see
what a role actually grants, so two roles with identical permissions would get
different row access. `rank` still orders presets for delegation and for the
generated surfaces, never for enforcement.

Identifiers are `text` by default, because they arrive as JWT claims. If your
keys are another SQL type, declare it once — `identifiers uuid` — and the emitter
types every generated definer parameter with it and casts identifier claims to it
(`(claims ->> 'sub')::uuid`). Columns are still passed natively, so indexes stay
usable. Any SQL type works (`uuid`, `bigint`, `citext`, a domain); nothing in the
emitter special-cases a particular one. Value claims like `@kind` stay `text` —
they are compared against string literals, not keys. A spec that omits the
declaration emits byte-identically to one written before it existed.

A level grant and a descriptor's ACL edge are the same reachability-grant concept
at different granularities — a level subtree versus a single row. They're unified
in the spec but kept as separate physical stores, never one generic tuple table.

---

## Rules stored as data

Some adopters let their own users write access rules. The rules are rows, not
spec text, so the spec cannot name each one. It says instead how a stored rule
is read: which elements a row carries, what each element requires, and what the
caller must hold. The constructs below compile to the same policies and
definers as everything else, and each is refused where it could admit a caller
by itself.

### `some`: one element of an array column

```demesne
object doc {
  table docs
  scoped estate
  relation shared: member via edge doc_shares(member_id, doc_id) key rule
  permission view = some r in rules_live prefix "read." held rules_held (
      (@element prefix "read.share." and shared) + (@element prefix "read.open." and mode access = "open")
  ) @rls maps select
}
```

`some <name> in <column> ( … )` is true of a row when one element of the array
column satisfies the brackets. `prefix "<text>"` binds only the elements that
start with the text. `held <claim>` binds only the elements the claim's JSON
array also holds, so a rule the caller's credential does not carry is never
tried.
`clear of <claim>` binds only the elements the claim's JSON array does not
hold: a deny-list. When the claims carry no array under that name (the claim
is absent, or holds anything but an array), or the array holds a `null`, it
binds none, so a call that never worked the list out admits nothing through
it, rather than everything. `held` and `clear of` may both be written, in that
order, and each narrows.

Inside the brackets:

- `@element prefix "<text>"` tests the bound element.
- `@element held <claim>` is true when the bound element is one of the claim's
  JSON array, as `held` after the column is, but only where the term asks it.
  One arm can then ask the held list of some elements and not of others:

  ```demesne
  permission view = some r in rules_live prefix "read." (
        (not (@element prefix "read.h." + @element prefix "read.k.") + @element held rules_held)
    and every s in setting rule_slots where role = "require" nonempty ( … )
  ) @rls maps select
  ```

  asks `rules_held` of the elements that start `read.h.` or `read.k.` alone.
  A test of the element, of the declared row or of the row narrows the term it
  is joined to by `and`, and so does a `not`, `and` or `+` made only of such
  tests and `via conditions` relations, so stored conditions too can be asked
  of some elements alone: `(not (@element prefix "read.t.") + terms) and …`.
  Written alone, or joined by `+`, it would admit by itself, and it is refused.
- A **keyed edge**, `via edge <table>(<principal>, <object>) key <column>`,
  matches rows of the table whose key column equals the bound element. `on
  <row column>` matches the object against that column and not the row's key,
  and `where <column> = "<value>"` keeps only rows holding the value.

One element is bound at a time: a `some` does not nest. A keyed relation is
refused outside a `some`. How an object's reader listing names the callers a
`some` admits is under the conditional enumerator, above.

In the scan of the elements, the element is the column `v`, and demesne writes
the row's own columns by their bare names. A column of the row named `v`, read
inside brackets the scan judges by a `mode`, an `@row`, an `@clock` or a
relation's column, would compare the element instead of the row's value, so it
is refused, naming the term. Brackets that read no element are judged after
the scan and read the row's `v` as written. A composition's `path`, though,
judges a `some` with its element bound inside the scan, so there such brackets
are refused too. Rename the column, or test it beside the `some` rather than in
its brackets.

When nothing in the brackets reads the bound element (no `@element`, no keyed
or slot-bound relation, no `every` or `none`), the `some` tests its bounds
first and its brackets after:
`CASE WHEN EXISTS (SELECT 1 FROM unnest(<column>) … WHERE <bounds>) THEN (<brackets>) IS TRUE ELSE false END`.
The answer is the one the brackets give inside the element scan, but there
Postgres runs brackets that read no element once a row before it scans, so a
row with no element to bind would pay for them. The `CASE` keeps the order
whatever Postgres's cost estimates would make of a conjunction. Inside a
`not` the brackets are `IS NOT FALSE`, as wherever a negation meets what
cannot be decided.

Each `some` is a scan of its column of its own, and arms that each write `some
r in <column>` scan it once each, in the order they compile: a row only the
last of them admits pays for every scan before it. One `some` whose brackets
join the arms by `+` scans the column once:

```demesne
permission view = some r in rules_live prefix "read." (
      (@element prefix "read.s." and (owner + mode access = "open"))
    + (not (@element prefix "read.s.") and every s in setting rule_slots where role = "require" nonempty ( … ))
) @rls maps select
```

compiles to one `EXISTS (SELECT 1 FROM unnest(rules_live) … WHERE <first arm>
OR <second arm>)`. demesne does not join separate `some` terms this way itself,
because the joined scan answers as they do but does not fail where they do, and
a spec that writes it owns the difference:

- Separate terms try the first arm on every element before the second arm on
  any. One scan tries every arm on the first element, then every arm on the
  next. An element an arm cannot judge, because the claim or setting it reads
  is malformed or a call it makes raises, now raises before a later element
  that an earlier arm admits, where the separate terms would have answered;
  and an element an earlier arm admits can answer before a later element on
  which that arm would have raised.
- A test of the row moved inside the brackets, such as `mode access = "open"`
  above, is asked inside the scan, so where it is null the `some` answers false
  where `mode access = "open" and some …` answered null. A rule reads both as a
  refusal, but they differ inside a `not`, under an upper bound and in an
  excepted row's brackets, where a null counts.
- Bounds belong to the whole `some`. An arm's own prefix becomes an `@element
  prefix` test. `clear of` has no element test: `not @element held <claim>`
  is true of every element when the claim is absent, and raises when it holds
  anything but an array, where `clear of` binds none.
- Brackets that read no element, which a `some` of their own asks once after
  its bounds, are asked once for each element that reaches them.

### `every` and `none`: what a table declares for the element

An element often needs several things at once, and which things is itself
data:

```demesne
permission view = some r in rules_live held rules_held (
      every s in rule_slots(rule) where role = "require" (
          (@slot(kind, "share") and shared) + (@slot(kind, "grant") and granted:read) )
  and none  s in rule_slots(rule) where role = "except" (@slot(kind, "share") and barred)
) @rls maps select
```

`every <name> in <table>(<key column>) ( … )` reads the rows of the table whose
key column equals the bound element, and holds when the brackets hold for each
of them. `none` holds when they hold for none. `where` keeps only the rows
holding a value. `@slot(<column>, "<value>")` tests the declared row, and
`@slot(<column> held <claim>)` is true when its column is one of the claim's
JSON array. A keyed edge or a `via composition` with `slot <column> [from
<declared column>]` matches one of its own columns against the declared row's.

`none` bars when the brackets cannot be decided for a row, and `every` fails on
one. A plain `not` keeps its meaning: it is true of what is not known to be
true.

An `every` over no rows holds, so an element that declares none, or whose rows
were removed by whatever route, is held back by nothing. Where that must
refuse, write `nonempty` after the table and its `where`: `every s in
rule_slots(rule) where role = "require" nonempty ( … )` holds only when at
least one counted row exists and the brackets hold for each. It compiles to
`EXISTS (<the counted rows>) AND NOT EXISTS (<a counted row the brackets
fail>)`. `nonempty` belongs to `every` alone: a `none` over no rows already
holds, so `none … nonempty` is refused.

A scope reads something of its rows: a `where`, a `@slot` or a slot-bound
relation. One whose brackets read nothing of them is refused.

The fields a scope reads of its rows are named, inside its brackets, as the
row's own columns are. A column of the row with the name of one of those
fields, read in the brackets by a `mode`, an `@row` or a relation, would read
the declared row's field, so it is refused, naming the scope: rename the column
or the field.

The scopes joined by one `and` are tested in the order written:
`CASE WHEN <first> THEN <second> ELSE false END`, so the second is never asked
of an element the first refuses. Postgres would otherwise order them by its
cost estimates, which can run a `none` whose brackets are dear before an
`every` that refuses for less. A scope's answer is always true or false, so
the order changes no answer. Write the scope that refuses most often, or most
cheaply, first. Other terms beside them stay conjuncts of their own.

#### Required and excepted rows in one pass

An `every` and a `none` that read the same rows by one column, with the same
brackets, are written once:

```demesne
every s in setting rule_slots where role = "require" nonempty and none where role = "except" (
    (@slot(kind, "share") and shared) + (@slot(kind, "grant") and granted:read) )
```

means `every s in setting rule_slots where role = "require" nonempty ( … ) and
none s in setting rule_slots where role = "except" ( … )` with the same
brackets, and is that pair everywhere a pair is read: in checks, listings and
messages. `and none where` follows an `every` that has a `where`, names the same
column and another value.

Wherever such a pair stands, written either way, demesne judges both in one
statement that names the brackets once: it passes over the required rows and
then the excepted ones, and fails on a required row whose brackets are not true
or an excepted row whose brackets are not false. Required rows are read first,
as the pair reads them, so it answers and raises where the pair would. A term
the two sides judge differently, such as a composition, which a `none` asks for
its upper bound, is asked of each row by its own side:
`CASE WHEN demesne_slot.role = 'require' THEN <its lower bound> ELSE <its upper bound> END`.
Brackets written otherwise on the two sides, or rows read otherwise, are judged
as two scopes. At an ancestor, a composition's judgment cuts the two sides'
brackets differently, so there the pair is two scopes too.

#### Declared rows from a setting

`every <name> in setting <key> ( … )`, and `none` likewise, reads the rows
from the setting `request.<key>` in place of a table. The caller sets it
beside the claims, for the transaction, to a JSON object keyed by element,
each value a JSON array of objects, one a declared row:

```sql
SELECT set_config('request.rule_slots', '{"read.share.k1": [{"kind": "share", "role": "require"}, {"kind": "share", "role": "except"}]}', true);
```

```demesne
permission view = some r in rules_live held rules_held (
      every s in setting rule_slots where role = "require" nonempty (
          (@slot(kind, "share") and shared) + (@slot(kind, "grant") and granted:read) )
  and none  s in setting rule_slots where role = "except" (@slot(kind, "share") and barred)
) @rls maps select
```

It compiles to `jsonb_to_recordset(<setting> -> <element>) AS demesne_slot(<fields> text)`,
with the setting read once a statement as
`(SELECT NULLIF(current_setting('request.<key>', true), '')::jsonb)`, so an
element calls no function: where the call works the rows out once, the policy
reads them for the cost of one parse. They are kept out of the claims because
every definer that reads a claim parses the whole claims setting on each call,
and rows a project declares by the hundred would make each of those calls
pay. `where`, `@slot`, `nonempty` and the slot-bound relations read an
object's fields as they read a table's columns.

- An element the object does not name declares no rows, as a table holding
  none for it.
- A value that is not an array, JSON `null` among them, or an entry that is
  not an object, fails the statement, and so does a setting that is not JSON.
- A field an entry lacks is NULL. One that is not a string reads as its JSON
  text.
- When the setting holds no object (it is unset, empty, or holds anything
  else), the term cannot be decided. It admits nobody, as `every` or as
  `none`, and inside a `not` it holds, so the `not` refuses too.

A field names a JSON key, which is case-sensitive while Postgres folds an
unquoted column name, so a field in upper case is refused. A definer reads the
setting as a policy does. A `path` reads its rows from a table only.

A permission's declared rows come through one generated function per table
and key, `<table>_declared_by_<key>`, which returns the columns permissions
read and no others. It takes the key as an argument and answers for any key: a
policy calls it with a row's own element, so it cannot be bound to a claim,
and any caller can run it. Keep nothing in a table a permission declares that
a caller of any tenant should not learn. A `path` reads its rows through a
function of its own (below), which no caller may run.

A definer that compiles a whole permission, such as the function another
object borrows it through (`via object`), reads the declared rows from the
table itself, as the function would, since it already runs as their owner.

A borrow of a permission that holds `some` terms is PL/pgSQL. It reads the
row's element columns once and asks which of the permission's families (each
`some`'s column and prefix) the row holds an element of. A row of one family
runs the permission with every other family's `some` taken out, and a row of
none runs it with all of them out; that is exact, since a `some` with no
element to bind is false. A row of several families runs the whole
permission. Each query is planned once a session, and a call starts only the
one it runs, so a permission of many families costs a row about what its own
family costs. Up to eight families are dispatched; a permission with more
compiles to one SQL query, as one with none does.

### `via conditions`: comparisons stored as rows

```demesne
relation terms: member via conditions doc_terms(doc_id, term, op) values (num, txt, at, list, lat, lng) key rule on id from claim facts
```

Each row of the table names a term, an operator and a stored value, in the
column that fits its type: a number, a text, an instant, and optionally a list
and a latitude and longitude. The claim is a JSON object keyed by term. The
relation holds for a row of the object when every stored condition holds
against the claim's value for its term. With `key` it reads only the
conditions stored for the bound element.

Each comparison reads *stored, operator, caller's value*:

| Operators | Stored value | Caller's value |
|---|---|---|
| `eq`, `ne` | number, text or instant | the same |
| `lt`, `le`, `gt`, `ge` | number or instant | the same |
| `not_before`, `not_after` | instant | none: compared with `now()` |
| `in`, `not_in` | number or text | a JSON array |
| `includes`, `not_includes` | list | one value |
| `contains`, `prefix`, `suffix`, and `not_` of each | text | text |
| `caller_contains`, `caller_prefix`, `caller_suffix`, and `not_` of each | text | text, the other way round |
| `within_km` | latitude, longitude, and the radius in `num` | `{"lat": …, "lng": …}` |

The answer has three values. It is false when any condition is decided false.
It is unknown when none is false and one cannot be decided: the claim has no
value for the term, or one of the wrong form. Otherwise it is true. A negated
operator is its own operator and is unknown on a missing value, where `not`
around the positive would be true. An empty stored list is a known value.

Numbers are double precision. Text is compared by code point. `within_km` is
the haversine distance on a sphere of radius 6371.0 km, admitted when the
distance is at most the radius, and unknown for a latitude outside −90 to 90,
a longitude outside −180 to 180 or a negative radius. Declare `extension postgis` (with `schema
"<name>"` when it is not on the search path) and it compiles to `ST_DWithin`
on geography instead.

A row, or with `key` an element, that stores no condition holds. Where that
must refuse, write `nonempty` last: `… key rule on id from claim facts
nonempty`. The answer over no stored condition is then unknown, so the
relation admits nobody there, and an exception it narrows still bars.

A conditions relation only narrows. A rule in which it could admit a caller by
itself is refused.

### Chains whose hops depend on the caller

`via composition` over a closure table reaches a row through a chain of rows.
The closure is shared by every caller, so a closure row cannot say whether
each hop on the way holds for this caller. Three additions make the chain
exact.

```demesne
object doc {
  table docs
  scoped estate
  nested 1
  relation lent: member via composition doc_lends(borrower_id, lender_id) slot field from param
      path trail along (
        every h in trail_hops(trail) (
            (@slot(kind, "claim") and @slot(rule held rules_held))
          + (@slot(kind, "live") and @holds_at(doc_id, rule slot field for select)) ) )
  …
}
```

**`path <column> along ( … )`.** The closure row's column is its path key, and
the table in the brackets holds one row for each hop the path passes through
that needs checking. The closure row counts only when the brackets hold. A
relation followed for several operations may keep a path for each: `path
select seen, update changed, delete dropped along ( … )`. The chain reads those
rows through `<table>_along_<key>`, which returns only the columns paths read.
Only the chain calls it, so no caller may run it, and a table of hops may hold
a tenant's rows.

**A hop the claim decides.** `@slot(rule held rules_held)` is one array test,
with no lookup.

**A hop judged live.** `@holds_at(<record column>, <element column>)` asks
whether the element the hop names holds at the row it names, for this caller.
It is the permission's `some` brackets, compiled for one element at one row:
the row is inside the caller's containment, the element is in the row's column
and passes the `some`'s `prefix` and `held`, and the brackets hold. The
composition the path is on is taken as followed at that row, since the closure
row is the proof of it. When the composition binds a `slot`, the hop names the
column that says which slot it follows (`slot field`), and only that slot is
taken as followed. `for <operation>` judges every hop for one operation;
without it a hop is judged for the operation the composition is followed for.

The brackets are not all a hop asks. Whatever the `some` is and-ed with in the
permission is asked at the row too, so a write that repeats the read rule,
`edit = <write terms> and <the read rule>`, asks the read part at every hop: a
row is changed through a chain only by a caller who could change each row on
the way, and so reads each as a change reads it. What the `some` is or-ed with
is another way in, not part of the hop, and is not asked. A rule whose `some`
stands alone asks its brackets alone.

**A hop the other kind of chain confers.** A chain may pass from one
composition into another: a row read as the row above it is in a tree, where
that row is read by a borrow. The closure row for such a route has a hop at
the middle row whose element holds there by the borrow, not by the tree.
`@holds_at(<record column>, <element column> given <relation>)` judges the hop
with `<relation>` taken as followed at that row instead of the composition the
path is on, which is then judged as any other composition is:

```demesne
relation under: member via composition doc_routes(below_id, above_id) where chain = "tree"
    path route along (
      every h in route_hops(route) (
          (@slot(kind, "claim") and @slot(rule held rules_held))
        + (@slot(via, "tree") and @holds_at(doc_id, rule for select))
        + (@slot(via, "lend") and @holds_at(doc_id, rule slot field given lent for select)) ) )
```

`given` names a composition of the same object that has a `path`, and `slot`
is then the slot of that composition: it is written where that composition
binds a slot, and only there. Anything else is refused.

Because the hop is judged when the row is read, a change at a middle row ends
or gives access at once, in the same transaction, with nothing to maintain.

**`nested <n>`.** The rule at a hop may itself need another composition, a
second borrow, say. `nested` says how many such compositions deep a hop is
judged. The hop's own composition costs no level. With `nested 1` another
composition in a hop's rule is followed, and one inside *its* hops is not.

**Past the nesting, the safe answer.** Each generated function is a lower
bound of the rule, and has an upper bound beside it (`…_upper`) where
something narrows by it:

- a composition that widens a rule is followed by the lower bound, so what
  cannot be followed does not admit;
- a composition under `not` or inside `none` is followed by the upper bound,
  so what cannot be followed bars, and so does what cannot be decided.

Inside the nesting the two agree and the answer is exact. Size `nested` to the
rules you accept, and refuse a rule that needs more.

**A chain the read rule does not name.** An ancestor is judged by its own rule,
with the compositions in it cut: the chain's own where it widens the rule,
because the closure holds a route on through the ancestor, and every other
composition term as a bound would, false in the lower bound and true in the
upper, the reverse under a `not`. An exception through one composition thus
bars a caller whom the row it reaches may admit through another. A write or
delete chain, a composition with a `path` that the permission mapping select
does not name, follows the read rule's chains instead, the compositions with a
`path` that the read rule does name, one call each at the ancestor, with the
access the arm is judged for, as the policy on the ancestor itself does. Each
of those judges its own ancestors with nothing followed, so the calls never go
deeper. The same holds at a write or delete chain's hops. A caller who may
change the ancestor, and reads it only through one of its read chains, may then
change the rows beneath it through the write chain; and an exception through a
write chain bars such a caller.

**The evaluator.** The permission's `some` brackets, compiled for one element
at one row, are what a hop judges, and the hop inlines them. No function of
them is emitted, since nothing would call it. To ask whether the caller passes
a permission on one row, declare a `check` (see "Checks" below): it reads the
stored row and answers what the policy does.

**What a chain costs.** A row its own rule admits is judged inside the policy's
statement. A row reached through a chain, or through any composition, is judged
behind a function, because the caller cannot read the closure. That function
judges each ancestor once a statement. The policy passes it a token, `(SELECT
gen_random_uuid()::text)`, which Postgres computes once for the statement, and
the function keeps each ancestor's answer under that token while the statement
runs. A thousand rows that share one ancestor pay for one judgment of its rule.
A route's path is judged only when its ancestor admits, and its answer is kept
the same way, under the path's key: a path reads nothing of the row but its key,
so rows that share a path share one judgment of its hops. Nothing is kept from
one statement to the next, so a change at any hop counts in the next statement
of the same transaction. On a development machine, with 3000 rows over three
ancestors, a list read went from 56 to 26 µs a row and an update from 493 to
170; over three ancestors and three paths that each ask a hop, from 60 to 11 and
from 513 to 82. With every row its own ancestor, the cost is what it was: 32 and
522 µs a row before, 32 and 480 after. A point read through a composition costs
about 10 µs more, 6 to 9 percent: 157 to 159 µs a statement before, 167 to 171
after. That is the cost of the per-statement token: the policy's sub-select, the
uuid it computes, and the note a call makes the first time it sees a token,
since the memo is set up only on a token's second call. Measure on your own data
before you put a chain on a list read.

Every function demesne writes in PL/pgSQL, a chain's helpers among them, is
written so to keep its plans, and each is declared with
`SET plan_cache_mode = force_generic_plan`. Postgres would otherwise plan a
statement afresh for each call for as long as those fresh plans look cheaper
than a kept one, which a large rule with a value that folds it away can keep
doing for every call. Triggers are not functions of this kind and set no plan
mode.

The answers live in transaction-local settings named after the function:
`demesne.<definers schema>.<function>.memo`; `.memo_head`, which holds the
statement's start time, and `.memo_head_0` onwards, a copy of each claims or
`request.<name>` setting the rule reads, in the order of their names; eight
slots for ancestors, `.memo_0` to `.memo_7`, and, where a route has a path,
eight for paths, `.memo_p0` to `.memo_p7`, beside `.memo_once`, which notes the
tokens asked once in at most 512 bytes. That is a fixed set of names however
many statements run, which matters because a session never frees a setting's
name. Each slot holds one token's answers, at most 64. A new token takes the
next slot in turn, so the eight cover the call sites one statement asks: an
update asks its edit rule's composition and its read rule's, in its check as
well as its filter. A token whose first 64 ancestors are never asked twice stops
keeping ancestors, and one whose first 64 paths are never asked twice stops
keeping paths, each for the rest of its statement; one that keeps neither stops
asking the memo. The answers are kept with the exact text of the claims, of each
`request.<name>` setting the rule reads, and of the statement's start time: each
call compares every setting with its copy, and if any of them changes, even
within a statement, the memo starts again and takes its copies afresh. Postgres
runs the function in no parallel worker, since it is labelled PARALLEL UNSAFE,
as every function demesne emits is. A definers schema or function whose name is
not in lower case keeps no memo, since a setting's name is folded to lower case
and two such names could meet.

Within each of its judgments, a chain's function reads a `request.<name>`
setting, or a held-rules list from the claims, once, however many times the
judgment names it. Postgres evaluates each read of a setting in a statement on
its own, so a judgment that asks an element's slots three times, and a hop's
judgment that asks them again for each hop, parsed the setting each time it
reached it, at a cost that grows with the setting's size. A read the judgment
names more than once is now a `MATERIALIZED` common table expression of that
statement, which Postgres evaluates the first time the judgment reaches it and
not at all if it never does; a read named once stays where it is. So a judgment
reads nothing it would not have read before, raises only where it did, and a
rule that admits on its first branch never parses a setting its later branches
ask. The claims' own fields are read inline as before, and the policies are
unchanged.

A judgment that admits on an early arm starts only the plan of the arms before
it. Postgres starts every sub-select of a statement when the statement starts,
whether a row reaches it or not, about half a microsecond each, so a rule with a
few cheap arms first and two hundred sub-selects after them paid for all of them
on every call, even where ownership admitted at once. A chain's ancestor
judgment now keeps, in the order the rule compiles, its first arms that each
start at most eight sub-selects, until they would start more than 24 in all:
ownership, `@claim` terms, a grant, a light `some`. It ends in a call to
`<object>_<verb>_rest` (`_upper_rest` for the upper bound, `_rest_2` onwards for
another set of arms the same rule cuts to), which reads the row again by its
table and place and judges the remaining arms there:
`… OR auth.doc_view_rest(docs.tableoid, docs.ctid, p_statement)`. It is passed
the row's place rather than the row, since Postgres builds a whole-row value by
detoasting every column, and a wide row made every call pay for that. SQL's own
`OR` evaluates the call only where the arms before it do not admit, and keeps
its unknown answer; the arms keep their order, so the judgment answers and
raises as it did whole. The function is STABLE, runs as its caller, is not
STRICT, and EXECUTE on it is revoked: only the chain's function, which runs as
the definers' owner, calls it. Every chain that judges the same arms calls the
one function, and a chain's memo head counts the settings it reads. A tail of
fewer than five sub-selects stays inline, since a call that reaches the tail
pays a few microseconds for it, and the level below the one a policy calls is
judged whole.

Write first the arm most callers are admitted by, and know the order a rule
compiles in: at each `+`, the terms that are not a bare `some` come first and
the bare `some` terms after them, each group in the order written, and a
parenthesized group counts as one term that is not a bare `some`. So
`owner + (some … + some …) + some r in … ( … )` compiles the parenthesized pair
before the last `some`, whatever their order in the text.

An arm too heavy for the head can still leave its first arms there when it is a
conjunction. In `owner + ((a + b + some …) and (c + d + some …))`, where every
part begins with arms light enough for the head and `a` and `c` are relations,
the head holds the first arm of each part, each part tested `IS TRUE`, joined by
`AND`: `… OR ((a) IS TRUE AND (c) IS TRUE) OR auth.doc_delete_rest(…)`. It
admits only where each part admits on the arms it holds, which are the arms the
conjunction would have read first anyway, and otherwise answers false, never
unknown, so the tail judges the conjunction again from its start and an unknown
part, or an error in a part's later arms, surfaces where it did. A
parenthesized group inside a part is counted arm by arm, a conjunction inside a
part leaves its own head the same way, and the arms count against the head's
budget. A conjunction is left to the tail whole when one of its parts has no
light first arm, or when the budget has no room left for one.

A part's head ends at its first arm that admits by more than a claim. An arm
admits only by a claim when it is an `@claim` test or a relation to a
`transient set` subject, alone, narrowed by `and`, or joined by `+` with others
of the kind. Such a claim grants a whole part in bulk, and few requests carry
it. The head keeps the ones written before the arm that ends it, which the
conjunction reads first anyway, and leaves every arm after that arm to the
tail, where it starts no sub-select for a request the head admits and none
before the call for one it does not. A part whose light first arms all admit
only by a claim leaves the conjunction to the tail whole: its head would admit
almost no request, and every other request would pay for the sub-selects it
starts. In `owner + (((@row(owned, "true") and owner) + @claim("writes_all",
"true") + writers + some …) and (c + d + some …))`, with `writers` such a
relation, the head holds `@row(owned, "true") and owner` of the first part and
`c` of the second. Written `(@claim("writes_all", "true") + writers + (@row(owned,
"true") and owner) + some …)`, the first part's head is the three arms in that
order. Without the owner's arm, the first part admits only by a claim and the
head stops at `owner`.

The function takes the token as its last argument, `p_statement`. NULL judges
each call on its own, which is what a function demesne emits passes when it
calls one, with one exception: a chain's function passes its own token on to
the compositions it follows from its ancestors and hops, such as the read
chains a write chain follows, so that rows asking the same ancestor of those
share one judgment too. That is exact because every function demesne emits is
STABLE: each judgment in a statement reads the snapshot the statement began
with, even where a trigger writes the rows the chain reads while the statement
runs, so an answer depends only on what the memo is keyed by. The form without the argument, which earlier releases emitted, is
still there and passes NULL, so a call of your own needs no change. To share
answers across your own statement's rows, pass a value no other statement
passes, as the policy does.

A helper the policy calls for every row must check that it is asked about the
caller, and parsing the claims for each call would cost more than the lookup it
guards. So on a spec with a chain, and in every `via conditions` check, the
helper remembers what it verified: the first call in a transaction reads the
claims, checks the argument against them, and stores the argument and the exact
text of the claims setting in two transaction-local settings named
`demesne.<definers schema>.<function>.own` and `.seen`. A later call compares
its argument and the claims setting's current text with those, and parses
nothing. If the claims text differs in any byte, the call verifies against the
claims again, so a remembered value never answers for other claims. An empty
claims setting is never taken as the one remembered: a setting made for one
transaction reads as empty, not unset, in the session's later transactions, so a
call made with no claims set always verifies. With 291 bytes of claims, the
check makes a directly admitted row cost 10 to 16 percent more than it did
without it, 2.0 to 4.8 µs. The cost grows with the claims, since each call reads
their text twice, once to refuse an empty setting and once to compare it in full
with the text remembered: with 8 KB of claims, a directly admitted row costs 48
to 63 percent more, 7.4 to 18 µs. The first read in a transaction parses the
claims and stores the two settings, which adds 16 to 21 µs once.

A helper no chain calls, outside a `via conditions` check, remembers nothing and
parses the claims on each call, so a policy pays the check each time it calls
such a helper for a row. On a spec with no chain, with 291 bytes of claims, a
row the read policy rejects after trying each of its terms costs 2.3 µs more,
3.7 percent, than it did without the checks, and a row an ordinary term admits
costs nothing more.

A generated function that already passes the caller's own claim calls a copy
of the helper with no check, `<function>_inside`, which neither PUBLIC nor
`authenticated` can run. The copy is `SECURITY INVOKER`, so it runs as the
owner of the generated function that calls it, and a grant of it made by
mistake reads only what the caller may. Hops therefore pay nothing for the
binding.

A write permission that repeats the read rule, `edit = <write terms> and <the
read rule>`, follows the read rule's compositions for writing. The compiler
accepts that a composition followed for writing reaches no further than for
reading. It refuses the shape when the read rule narrows by a composition,
because there the write could admit a row the read does not show: mark the
permission `blind`, or keep such an exception out of the rule the write
repeats.

`examples/chains.demesne` is the worked spec: a chain with a stored condition,
a membership asked by the caller and by the space the caller stands in, and a
`nearest … where` floor. Its live-Postgres proof is
`crates/postgres/tests/chains_example_pg.rs`.

## A role store's held permissions

```demesne
rolestore staff {
  assignments role_grants
  …
  permissions permissions
  held claim held_verbs
}
```

A credential can carry permissions of its own: a key minted for one job, say.
`held claim <key>` names a claim holding them as a JSON array. `@holds(<p>)` is
then also true when the array holds the permission, or one that implies it,
**and the row stands where the session stands**:

- at the top level the row's scope column equals the session's claim;
- at a lower level the session's claim is absent, or equal to the row's column;
- a row of an object not scoped at a level the session names is not reached.

So a held permission follows the same containment as an assignment, never
wider and never onto an unset level. Assignments count as before.

## A role store whose roles have forms

A role's definition, its name and its permissions, can exist in more than one
form at once: the form being edited and a form that was released, say. Which
one applies depends on the session, not on the role. The role store says where
each form is kept, and every generated check reads the roles table itself.

```demesne
rolestore staff {
  assignments role_grants
  …
  rolejoin role_id roles id key
  permissions permissions
  form claim channel = "draft" base
  form claim channel = "live" permissions live_permissions
  absent claim reads "live"
  unversioned estate_id null
  active disabled_at null
}
```

- `form claim <key> = "<value>" base`: a session whose claim has the value
  reads the base columns, `rolejoin`'s key and `permissions`.
- `form claim <key> = "<value>" permissions <column> [key <column>]`: such a
  session reads the role's permissions from the named column, and its name
  from the `key` column when one is given.
- `absent claim reads "<value>"`: the form a session with no value for the
  claim takes. It is required. The compiler refuses a store that has forms and
  does not say, so no session is left to a default.
- `unversioned <column> null`, or `= "<value>"`: a role that passes any such
  line has the base form only, whatever the claim says.
- `active <column> null`, or `= "<value>"`: which roles are in force. It needs
  no forms beside it.

A role that fails an `active` line is no role. For the others:

| The role's row | The session's claim | The role is |
|---|---|---|
| passes an `unversioned` test | anything | its base name and permissions |
| any other | a value a `base` form names | its base name and permissions |
| any other | a value a `permissions` form names, the column not NULL | that form's name and permissions |
| any other | the same, the column NULL | no role |
| any other | absent | what the `absent claim reads` form gives |
| any other | a value no form names | no role |

"No role" means it matches no role name and holds no permission. So a form
never written, or one withdrawn by setting its column to NULL, confers
nothing, and a credential carrying a value the spec does not name holds
nothing through a versioned role. Send only the values the spec names.

The rule covers every generated read of a role: `@holds`, a role matched by
name, and the access listings. Assignments are read as before, and so is a
membership test that reads the assignment without its role.

## `@clock`: a row's instant against now

`@clock(<column> reached)` is a row test, true when the column's instant is not
in the future. An unset column is never reached, so `not @clock(closes_at
reached)` is true of a row with no closing time.

```demesne
permission view = @scoped and @clock(opens_at reached) and not @clock(closes_at reached) @rls maps select
```

## Markers: a container that confines the operations it names beneath it

Some containers are owned by one activity while it lasts: a space made by a
job, a folder made by an import. Rows under such a container should be written
only by that activity, whoever else can reach them.

```demesne
object space {
  table spaces
  level space
  scoped estate > space
  marker made_by from claim job_id confines insert, update, delete
  …
}
```

`marker <column> from claim <key> confines <operations>` goes on the object
that declares a level. Every other object scoped at that level gains one more
restrictive condition for each named operation:

| The row's level column | The container's marker | The write |
|---|---|---|
| NULL | | is asked nothing |
| names no container, or one the caller does not hold | | is refused |
| names a container the caller holds | NULL | passes |
| names a container the caller holds | set | passes when the session's claim equals it |

A marker confines its ops to callers whose containment, reach or claim-only
branch holds the container, for every container, top-level included. The
caller's containment holds a container when the caller's claims name it and
each level above it. A reach holds it when one of the caller's grants reaches
it. A claim-only branch, which asks only the caller's claims, such as an
operator's membership or a platform role, holds every container. Declaring a
marker for an operation makes that operation holder-only, so a `@public` or
`@self` permission for it admits only callers who hold the row's container.
Those terms ask nothing of where the row sits, yet the row is refused beneath
any container the caller does not hold, whatever its marker column holds.

No object is edited: the condition joins each object's
`<table>_<operation>_require` policy, its point checks and any predicate
another object borrows from it. The container's own row keeps its own rule.
Several markers on one level all apply. With `through closure <table>`, naming
a closure declared over the container's table, every marked container above
the row's own confines too.

The object that declares a level may instead be scoped at exactly the levels
above it, for a container that callers stand above rather than in:

```demesne
object space {
  table spaces
  level space
  scoped estate
  marker made_by from claim job_id confines insert, update, delete
  …
}
```

Its own rows keep the rules they would have if it declared no level. Its
containers are held by the levels above them: the caller's containment holds
a container when the caller's claims name each level above it, whether or not
they name the container, and a reach holds it when one of the caller's grants
reaches a level above it. A claim-only branch holds every container, as
before. So a caller standing in the estate writes beneath any of its spaces
that is unmarked or marked with the caller's claim, and beneath no space of
another estate. The level is refused on an object scoped neither at it nor at
exactly the levels above it.

Reads are confined only when `select` is named, and a marker that confines
`select` must confine `update` and `delete` as well: Postgres applies a write
only to rows the read policy shows, so the compiler refuses a spec in which a
write could pass where the read is refused.

Each marker compiles to `<table>_<column>_marker_admits(container, claim)`,
a definer, because the caller may not be able to read the container's row. It
answers only for a container the caller holds. For any other it is false,
whatever the container's marker column holds, so calling it directly tells a
caller nothing about another tenant's containers.

### An object scoped above the level: `beneath`

An object scoped only above a level may still place each row in one of the
level's containers, by the level's column, without being contained by it:

```demesne
object ledger {
  table ledgers
  scoped estate
  beneath space
  permission view = @scoped @rls maps select
  permission edit = @scoped @rls maps update
}
```

`beneath <level>` says the rows sit beneath the level's containers. The
level's markers then confine them exactly as they confine an object scoped at
the level: a ledger naming a marked space is written only under the space's
claim, and one naming no space is asked nothing. Nothing else about the object
changes. The object must be scoped at exactly the levels above the level, and
some object must declare the level.

### The nearest marked container: `through nearest closure`

With `through closure`, every marked container above the row's own confines
it, so a container marked inside another is written under neither claim alone.
When marked containers nest and the inner one should decide, read the closure
for the nearest one instead:

```demesne
closure paths(anc, des)
  base spaces(id, parent_id)
  depth hops

object space {
  table spaces
  level space
  scoped estate
  marker made_by from claim job_id confines insert, update, delete through nearest closure paths
  marker kept_by from claim kind_id confines insert, update, delete through nearest closure paths
}
```

The nearest container at or above the row's own that carries any of the
object's nearest markers decides. Each of its markers applies, an unset one
passing, and the marked containers above it don't confine. An unmarked
container belongs to the nearest marked one above it.

| The row's container | Nearest marked at or above | `job_id`, `kind_id` that write |
|---|---|---|
| unmarked, under no marked one | none | any |
| `made_by` J, `kept_by` K | itself | J and K |
| unmarked, under the one above | that one | J and K |
| `made_by` J2, `kept_by` K2, under the first | itself | J2 and K2 |
| `kept_by` K3 alone | itself | any job, and K3 |

The closure must declare `depth`, which says which container is nearest, and
every nearest marker of an object reads the same closure.

---

## Probes: asking about rows the caller cannot read

Before it writes, an application sometimes has to ask about rows its caller is
not allowed to read. Is this name already taken in the estate? How many spaces
does the estate have? A query under the caller's policies cannot answer,
because the rows that matter are hidden from it.

```demesne
object space {
  table spaces
  level space
  scoped estate > space
  probe space_named(name text)
  probe spaces_in_estate() count
  probe space_by_name(name text as wanted) key
  permission view = @scoped and @row(status, "open") @rls maps select
}
```

`probe <name>(<column> <type> [as <parameter>], ...)` emits a function in the
definer schema that answers whether any row matches the given values. `count`
answers how many, and `key` answers the primary key of a matching row, the
least when several match, or NULL.

A probe is confined by the object's containment and nothing else. It reads the
caller's claims for that, as the read policy does, and never takes a scope as
an argument, so it cannot be pointed at another estate. Inside that containment
it ignores the object's permissions, which is its purpose: a closed space the
caller cannot read is still found by `space_named`. It returns one fact and no
row.

So a probe is a deliberate disclosure. Declare one only for a fact every caller
inside the containment may learn. The compiler refuses a probe on an object no
claim contains, since it would answer for the whole table.

## Projections: some columns of rows the caller cannot read whole

A policy admits a row or hides it. It cannot show two columns of a row and
keep the rest. Field rules can, but they work through database roles, so with
one connection role for every request they cannot tell one caller from another.

A `projection` is a second way into a table that carries its own columns and
its own rule:

```demesne
object space {
  table spaces
  level space
  scoped estate > space
  projection space_cards(id text, name text as title) = @kind("member")
  permission view = @scoped and @row(status, "open") @rls maps select
}
```

`projection <name>(<column> <type> [as <output>], ...) = <expression>` emits a
function, `<name>()`, that returns the named columns of every row the
expression admits. Above, any member of the estate lists the id and name of
every space, including a closed one whose row `view` hides, and never sees
`status`. Query it like a table: `SELECT id, title FROM auth.space_cards()`.

The expression is compiled as an `admit` arm is: inside the object's
containment, with the same terms and the same validation, and with no part of
the object's own permissions. The columns are a fixed list, so adding a column
to the table exposes nothing new.

A projection is not inlined into the query that calls it. It computes every
admitted row first and the caller filters afterwards, so it suits small tables
of declarations, not large tables of content. Callers a projection admits are
not in the object's reader listing, which lists who reads whole rows.

## Checks: one row against a permission lent with `predicate`

A predicate-only permission (`@rls predicate`) emits no policy of its own.
Another object borrows it with `via object <object>-><verb>`, and the policy
that borrows it calls `<object>_can_<verb>(<id>)` for each row. That function
is the policies' tool: a policy calls it as the caller, so PUBLIC may run it,
but no spec line makes it yours, and a release may change it. When code of
your own needs the same answer about one row, declare a `check`:

```demesne
object ledger {
  table ledgers
  scoped estate
  permission view = @scoped @rls maps select
  permission open_only = @scoped and @row(state, "open") @rls predicate
  check open_only for select as ledger_open(id text)
}
```

`check <verb> [for <op>] as <name>(<key column> <type> [as <parameter>])`
emits `<name>(<parameter>)`. It returns whether the caller passes `<verb>` on
the row whose key is the argument: `SELECT auth.ledger_open($1)`.

Its body is the borrow's body, `<object>_can_<verb>`, or
`<object>_can_<verb>_for_<op>` with `for`, with the argument in place of the
borrow's row id. So it answers exactly what a policy that borrows the
permission enforces, including the object's containment and a grant's reach,
and it says nothing about any other row. A key that names no row answers false,
and a NULL key answers NULL. It takes no principal: it reads the caller's
claims, as the policy does. The parameter is `p_<column>` unless `as` names it,
and `for` chooses the operation as a borrow's `for` does.

The compiler refuses a check:

- of a permission the object does not declare, or one that is not
  predicate-only (an `export` answers a permission that maps an operation);
- for an operation that is not `select`, `insert`, `update` or `delete`;
- whose one argument is not the object's key;
- on an object with a composite key;
- whose name another generated function already has.

A check is a use of the permission it lends, so a predicate-only permission
that only a check reads is not refused as never borrowed.

## What `track owner` records

`track owner` records a row's owner through the object's first relation
`via <id> where <kind> = "<value>"`. A change to either column logs a `revoke`
for the old owner and a `grant` for the new one, each carrying the kind column
as its principal kind.

`track owner via <relation>` names the relation instead. A named relation with a
kind column is recorded as above. A relation `via <column>` with no kind column
names one subject type, and the changelog writes that type as the principal
kind, so only a change to the column is logged:

```demesne
relation author: member via author_id
track owner via author
```

Validation refuses a named relation the object does not declare, one that is
not `via <column>`, and one with no kind column that names more than one
subject type, since the changelog could not say which an owner is.

## A changelog the application writes

`via grant ... tracked`, `track owner` and `track visibility` keep a changelog
of access changes in `<definers>._authz_changelog`. By default the generated
triggers write each row and send it with `NOTIFY`. An application that writes
its own events in the writer's transaction, through an outbox for example, can
take that over:

```demesne
changelog checked
```

The triggers on the tracked tables then write nothing and send nothing. They
become deferred constraint triggers that run at commit and refuse the
transaction, with `check_violation` and the constraint
`<table>_changelog_written`, unless the changelog holds a row for each change,
written by the same transaction. The row a change needs is the one the default
trigger would have written: the same `rel`, `resource_id`, `principal_kind`,
`principal_id` and `op`. A new owner needs a `revoke` for the old owner and a
`grant` for the new one, and a visibility change needs a `visibility` row with
empty principal columns.

The changelog table gains a `txid` column, which defaults to the writing
transaction, and that is how a row is matched to its change. The application's
role needs INSERT on the table. Order within the transaction doesn't matter,
since the check runs at commit. `examples/changelog.demesne` declares one over
a tracked grant, an owner and a visibility.

## The runtime glue

Enforcement lives in the database, but your app still needs a little runtime: to
mint claims, enforce verbs, and answer point-checks. The `demesne-runtime` crate ships these
as pure helpers, built from a spec through `SpecExt` and `SurfaceExt` in `demesne-model`, and
none of them re-evaluate policy in app code. `@foir/demesne` has the same functions for
TypeScript, in camelCase (`buildClaims`, `mintClaimsFor`, `sessionSetupSQL`, `authorize`,
`resolve`, …), built from the projection `demesne emit <spec> --target ts` writes.

- **The session and claims wrapper** takes a principal to an in-force RLS session
  without hand-mapping field names.
  - `spec.claims_contract_entries()` — the structured claims contract. Each key
    comes with its source: the topology level whose scope id feeds it, and/or the
    subjects whose `identifies` feeds it. `claims_contract()` returns the flat list
    of keys.
  - `spec.build_claims(&Principal { subject, id, scopes })` — maps a principal's typed
    inputs onto the contract. The inputs are which subject it is, that subject's
    id, and the scope id per topology level. The subject id maps to its
    `identifies` key, and each scope id to that level's claim key. Add a contract
    key to the spec and it flows through with no code change. A principal that also
    carries non-contract keys adds them to the returned map before minting.
  - `spec.mint_claims(&values)` / `spec.mint_claims_for(&principal)` plus
    `spec.session().claims_set_sql(lifetime)` — render the validated `request.jwt.claims` blob and
    the `set_config` statement that installs it. `mint_claims_for` is
    `build_claims` then `mint_claims`.
  - `session.set_role_sql(lifetime)` / `session.session_setup_sql(lifetime)` — the statement
    sequence that opens an RLS session: `SET [LOCAL] ROLE <role>`, then the claims
    `set_config`. Run them in order in your transaction; the second binds the
    minted blob to `$1`. The RLS role is spec-declared via `claims … role <r>` and
    defaults to `authenticated`. On a pooled connection pass
    `SettingLifetime::Transaction`, so the role and claims end with the transaction.
- `pdp.authorize(procedure, holds) → Allow | Deny | NotGoverned`, on a `Pdp` from
  `demesne_model::pdp::emit_pdp` — the verb gate at your request boundary, for the verb permissions RLS can't see.
- `spec.holds_resolver(rolestore)` — the holds resolver. It produces the `holds`
  callback `authorize` takes, so you never hand-write "given a principal and
  scope, what permissions do they hold?".
  - `HoldsResolver::assignments_sql()` builds the active-assignment read: every role
    a principal holds across all scopes (`$1` is the principal id; filters on kind,
    subject, and not-revoked). You execute it — under the principal's claims, or as
    a trusted read for another subject. The runtime never runs it. Adopter-specific
    admission rules stay your policy: a disabled role, or a client- or RP-scoped
    grant. Compose them around this read; the runtime bakes in none.

    This seam governs the **application** plane only. The same spec also emits SECURITY
    DEFINER bodies that join the rolestore's role relation, and no application
    filter reaches inside those, so an admission rule applied only here holds in the PDP
    and is ignored by every RLS branch. A rule that must hold on **both** planes
    belongs in the relation the spec names — see *A rolestore's role relation may
    be a view* below.
  - `HoldsResolver::resolve(rows, scope) → EffectivePerms` folds those rows into the
    effective permission set at a query scope. It keeps each assignment whose scope
    contains the query and unions their permissions. The root column is a strict
    tenancy boundary: a grant pinned deeper covers that subtree, so a higher-level
    grant answers a lower-level query but never the reverse. This boundary is
    derived from the rolestore's scope columns. `EffectivePerms::holds` is the
    `authorize` callback. A role's permissions come from a materialized
    `permissions` column when the rolestore declares one, so operator-configured
    custom roles resolve verbatim; otherwise they come from expanding the role key
    through the vocabulary.
  - `Vocabulary::preset_permissions(name)` — expands a preset into a flat permission
    set, handling `*`, nested preset refs, and fail-closed on cycles. The same logic
    seeds or validates a materialized `permissions` column. `rank_of` and
    `presets_at_or_above` expose the rank ladder for delegation.
- `resolve_roles(assignments, scope) → EffectiveRoles` — the role-tier read,
  the sibling of the holds resolver. `resolve` answers "what permissions does this
  principal hold here?"; `resolve_roles` answers "what role tiers does it hold here?",
  which a wildcard role (`owner = *`) or a global plane role can't be read off the
  permission set. It reads the same assignment rows, keeping each role key whose scope
  contains the query. A role granted at an empty scope is a global plane role, held in
  every scope: the same boundary the generated `has_<plane>_role` definer enforces.
  `EffectiveRoles::holds` reports membership of one role key. `EffectiveRoles::new(keys)`
  builds the set straight from a session when you already know the held keys and don't
  need a database read.
- `spec.role_assignment_surface(rolestore)` — the control-plane write side of the
  rolestore, the dual of the holds resolver's read. It generates the assign,
  revoke, and list statements so you never hand-write them.
  - `assign_insert(id, subject, role, scope, granted_by, extra)` — the `INSERT … RETURNING`
    that confers a role at a scope (kind inlined; scope and grantor bound).
  - `revoke_sql()` — the idempotent soft-revoke: `UPDATE <revoked> = now()[,
    <revoked_by>] WHERE <pk> = $1 AND <revoked> IS NULL`.
  - `list_for_role_sql()` / `list_for_principal_sql()` — the by-role audit view and the
    by-principal active view, joined to the role's key and permissions.

  Each builds SQL plus ordered args you execute under the caller's session. The
  `role_assignments` table's own RLS denies an out-of-scope write, so the runtime
  never re-checks it. The audit columns (`pk`, `granted … by`, `revoked … by`) are
  optional rolestore declarations. The intersection-cap delegation guard — "can't
  grant a role you don't hold" — is a separate primitive.
- `Vocabulary::cap_grant(held, requested) → DelegationCap { allowed, unknown, excess }`
  — the delegation cap, the "you can't grant a permission you don't hold" guard
  when authoring or assigning a role. `unknown` is the requested perms outside the
  vocabulary (fail-closed); `excess` is the valid perms the grantor doesn't hold.
  It composes with the holds resolver: pass the grantor's
  `EffectivePerms::permissions()` as `held`. It owns only the intersection and
  validity. The rest is adopter glue you wrap around it: a rank floor (via `rank_of`
  / `presets_at_or_above`), a higher-plane bypass, and the principal-kind check.
- `spec.vocabs` and `spec.expanded_presets(rolestore)` — the introspection
  read for a role-management or permission-admin UI built from the compiled spec, the
  single source of the vocabulary, with nothing re-declared. `spec.vocabs` holds
  every declared vocabulary and its permissions in declaration order. A permission that
  carries the open `*` model segment (`docs:read:*`) rather than a concrete one
  (`docs:read`) is parameterized, so a picker can split the model segment itself.
  `expanded_presets(rolestore)` resolves each preset of that rolestore's bound
  vocabulary to a flat permission set. It expands both `+` preset references and the
  `= *` wildcard to the full vocabulary, reusing the `preset_permissions` logic and the
  same rolestore-to-vocabulary binding the generated `holds` surface uses. Each
  permission list is sorted, and the map is ordered by preset name. A vocabulary with no presets yields an empty map. It returns generic data
  only: which permissions exist, which are parameterized, and what each preset resolves
  to. It never decides what any of that means; the bucketing, labeling, and layout are
  your UI's job, not the runtime's.
- `spec.grant_surface(name)` — the control-plane write side of a `grant … via edge`
  store (operator or impersonation reach), the dual of the reach definer.
  - `grant_insert(id, grantee, level, granted_by, expires_at, extra)` — issue a grant,
    so the grantee reaches that level node. Declared extra columns (`column <col>`)
    are written from `extra` and projected back, so a response echoing them isn't
    emptied.
  - `revoke_sql()` — soft-revoke (stamp the active column) when the grant is
    revocable, otherwise a hard `DELETE`. Idempotent.
  - `list_sql()` — grants with three optional filters: `$1` grantee, `$2` level,
    `$3` active-only. The active predicate is built from the grant's own active and
    expiry columns — the same conjuncts the reach definer uses — so reads and writes
    agree.

  Build SQL plus args; the caller runs them behind its own eligibility gate. The
  edge exposes no app-role write policy, so a self-grant is impossible. The audit
  and extra columns (`pk`, `granted by`, `revoked by`, `created`, `column <col>`)
  are optional grant declarations.
- `spec.point_check_sql(object)` — a read-check query you run under the principal's
  claims. The database answers "can this principal see this row?" through the real
  policy. Use it for UI affordances, never as a substitute for enforcement.

---

## The typed app framework (`emit … --target ts framework`)

Above the runtime glue, Demesne can generate the typed TypeScript your app is built on.
The generated module gives you:

- a `Claims` interface, `mint`, and `sessionSetupSQL` for the session envelope;
- per-object `canView` and `canEdit`, plus `listResources` and `checkMany`;
- `can<Verb>(held)` for verb permissions, and `caps(held)` — a typed boolean per verb-gate permission, for UI affordances;
- `roleTiers(held)` — a typed boolean per role tier, plane and scoped, for UI affordances;
- a per-rolestore holds resolver (`holds`, `holdsRoles`);
- a reusable `check(q, object, verb, id)`;
- `checkHandler`, a framework-agnostic `Request` → `Response` entry point.

The generated module imports `@foir/demesne`, which runs demesne's Rust runtime compiled to
WebAssembly, in Node, Workers and the browser. Everything runs under the caller's claims, and
the database decides: the generated check delegates to the same compiled predicate the RLS
policy enforces.

Generate it with the `demesne` CLI, and add the runtime to your package:

```
demesne emit authz.demesne --target ts framework > src/authz.ts   # deterministic
npm install @foir/demesne
```

The output is the same for the same spec and CLI version, so commit it and let CI
regenerate it to check for drift.

A Rust application builds the same surface from the crates: `demesne-emit-rust` writes the
spec's static tables from `build.rs`, and `demesne-runtime` runs them.

**In Go.** `--target go framework <pkg>` generates the same surface as a Go package, over the
module `github.com/foir-io/demesne/go`, which runs the same Rust runtime as WebAssembly on
wazero, with no cgo:

```
demesne emit authz.demesne --target go framework authz > internal/authz/authz.go
go get github.com/foir-io/demesne/go@v1.6.0
```

Its checks hang off a `Surface` that `authz.New(runtime)` builds from a `demesne.Runtime`:
`s.Doc.CanView(ctx, q, id)`, `s.Holds(ctx, q, principalID, scope)`,
`s.Check(ctx, q, object, verb, id)`, and `s.CheckHandler(q)`, an `http.Handler`. `q` is a
`demesne.Querier`, which `demesne.FromSQL` makes from a `*sql.Tx`. The module's
[README](go/README.md) covers the wiring and concurrency. The Go engine stays frozen at
v0.93.1 on the `release/v0.93` branch, where `Spec.EmitFramework(pkg)` generates its older
package.

**Wiring a connection.** The module declares a `Querier` with one method,
`query(text, params) → { rows }`, which a node-postgres `Client` or `Pool` already satisfies.
Run the generated `can<Verb>` inside a transaction that has already run `sessionSetupSQL(true)`
and bound the `mint(claims)` result.

**A few sharp edges.**

- *Composite primary keys.* An object with `pk (a, b, …)` has no single-column row
  identity, so it gets no `can`, `listResources`, or `checkMany`. The generated code
  lists it in a banner. Check those rows through a related object or your own
  predicate.
- *Admission filters.* `holds` bakes in the generic active-assignment read. When
  you need adopter filters such as disabled roles or scoped grants, use the
  `assignmentsSQL` + `resolveHeld` seam instead: run your own filtered read, then
  resolve. That covers the application plane. If the same rule must also hold under RLS,
  put it in the relation `rolejoin` names rather than in the read — the emitted
  definers join that relation and cannot see an application filter.
- *Extra claims.* `Claims.extra` carries deployment claims the spec's contract
  doesn't model.
- *Which verbs get a row check.* Only `select` (read) and `update` (edit) get one,
  and the reusable `check` covers those. `@pdp` verbs decide on held permissions —
  call `can<Verb>(held)`, or read `caps(held)` for a boolean; passing one to `check`
  throws a capability-gate error, never a silent "ungoverned". Insert and delete
  have no pre-flight check.
- *Two affordance axes.* `caps(held)` answers the verb axis: can this principal
  publish? `roleTiers(held)` answers the role-tier axis: is this principal a platform
  admin, or a tenant owner? A wildcard role or a global plane membership can't be read
  off the verb set, so the two stay separate accessors over separate held sets. Both
  are UI hints; the floor still decides. `roleTiers` reads a held-roles set
  (`EffectiveRoles`), resolved by the generated `holdsRoles` / `resolveHeldRoles`, or
  built from a session with `newEffectiveRoles`. A preset at a `virtual` level
  is a plane role and lists first; the rolestore's scoped presets follow.
- *Multiple rolestores.* The holds surface is suffixed per rolestore (`holdsStaff`,
  `holdsOps`, …). A `@pdp` verb whose permission no rolestore vocabulary covers is
  flagged in a banner: nothing can produce its `held`, so resolve it yourself or
  add a rolestore.

---

## Shaping reach

A grant, a wildcard and a borrowed permission cover most trees. The constructs
below cover the cases where one reach has to differ by object, by operation or by
where the session stands. Every one of them compiles into the same policies and
definers as everything else, so the floor, the `Can<Verb>` point checks and the
reverse enumerators keep agreeing. The examples use a document service: an
estate holds spaces, a space holds a tree of folders, and `paths` is the folder
closure (one row per ancestor and descendant pair, including the self pair).

### An accessor's role join widens at the deepest level the store covers

A role assignment left NULL at its deepest scope column reaches everything below
it. The accessor enumerator used to widen only at the object's own leaf, so a
document scoped `estate > space > folder` behind a rolestore that stops at
`space` pinned `space` strictly and lost the space-wide assignment from its
listing, while the policy still admitted it. The widening now lands at the
deepest level both the object and the store carry.

### A claim that lifts one level

```demesne
grant overview at folder via claim view_mode = "all" confers select
```

A helpdesk supervisor whose session carries `view_mode = all` reads documents in
every folder of the space they stand in. The disjunct lands inside the `folder`
containment term of every object scoped at `folder`, next to any edge reach
there, so the estate and space terms and the object's own permission still
apply. It lands only on the operations it names, which is why `confers` is
required: a supervisor's writes stay confined to their own folder. There is no
edge, no subject and no definer, and the claim is minted by your session code the
way a `@kind` value is.

### Scope levels on a grant edge

A support approval is issued for a whole estate, or narrowed to one space, or to
one folder. The edge carries the deeper columns and the grant names them in order:

```demesne
grant support at estate
  via edge approvals(holder_id, estate_id)
  active ended_at expires expires_at
  scope space  on space_id  missing deny
  scope folder on folder_id missing allow
```

`<table>_reach` and `<table>_reach_set` then admit an approval when each deeper
column is NULL (the approval covers every value there) or equals the session's
claim for that level. They read the session, not the protected row, so an
approval pinned to a folder reaches nothing while its holder stands in a sibling
folder. `missing` says what an absent claim means at that level: `deny` refuses a
pinned approval to a session that names no space, `allow` admits a
folder-pinned approval to a session standing at the space, where the object's own
folder term then bounds what it reads. The session claims are read through
`NULLIF`, so the definers answer rather than raise when called outside a request.

Three more functions come with a ladder. `<table>_reach_unscoped` and its `_set`
admit only approvals with every scope column NULL, and are emitted where a
policy uses them. `<table>_reach_in_<level>`
takes the selection as parameters, one per level down to that one, for callers
that are not policies, and is yours to call (`callable`); an empty selection (the empty string for text
identifiers, NULL otherwise) admits a pinned approval, because the question
there is whether the approval covers anything at the selection.

An object chooses which of these its policies use, per operation:

```demesne
object invoice {
  table invoices
  scoped estate
  reach support unscoped
  permission view = @scoped @rls maps select
}

object space {
  table spaces
  level space
  scoped estate > space
  reach support bound space for select
  reach support unscoped for update, delete
  permission view = @scoped @rls maps select
  permission edit = @scoped @rls maps update
}
```

`unscoped` keeps estate billing away from a narrowed approval. `bound space`
admits an unscoped approval, or a narrowed one only for the row at the space the
session stands in, so a space-pinned helper can name its own space without
enumerating the others. The bound level must be one of the grant's scope levels,
and the object need not be scoped at it: an estate-scoped table whose rows carry
a `space_id` can let a space-pinned helper read its own space's rows and no
other space's, while the estate's own containment stays as declared.
`ValidateAgainst` requires that column on the object's table.

### A grant widens where the caller stands

A grant at a scope level lets its holder stand at rows the holder's own claims
do not name. It does not answer the rest of the permission. With

```demesne
grant support at estate via edge approvals(holder_id, estate_id)
subject helper { anchor control; reach via grant support; identifies sub; roles none }

object ledger {
  table ledgers
  scoped estate
  permission view = @scoped and @row(state, "open") @rls maps select
}
```

the policy is `(<the grant reaches estate_id> OR estate_id = <claim>) AND state
= 'open'`. A helper reads the open ledgers of the estates it is approved for,
and no shut one. The same holds on a level's own table (`level space; scoped
estate > space`), and on an object with a level below the grant's, where the
grant widens that one level's column and the lower columns and the terms still
apply. A permission with no term under the scope at all, such as
`view = @self(holder_id)`, gives a grant's holder nothing: there is no scope
for the grant to widen.

To let the grant's holders pass without the other terms, say so. There are two
ways, and both emit a branch of their own beside the rest:

```demesne
permission view = (@scoped and @row(state, "open")) + via grant support @rls maps select
```

names the grant in the permission, and

```demesne
reach audit unscoped for select
```

declares it on the object for the operations it lists (see above; it needs a
grant with scope levels). An operation no such line names is bound by the
terms.

A grant named in a permission is refused where it would add nothing: on an
object with a level below the grant's, or where the reaching subject is
anchored at the grant's own level. There the grant already widens that level
for its holders and the permission's other terms bind them, so the term would
change no row. The whole-row pass cannot be stated on such an object.

A `pinned` borrow is refused on an object whose terms bind a grant's callers
this way, since such a caller's row need not hold the caller's own claim.

Before v5.0.0 a grant at an object's own lowest level, or reaching a level's
own table, passed without the permission's terms even when nothing said so.
Upgrading narrows those rules. Read every such object, and add
`+ via grant <name>` where the pass was meant: that permission then emits what
it did.

### Two directions over one edge

Documents are administered downward: a session at a folder reads the documents of
every folder beneath it. Templates are inherited upward: a folder reads the
templates of every folder above it and none of its children's. Both read the
same closure, with the columns swapped:

```demesne
grant descendants at folder via edge paths(ancestor_id, descendant_id) confers select
grant ancestors   at folder via edge paths(descendant_id, ancestor_id) named paths_up confers select
subject viewer { anchor folder; reach via grant descendants; identifies folder_id; roles none }

object template {
  table templates
  scoped estate > space > folder wildcard confers select
  reach descendants via ancestors for select
  permission view = @scoped @rls maps select
}
```

A grant's definers are named after its edge table. Two grants over one table
that emit different predicates must not share those names, so validation refuses
them until one is `named`. `reach <grant> via <other>` takes the subject's reach
through a different grant at the same level for the named operations, and the
reverse enumerator follows the same choice.

`via` takes a list, and the list may include the grant itself. An atlas is read
from the folder it is kept at, from every folder above it and from every folder
beneath:

```demesne
object atlas {
  table atlases
  scoped estate > space > folder wildcard confers select
  reach descendants via descendants, ancestors for select
  permission view = @scoped @rls maps select
  permission edit = @scoped @rls maps update
}
```

The folder term of the read becomes `folder_id IN (<descendants' set>) OR
folder_id IN (<ancestors' set>)` beside its own equality. The update names
neither grant, so it stays where the session stands. Each listed grant must be
an edge grant at the same level that confers the operations, and the reverse
enumerator lists the readers of every one.

This puts both directions into containment, for every term of the permission.
When the two directions must lead to different terms, such as everything
beneath but only public rows above, write them as closure relations instead, as
the next section does.

### A tree read in both directions

A reach puts the tree into containment, where it applies to every term of a
permission alike. A closure relation is a term, so one object can use both
directions and give each to different operations. A template is read by a
session standing at the folder it is kept at, at any folder above it, or at any
folder beneath it, which inherits it. It is written only from its own folder or
from above:

```demesne
closure paths(ancestor_id, descendant_id)

object template {
  table templates
  scoped estate > space
  relation beneath: member via closure paths(ancestor_id, descendant_id) on folder_id from claim folder_id missing allow
  relation above:   member via closure paths(descendant_id, ancestor_id) on folder_id from claim folder_id missing deny
  permission view   = @scoped             @rls maps select
  require view      = beneath + above + @row(folder_id, null)
  permission create = @scoped and beneath @rls maps insert
  permission edit   = @scoped and beneath @rls maps update
}
```

A closure relation names the closure's two columns, and the order is the
direction. The first column is the caller's side and the second is the row's.
Ancestor first, the caller's folder is the ancestor, so the relation reaches
rows at that folder and beneath it. Descendant first, it reaches rows at that
folder and above it. The closure holds each folder's pair with itself, so both
include the folder the caller stands at.

The `closure` declaration says which column is which. A relation whose columns
are not the declared pair, in one order or the other, is refused. Without a
declaration the first relation over the table fixes the edge, and later
relations are read against it the same way.

Over a declared closure each relation compiles to a set the statement computes
once:

```sql
folder_id IN (SELECT auth.paths_descendants(<claim>))   -- ancestor first
folder_id IN (SELECT auth.paths_ancestors(<claim>))     -- descendant first
```

Over an undeclared one it stays the per-row lookup
`auth.paths_reachable(<claim>, folder_id)`, with the arguments swapped for the
upward direction. Declaring the closure is how a spec moves to the set form.
`<closure>_reachable(ancestor, descendant)` is generated either way.

These functions answer only for the caller's own node. Each keeps its
argument, since the policy passes the claim, and returns nothing when the
argument is not the claim the relations over the closure read. A caller cannot
run one to list another node's tree. Code of your own that needs any node's
ancestors or descendants reads the closure table, under a role that may.

`missing allow` admits a caller that carries no folder claim, and `missing deny`
refuses one. Above, a session standing at the space, with no folder, reads and
writes every template in it. A row with a NULL `folder_id` is in neither set, so
the read's floor names it with `@row(folder_id, null)`, and no session standing
in a folder can write it.

#### The ordered path

```demesne
closure paths(ancestor_id, descendant_id) depth depth
```

`depth` names the closure column that holds how many edges separate a pair: 0
for a folder and itself, 1 for its parent. With it the compiler also emits
`<closure>_path(<node>)`, which returns the node's ancestors and the node
itself, root first, each with its depth. Code that folds what each level
declares into what the node is served reads the levels in that order. No
policy calls it and it answers for any node, so `EXECUTE` is revoked from
PUBLIC: grant it to the role that folds.

#### Maintenance from the declaration

```demesne
closure paths(ancestor_id, descendant_id)
  base folders(id, parent_id)
  scope space_id
  depth depth
```

`base` names the table the tree is kept in, with its id and parent columns. The
compiler emits one trigger function on it, `<closure>_maintain`, that keeps the
closure equal to the parent pointers through an insert, a change of parent and
a delete. It trusts the rows already there, so a closure adopted with rows in
it must already be right.

- `scope` names a column the base and the closure both carry, such as the
  tenant a tree belongs to. Every pair is written with its node's value, a
  parent must be in the same scope, and a row's scope cannot change once it is
  in the tree.
- `depth` is written on every pair.
- Every write that changes the closure first takes a transaction-level advisory
  lock, `pg_advisory_xact_lock(hashtext('<closure>'), hashtext(<scope>))`, or
  `(hashtext('<closure>'), 0)` with no scope. Moves in one scope run one at a
  time, and other scopes are not held up. Code that must read a stable tree,
  such as a check made before a move, takes the same key.
- A write that would corrupt the tree is refused with `check_violation` and a
  named constraint, which an application can map to its own error:
  `<closure>_acyclic` for a row made its own ancestor, `<closure>_parent_known`
  for a parent the closure does not hold in that scope, and
  `<closure>_scope_fixed` for a changed scope column. Insert a parent before
  its children. Within one statement that means listing it first.

#### The nearest declaration

Settings often inherit down a tree: a folder uses its own theme, or its
parent's, or the nearest one above that sets a colour. Folding that in the
application takes the path and one read per level. A `nearest` lookup answers
in one call:

```demesne
object theme {
  table themes
  scoped estate > space
  nearest theme_color(color text) via closure paths on folder_id
  permission view = @scoped @rls maps select
}
```

`theme_color(<node>)` returns `color` from the nearest row at or above the
node, counting only rows where the column is set. The closure must be declared
with `depth`. When the closure has a `scope` the object is also scoped by, a
row that names no node is the last resort for every node in its scope: above,
a theme with a NULL `folder_id` is the space's own.

The function takes a node and returns a column's value whatever the caller may
read, so `EXECUTE` is revoked from PUBLIC. Grant it to the roles that should
ask: a role your policies run as, if a policy calls it, or the owner of a
trigger that refuses a write against the inherited value.

`where <column> = "<value>"` after the node column counts only the rows whose
column holds the value, at every level and for the last resort alike:

```demesne
object skin {
  table skins
  scoped estate > space
  nearest live_skin(id text) via closure paths on folder_id where status = "live"
  permission view = @scoped @rls maps select
}

object banner {
  table banners
  scoped estate > space
  permission view = @scoped @rls maps select
  require view    = @claim("folder_id", null) + @nearest(live_skin, skin_id from claim folder_id)
}
```

`@nearest(<lookup>, <column> from claim <key>)` is true of a row whose column
equals what the lookup answers at the node the caller's claim names. Above, a
caller standing in a folder reads only the banners of the live skin that serves
that folder: the nearest one at or above it, else the space's own. It is
written only in a `require`, because it names nobody. Where nothing serves the
node, or the caller carries no such claim, the term is unknown and the floor
admits nothing, so say which callers stand outside it, as `@claim("folder_id",
null)` does here. The lookup is read live, once a statement, so a change of
the nearest row counts at once.

The lookup is not PUBLIC's, and a policy runs as the caller. So the term calls
`<lookup>_own(<node>)`, emitted only when a term asks for it, which answers at
the caller's own claimed node and at no other.

`named <name>` on the declaration replaces the closure's table name at the
front of every generated function and trigger. Use it when a function of the
default name already exists.

A relation may still carry `base` itself, as before, and then maintenance is the
plain form with no lock, depth, scope or refusal. A closure has one base: two
relations naming different ones, or a relation disagreeing with the
declaration, are refused.

`examples/tree.demesne` is the worked spec.

### Borrowing a predicate for an operation

A predicate-only permission compiles with no operation, so a bounded wildcard and
a grant that confers only `select` both take their strict form. A version history
table that borrows its document's reach would then read less than the document.
Naming the operation compiles the borrowed permission as that operation would:

```demesne
object version {
  table versions
  scoped estate > space
  relation reader: viewer via object template_reach->bound on template_id for select
  relation writer: viewer via object template_reach->bound on template_id
  permission view = @scoped and reader @rls maps select
  permission edit = @scoped and writer @rls maps update
}
```

This emits `template_reach_can_bound_for_select` beside `template_reach_can_bound`.
`for` applies only to a predicate-only permission; a permission that maps an
operation already has one.

### A borrow asked once a statement

A borrowed permission is a function call on the row's column, and Postgres runs
it for every row the statement reads. Each call parses the claims setting once,
as `jsonb`, and reads every claim from that one binding, reading an unset or
empty setting as no claims:

```demesne
relation open_space: member via object space->view on space_id
```

When the column is one the object is contained by, every row the policy admits
holds the same value there, the caller's claim, and the answer is the same for
all of them. `pinned` says so:

```demesne
object page {
  table pages
  scoped estate > space
  relation open_space: member via object space->view on space_id pinned
  permission view = @scoped and open_space @rls maps select
}
```

The call becomes `(SELECT auth.space_can_view(<space claim>))`, which Postgres
evaluates once for the statement. The rows admitted are the same, since the
containment term beside it already requires `space_id` to equal that claim.

The compiler accepts the marker only where that holds, and refuses it:

- on a column that is not one of the object's scope columns;
- on a `wildcard` or `exact` level, whose column may be NULL;
- on a level that a grant or a claim reach widens for the operation, since a
  row reached that way holds another value;
- inside a `require`, which is compiled outside the permission's containment.
  Borrow there without `pinned`.

### A policy borrows by the borrowed rows

When the borrowed permission is the whole of the other table's read rule, a
policy needs no definer to ask it: the caller may read the row exactly when the
caller may read the other table's row. The policy then reads that row itself,
under that table's own policies, named in the tables schema:

```sql
EXISTS (SELECT 1 FROM public.docs AS demesne_borrowed WHERE demesne_borrowed.id = notes.doc_id)
```

Postgres plans that read into the statement as a join, where a definer call
starts a plan of its own for every row. The answers are the same, since the
policies on `docs` are the borrowed permission and its `require`.

A policy borrows this way only when all of these hold, and calls
`<object>_can_<verb>` otherwise:

- the borrowed verb is the other object's one `@rls` permission that maps
  `select`, and the borrow names no operation or `for select`;
- the other object has no `admit` arm for `select`, since a borrow lends the
  permission without it while the table's policy holds it;
- no other object rules the same table, whose policies would then be more than
  the one permission;
- the borrow is not `pinned`, which is already asked once a statement.

A definer never borrows this way. It runs as its owner, past every policy, so
a read of the other table there would admit every row. A borrow inside a
definer, a point check or an export is always the definer call.

Two things follow. The caller reads the other table, so it needs `SELECT` on
that table's key, as it does to read the table at all. And a borrow definer
that only policies called is now called by no policy: it is emitted as
`revoked`, if a generated function still calls it, or not at all. Code of your
own that called `<object>_can_<verb>`, which was never `callable`, gets
`permission denied` or finds no function; read the other table's row under its
policy instead, or `export` the permission.

### Credential confinement, admit arms and exported permissions

An integration token belongs to no principal table. Its authority is its kind and
the folder it is confined to, carried as claims:

```demesne
object folder {
  table folders
  scoped estate > space
  relation confined:        robot via closure paths(ancestor_id, descendant_id) on id        from claim folder_id missing allow
  relation confined_parent: robot via closure paths(ancestor_id, descendant_id) on parent_id from claim folder_id missing allow
  relation member: person via grant folder_members(folder_id, principal_kind, principal_id, access)
  permission view   = @holds(folders:read) + member:read  @rls maps select
  permission create = @holds(folders:write)              @rls maps insert
  permission edit   = @holds(folders:write)              @rls maps update
  admit select, update = @kind("robot") and @within(estate) and @within(space) and confined
  admit insert         = @kind("robot") and @within(estate) and @within(space) and confined_parent
  export edit as folder_write_allowed(id text as check_folder_id, estate_id text as row_estate_id, space_id text as row_space_id)
}
```

`via closure ... from claim <key>` keys the closure on a claim instead of the
owner. `missing allow` treats a token with no folder claim as unconfined;
`missing deny` refuses it. With no `base`, on the relation or on a `closure`
declaration, the closure is yours to maintain and no trigger is emitted. A
claim-keyed closure names no principal, so a reverse enumerator refuses to
reverse it inside a permission.

`admit <ops> = <expression>` adds an arm to the table's policy for those
operations, contained like the permission. It is not part of the permission: a
`via object folder->view` borrow lends `view` without it, and the accessor
listing for `folders` lists people rather than tokens. The `Can<Verb>` point
checks and exports do include it, because they answer for the table.

`export <verb> as <name>(<column> <type> [as <parameter>], ...)` emits the
operation's whole predicate (the permission, its admit arms and its `require`)
as a boolean function over parameters in place of the row's columns. A
hand-written move function can then ask whether the caller may write the folder
at its destination with the same predicate the policy enforces, rather than a
second copy of it. Every row column the predicate reads must be bound.

## A spec in several files

A spec can be split into files, given in order:

```sh
demesne validate core.demesne extra.demesne
```

The files compile as one model, as if each file's text ran on from the file
before it, so a spec split into files emits what the same text emits as one
file. Each file may refer to what the files before it declare, and never to what
a later file declares. The files are applied in order: the spec made of a file
and the files before it, its prefix, is what a database holds once the files up
to it are applied, so every prefix has to validate on its own.

A finding names its file, as in `extra.demesne:12: permission note.view
references unknown relation "nobody"`. A finding that belongs to no line names
the last file of the prefix it was found in. A spec in one file still reports
`line 12: …`.

`--file` prints one file's share of the SQL:

```sh
demesne emit core.demesne extra.demesne --file core.demesne  > core.sql
demesne emit core.demesne extra.demesne --file extra.demesne > extra.sql
```

A file's share is what its prefix creates that the prefix before it does not,
or creates differently, followed by the drops of what the prefix before it
creates and this prefix no longer does. The first file's share is its whole SQL.
Applied in order, the shares leave the database holding what the whole spec's
SQL creates. When a later file changes something an earlier file created, the
later file writes it again: a `@store_manage` dispatch gains its arm in the
file that adds an object to the grant table, and its `CREATE OR REPLACE`
replaces the earlier body; a policy a later subject's reach widens is written
again with it.

`--file` takes the emit kinds `all`, `manifest` and `migrate`. The manifest is
the prefix's: what the database holds once the files up to the one named are
applied, which is what the next `migrate` of that file compares with. Every
other kind, and `--target ts` or `--target go` with it, covers the files given, so a build that
ships fewer files passes fewer.

### `replace`

A later file may write `replace` before a declaration. It takes the place of the
earlier files' declaration of the same kind and name:

```demesne
replace grant support at tenant via edge support_grants(holder_id, tenant_id) active ended_at
```

Any declaration can be replaced: an object, a subject, a grant, a vocabulary, a
rolestore, a template, an external predicate, a `procedures`, `ungoverned` or
`fieldscopes` block, and the declarations a spec makes once (`topology`,
`claims`, `definers`, `tables` and `identifiers`). A replacement needs an
earlier declaration to replace, so a spec in one file refuses `replace`. Without
it, a later file can't declare again what the spec declares once, or an external
predicate an earlier file declares.

From Rust, `demesne_syntax::parse_files` compiles the files into `SpecFiles`,
whose `prefix(k)` and `spec()` are ordinary specs, and
`demesne_emit_sql::validate_files`, `file_sql` and `file_migration` validate and
emit them. A build script adds files with `Builder::spec`. The compiler's
WebAssembly build has `diagnostics_files`, and `@foir/demesne` runs the
TypeScript emitted for the files given like any other.

## What it is not

Demesne is not general-purpose ReBAC, and not a Zanzibar- or Permify-style Check
service. The graph reachability you express compiles to inline sargable
predicates, SECURITY DEFINER `EXISTS` checks, and an opt-in closure index — all in
Postgres, all on the query's own plan. If you need a standalone authorization
service that evaluates relations at request time across heterogeneous stores,
that's a different tool. Demesne's bet is that enforcement compiled into your
database is worth the constraint.
