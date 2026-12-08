use crate::{Execute, Sql};
use demesne_model::SpecExt;
use demesne_runtime::quote_literal;
use demesne_syntax::{Changelog, OwnerKind, Repr};
use std::collections::HashSet;
use std::fmt::Write as _;

fn written_check(changelog: &str, table: &str, indent: &str, event: [&str; 5]) -> String {
    let [rel, resource, kind, principal, op] = event;
    format!(
        "{indent}IF NOT EXISTS (SELECT 1 FROM {changelog} WHERE txid = pg_current_xact_id() AND rel = {rel} AND resource_id = ({resource})::text AND principal_kind = {kind} AND principal_id = ({principal})::text AND op = {op}) THEN\n{indent}  RAISE EXCEPTION {} USING ERRCODE = 'check_violation', CONSTRAINT = {}, TABLE = {};\n{indent}END IF;\n",
        quote_literal(&format!("a change to {table} was committed without its row in the access changelog")),
        quote_literal(&format!("{table}_changelog_written")),
        quote_literal(table)
    )
}

fn checking_function(name: &str, body: &str) -> String {
    format!(
        "CREATE OR REPLACE FUNCTION {name}()\nRETURNS trigger\nLANGUAGE plpgsql\nSECURITY DEFINER\nSET search_path = pg_catalog, public, pg_temp\nAS $$\nBEGIN\n{body}  RETURN NULL;\nEND;\n$$;\n{}",
        Execute::Public.statement(name, "")
    )
}

pub const CHANGELOG_CHANNEL: &str = "demesne_authz_changelog";

fn or_default<'a>(s: &'a str, d: &'a str) -> &'a str {
    if s.is_empty() { d } else { s }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChangelogTrigger {
    pub schema: String,
    pub table_schema: String,
    pub changelog: String,
    pub table: String,
    pub record_col: String,
    pub kind_col: String,
    pub principal_col: String,
    pub discrim_col: String,
    pub checked: bool,
}

impl ChangelogTrigger {
    fn fn_name(&self) -> String {
        format!("{}.{}_changelog", or_default(&self.schema, "auth"), self.table)
    }

    fn rel_expr(&self, row_var: &str) -> String {
        if !self.discrim_col.is_empty() {
            return format!("{row_var}.{}", self.discrim_col);
        }
        quote_literal(&self.table)
    }

    fn checking_sql(&self) -> String {
        let event = |row: &str, op: &str| {
            let (rel, rc, kc, pc) =
                (self.rel_expr(row), format!("{row}.{}", self.record_col), format!("{row}.{}", self.kind_col), format!("{row}.{}", self.principal_col));
            written_check(&self.changelog, &self.table, "    ", [&rel, &rc, &kc, &pc, op])
        };
        let body = format!("  IF (TG_OP = 'INSERT') THEN\n{}  ELSIF (TG_OP = 'DELETE') THEN\n{}  END IF;\n", event("NEW", "'grant'"), event("OLD", "'revoke'"));
        checking_function(&self.fn_name(), &body)
    }

    #[must_use]
    pub fn function_sql(&self) -> String {
        if self.checked {
            return self.checking_sql();
        }
        let f = self.fn_name();
        let create = format!(
            r"CREATE OR REPLACE FUNCTION {f}()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  IF (TG_OP = 'INSERT') THEN
    INSERT INTO {cl} (rel, resource_id, principal_kind, principal_id, op)
      VALUES ({new_rel}, NEW.{rc}, NEW.{kc}, NEW.{pc}, 'grant');
    PERFORM pg_notify({ch}, json_build_object('rel', {new_rel}, 'resource_id', NEW.{rc}, 'principal_kind', NEW.{kc}, 'principal_id', NEW.{pc}, 'op', 'grant')::text);
    RETURN NEW;
  ELSIF (TG_OP = 'DELETE') THEN
    INSERT INTO {cl} (rel, resource_id, principal_kind, principal_id, op)
      VALUES ({old_rel}, OLD.{rc}, OLD.{kc}, OLD.{pc}, 'revoke');
    PERFORM pg_notify({ch}, json_build_object('rel', {old_rel}, 'resource_id', OLD.{rc}, 'principal_kind', OLD.{kc}, 'principal_id', OLD.{pc}, 'op', 'revoke')::text);
    RETURN OLD;
  END IF;
  RETURN NULL;
END;
$$;",
            cl = self.changelog,
            new_rel = self.rel_expr("NEW"),
            rc = self.record_col,
            kc = self.kind_col,
            pc = self.principal_col,
            old_rel = self.rel_expr("OLD"),
            ch = quote_literal(CHANGELOG_CHANNEL)
        );
        format!("{create}\n{}", Execute::Public.statement(&f, ""))
    }

    #[must_use]
    pub fn trigger_sql(&self) -> String {
        let name = format!("{}_changelog", self.table);
        let ts = or_default(&self.table_schema, "public");
        if self.checked {
            return format!(
                "DROP TRIGGER IF EXISTS {name} ON {ts}.{t};\nCREATE CONSTRAINT TRIGGER {name} AFTER INSERT OR DELETE ON {ts}.{t} DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION {f}();\n",
                t = self.table,
                f = self.fn_name()
            );
        }
        format!(
            "DROP TRIGGER IF EXISTS {name} ON {ts}.{t};\nCREATE TRIGGER {name} AFTER INSERT OR DELETE ON {ts}.{t} FOR EACH ROW EXECUTE FUNCTION {f}();\n",
            t = self.table,
            f = self.fn_name()
        )
    }
}

/// Where the principal kind an owner's changelog row carries comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrackedKind {
    /// A column of the row.
    Column(String),
    /// A subject type, written as a literal.
    Subject(String),
}

/// The owner a changelog trigger records: the column of its id and where its kind comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedOwner {
    /// The column that holds the owner's id.
    pub id_col: String,
    /// Where the owner's principal kind comes from.
    pub kind: TrackedKind,
}

impl TrackedOwner {
    fn kind_of(&self, row: &str) -> String {
        match &self.kind {
            TrackedKind::Column(col) => format!("COALESCE({row}.{col}, '')"),
            TrackedKind::Subject(subject) => quote_literal(subject),
        }
    }

    fn changed(&self) -> String {
        let id = &self.id_col;
        match &self.kind {
            TrackedKind::Column(kind) => format!("(OLD.{id} IS DISTINCT FROM NEW.{id}) OR (OLD.{kind} IS DISTINCT FROM NEW.{kind})"),
            TrackedKind::Subject(_) => format!("OLD.{id} IS DISTINCT FROM NEW.{id}"),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObjectChangelogTrigger {
    pub schema: String,
    pub table_schema: String,
    pub changelog: String,
    pub table: String,
    pub rel: String,
    pub pk: String,
    pub owner: Option<TrackedOwner>,
    pub mode_col: String,
    pub checked: bool,
}

impl ObjectChangelogTrigger {
    fn fn_name(&self) -> String {
        format!("{}.{}_obj_changelog", or_default(&self.schema, "auth"), self.table)
    }

    fn tracked_cols(&self) -> Vec<String> {
        let mut cols = Vec::new();
        if let Some(owner) = &self.owner {
            cols.push(owner.id_col.clone());
            if let TrackedKind::Column(kind) = &owner.kind {
                cols.push(kind.clone());
            }
        }
        if !self.mode_col.is_empty() {
            cols.push(self.mode_col.clone());
        }
        cols
    }

    fn checking_sql(&self) -> String {
        let rel = quote_literal(&self.rel);
        let resource = format!("NEW.{}", self.pk);
        let check =
            |indent: &str, kind: &str, principal: &str, op: &str| written_check(&self.changelog, &self.table, indent, [&rel, &resource, kind, principal, op]);
        let mut body = String::new();
        if let Some(owner) = &self.owner {
            let id = &owner.id_col;
            writeln!(body, "  IF {} THEN", owner.changed()).expect("fmt::Write for String never fails");
            for (row, op) in [("OLD", "'revoke'"), ("NEW", "'grant'")] {
                writeln!(body, "    IF {row}.{id} IS NOT NULL THEN").expect("fmt::Write for String never fails");
                body.push_str(&check("      ", &owner.kind_of(row), &format!("{row}.{id}"), op));
                body.push_str("    END IF;\n");
            }
            body.push_str("  END IF;\n");
        }
        if !self.mode_col.is_empty() {
            let m = &self.mode_col;
            writeln!(body, "  IF (OLD.{m} IS DISTINCT FROM NEW.{m}) THEN").expect("fmt::Write for String never fails");
            body.push_str(&check("    ", "''", "''", "'visibility'"));
            body.push_str("  END IF;\n");
        }
        checking_function(&self.fn_name(), &body)
    }

    #[must_use]
    pub fn function_sql(&self) -> String {
        if self.checked {
            return self.checking_sql();
        }
        let cols = "(rel, resource_id, principal_kind, principal_id, op)";
        let (cl, rel, pk, ch) = (&self.changelog, quote_literal(&self.rel), &self.pk, quote_literal(CHANGELOG_CHANNEL));
        let mut body = String::new();
        if let Some(owner) = &self.owner {
            let id = &owner.id_col;
            let (was, now) = (owner.kind_of("OLD"), owner.kind_of("NEW"));
            writeln!(body, "  IF {} THEN", owner.changed()).expect("fmt::Write for String never fails");
            writeln!(body, "    IF OLD.{id} IS NOT NULL THEN").expect("fmt::Write for String never fails");
            writeln!(body, "      INSERT INTO {cl} {cols}").expect("fmt::Write for String never fails");
            writeln!(body, "        VALUES ({rel}, NEW.{pk}, {was}, OLD.{id}, 'revoke');").expect("fmt::Write for String never fails");
            writeln!(body,
                "      PERFORM pg_notify({ch}, json_build_object('rel', {rel}, 'resource_id', NEW.{pk}, 'principal_kind', {was}, 'principal_id', OLD.{id}, 'op', 'revoke')::text);"
            ).expect("fmt::Write for String never fails");
            body.push_str("    END IF;\n");
            writeln!(body, "    IF NEW.{id} IS NOT NULL THEN").expect("fmt::Write for String never fails");
            writeln!(body, "      INSERT INTO {cl} {cols}").expect("fmt::Write for String never fails");
            writeln!(body, "        VALUES ({rel}, NEW.{pk}, {now}, NEW.{id}, 'grant');").expect("fmt::Write for String never fails");
            writeln!(body,
                "      PERFORM pg_notify({ch}, json_build_object('rel', {rel}, 'resource_id', NEW.{pk}, 'principal_kind', {now}, 'principal_id', NEW.{id}, 'op', 'grant')::text);"
            ).expect("fmt::Write for String never fails");
            body.push_str("    END IF;\n");
            body.push_str("  END IF;\n");
        }
        if !self.mode_col.is_empty() {
            let m = &self.mode_col;
            writeln!(body, "  IF (OLD.{m} IS DISTINCT FROM NEW.{m}) THEN").expect("fmt::Write for String never fails");
            writeln!(body, "    INSERT INTO {cl} {cols}").expect("fmt::Write for String never fails");
            writeln!(body, "      VALUES ({rel}, NEW.{pk}, '', '', 'visibility');").expect("fmt::Write for String never fails");
            writeln!(body,
                "    PERFORM pg_notify({ch}, json_build_object('rel', {rel}, 'resource_id', NEW.{pk}, 'principal_kind', '', 'principal_id', '', 'op', 'visibility')::text);"
            ).expect("fmt::Write for String never fails");
            body.push_str("  END IF;\n");
        }
        let f = self.fn_name();
        format!(
            "CREATE OR REPLACE FUNCTION {f}()\nRETURNS trigger\nLANGUAGE plpgsql\nSECURITY DEFINER\nSET search_path = pg_catalog, public, pg_temp\nAS $$\nBEGIN\n{body}  RETURN NEW;\nEND;\n$$;\n{}",
            Execute::Public.statement(&f, "")
        )
    }

    #[must_use]
    pub fn trigger_sql(&self) -> String {
        let name = format!("{}_obj_changelog", self.table);
        let ts = or_default(&self.table_schema, "public");
        let (kind, timing) = if self.checked { ("CONSTRAINT TRIGGER", " DEFERRABLE INITIALLY DEFERRED") } else { ("TRIGGER", "") };
        format!(
            "DROP TRIGGER IF EXISTS {name} ON {ts}.{t};\nCREATE {kind} {name} AFTER UPDATE OF {cols} ON {ts}.{t}{timing} FOR EACH ROW EXECUTE FUNCTION {f}();\n",
            t = self.table,
            cols = self.tracked_cols().join(", "),
            f = self.fn_name()
        )
    }
}

impl Sql<'_> {
    fn changelog_checked(&self) -> bool {
        self.s.changelog == Some(Changelog::Checked)
    }

    fn changelog_table(&self) -> String {
        format!("{}._authz_changelog", self.s.definer_schema())
    }

    #[must_use]
    pub fn changelog_table_sql(&self) -> String {
        let t = self.changelog_table();
        let txid = if self.s.has_async() || self.changelog_checked() { ",\n  txid xid8 NOT NULL DEFAULT pg_current_xact_id()" } else { "" };
        let mut base = format!(
            "CREATE TABLE IF NOT EXISTS {t} (\n  seq bigserial PRIMARY KEY,\n  rel text NOT NULL,\n  resource_id text NOT NULL,\n  principal_kind text NOT NULL,\n  principal_id text NOT NULL,\n  op text NOT NULL,\n  at timestamptz NOT NULL DEFAULT now(){txid}\n);\nCREATE INDEX IF NOT EXISTS _authz_changelog_seq_idx ON {t} (seq);\nCREATE INDEX IF NOT EXISTS _authz_changelog_principal_idx ON {t} (principal_kind, principal_id);\n"
        );
        if self.changelog_checked() {
            writeln!(base, "ALTER TABLE {t} ADD COLUMN IF NOT EXISTS txid xid8 NOT NULL DEFAULT pg_current_xact_id();")
                .expect("fmt::Write for String never fails");
        }
        if self.s.has_async() || self.changelog_checked() {
            writeln!(base, "CREATE INDEX IF NOT EXISTS _authz_changelog_rel_txid_idx ON {t} (rel, txid);").expect("fmt::Write for String never fails");
        }
        base
    }

    #[must_use]
    pub fn emit_changelog_triggers(&self) -> Vec<ChangelogTrigger> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for (_, r) in self.s.relations() {
            let Repr::Grant(g) = &r.repr else { continue };
            if !g.tracked || !seen.insert(g.table.clone()) {
                continue;
            }
            out.push(ChangelogTrigger {
                schema: self.s.definer_schema().into(),
                table_schema: self.s.table_schema().into(),
                changelog: self.changelog_table(),
                table: g.table.clone(),
                record_col: g.record_col.clone(),
                kind_col: g.kind_col.clone(),
                principal_col: g.principal_col.clone(),
                discrim_col: g.discrim_col.clone().unwrap_or_default(),
                checked: self.changelog_checked(),
            });
        }
        out.sort_by(|a, b| a.table.cmp(&b.table));
        out
    }

    #[must_use]
    pub fn emit_object_changelog_triggers(&self) -> Vec<ObjectChangelogTrigger> {
        let mut out = Vec::new();
        for obj in &self.s.objects {
            if obj.track_owner.is_none() && !obj.track_visibility {
                continue;
            }
            let mut t = ObjectChangelogTrigger {
                schema: self.s.definer_schema().into(),
                table_schema: self.s.table_schema().into(),
                changelog: self.changelog_table(),
                table: obj.table.clone(),
                rel: obj.name.clone(),
                pk: obj.pk().into(),
                checked: self.changelog_checked(),
                ..Default::default()
            };
            t.owner = obj.owner_changelog().map(|owner| TrackedOwner {
                id_col: owner.id.into(),
                kind: match owner.kind {
                    OwnerKind::Column(col) => TrackedKind::Column(col.into()),
                    OwnerKind::Subject(subject) => TrackedKind::Subject(subject.into()),
                },
            });
            if obj.track_visibility
                && let Some(m) = obj.mode_changelog_col()
            {
                t.mode_col = m.into();
            }
            out.push(t);
        }
        out.sort_by(|a, b| (&a.table, &a.rel).cmp(&(&b.table, &b.rel)));
        out
    }

    #[must_use]
    pub fn changelog_sql(&self) -> String {
        let grant_trigs = self.emit_changelog_triggers();
        let obj_trigs = self.emit_object_changelog_triggers();
        if grant_trigs.is_empty() && obj_trigs.is_empty() {
            return String::new();
        }
        let mut b = String::from(
            "-- ===== Authz changelog (via grant ... tracked + track owner/visibility) =====\n-- An ordered (seq = zookie) feed of grant/revoke + owner/visibility events on the\n-- tracked stores/objects — the source a consumer Watches to react to access changes\n-- (WS5 realtime force-drop). It never feeds the RLS floor (the WS4 fail-closed asymmetry).\n\n",
        );
        b.push_str(&self.changelog_table_sql());
        b.push('\n');
        for c in &grant_trigs {
            b.push_str(&c.function_sql());
            b.push_str("\n\n");
            b.push_str(&c.trigger_sql());
            b.push('\n');
        }
        for c in &obj_trigs {
            b.push_str(&c.function_sql());
            b.push_str("\n\n");
            b.push_str(&c.trigger_sql());
            b.push('\n');
        }
        b
    }
}
