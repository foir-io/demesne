import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { Client } from "pg";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { mintClaimsFor, sessionSetupSQL, checkSQL, checkEditSQL } from "@foir/demesne";
import { claims, appSurface } from "../generated/floors/projection.js";
import { pgCtlAvailable, startCluster, type Cluster } from "../src/pg.js";

const haverun = pgCtlAvailable();
const suite = haverun ? describe : describe.skip;

const sqlFile = (rel: string) => readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");

suite("a composition in a require: the floor is met by whoever a row the table names admits", () => {
  let cluster: Cluster;
  let client: Client;
  const doc = appSurface.find((o) => o.object === "doc")!;
  const ids = ["routed", "between", "anns_end", "hop", "hop_mid", "hop_end", "loop"];
  const readByAnn = ["anns_end", "hop_end", "hop_mid", "routed"];

  beforeAll(async () => {
    cluster = startCluster();
    client = new Client({ host: cluster.socketDir, user: "postgres", database: "postgres" });
    await client.connect();

    await client.query(sqlFile("../sql/floors-schema.sql"));
    await client.query(sqlFile("../generated/floors/policies.sql"));

    await client.query(`
      INSERT INTO docs (id, estate_id, owner_id, shared_id) VALUES
        ('routed', 'e1', 'bob', 'ann'), ('between', 'e1', 'bob', NULL), ('anns_end', 'e1', 'ann', NULL),
        ('hop', 'e1', 'bob', 'ann'), ('hop_mid', 'e1', 'bob', 'ann'), ('hop_end', 'e1', 'ann', NULL),
        ('loop', 'e1', 'bob', 'ann');
      INSERT INTO doc_follows (child_id, parent_id) VALUES
        ('routed', 'between'), ('between', 'anns_end'), ('routed', 'anns_end'),
        ('hop', 'hop_mid'), ('hop_mid', 'hop_end'),
        ('loop', 'loop');
    `);
  });

  afterAll(async () => {
    await client?.end();
    cluster?.stop();
  });

  async function asMember<T>(sub: string, fn: () => Promise<T>): Promise<T> {
    const minted = mintClaimsFor(claims, { subject: "member", id: sub, scopes: { estate: "e1" } });
    const [setRole, setClaims] = sessionSetupSQL(claims, true);
    await client.query("BEGIN");
    try {
      await client.query(setRole);
      await client.query(setClaims, [minted]);
      return await fn();
    } finally {
      await client.query("ROLLBACK");
    }
  }

  const read = (sub: string) =>
    asMember(sub, async () => (await client.query("SELECT id FROM docs ORDER BY id")).rows.map((r) => r.id as string));

  const decided = (sub: string, sql: string) =>
    asMember(sub, async () => {
      const yes: string[] = [];
      for (const id of ids) {
        if ((await client.query(sql, [id])).rows[0].exists as boolean) yes.push(id);
      }
      return yes.sort();
    });

  it("ann reads routed through anns_end, a row the table names for it, though between does not admit ann", async () => {
    expect(await read("ann")).toEqual(readByAnn);
  });

  it("ann does not read hop: the table names only hop_mid for it, and hop_mid, reached, meets its floor only by its owner", async () => {
    expect(await read("ann")).not.toContain("hop");
    expect(await read("ann")).toContain("hop_mid");
  });

  it("a row that follows itself admits no one its other arms don't", async () => {
    expect(await read("ann")).not.toContain("loop");
    expect(await read("bob")).toContain("loop");
  });

  it("the app surface answers as the policies do, for view and for edit", async () => {
    for (const sub of ["ann", "bob", "cat"]) {
      const rows = await read(sub);
      expect(await decided(sub, checkSQL(doc))).toEqual(rows);
      expect(await decided(sub, checkEditSQL(doc))).toEqual(rows);
    }
  });

  it("MUTATION — dropping the restrictive policy lets ann read every row shared with ann", async () => {
    await client.query("DROP POLICY docs_select_require ON public.docs");
    try {
      expect(await read("ann")).toEqual(["anns_end", "hop", "hop_end", "hop_mid", "loop", "routed"]);
    } finally {
      await client.query(sqlFile("../generated/floors/policies.sql"));
    }
    expect(await read("ann")).toEqual(readByAnn);
  });
});
