package example

import (
	"context"
	"database/sql"
	"slices"
	"testing"

	demesne "github.com/foir-io/demesne/go"
	"github.com/foir-io/demesne/go/example/floors"
)

func TestARequirementThroughACompositionAnswersAsLiveRLSDoes(t *testing.T) {
	db := postgres(t)
	apply(t, db, app+"sql/floors-schema.sql", app+"generated/floors/policies.sql")
	if _, err := db.Exec(`INSERT INTO docs (id, estate_id, owner_id, shared_id) VALUES
		('routed', 'e1', 'bob', 'ann'), ('between', 'e1', 'bob', NULL), ('anns_end', 'e1', 'ann', NULL),
		('hop', 'e1', 'bob', 'ann'), ('hop_mid', 'e1', 'bob', 'ann'), ('hop_end', 'e1', 'ann', NULL),
		('loop', 'e1', 'bob', 'ann');
		INSERT INTO doc_follows (child_id, parent_id) VALUES
		('routed', 'between'), ('between', 'anns_end'), ('routed', 'anns_end'),
		('hop', 'hop_mid'), ('hop_mid', 'hop_end'),
		('loop', 'loop')`); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	r, err := demesne.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx)
	s := floors.New(r)
	ids := []string{"anns_end", "between", "hop", "hop_end", "hop_mid", "loop", "routed"}
	as := func(t *testing.T, sub string, fn func(tx *sql.Tx, q demesne.Querier)) {
		t.Helper()
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		minted, err := s.Mint(ctx, floors.Claims{EstateID: "e1", Sub: sub})
		if err != nil {
			t.Fatal(err)
		}
		setup := floors.SessionSetupSQL(true)
		if _, err := tx.ExecContext(ctx, setup[0]); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, setup[1], minted); err != nil {
			t.Fatal(err)
		}
		fn(tx, demesne.FromSQL(tx))
	}
	read := func(t *testing.T, tx *sql.Tx) []string {
		t.Helper()
		got, err := demesne.QueryIDs(ctx, demesne.FromSQL(tx), "SELECT id FROM docs ORDER BY id")
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	t.Run("the requirement is met by whoever a row the table names admits, each reached row judged with the composition cut", func(t *testing.T) {
		for sub, want := range map[string][]string{
			"ann": {"anns_end", "hop_end", "hop_mid", "routed"},
			"bob": {"between", "hop", "hop_mid", "loop", "routed"},
			"cat": nil,
		} {
			as(t, sub, func(tx *sql.Tx, _ demesne.Querier) {
				if got := read(t, tx); !slices.Equal(got, want) {
					t.Errorf("%s reads %v, want %v", sub, got, want)
				}
			})
		}
	})

	t.Run("CanView and CanEdit answer as the policies do for every caller and row", func(t *testing.T) {
		outcomes := map[floors.Decision]bool{}
		for _, sub := range []string{"ann", "bob", "cat"} {
			as(t, sub, func(tx *sql.Tx, q demesne.Querier) {
				rows := read(t, tx)
				for _, id := range ids {
					want := floors.Deny
					if slices.Contains(rows, id) {
						want = floors.Allow
					}
					outcomes[want] = true
					if got, err := s.Doc.CanView(ctx, q, id); err != nil || got != want {
						t.Errorf("%s CanView %s: got %s, %v; want %s", sub, id, got, err, want)
					}
					if got, err := s.Doc.CanEdit(ctx, q, id); err != nil || got != want {
						t.Errorf("%s CanEdit %s: got %s, %v; want %s", sub, id, got, err, want)
					}
				}
			})
		}
		if len(outcomes) != 2 {
			t.Errorf("the grid holds only %v", outcomes)
		}
	})
}
