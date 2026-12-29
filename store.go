package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrations embed.FS
var db *pgxpool.Pool

func transaction(ctx context.Context, f func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if _, e := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(810044)"); e != nil {
			return e
		}
		return f(tx)
	})
}
func migrate(ctx context.Context) error {
	return transaction(ctx, func(tx pgx.Tx) error {
		if _, e := tx.Exec(ctx, "CREATE TABLE IF NOT EXISTS schema_versions(version int PRIMARY KEY)"); e != nil {
			return e
		}
		var n int
		if e := tx.QueryRow(ctx, "SELECT coalesce(max(version),0) FROM schema_versions").Scan(&n); e != nil {
			return e
		}
		files, _ := migrations.ReadDir("migrations")
		if n > len(files) {
			return errors.New("schema newer than application")
		}
		for i, file := range files[n:] {
			sql, e := migrations.ReadFile("migrations/" + file.Name())
			if e != nil {
				return e
			}
			if _, e = tx.Exec(ctx, string(sql)); e != nil {
				return e
			}
			if file.Name() == "007.sql" {
				if e = backfillGaps(ctx, tx); e != nil {
					return e
				}
			}
			if _, e = tx.Exec(ctx, "INSERT INTO schema_versions VALUES($1)", n+i+1); e != nil {
				return e
			}
		}
		return nil
	})
}

type submission struct {
	Project, Release, Group, Source, Environment, Host, Image, Platform, Kind string
	Observed                                                                  time.Time
}
type receipt struct {
	Job       int64 `json:"job"`
	Document  int64 `json:"document"`
	Revision  int   `json:"revision"`
	Duplicate bool  `json:"duplicate"`
}

func store(ctx context.Context, tx pgx.Tx, s submission, hash string, b []byte, inv *inventory, r *receipt) error {
	if _, e := tx.Exec(ctx, "INSERT INTO projects(project,group_name) VALUES($1,$2) ON CONFLICT DO NOTHING", s.Project, s.Group); e != nil {
		return e
	}
	if _, e := tx.Exec(ctx, "INSERT INTO releases(project,release) VALUES($1,$2) ON CONFLICT DO NOTHING", s.Project, s.Release); e != nil {
		return e
	}
	e := tx.QueryRow(ctx, "SELECT id,revision FROM documents WHERE project=$1 AND release=$2 AND sha256=$3", s.Project, s.Release, hash).Scan(&r.Document, &r.Revision)
	r.Duplicate = e == nil
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return e
	}
	if !r.Duplicate {
		e = tx.QueryRow(ctx, `INSERT INTO documents(project,release,revision,sha256,format,serial,identifier,generated,tools,components,relationships,gaps,raw)
 SELECT $1,$2,coalesce(max(revision),0)+1,$3,$4,$5,$6,nullif($7,'')::timestamptz,$8,$9,$10,$11,$12 FROM documents WHERE project=$1 AND release=$2 RETURNING id,revision`, s.Project, s.Release, hash, inv.Format, inv.Serial, inv.Identifier, inv.Generated, inv.Tools, len(inv.Items), len(inv.Edges), inv.Gaps, b).Scan(&r.Document, &r.Revision)
		if e != nil {
			return e
		}
		if e = insertItems(ctx, tx, r.Document, inv); e != nil {
			return e
		}
		if e = storeGaps(ctx, tx, r.Document, inv.GapDetails); e != nil {
			return e
		}
		if e = declarations(ctx, tx, r.Document, inv); e != nil {
			return e
		}
		// New documents have no planner statistics until autovacuum runs. A large
		// import can otherwise turn the child lookup into a full scan per edge.
		if len(inv.Items) >= 1000 || len(inv.Edges) >= 1000 {
			if _, e = tx.Exec(ctx, "ANALYZE occurrences, edges, declarations"); e != nil {
				return e
			}
		}
		if e = rematch(ctx, tx); e != nil {
			return e
		}
		if e = recordChanges(ctx, tx, r.Document); e != nil {
			return e
		}
	}
	if s.Source != "" {
		if _, e = tx.Exec(ctx, "INSERT INTO environments VALUES($1) ON CONFLICT DO NOTHING", s.Environment); e != nil {
			return e
		}
		if _, e = tx.Exec(ctx, "INSERT INTO observations VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING", r.Document, s.Source, s.Environment, s.Host, s.Image, s.Platform, s.Observed, s.Kind); e != nil {
			return e
		}
	}
	_, e = tx.Exec(ctx, "UPDATE jobs SET state='success',finished=clock_timestamp(),document=$2 WHERE id=$1", r.Job, r.Document)
	return e
}
func insertItems(ctx context.Context, tx pgx.Tx, id int64, inv *inventory) error {
	_, e := tx.Exec(ctx, `CREATE TEMP TABLE stage(ref text,name text,identity text,version text,ecosystem text,attrs jsonb,depth int,parent text) ON COMMIT DROP`)
	if e != nil {
		return e
	}
	_, e = tx.CopyFrom(ctx, pgx.Identifier{"stage"}, []string{"ref", "name", "identity", "version", "ecosystem", "attrs", "depth", "parent"}, pgx.CopyFromSlice(len(inv.Items), func(i int) ([]any, error) {
		o := inv.Items[i]
		attrs, e := json.Marshal(o)
		return []any{o.Ref, o.Name, o.Identity, o.Version, o.Ecosystem, attrs, o.Depth, o.Parent}, e
	}))
	if e != nil {
		return e
	}
	_, e = tx.Exec(ctx, `ANALYZE stage;
 INSERT INTO identities SELECT DISTINCT identity,ecosystem FROM stage ON CONFLICT DO NOTHING;
 INSERT INTO versions(identity,version) SELECT DISTINCT identity,version FROM stage ON CONFLICT DO NOTHING;`)
	if e != nil {
		return e
	}
	_, e = tx.Exec(ctx, `INSERT INTO occurrences SELECT $1,ref,id,name,attrs->>'PURL',attrs->>'Supplier',attrs->>'Publisher',attrs->>'CPE',attrs->>'Kind',attrs->>'Scope',attrs->>'Source',attrs->'Hashes',attrs->'External',depth,parent FROM stage JOIN versions USING(identity,version)`, id)
	if e != nil {
		return e
	}
	_, e = tx.CopyFrom(ctx, pgx.Identifier{"edges"}, []string{"document", "parent", "child"}, pgx.CopyFromSlice(len(inv.Edges), func(i int) ([]any, error) { a := inv.Edges[i]; return []any{id, a.From, a.To}, nil }))
	return e
}

func storeGaps(ctx context.Context, tx pgx.Tx, id int64, counts map[gap]int) error {
	if len(counts) == 0 {
		return nil
	}
	rows := make([][]any, 0, len(counts))
	for g, count := range counts {
		rows = append(rows, []any{id, g.Ref, g.Reason, count})
	}
	_, err := tx.CopyFrom(ctx, pgx.Identifier{"import_gaps"}, []string{"document", "ref", "reason", "amount"}, pgx.CopyFromRows(rows))
	return err
}

// Earlier imports stored only a count. Reuse the bounded parser one document at a time.
func backfillGaps(ctx context.Context, tx pgx.Tx) error {
	var id int64
	for {
		var raw []byte
		var count int
		var hash string
		err := tx.QueryRow(ctx, `SELECT id,gaps,sha256,CASE WHEN octet_length(raw)<=$2 THEN raw END
 FROM documents WHERE id>$1 AND gaps>0 ORDER BY id LIMIT 1`, id, maxBytes).Scan(&id, &count, &hash, &raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		c, cancel := context.WithTimeout(ctx, timeout)
		inv, err := parse(c, raw, hash, maxItems, maxEdges)
		cancel()
		if err == nil && inv.Gaps == count {
			err = storeGaps(ctx, tx, id, inv.GapDetails)
		} else {
			_, err = tx.Exec(ctx, "INSERT INTO import_gaps VALUES($1,'','Historical detail unavailable',$2)", id, count)
		}
		if err != nil {
			return err
		}
	}
}
