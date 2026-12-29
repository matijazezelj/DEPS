package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/github/go-spdx/v2/spdxexp"
	"github.com/jackc/pgx/v5"
	"golang.org/x/mod/semver"
)

func policy(expr string, rules map[string]string) string {
	if expr == "" || expr == "NOASSERTION" || expr == "NONE" || len(expr) > 1024 {
		return "unknown"
	}
	switch rules[expr] {
	case "allowed", "restricted", "review", "unknown":
		return rules[expr]
	}
	if ok, _ := spdxexp.ValidateLicenses([]string{expr}); !ok {
		return "unknown"
	}
	return "review"
}
func declarations(ctx context.Context, tx pgx.Tx, id int64, inv *inventory) error {
	rules := map[string]string{}
	b, e := os.ReadFile("/config/policy.json")
	if e != nil || json.Unmarshal(b, &rules) != nil {
		return fmt.Errorf("invalid policy")
	}
	rows := [][]any{}
	for _, o := range inv.Items {
		if len(o.Declared)+len(o.Concluded) == 0 {
			rows = append(rows, []any{id, o.Ref, "missing", "", "unknown"})
		}
		for reason, values := range map[string][]string{"declared": o.Declared, "concluded": o.Concluded} {
			for _, expr := range values {
				rows = append(rows, []any{id, o.Ref, reason, expr, policy(expr, rules)})
			}
		}
	}
	_, e = tx.CopyFrom(ctx, pgx.Identifier{"declarations"}, []string{"document", "ref", "reason", "expression", "policy"}, pgx.CopyFromRows(rows))
	return e
}
func semVersion(eco, v string) string {
	if eco != "golang" && eco != "npm" {
		return ""
	}
	v = "v" + strings.TrimPrefix(v, "v")
	if !semver.IsValid(v) || strings.Count(strings.SplitN(strings.SplitN(v, "-", 2)[0], "+", 2)[0], ".") != 2 {
		return ""
	}
	return v
}
func direction(eco, a, b string) string {
	x, y := semVersion(eco, a), semVersion(eco, b)
	if x != "" && y != "" {
		switch semver.Compare(x, y) {
		case -1:
			return "upgrade"
		case 1:
			return "downgrade"
		}
	}
	return "version_changed"
}

type change struct{ Identity, Change, Before, After string }

func compare(ctx context.Context, tx pgx.Tx, a, b int64) ([]change, error) {
	// A new snapshot may have no planner statistics yet. Joining grouped results
	// can then rescan an entire edge set per identity. Aggregate the three streams once.
	rows, e := tx.Query(ctx, `WITH parts AS (
 SELECT document,identity,ecosystem,version,supplier,hashes::text AS hashes,
        NULL::text AS terms,NULL::text AS target
 FROM occurrences JOIN versions v ON v.id=version_id JOIN identities USING(identity)
 WHERE document IN ($1,$2)
 UNION ALL
 SELECT document,identity,NULL,NULL,NULL,NULL,reason||'='||expression,NULL
 FROM declarations JOIN occurrences USING(document,ref) JOIN versions ON version_id=id
 WHERE document IN ($1,$2)
 UNION ALL
 SELECT e.document,v.identity,NULL,NULL,NULL,NULL,NULL,t.identity
 FROM edges e
 JOIN occurrences o ON o.document=e.document AND o.ref=e.parent
 JOIN occurrences c ON c.document=e.document AND c.ref=e.child
 JOIN versions v ON v.id=o.version_id JOIN versions t ON t.id=c.version_id
 WHERE e.document IN ($1,$2))
 SELECT document,identity,max(ecosystem),
 array_agg(DISTINCT version ORDER BY version) FILTER (WHERE version IS NOT NULL),
 string_agg(DISTINCT supplier,',' ORDER BY supplier),
 string_agg(DISTINCT hashes,',' ORDER BY hashes),
 coalesce(string_agg(DISTINCT terms,',' ORDER BY terms),''),
 coalesce(string_agg(DISTINCT target,',' ORDER BY target),'')
 FROM parts GROUP BY identity,document ORDER BY identity`, a, b)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	type info struct {
		versions []string
		eco      string
		fields   [4]string
	}
	states := map[string]map[int64]info{}
	keys := []string{}
	for rows.Next() {
		var id int64
		var key string
		var v info
		if e = rows.Scan(&id, &key, &v.eco, &v.versions, &v.fields[0], &v.fields[1], &v.fields[2], &v.fields[3]); e != nil {
			return nil, e
		}
		if states[key] == nil {
			keys = append(keys, key)
			states[key] = map[int64]info{}
		}
		states[key][id] = v
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	out := []change{}
	for _, key := range keys {
		x, left := states[key][a]
		y, right := states[key][b]
		before, after := strings.Join(x.versions, ","), strings.Join(y.versions, ",")
		if !left || !right {
			kind := "added"
			if !right {
				kind = "removed"
			}
			out = append(out, change{key, kind, before, after})
			continue
		}
		if !slices.Equal(x.versions, y.versions) {
			kind := "version_changed"
			if len(x.versions) == 1 && len(y.versions) == 1 {
				kind = direction(x.eco, before, after)
			}
			out = append(out, change{key, kind, before, after})
		}
		for i, kind := range []string{"supplier_changed", "hash_changed", "licence_changed", "relationship_changed"} {
			if x.fields[i] != y.fields[i] {
				out = append(out, change{key, kind, x.fields[i], y.fields[i]})
			}
		}
	}
	return out, nil
}
func recordChanges(ctx context.Context, tx pgx.Tx, id int64) error {
	var prev int64
	if e := tx.QueryRow(ctx, `SELECT coalesce(max(id),0) FROM documents WHERE id<$1 AND project=(SELECT project FROM documents WHERE id=$1)`, id).Scan(&prev); e != nil || prev == 0 {
		return e
	}
	diff, e := compare(ctx, tx, prev, id)
	if e != nil {
		return e
	}
	_, e = tx.CopyFrom(ctx, pgx.Identifier{"changes"}, []string{"previous", "document", "identity", "change", "before_value", "after_value"}, pgx.CopyFromSlice(len(diff), func(i int) ([]any, error) {
		c := diff[i]
		return []any{prev, id, c.Identity, c.Change, c.Before, c.After}, nil
	}))
	return e
}
func diff(w http.ResponseWriter, r *http.Request, offset, limit int) {
	ctx, stop := context.WithTimeout(r.Context(), timeout)
	defer stop()
	q := r.URL.Query()
	tx, e := db.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead})
	if e != nil {
		dbError(w, e)
		return
	}
	defer tx.Rollback(ctx)
	ids := [2]int64{}
	for i, k := range []string{"from", "to"} {
		e = tx.QueryRow(ctx, `SELECT id FROM documents WHERE project=$1 AND release=$2 AND ($3='' OR revision::text=$3) ORDER BY revision DESC LIMIT 1`, q.Get("project"), q.Get(k), q.Get(k+"_revision")).Scan(&ids[i])
		if e != nil {
			fail(w, 404, "snapshot not found")
			return
		}
	}
	out, e := compare(ctx, tx, ids[0], ids[1])
	if e != nil {
		dbError(w, e)
		return
	}
	rows, e := tx.Query(ctx, `WITH matches AS (
 SELECT DISTINCT document,identity,version,vulnerability FROM findings JOIN inventory USING(document,ref) WHERE document IN ($1,$2))
 SELECT DISTINCT identity,'newly_vulnerable','',vulnerability FROM matches n WHERE document=$2
 AND NOT EXISTS(SELECT FROM matches old WHERE old.document=$1 AND old.identity=n.identity AND old.vulnerability=n.vulnerability)
 UNION SELECT DISTINCT identity,'vulnerable_component_removed',vulnerability,'' FROM matches old WHERE document=$1
 AND NOT EXISTS(SELECT FROM inventory n WHERE n.document=$2 AND n.identity=old.identity AND n.version=old.version)
 ORDER BY 1,2,3,4`, ids[0], ids[1])
	if e != nil {
		dbError(w, e)
		return
	}
	extra, e := pgx.CollectRows(rows, pgx.RowToStructByPos[change])
	if e != nil {
		dbError(w, e)
		return
	}
	out = append(out, extra...)
	offset = min(offset, len(out))
	page := out[offset : offset+min(limit, len(out)-offset)]
	b, _ := json.Marshal(page)
	if len(b) > 8<<20 {
		fail(w, 413, "reduce page size")
		return
	}
	respond(w, json.RawMessage(b))
}
