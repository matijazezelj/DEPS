package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	purl "github.com/package-url/packageurl-go"
	"golang.org/x/mod/semver"
)

type advisory struct {
	ID               string
	Modified         time.Time
	Withdrawn        *time.Time
	Aliases          []string
	Affected         []affected
	DatabaseSpecific struct{ Severity string } `json:"database_specific"`
}
type affected struct {
	Package  struct{ Name, Ecosystem, PURL string }
	Versions []string
	Ranges   []struct {
		Type   string
		Events []map[string]string
	}
}

var cveID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)

func match(a affected, eco, v string) (bool, string) {
	if v == "" {
		return false, ""
	}
	exact := slices.Contains(a.Versions, v)
	version := semVersion(eco, v)
	if version == "" {
		return exact, ""
	}
	for _, r := range a.Ranges {
		if r.Type != "SEMVER" && r.Type != "ECOSYSTEM" {
			continue
		}
		active, valid := false, true
		previous := ""
		fix := ""
		for _, event := range r.Events {
			if len(event) != 1 {
				valid = false
				break
			}
			for k, x := range event {
				if k == "introduced" && x == "0" && previous == "" {
					active = true
					continue
				}
				y := semVersion(eco, x)
				if y == "" || previous != "" && semver.Compare(previous, y) > 0 {
					valid = false
					break
				}
				previous = y
				cmp := semver.Compare(version, y)
				switch k {
				case "introduced":
					if cmp >= 0 {
						active = true
					}
				case "fixed":
					if cmp >= 0 {
						active = false
					} else if active && fix == "" {
						fix = x
					}
				case "last_affected":
					if cmp > 0 {
						active = false
					}
				default:
					valid = false
				}
			}
		}
		if valid && active {
			return true, fix
		}
	}
	return exact, ""
}
func packageKey(p affected) string {
	typ := map[string]string{"Go": "golang", "npm": "npm", "PyPI": "pypi", "crates.io": "cargo", "Maven": "maven", "RubyGems": "gem"}[p.Package.Ecosystem]
	if typ == "" {
		return ""
	}
	name := p.Package.Name
	if typ == "maven" {
		name = strings.Replace(name, ":", "/", 1)
	}
	if typ == "npm" {
		name = strings.Replace(name, "@", "%40", 1)
	}
	key, e := purl.FromString("pkg:" + typ + "/" + name)
	if e != nil || key.Version != "" || len(key.Qualifiers) > 0 || key.Subpath != "" {
		return ""
	}
	if p.Package.PURL != "" {
		q, e := purl.FromString(p.Package.PURL)
		if e != nil || q.String() != key.String() {
			return ""
		}
	}
	return key.String()
}

// Merge overlapping alias sets, including chains across different publishers.
func canonical(records []advisory) map[string]string {
	parent := map[string]string{}
	var root func(string) string
	root = func(k string) string {
		if parent[k] == "" {
			parent[k] = k
		}
		if parent[k] != k {
			parent[k] = root(parent[k])
		}
		return parent[k]
	}
	for _, r := range records {
		for _, k := range append(r.Aliases, r.ID) {
			x, y := root(r.ID), root(k)
			if (!cveID.MatchString(x) && cveID.MatchString(y)) || (cveID.MatchString(x) == cveID.MatchString(y) && x > y) {
				x, y = y, x
			}
			parent[y] = x
		}
	}
	for k := range parent {
		root(k)
	}
	return parent
}

func rematch(ctx context.Context, tx pgx.Tx) error {
	rows, e := tx.Query(ctx, "SELECT body FROM advisories WHERE withdrawn IS NULL ORDER BY id")
	if e != nil {
		return e
	}
	records, e := pgx.CollectRows(rows, pgx.RowTo[advisory])
	if e != nil {
		return e
	}
	aliases := canonical(records)
	if _, e = tx.Exec(ctx, "DELETE FROM aliases; DELETE FROM affected"); e != nil {
		return e
	}
	var links [][]any
	for k, v := range aliases {
		links = append(links, []any{k, v})
	}
	if _, e = tx.CopyFrom(ctx, pgx.Identifier{"aliases"}, []string{"alias", "vulnerability"}, pgx.CopyFromRows(links)); e != nil {
		return e
	}
	type rule struct {
		a       affected
		id, sev string
	}
	rules := map[string][]rule{}
	for _, r := range records {
		for _, a := range r.Affected {
			if k := packageKey(a); k != "" {
				rules[k] = append(rules[k], rule{a, r.ID, strings.ToUpper(r.DatabaseSpecific.Severity)})
			}
		}
	}
	var matches [][]any
	if len(rules) > 0 {
		rows, e = tx.Query(ctx, "SELECT id,identity,ecosystem,version FROM versions JOIN identities USING(identity)")
		if e != nil {
			return e
		}
		for rows.Next() {
			var id int64
			var key, eco, v string
			if e = rows.Scan(&id, &key, &eco, &v); e != nil {
				rows.Close()
				return e
			}
			var seen = map[string]bool{}
			for _, r := range rules[key] {
				if yes, fix := match(r.a, eco, v); yes && !seen[r.id] {
					matches = append(matches, []any{id, aliases[r.id], r.id, fix, r.sev})
					seen[r.id] = true
				}
			}
		}
		if e = rows.Err(); e != nil {
			return e
		}
	}
	if _, e = tx.CopyFrom(ctx, pgx.Identifier{"affected"}, []string{"version_id", "vulnerability", "advisory", "fix", "severity"}, pgx.CopyFromRows(matches)); e != nil {
		return e
	}
	_, e = tx.Exec(ctx, `WITH gone AS (DELETE FROM findings f WHERE NOT EXISTS(SELECT FROM occurrences o JOIN affected a USING(version_id) WHERE f.document=o.document AND f.ref=o.ref AND f.vulnerability=a.vulnerability) RETURNING *)
 INSERT INTO finding_history SELECT document,ref,vulnerability,'no_longer_matched',now() FROM gone;
 WITH added AS (INSERT INTO findings(document,ref,vulnerability) SELECT DISTINCT document,ref,vulnerability FROM affected JOIN occurrences USING(version_id) ON CONFLICT DO NOTHING RETURNING *)
 INSERT INTO finding_history SELECT document,ref,vulnerability,'matched',now() FROM added;`)
	return e
}
func importOSV(w http.ResponseWriter, r *http.Request, actor string) {
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
	var raw []json.RawMessage
	if e != nil || checkJSON(ctx, b, maxItems, maxEdges) != nil || json.Unmarshal(b, &raw) != nil || len(raw) == 0 || len(raw) > 10000 {
		fail(w, 422, "expected array of OSV records")
		return
	}
	e = transaction(ctx, func(tx pgx.Tx) error {
		for _, data := range raw {
			var a advisory
			if json.Unmarshal(data, &a) != nil || a.Modified.IsZero() || !slug.MatchString(a.ID) || a.Withdrawn == nil && len(a.Affected) == 0 {
				return errInvalid
			}
			for _, alias := range a.Aliases {
				if !slug.MatchString(alias) {
					return errInvalid
				}
			}
			for _, p := range a.Affected {
				if p.Package.Name == "" || p.Package.Ecosystem == "" || len(p.Versions)+len(p.Ranges) == 0 {
					return errInvalid
				}
			}
			if _, e := tx.Exec(ctx, `INSERT INTO advisories(id,modified,withdrawn,body) VALUES($1,$2,$3,$4) ON CONFLICT(id) DO UPDATE SET modified=excluded.modified,withdrawn=excluded.withdrawn,body=excluded.body,received=now() WHERE advisories.modified<excluded.modified`, a.ID, a.Modified, a.Withdrawn, data); e != nil {
				return e
			}
		}
		if _, e := tx.Exec(ctx, "INSERT INTO audit(actor,action) VALUES($1,'osv')", actor); e != nil {
			return e
		}
		if _, e := tx.Exec(ctx, `INSERT INTO integrations(source,status,attempted,last_success,metadata) SELECT 'osv','ok',now(),now(),jsonb_build_object('latest_modified',max(modified),'records',count(*),'coverage','partial') FROM advisories ON CONFLICT(source) DO UPDATE SET status=excluded.status,last_success=now(),attempted=now(),metadata=excluded.metadata`); e != nil {
			return e
		}
		return rematch(ctx, tx)
	})
	if errors.Is(e, errInvalid) {
		fail(w, 422, "invalid advisory")
		return
	}
	if e != nil {
		dbError(w, e)
		return
	}
	respond(w, map[string]int{"submitted": len(raw)})
}
