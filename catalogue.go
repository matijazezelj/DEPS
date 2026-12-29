package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	purl "github.com/package-url/packageurl-go"
	"golang.org/x/mod/semver"
)

type catalogue struct {
	AsOf     time.Time `json:"as_of"`
	Versions []string  `json:"versions"`
}

func catalogueRows(ctx context.Context, b []byte) ([][]any, error) {
	var c catalogue
	if checkJSON(ctx, b, maxItems, maxEdges) != nil || json.Unmarshal(b, &c) != nil || c.AsOf.IsZero() || c.AsOf.After(time.Now()) || len(c.Versions) == 0 || len(c.Versions) > maxItems {
		return nil, errInvalid
	}
	rows := make([][]any, 0, len(c.Versions))
	seen := map[string]bool{}
	for _, v := range c.Versions {
		if len(v) > 1024 || ctx.Err() != nil {
			return nil, errInvalid
		}
		p, err := purl.FromString(v)
		if err != nil {
			return nil, errInvalid
		}
		version := p.Version
		p.Version = ""
		id := p.String()
		sv := semVersion(p.Type, version)
		if len(id) > 1024 || sv == "" || semver.Prerelease(sv) != "" || seen[id] || strings.ContainsAny(id, "\x00\n\r") {
			return nil, errInvalid
		}
		seen[id] = true
		rows = append(rows, []any{id, version, c.AsOf})
	}
	return rows, nil
}

func replaceCatalogue(w http.ResponseWriter, r *http.Request, actor string) {
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
	if err != nil {
		fail(w, 413, "catalogue too large or interrupted")
		return
	}
	rows, err := catalogueRows(ctx, b)
	if err != nil {
		fail(w, 422, "expected a dated catalogue with one stable Go or npm PURL per identity")
		return
	}
	err = transaction(ctx, func(tx pgx.Tx) error {
		var older bool
		if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM release_catalogue WHERE as_of>$1)", rows[0][2]).Scan(&older); e != nil {
			return e
		}
		if older {
			return errInvalid
		}
		if _, e := tx.Exec(ctx, "DELETE FROM release_catalogue"); e != nil {
			return e
		}
		if _, e := tx.CopyFrom(ctx, pgx.Identifier{"release_catalogue"}, []string{"identity", "version", "as_of"}, pgx.CopyFromRows(rows)); e != nil {
			return e
		}
		_, e := tx.Exec(ctx, "INSERT INTO audit(actor,action) VALUES($1,'catalogue')", actor)
		return e
	})
	if errors.Is(err, errInvalid) {
		fail(w, 409, "catalogue is older than stored data")
		return
	}
	if err != nil {
		dbError(w, err)
		return
	}
	respond(w, map[string]int{"versions": len(rows)})
}
