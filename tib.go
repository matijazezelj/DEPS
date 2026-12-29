package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

var tibURL = strings.TrimRight(os.Getenv("TIB_URL"), "/")
var syncing sync.Mutex

type intel struct{ KEV, EPSS json.RawMessage }
type envelope struct {
	Schema   int    `json:"schema_version"`
	Snapshot string `json:"snapshot_id"`
	Feeds    map[string]json.RawMessage
	Results  map[string]intel
}

func enrich(ctx context.Context, ids []string) (envelope, error) {
	var data envelope
	body, _ := json.Marshal(map[string][]string{"cves": ids})
	req, e := http.NewRequestWithContext(ctx, "POST", tibURL+"/api/v1/enrich", bytes.NewReader(body))
	if e != nil {
		return data, e
	}
	token, e := os.ReadFile("/config/tib.token")
	if e != nil {
		return data, e
	}
	if t := strings.TrimSpace(string(token)); t != "" {
		req.Header.Set("Authorization", "Bearer "+t)
	}
	req.Header.Set("Content-Type", "application/json")
	client := http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := client.Do(req)
	if e != nil {
		return data, e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 16<<20)).Decode(&data) != nil || data.Schema != 1 || data.Snapshot == "" {
		return data, errors.New("invalid TIB response")
	}
	return data, nil
}
func refresh(ctx context.Context) error {
	if !syncing.TryLock() {
		return errors.New("already refreshing")
	}
	defer syncing.Unlock()
	rows, e := db.Query(ctx, "SELECT DISTINCT vulnerability FROM findings WHERE vulnerability LIKE 'CVE-%' ORDER BY 1")
	if e != nil {
		return e
	}
	ids, e := pgx.CollectRows(rows, pgx.RowTo[string])
	if e != nil {
		return e
	}
	var updates [][]any
	status := "ok"
	var meta map[string]json.RawMessage
	for {
		batch := ids[:min(1000, len(ids))]
		ids = ids[len(batch):]
		data, e := enrich(ctx, batch)
		if e != nil {
			return e
		}
		meta = data.Feeds
		for _, id := range batch {
			v, ok := data.Results[id]
			if !ok {
				return invalid
			}
			var k struct{ Listed *bool }
			var p struct {
				Score  *float64
				Scored *bool
			}
			if json.Unmarshal(v.KEV, &k) != nil || json.Unmarshal(v.EPSS, &p) != nil {
				return invalid
			}
			for key, b := range map[string]*json.RawMessage{"kev": &v.KEV, "epss": &v.EPSS} {
				var f struct {
					Status   string
					Complete bool
				}
				if json.Unmarshal(meta[key], &f) != nil {
					return invalid
				}
				if f.Status != "fresh" || !f.Complete {
					status = "partial"
				}
				listed := k.Listed
				if key == "epss" {
					listed = p.Scored
				}
				if listed == nil || !*listed && (!f.Complete || f.Status != "fresh") || f.Status == "unavailable" {
					*b = nil
				}
			}
			updates = append(updates, []any{id, v.KEV, v.EPSS, data.Snapshot, v.KEV == nil || v.EPSS == nil})
		}
		if len(ids) == 0 {
			break
		}
	}
	return transaction(ctx, func(tx pgx.Tx) error {
		_, e := tx.Exec(ctx, "CREATE TEMP TABLE incoming (cve text,kev jsonb,epss jsonb,snapshot text,partial boolean) ON COMMIT DROP")
		if e != nil {
			return e
		}
		if _, e = tx.CopyFrom(ctx, pgx.Identifier{"incoming"}, []string{"cve", "kev", "epss", "snapshot", "partial"}, pgx.CopyFromRows(updates)); e != nil {
			return e
		}
		if _, e = tx.Exec(ctx, `INSERT INTO intelligence SELECT cve,kev,epss,now(),snapshot,partial FROM incoming ON CONFLICT(cve) DO UPDATE SET kev=coalesce(excluded.kev,intelligence.kev),epss=coalesce(excluded.epss,intelligence.epss),checked=now(),snapshot=excluded.snapshot,partial=excluded.partial`); e != nil {
			return e
		}
		_, e = tx.Exec(ctx, `INSERT INTO integrations(source,status,attempted,last_success,metadata) VALUES('tib',$1,now(),now(),$2) ON CONFLICT(source) DO UPDATE SET status=$1,attempted=now(),last_success=now(),metadata=$2`, status, meta)
		return e
	})
}
func syncTIB() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	e := refresh(ctx)
	if e != nil {
		db.Exec(context.Background(), `INSERT INTO integrations(source,status,attempted,failures) VALUES('tib','unavailable',now(),1) ON CONFLICT(source) DO UPDATE SET status='unavailable',attempted=now(),failures=integrations.failures+1`)
	}
	return e
}
