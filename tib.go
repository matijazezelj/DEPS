package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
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

type feedState struct {
	Status   string
	Complete bool
}

func (f feedState) fresh() bool { return f.Status == "fresh" && f.Complete }
func (f feedState) usable(value *bool) bool {
	return value != nil && (f.fresh() || *value && (f.Status == "stale" || f.Status == "fresh"))
}
func (v *intel) validate(kev, epss feedState) error {
	var k struct{ Listed *bool }
	var p struct {
		Score, Percentile *float64
		Scored            *bool
	}
	if json.Unmarshal(v.KEV, &k) != nil || json.Unmarshal(v.EPSS, &p) != nil {
		return errInvalid
	}
	if !kev.usable(k.Listed) {
		v.KEV = nil
	}
	if !epss.usable(p.Scored) {
		v.EPSS = nil
		return nil
	}
	if *p.Scored != (p.Score != nil) {
		return errInvalid
	}
	for _, n := range []*float64{p.Score, p.Percentile} {
		if n != nil && (*n < 0 || *n > 1) {
			return errInvalid
		}
	}
	return nil
}
func refresh(ctx context.Context) error {
	rows, e := db.Query(ctx, "SELECT DISTINCT cve FROM findings JOIN cve_aliases USING(vulnerability) ORDER BY 1")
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
	var snapshot string
	for {
		batch := ids[:min(1000, len(ids))]
		ids = ids[len(batch):]
		data, e := enrich(ctx, batch)
		if e != nil {
			return e
		}
		if snapshot != "" && snapshot != data.Snapshot {
			return errInvalid
		}
		snapshot = data.Snapshot
		meta = data.Feeds
		var kev, epss feedState
		if json.Unmarshal(meta["kev"], &kev) != nil || json.Unmarshal(meta["epss"], &epss) != nil {
			return errInvalid
		}
		if !kev.fresh() || !epss.fresh() {
			status = "partial"
		}
		for _, id := range batch {
			v, ok := data.Results[id]
			if !ok {
				return errInvalid
			}
			if e := v.validate(kev, epss); e != nil {
				return e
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
		if _, e = tx.Exec(ctx, `INSERT INTO intelligence(cve,kev,epss,checked,snapshot,partial,kev_checked,epss_checked,kev_snapshot,epss_snapshot)
 SELECT cve,kev,epss,now(),snapshot,partial,
 CASE WHEN kev IS NOT NULL THEN now() END, CASE WHEN epss IS NOT NULL THEN now() END,
 CASE WHEN kev IS NOT NULL THEN snapshot END, CASE WHEN epss IS NOT NULL THEN snapshot END
 FROM incoming ON CONFLICT(cve) DO UPDATE SET
 kev=coalesce(excluded.kev,intelligence.kev),epss=coalesce(excluded.epss,intelligence.epss),
 kev_checked=coalesce(excluded.kev_checked,intelligence.kev_checked),
 epss_checked=coalesce(excluded.epss_checked,intelligence.epss_checked),
 kev_snapshot=coalesce(excluded.kev_snapshot,intelligence.kev_snapshot),
 epss_snapshot=coalesce(excluded.epss_snapshot,intelligence.epss_snapshot),
 checked=now(),snapshot=excluded.snapshot,partial=excluded.partial`); e != nil {
			return e
		}
		_, e = tx.Exec(ctx, `INSERT INTO integrations(source,status,attempted,last_success,metadata) VALUES('tib',$1,now(),now(),$2) ON CONFLICT(source) DO UPDATE SET status=$1,attempted=now(),last_success=now(),metadata=$2`, status, meta)
		return e
	})
}
func syncTIB() error {
	if !syncing.TryLock() {
		return errors.New("already refreshing")
	}
	defer syncing.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	e := refresh(ctx)
	if e != nil {
		c, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, recordErr := db.Exec(c, `INSERT INTO integrations(source,status,attempted,failures) VALUES('tib','unavailable',now(),1) ON CONFLICT(source) DO UPDATE SET status='unavailable',attempted=now(),failures=integrations.failures+1`); recordErr != nil {
			return recordErr
		}
	}
	return e
}
