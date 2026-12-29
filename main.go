package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/time/rate"
)

func number(key string, fallback int) int {
	if os.Getenv(key) == "" {
		return fallback
	}
	n, e := strconv.Atoi(os.Getenv(key))
	if e != nil || n < 1 {
		log.Fatal("invalid " + key)
	}
	return n
}

var maxBytes = int64(number("MAX_BYTES", 32<<20))
var timeout = time.Duration(number("IMPORT_SECONDS", 120)) * time.Second
var maxItems = number("MAX_COMPONENTS", 100000)
var maxEdges = number("MAX_EDGES", 300000)
var slots = make(chan struct{}, 2)
var limit = rate.NewLimiter(30, 60)
var imageDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
var slug = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+/:@-]{0,255}$`)

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func auth(r *http.Request) (string, string) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return "", ""
	}
	hash := digest([]byte(h[7:]))
	var users map[string]struct{ Digest, Scope string }
	b, e := os.ReadFile("/config/tokens.json")
	if e == nil && json.Unmarshal(b, &users) == nil {
		for name, u := range users {
			if subtle.ConstantTimeCompare([]byte(hash), []byte(u.Digest)) == 1 {
				return name, u.Scope
			}
		}
	}
	return "", ""
}
func respond(w http.ResponseWriter, data any) {
	if e := json.NewEncoder(w).Encode(data); e != nil {
		log.Print("response interrupted")
	}
}
func fail(w http.ResponseWriter, n int, msg string) {
	w.WriteHeader(n)
	respond(w, map[string]string{"error": msg})
}
func dbError(w http.ResponseWriter, e error) {
	var p *pgconn.PgError
	if errors.As(e, &p) {
		log.Print("database SQLSTATE ", p.Code)
	} else {
		log.Printf("operation failed (%T)", e)
	}
	fail(w, 503, "operation unavailable")
}
func upload(w http.ResponseWriter, r *http.Request, actor string) {
	q := r.URL.Query()
	s := submission{Project: q.Get("project"), Release: q.Get("release"), Group: q.Get("group"), Source: q.Get("source"), Environment: q.Get("environment"), Host: q.Get("host"), Image: q.Get("image"), Platform: q.Get("platform"), Kind: first(q.Get("kind"), "build")}
	if !slug.MatchString(s.Project) || !slug.MatchString(s.Release) || len(r.URL.RawQuery) > 4096 {
		fail(w, 400, "invalid project or release")
		return
	}
	if s.Kind != "build" && (!imageDigest.MatchString(s.Release) || s.Source == "" || s.Host == "" || s.Image == "") {
		fail(w, 400, "runtime evidence requires a digest, source, image and host")
		return
	}
	if s.Source != "" {
		t, e := time.Parse(time.RFC3339, q.Get("observed"))
		if e != nil || !(s.Kind == "build" || s.Kind == "docker" || s.Kind == "kubernetes") {
			fail(w, 400, "invalid evidence")
			return
		}
		s.Observed = t
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	var out receipt
	e := db.QueryRow(ctx, `WITH job AS (INSERT INTO jobs(actor,project,release,state) VALUES($1,$2,$3,'running') RETURNING id)
 INSERT INTO audit(actor,action,job) SELECT $1,'import',id FROM job RETURNING job`, actor, s.Project, s.Release).Scan(&out.Job)
	if e != nil {
		dbError(w, e)
		return
	}
	ok := false
	defer func() {
		if !ok {
			c, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			if _, e := db.Exec(c, "UPDATE jobs SET state='failed',finished=now() WHERE id=$1 AND state='running'", out.Job); e != nil {
				log.Print("failed to record import outcome")
			}
		}
	}()
	w.Header().Set("X-Import-ID", strconv.FormatInt(out.Job, 10))
	b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
	if e != nil {
		fail(w, 413, "upload too large or interrupted")
		return
	}
	hash := digest(b)
	inv, e := parse(ctx, b, hash, maxItems, maxEdges)
	if e != nil {
		fail(w, 422, errInvalid.Error())
		return
	}
	e = transaction(ctx, func(tx pgx.Tx) error { return store(ctx, tx, s, hash, b, inv, &out) })
	if e != nil {
		dbError(w, e)
		return
	}
	ok = true
	respond(w, out)
}

var reports = map[string]string{
	"coverage": fmt.Sprintf("SELECT *,CASE WHEN last_import IS NULL THEN 'missing' WHEN document_time<now()-interval '%d days' THEN 'stale' ELSE 'recent' END status FROM completeness ORDER BY project", number("STALE_DAYS", 30)),

	"vulnerabilities":    "SELECT id,modified,withdrawn,body->'aliases' aliases,received FROM advisories ORDER BY id",
	"findings":           "SELECT * FROM exposure ORDER BY kev DESC NULLS LAST,epss DESC NULLS LAST,vulnerability,document,ref",
	"finding-history":    "SELECT * FROM finding_history ORDER BY recorded DESC,document,ref,vulnerability",
	"impact":             "SELECT *,dependency_path(document,ref) path FROM impact ORDER BY project,release,document,ref,vulnerability,observed,source,environment,host,image,evidence,platform",
	"integration-status": "SELECT * FROM integration_status ORDER BY source",
	"exposure-changes":   "SELECT * FROM exposure_changes ORDER BY id,vulnerability,identity,change",

	"history":  "SELECT * FROM component_history ORDER BY identity,version",
	"licenses": "SELECT * FROM licenses ORDER BY document,ref,reason,expression",
	"changes":  "SELECT * FROM change_log ORDER BY document,identity,change",
	"edges":    "SELECT * FROM edges ORDER BY document,parent,child",
	"paths":    "SELECT *,dependency_path(document,ref) AS path FROM inventory ORDER BY document,ref",
	"details":  "SELECT i.*,o.hashes,o.source,o.external_refs FROM inventory i JOIN occurrences o USING(document,ref) ORDER BY document,ref",

	"documents":    "SELECT s.*, d.tools FROM snapshots s JOIN documents d USING(id) ORDER BY id DESC",
	"projects":     "SELECT * FROM projects ORDER BY project",
	"releases":     "SELECT * FROM snapshots ORDER BY id DESC",
	"components":   "SELECT *,CASE WHEN identity LIKE 'local:%' OR version='' THEN 'identity gap' WHEN ecosystem NOT IN ('npm','golang','pypi','cargo','maven','gem') OR position('?' in identity)>0 OR position('#' in identity)>0 THEN 'unsupported' WHEN ecosystem IN ('npm','golang') THEN 'partial local ranges' ELSE 'explicit versions only' END matching FROM inventory ORDER BY document DESC,ref",
	"imports":      "SELECT * FROM jobs ORDER BY id DESC",
	"observations": "SELECT * FROM observations ORDER BY observed DESC,document,source,environment,host,image,kind,platform",
}

func read(w http.ResponseWriter, r *http.Request, key string) {
	sql, ok := reports[key]
	if !ok && key != "diff" {
		fail(w, 404, "unknown report")
		return
	}
	q := r.URL.Query()
	n, e := strconv.Atoi(first(q.Get("limit"), "100"))
	off, err := strconv.Atoi(first(q.Get("offset"), "0"))
	if e != nil || err != nil || n < 1 || n > 500 || off < 0 {
		fail(w, 400, "invalid page")
		return
	}
	if key == "diff" {
		diff(w, r, off, n)
		return
	}
	args := []any{n, off}
	filters := []string{"true"}
	for _, k := range []string{"project", "release", "name", "version", "identity", "document", "dependency", "id", "parent", "child", "kev", "policy", "cve", "ref", "environment"} {
		if val := q.Get(k); val != "" {
			args = append(args, val)
			if k == "cve" && (key == "findings" || key == "impact") {
				filters = append(filters, fmt.Sprintf("$%d=ANY(t.cves)", len(args)))
			} else {
				filters = append(filters, fmt.Sprintf("t.%s::text=$%d", k, len(args)))
			}
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	rows, e := db.Query(ctx, "SELECT row_to_json(t) FROM ("+sql+") t WHERE "+strings.Join(filters, " AND ")+" LIMIT $1 OFFSET $2", args...)
	if e != nil {
		dbError(w, e)
		return
	}
	defer rows.Close()
	res := []json.RawMessage{}
	size := 0
	for rows.Next() {
		var b json.RawMessage
		if e = rows.Scan(&b); e != nil {
			dbError(w, e)
			return
		}
		size += len(b)
		if size > 8<<20 {
			fail(w, 413, "reduce page size")
			return
		}
		res = append(res, b)
	}
	if e = rows.Err(); e != nil {
		var p *pgconn.PgError
		if errors.As(e, &p) && p.Code == "42703" {
			fail(w, 400, "unsupported filter")
			return
		}
		dbError(w, e)
		return
	}
	respond(w, res)
}
func api(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if len(r.URL.RawQuery) > 8192 {
		fail(w, 400, "query too long")
		return
	}
	if !limit.Allow() {
		fail(w, 429, "rate limited")
		return
	}
	key := strings.TrimPrefix(r.URL.Path, "/api/v1/")
	actor, scope := auth(r)
	if actor == "" {
		fail(w, 401, "authentication required")
		return
	}
	catalogueWrite := r.Method == "PUT" && key == "catalogue" && scope == "admin"
	if catalogueWrite || (r.Method == "POST" && (key == "osv" || key == "sboms")) || (r.Method == "GET" && key == "diff") {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			fail(w, 429, "busy")
			return
		}
	}
	if catalogueWrite {
		replaceCatalogue(w, r, actor)
		return
	}
	if r.Method == "POST" && scope == "admin" {
		switch key {
		case "osv":
			importOSV(w, r, actor)
			return
		case "refresh":
			if tibURL == "" || syncTIB() != nil {
				fail(w, 503, "TIB unavailable")
				return
			}
			respond(w, struct{}{})
			return
		case "projects":
			project := r.URL.Query().Get("project")
			if !slug.MatchString(project) {
				fail(w, 400, "invalid project")
				return
			}
			if _, e := db.Exec(r.Context(), "INSERT INTO projects(project,group_name) VALUES($1,$2) ON CONFLICT DO NOTHING", project, r.URL.Query().Get("group")); e != nil {
				dbError(w, e)
				return
			}
			respond(w, struct{}{})
			return
		}
	}
	if r.Method == "GET" && (scope == "admin" || scope == "read") {
		read(w, r, key)
		return
	}
	if r.Method == "POST" && key == "sboms" && (scope == "admin" || scope == "upload:"+r.URL.Query().Get("project")) {
		upload(w, r, actor)
		return
	}
	fail(w, 403, "insufficient scope")
}
func metrics(w http.ResponseWriter, r *http.Request) {
	var success, failed, queued, size, components int64
	var seconds float64
	var findings, kev int64
	e := db.QueryRow(r.Context(), `SELECT count(*) FILTER(WHERE state='success'),count(*) FILTER(WHERE state='failed'),count(*) FILTER(WHERE state='running'),coalesce(sum(extract(epoch from finished-started)),0),pg_database_size(current_database()),(SELECT coalesce(sum(components),0) FROM documents),(SELECT count(*) FROM findings),(SELECT count(*) FROM exposure WHERE kev) FROM jobs`).Scan(&success, &failed, &queued, &seconds, &size, &components, &findings, &kev)
	if e != nil {
		dbError(w, e)
		return
	}
	fmt.Fprintf(w, "deps_import_success_total %d\ndeps_import_failed_total %d\ndeps_import_running %d\ndeps_import_duration_seconds_total %f\ndeps_database_bytes %d\ndeps_occurrences %d\ndeps_findings %d\ndeps_kev %d\n", success, failed, queued, seconds, size, components, findings, kev)
}
func main() {
	if len(os.Args) > 1 && os.Args[1] == "check" {
		resp, e := http.Get("http://127.0.0.1:8080/readyz")
		if e != nil || resp.StatusCode != 200 {
			os.Exit(1)
		}
		return
	}
	ctx := context.Background()
	var e error
	db, e = pgxpool.New(ctx, "pool_max_conns=12")
	if e != nil {
		log.Fatal("invalid database configuration")
	}
	for i := 0; i < 30 && db.Ping(ctx) != nil; i++ {
		time.Sleep(time.Second)
	}
	if e = migrate(ctx); e != nil {
		var p *pgconn.PgError
		if errors.As(e, &p) {
			log.Print("SQLSTATE ", p.Code, " ", p.Message)
		}
		log.Fatal("migration failed, check database and schema version")
	}
	if _, e = db.Exec(ctx, "UPDATE jobs SET state='failed',finished=now() WHERE state='running'"); e != nil {
		log.Fatal("cannot recover interrupted imports")
	}
	if _, e = db.Exec(ctx, `INSERT INTO integrations(source,status) VALUES('osv','unconfigured'),('tib','unconfigured') ON CONFLICT DO NOTHING`); e != nil {
		log.Fatal("cannot initialize integration status")
	}
	if tibURL == "" {
		if _, e = db.Exec(ctx, "UPDATE integrations SET status='disabled' WHERE source='tib'"); e != nil {
			log.Fatal("cannot mark TIB disabled")
		}
	} else {
		go func() {
			for {
				if e := syncTIB(); e != nil {
					log.Print("TIB refresh failed")
				}
				time.Sleep(time.Hour)
			}
		}()
	}
	http.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
	http.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if db.Ping(r.Context()) != nil {
			w.WriteHeader(503)
			return
		}
		fmt.Fprintln(w, "ready")
	})
	http.HandleFunc("GET /metrics", metrics)
	http.HandleFunc("/api/v1/", api)
	server := http.Server{Addr: ":8080", ReadHeaderTimeout: 5 * time.Second, ReadTimeout: timeout, WriteTimeout: timeout + 5*time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	log.Fatal(server.ListenAndServe())
}
