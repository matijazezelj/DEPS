package main

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, e := os.ReadFile("tests/" + name + ".json")
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestCycle(t *testing.T) {
	b := fixture(t, "one")
	inv, e := parse(t.Context(), b, digest(b), 3, 3)
	if e != nil || len(inv.Edges) != 3 || *inv.Items[2].Depth != 2 || inv.Items[2].Parent != "a" {
		t.Fatal(e, inv)
	}
	for _, limits := range [][2]int{{2, 3}, {3, 2}} {
		if _, e = parse(t.Context(), b, "", limits[0], limits[1]); e == nil {
			t.Fatal("exceeded limit")
		}
	}
}
func TestSPDX(t *testing.T) {
	b := fixture(t, "spdx")
	inv, e := parse(t.Context(), b, digest(b), 10, 10)
	if e != nil || len(inv.Edges) != 1 || *inv.Items[1].Depth != 1 || inv.Items[2].Depth != nil || len(inv.Items[1].Concluded) != 1 {
		t.Fatal(e, inv)
	}
}
func TestUnknown(t *testing.T) {
	b := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"a","purl":"bad"},{"name":"a"}]}`)
	inv, e := parse(t.Context(), b, digest(b), 2, 1)
	if e != nil || inv.Items[0].Identity == inv.Items[1].Identity || inv.Items[0].Depth != nil || len(inv.Edges) > 0 {
		t.Fatal(e, inv)
	}
}
func TestInvalid(t *testing.T) {
	b := string(fixture(t, "one"))
	for _, raw := range []string{"", "null", "{}", b + b, b[:len(b)-10], strings.Repeat("[", 66) + strings.Repeat("]", 66), strings.Replace(b, "1.6", "9", 1), strings.Replace(b, `"version":1`, `"version":1,"version":2`, 1), strings.Replace(b, `"bom-ref":"a"`, `"bom-ref":"b"`, 1), strings.Replace(b, `"bomFormat"`, `"spdxVersion":"SPDX-2.3","bomFormat"`, 1)} {
		if _, e := parse(t.Context(), []byte(raw), "", 10, 10); e == nil {
			t.Error("accepted invalid document")
		}
	}
	c, cancel := context.WithCancel(t.Context())
	cancel()
	if _, e := parse(c, []byte(b), "", 10, 10); e == nil {
		t.Fatal("ignored cancellation")
	}
}
func TestPolicy(t *testing.T) {
	for _, v := range []string{"MIT AND Apache-2.0", "MIT OR BSD-3-Clause", "GPL-2.0-only WITH Classpath-exception-2.0"} {
		if policy(v, nil) != "review" {
			t.Error(v)
		}
	}
	if policy("LicenseRef-Special", map[string]string{"LicenseRef-Special": "restricted"}) != "restricted" || policy("NONE", nil) != "unknown" {
		t.Fatal("unexpected policy")
	}
}
func TestMatch(t *testing.T) {
	var records []advisory
	if e := json.Unmarshal(fixture(t, "osv"), &records); e != nil {
		t.Fatal(e)
	}
	if canonical(records)["OSV-TEST-1"] != "CVE-2099-10001" {
		t.Fatal("alias chain")
	}
	a := records[0].Affected[0]
	if ok, fix := match(a, "npm", "1.0.0"); !ok || fix != "1.1.0" {
		t.Fatal(ok, fix)
	}
	if ok, _ := match(a, "npm", "1.1.0"); ok {
		t.Fatal("fixed release")
	}
	if ok, _ := match(a, "deb", "1:1.0.0-1"); ok {
		t.Fatal("unverified backport")
	}
	if direction("npm", "2.1.0", "2.0.9") != "downgrade" || direction("golang", "v1.0.0", "v1.2.0") != "upgrade" || direction("rpm", "1.0.0", "2.0.0") != "version_changed" {
		t.Fatal("ordering")
	}
}

func TestTIBUncertainty(t *testing.T) {
	fresh := feedState{"fresh", true}
	stale := feedState{"stale", true}
	unknown := intel{json.RawMessage(`{"listed":null}`), json.RawMessage(`{"scored":null,"score":null}`)}
	if unknown.validate(fresh, fresh) != nil || unknown.KEV != nil || unknown.EPSS != nil {
		t.Fatal("unknown must retain cache")
	}
	negative := intel{json.RawMessage(`{"listed":false}`), json.RawMessage(`{"scored":false,"score":null}`)}
	if negative.validate(stale, feedState{"fresh", false}) != nil || negative.KEV != nil || negative.EPSS != nil {
		t.Fatal("stale negatives cannot clear verified observations")
	}
	positive := intel{json.RawMessage(`{"listed":true}`), json.RawMessage(`{"scored":true,"score":0}`)}
	if positive.validate(stale, fresh) != nil || positive.KEV == nil || positive.EPSS == nil {
		t.Fatal("keep positives and verified zero")
	}
	positive.EPSS = json.RawMessage(`{"scored":true,"score":2}`)
	if positive.validate(fresh, fresh) == nil {
		t.Fatal("impossible probability")
	}
}

func TestAmbiguousIdentity(t *testing.T) {
	for _, raw := range []string{
		`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"a","version":"1","verſion":"2"}]}`,
		`{"spdxVersion":"SPDX-2.3","packages":[{"name":"a","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:npm/a"},{"referenceType":"purl","referenceLocator":"pkg:npm/b"}]}]}`,
	} {
		if _, err := parse(t.Context(), []byte(raw), "", 5, 5); err == nil {
			t.Error("accepted ambiguous identifiers")
		}
	}
}

func TestGapDetails(t *testing.T) {
	b := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"orphan","licenses":[{},{}]},{"name":"bad","bom-ref":"b","version":"1","purl":"pkg:npm/b@2"}],"dependencies":[{"ref":"b","dependsOn":["gone"]}]}`)
	inv, err := parse(t.Context(), b, digest(b), 5, 5)
	if err != nil {
		t.Fatal(err)
	}
	want := map[gap]int{
		{"#missing-0", "Missing component reference"}: 1,
		{"#missing-0", "Missing PURL"}:                1,
		{"#missing-0", "Missing version"}:             1,
		{"#missing-0", "Empty licence entry"}:         2,
		{"b", "PURL version conflict"}:                1,
		{"b", "Unresolved dependency target"}:         1,
	}
	if inv.Gaps != 7 || !maps.Equal(inv.GapDetails, want) {
		t.Fatalf("gaps: %d %+v", inv.Gaps, inv.GapDetails)
	}
}
