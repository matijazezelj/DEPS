package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	purl "github.com/package-url/packageurl-go"
)

type component struct {
	Name, Version, PURL, CPE, Publisher, Scope, Type, Group string
	Ref                                                     string `json:"bom-ref"`
	Supplier                                                struct{ Name string }
	Hashes, ExternalReferences                              json.RawMessage
	Licenses                                                []struct {
		Expression, Acknowledgement string
		License                     struct{ ID, Name, Acknowledgement string }
	}
	Components []component
}
type pkg struct {
	Name, VersionInfo, SPDXID, Supplier, Originator, LicenseDeclared, LicenseConcluded, PrimaryPackagePurpose, SourceInfo, DownloadLocation string
	Checksums                                                                                                                               json.RawMessage
	ExternalRefs                                                                                                                            []struct{ ReferenceType, ReferenceLocator string }
}
type document struct {
	BomFormat, SpecVersion, SerialNumber, SPDXVersion, SPDXID, DocumentNamespace string
	Version                                                                      int
	Metadata                                                                     struct {
		Timestamp string
		Tools     json.RawMessage
		Component *component
	}
	CreationInfo struct {
		Created  string
		Creators []string
	}
	Components        []component
	Packages          []pkg
	DocumentDescribes []string
	Dependencies      []struct {
		Ref       string
		DependsOn []string
	}
	Relationships []struct{ SPDXElementID, RelatedSPDXElement, RelationshipType string }
}
type occurrence struct {
	Ref, Name, Version, Identity, PURL, Ecosystem, Supplier, Publisher, CPE, Kind, Scope, Source string
	Declared, Concluded                                                                          []string
	Hashes, External                                                                             any
	Depth                                                                                        *int
	Parent                                                                                       string
}
type edge struct{ From, To string }
type gap struct{ Ref, Reason string }
type inventory struct {
	Format, Serial, Identifier, Generated string
	Tools                                 any
	Items                                 []occurrence
	Edges                                 []edge
	Gaps                                  int
	GapDetails                            map[gap]int
}

var errInvalid = errors.New("invalid or unsupported SBOM")

// A token pass bounds nesting before recursive decoding and rejects ambiguous duplicate object keys.
func checkJSON(ctx context.Context, data []byte, itemLimit, edgeLimit int) error {
	if !utf8.Valid(data) {
		return errInvalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	arrays := 0
	dependencies := edgeLimit
	var visit func(int, string) error
	visit = func(depth int, field string) error {
		if depth > 64 || ctx.Err() != nil {
			return errInvalid
		}
		t, e := d.Token()
		if e != nil {
			return errInvalid
		}
		switch t {
		case json.Delim('{'), json.Delim('['):
			keys := map[string]bool{}
			for d.More() {
				child := ""
				if t == json.Delim('[') {
					arrays++
					if arrays > 2000000 {
						return errInvalid
					}
					switch field {
					case "dependencies":
						dependencies--
						if dependencies < 0 {
							return errInvalid
						}
					case "components", "packages":
						itemLimit--
						if itemLimit < 0 {
							return errInvalid
						}
					case "relationships", "dependson":
						edgeLimit--
						if edgeLimit < 0 {
							return errInvalid
						}
					}
				}
				if t == json.Delim('{') {
					key, e := d.Token()
					s, ok := key.(string)
					// encoding/json also folds the long s and Kelvin sign onto ASCII fields.
					child = strings.ToLower(strings.ToUpper(s))
					if depth == 0 {
						switch child {
						case "bomformat", "specversion", "spdxversion":
							if s != "bomFormat" && s != "specVersion" && s != "spdxVersion" {
								return errInvalid
							}
						}
					}
					if e != nil || !ok || keys[child] {
						return errInvalid
					}
					keys[child] = true
				}
				if e := visit(depth+1, child); e != nil {
					return e
				}
			}
			_, e = d.Token()
			return e
		}
		return nil
	}
	if visit(0, "") != nil {
		return errInvalid
	}
	if _, e := d.Token(); e != io.EOF {
		return errInvalid
	}
	return nil
}

func parse(ctx context.Context, b []byte, hash string, maxItems, maxEdges int) (*inventory, error) {
	var d document
	if checkJSON(ctx, b, maxItems+1, maxEdges) != nil || json.Unmarshal(b, &d) != nil {
		return nil, errInvalid
	}
	inv := &inventory{GapDetails: make(map[gap]int)}
	recordGap := func(ref, reason string) {
		inv.Gaps++
		inv.GapDetails[gap{ref, reason}]++
	}
	refs := map[string]int{}
	roots := []string{}
	add := func(o occurrence) error {
		if len(inv.Items) >= maxItems || strings.TrimSpace(o.Name) == "" {
			return errInvalid
		}
		if o.Ref == "" {
			o.Ref = fmt.Sprintf("#missing-%d", len(inv.Items))
			recordGap(o.Ref, "Missing component reference")
		} else if strings.HasPrefix(o.Ref, "#missing-") {
			return errInvalid
		}
		if _, ok := refs[o.Ref]; ok {
			return errInvalid
		}
		for _, s := range []string{o.Name, o.Version, o.Ref, o.PURL} {
			if len(s) > 1024 || strings.ContainsAny(s, "\x00\n\r") {
				return errInvalid
			}
		}
		reason := "Missing PURL"
		if o.PURL != "" {
			p, e := purl.FromString(o.PURL)
			switch {
			case e != nil:
				reason = "Invalid PURL"
			case p.Version != "" && o.Version != "" && p.Version != o.Version:
				reason = "PURL version conflict"
			default:
				if o.Version == "" {
					o.Version = p.Version
				}
				o.Ecosystem = p.Type
				p.Version = ""
				o.Identity = p.String()
			}
		}
		if len(o.Identity) > 1024 || strings.ContainsAny(o.Identity, "\x00\n\r") {
			return errInvalid
		}
		if o.Identity == "" {
			o.Identity = "local:" + hash + ":" + o.Ref
			recordGap(o.Ref, reason)
		}
		if o.Version == "" {
			recordGap(o.Ref, "Missing version")
		}
		refs[o.Ref] = len(inv.Items)
		inv.Items = append(inv.Items, o)
		return nil
	}
	link := func(a, b string) { inv.Edges = append(inv.Edges, edge{a, b}) }
	switch {
	case d.BomFormat == "CycloneDX" && d.SPDXVersion == "" && d.Packages == nil && (d.SpecVersion == "1.4" || d.SpecVersion == "1.5" || d.SpecVersion == "1.6" || d.SpecVersion == "1.7"):
		inv.Format = "CycloneDX-" + d.SpecVersion
		inv.Serial = d.SerialNumber
		inv.Generated = d.Metadata.Timestamp
		inv.Tools = d.Metadata.Tools
		if d.Version > 0 {
			inv.Identifier = fmt.Sprint(d.Version)
		}
		var walk func(component) error
		walk = func(c component) error {
			o := occurrence{Ref: c.Ref, Name: c.Name, Version: c.Version, PURL: c.PURL, Supplier: c.Supplier.Name, Publisher: c.Publisher, CPE: c.CPE, Kind: c.Type, Scope: c.Scope, Hashes: c.Hashes, External: c.ExternalReferences}
			var urls []struct{ Type, URL string }
			if len(c.ExternalReferences) > 0 && json.Unmarshal(c.ExternalReferences, &urls) != nil {
				return errInvalid
			}
			for _, u := range urls {
				if u.Type == "vcs" {
					o.Source = u.URL
				}
			}
			empty := 0
			for _, l := range c.Licenses {
				s := first(l.Expression, l.License.ID, l.License.Name)
				if s == "" {
					empty++
					continue
				}
				if first(l.Acknowledgement, l.License.Acknowledgement) == "concluded" {
					o.Concluded = append(o.Concluded, s)
				} else {
					o.Declared = append(o.Declared, s)
				}
			}
			if err := add(o); err != nil {
				return err
			}
			for range empty {
				recordGap(inv.Items[len(inv.Items)-1].Ref, "Empty licence entry")
			}
			for _, child := range c.Components {
				if e := walk(child); e != nil {
					return e
				}
			}
			return nil
		}
		if c := d.Metadata.Component; c != nil {
			if walk(*c) != nil {
				return nil, errInvalid
			}
			roots = append(roots, inv.Items[0].Ref)
		}
		for _, c := range d.Components {
			if walk(c) != nil {
				return nil, errInvalid
			}
		}
		for _, r := range d.Dependencies {
			for _, to := range r.DependsOn {
				link(r.Ref, to)
			}
		}
	case (d.SPDXVersion == "SPDX-2.3" || d.SPDXVersion == "SPDX-2.2") && d.BomFormat == "" && d.Components == nil:
		inv.Format = d.SPDXVersion
		inv.Identifier = d.DocumentNamespace
		inv.Generated = d.CreationInfo.Created
		inv.Tools = d.CreationInfo.Creators
		roots = d.DocumentDescribes
		for _, p := range d.Packages {
			o := occurrence{Ref: p.SPDXID, Name: p.Name, Version: p.VersionInfo, Supplier: p.Supplier, Publisher: p.Originator, Kind: p.PrimaryPackagePurpose, Source: first(p.SourceInfo, p.DownloadLocation), Hashes: p.Checksums, External: p.ExternalRefs}
			if p.LicenseDeclared != "" {
				o.Declared = []string{p.LicenseDeclared}
			}
			if p.LicenseConcluded != "" {
				o.Concluded = []string{p.LicenseConcluded}
			}
			for _, r := range p.ExternalRefs {
				switch strings.ToLower(r.ReferenceType) {
				case "purl":
					if r.ReferenceLocator == "" || o.PURL != "" && o.PURL != r.ReferenceLocator {
						return nil, errInvalid
					}
					o.PURL = r.ReferenceLocator
				case "cpe22type", "cpe23type":
					o.CPE = r.ReferenceLocator
				}
			}
			if add(o) != nil {
				return nil, errInvalid
			}
		}
		for _, r := range d.Relationships {
			a, b := r.SPDXElementID, r.RelatedSPDXElement
			switch r.RelationshipType {
			case "DESCRIBES":
				if a == d.SPDXID {
					roots = append(roots, b)
				}
			case "DESCRIBED_BY":
				if b == d.SPDXID {
					roots = append(roots, a)
				}
			case "DEPENDS_ON":
				link(a, b)
			case "DEPENDENCY_OF":
				link(b, a)
			}
		}
	default:
		return nil, errInvalid
	}
	if len(inv.Items) == 0 || len(inv.Edges) > maxEdges || len(d.Relationships) > maxEdges || len(d.Dependencies) > maxEdges || ctx.Err() != nil {
		return nil, errInvalid
	}
	if inv.Generated != "" {
		if _, e := time.Parse(time.RFC3339, inv.Generated); e != nil {
			return nil, errInvalid
		}
	}
	adj := map[string][]string{}
	seen := map[edge]bool{}
	valid := inv.Edges[:0]
	for _, e := range inv.Edges {
		_, a := refs[e.From]
		_, b := refs[e.To]
		if !a || strings.HasPrefix(e.From, "#missing-") {
			if b && !strings.HasPrefix(e.To, "#missing-") {
				recordGap(e.To, "Unresolved dependency source")
			} else {
				recordGap("", "Unresolved dependency endpoints")
			}
			continue
		}
		if !b || strings.HasPrefix(e.To, "#missing-") {
			recordGap(e.From, "Unresolved dependency target")
			continue
		}
		if !seen[e] {
			seen[e] = true
			valid = append(valid, e)
			adj[e.From] = append(adj[e.From], e.To)
		}
	}
	inv.Edges = valid
	var queue []string
	for _, root := range roots {
		if i, ok := refs[root]; ok && inv.Items[i].Depth == nil {
			inv.Items[i].Depth = new(int)
			queue = append(queue, root)
		}
	}
	for len(queue) > 0 {
		a := queue[0]
		queue = queue[1:]
		depth := *inv.Items[refs[a]].Depth
		if depth >= 64 {
			continue
		}
		for _, b := range adj[a] {
			o := &inv.Items[refs[b]]
			if o.Depth == nil {
				n := depth + 1
				o.Depth = &n
				o.Parent = a
				queue = append(queue, b)
			}
		}
	}
	return inv, nil
}
func first(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}
