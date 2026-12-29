package main

import (
	"strings"
	"testing"
)

func TestCatalogue(t *testing.T) {
	valid := `{"as_of":"2026-01-01T00:00:00Z","versions":["pkg:golang/example.org/app@v1.2.3","pkg:npm/%40org/lib@2.0.0?arch=arm64"]}`
	rows, err := catalogueRows(t.Context(), []byte(valid))
	if err != nil || len(rows) != 2 || rows[0][1] != "v1.2.3" || rows[1][0] != "pkg:npm/%40org/lib?arch=arm64" {
		t.Fatal(rows, err)
	}
	for _, bad := range []string{"pkg:npm/test@1.2.3?label=" + strings.Repeat("é", 200), "", "broken", "pkg:deb/apt@1.2.3", "pkg:npm/pkg@1.0.0-beta", "pkg:npm/pkg", "pkg:golang/example.org/app@v1.2.5"} {
		input := strings.Replace(valid, "pkg:npm/%40org/lib@2.0.0?arch=arm64", bad, 1)
		if _, err := catalogueRows(t.Context(), []byte(input)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
