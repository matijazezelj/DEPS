# Licensing scope

The MIT text in LICENSE applies to original DEPS code and documentation contributed under those terms. The copyright notice identifies the Dependencies in a Box contributors. Existing sibling projects keep their own licences. No third-party work is relicensed by this declaration.

[Third-party notices](THIRD_PARTY.md) includes licence texts for linked Go modules and the Go standard library from the pinned build sources. The local Trivy dependency inventory marked go-spdx, pgx and its helpers and packageurl-go MIT, and the golang.org/x modules BSD-3-Clause. The source release references these modules through go.mod and go.sum. It does not vendor the SPDX list database or ship linked binaries. Review generated data and notices before redistributing binaries.

The Grafana, PostgreSQL, VictoriaMetrics, Go and base images, external tools, dashboard screenshots, fonts and other assets keep their own terms. Deployment references images separately. The DEPS container copies the builder's CA bundle. Verify notices and applicable redistribution obligations before publishing images. Verify the licences of OSV records at their [original sources](https://google.github.io/osv.dev/data/), KEV, EPSS, scanner databases and uploaded SBOMs. No third-party feed mirror is supplied. Synthetic test records are labelled for isolated use.
