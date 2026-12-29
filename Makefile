reports = import projects register components documents releases observations history edges paths details licenses findings changes exposure-changes diff impact vulnerabilities finding-history integration-status coverage imports osv refresh catalogue
.PHONY: setup up update backup restore migrate-postgres status logs uninstall test smoke sbom $(reports)
setup:
	@python3 scripts/setup.py
up: setup
up update backup restore migrate-postgres uninstall:
	@python3 scripts/ops.py $@
status:
	docker compose ps
logs:
	docker compose logs --tail 100
$(reports):
	@python3 scripts/deps.py $@
test:
	go test -race ./...
	go vet ./...
	python3 -m unittest discover -s tests
smoke:
	python3 tests/smoke.py
sbom:
	@mkdir -p bin
	CGO_ENABLED=0 GOOS=linux go build -trimpath -o bin/deps .
	SYFT_CHECK_FOR_APP_UPDATE=false syft file:bin/deps -o cyclonedx-json=bin/deps.cdx.json
