# Experimental. Not audited. Not for production use.

export GOTOOLCHAIN = go1.27.3
OFFLINE = GOPROXY=off GOFLAGS=-mod=readonly

.PHONY: setup check demo accuracy

# Needs the network once. Everything after this runs offline.
setup:
	go mod download

check:
	@files="$$($(OFFLINE) "$$(go env GOROOT)/bin/gofmt" -l .)"; \
	  if [ -n "$$files" ]; then echo "gofmt needed: $$files"; exit 1; fi
	$(OFFLINE) go vet ./...
	$(OFFLINE) go test -race -count=1 ./...

# Two lab servers, a baseline, one downgrade, the failed gate. Offline.
demo:
	bash scripts/demo.sh

# Runs both scanners against the lab servers and rewrites docs/accuracy.md.
# Needs uv. The first run fetches sslyze, which is used for this table only.
accuracy:
	$(OFFLINE) go run ./cmd/labbench $(ARGS)
