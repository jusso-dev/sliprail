.PHONY: build build-web build-go test test-go test-web test-browser vet check-deps notices clean docker-build smoke

BIN := bin/sliprail

all: build

build-web:
	cd web && pnpm install --frozen-lockfile && pnpm build
	rm -rf internal/webui/dist/*
	cp -R web/dist/* internal/webui/dist/

build-go:
	mkdir -p bin
	go build -trimpath -o $(BIN) ./cmd/sliprail

build: build-web build-go

test-go:
	go test -race -count=1 -timeout 30m ./...

test-web:
	cd web && pnpm typecheck && pnpm test

# Needs Google Chrome and a built binary.
test-browser:
	cd web && pnpm test:browser

test: test-go test-web

vet:
	go vet ./...

# Looks for known vulnerabilities in everything that is built into Sliprail.
check-deps:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...
	cd web && pnpm audit --prod

# Run this after changing a dependency. Its licence has to be inside the program.
notices:
	go run ./scripts/notices internal/notices/THIRD_PARTY_NOTICES.txt

clean:
	rm -rf bin coverage.out internal/webui/dist/* web/dist

docker-build:
	docker build -t sliprail:local .

smoke:
	./scripts/e2e-compose-smoke.sh
