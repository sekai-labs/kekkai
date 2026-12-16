BINARY := bin/kekkai
GOFLAGS := -trimpath

.PHONY: build test lint vuln clean

build:
	CGO_ENABLED=0 go build $(GOFLAGS) -o $(BINARY) ./cmd/kekkai

test:
	go test -race -v ./...

lint:
	go vet ./...
	staticcheck ./...

vuln:
	govulncheck ./...

clean:
	rm -rf bin/
