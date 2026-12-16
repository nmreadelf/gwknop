.PHONY: generate build test test-integration clean

generate:
	go generate ./internal/bpfprog/...

build: generate
	go build -o bin/gwknopd ./cmd/gwknopd
	go build -o bin/gwknop ./cmd/gwknop

test:
	go test -v -race ./...

test-integration: build
	sudo go test -v -race -tags=integration ./test/integration/...

clean:
	rm -rf bin/
