BINARY_NAME=prometheus-dnssec-exporter

.PHONY: build test lint docker

build:
	@go build -o bin/$(BINARY_NAME) .

test:
	@go test -race ./...

lint:
	@golangci-lint run ./...

docker:
	@docker build -t $(BINARY_NAME) .
