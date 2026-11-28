.PHONY: build run vet proto certs compose-up compose-execution compose-down

build:
	mkdir -p bin
	go build -o bin/qk-server ./cmd/qk-server
	go build -o bin/qk-worker ./cmd/qk-worker

run:
	go run ./cmd/qk-server

vet:
	go vet ./...

proto:
	mkdir -p pkg/proto/worker/v1
	protoc -I proto --go_out=pkg/proto/worker/v1 --go_opt=paths=source_relative --go-grpc_out=pkg/proto/worker/v1 --go-grpc_opt=paths=source_relative proto/worker.proto

certs:
	./scripts/generate-dev-certs.sh

compose-up:
	docker compose -f deploy/compose/docker-compose.yml up -d postgres redis minio

compose-execution: certs
	docker compose -f deploy/compose/docker-compose.yml --profile execution up -d --build

compose-down:
	docker compose -f deploy/compose/docker-compose.yml --profile execution down
