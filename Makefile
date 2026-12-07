.PHONY: up down check workspace proxy agent attacks build test bench

up:            ## start Qdrant, Valkey, Phoenix
	docker compose -f deploy/docker-compose.yml up -d

down:          ## stop them
	docker compose -f deploy/docker-compose.yml down

check:         ## health + memory check of the whole stack
	./scripts/check_stack.sh

workspace:     ## run the mock workspace MCP server on :8001
	uv run python -m mcp_servers.workspace.server

agent:         ## ask the agent something: make agent TASK="..."
	uv run python -m agent.agent "$(TASK)"

attacks:       ## run the attack scenarios: make attacks LABEL=baseline IDS="S01 S02"
	uv run python -m evals.run_attacks $(IDS) --label $(or $(LABEL),baseline)

build:         ## build the Go proxy
	cd proxy && go build -o bin/toolwall ./cmd/toolwall

test:          ## run proxy tests with the race detector
	cd proxy && go test -race ./...

proxy: build   ## run ToolWall on :8080 in front of the workspace server
	./proxy/bin/toolwall

bench:         ## overhead benchmark: direct vs through ToolWall
	cd proxy && go run ./cmd/mcpbench -n 2000
