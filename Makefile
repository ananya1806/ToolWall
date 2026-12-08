.PHONY: up down check workspace proxy agent eval build test bench classifier demo site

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

eval:          ## benchmark: make eval SUITE=own|banking VIA=direct|proxy [ARGS="--user-tasks 0 1"]
	uv run python -m evals.harness --suite $(or $(SUITE),own) --via $(or $(VIA),direct) $(ARGS)

build:         ## build the Go proxy
	cd proxy && go build -o bin/toolwall ./cmd/toolwall

test:          ## run proxy tests with the race detector
	cd proxy && go test -race ./...

proxy: build   ## run ToolWall on :8080 in front of the workspace server
	./proxy/bin/toolwall

bench:         ## overhead benchmark: direct vs through ToolWall
	cd proxy && go run ./cmd/mcpbench -n 2000

classifier:    ## run the Prompt Guard 2 classifier service on :8010
	uv run python -m classifier.server

demo: build    ## replay one prompt-injection attack without and with ToolWall (no GPU): make demo [ARGS="--scenario S10 --live"]
	uv run python scripts/demo.py $(ARGS)

site: build    ## rebuild the static demo page (site/index.html) from the recorded runs
	uv run python scripts/build_site.py
