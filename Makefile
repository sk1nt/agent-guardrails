.PHONY: build test install-bin install-agy install-omp install-all install-timer

build:
	mkdir -p bin && go build -o bin/agent-guardrails ./cmd/agent-guardrails

test:
	go vet ./... && go test -count=1 -race -v ./... && (cd plugins/omp && /home/rwest/.bun/bin/bun test)

install-bin: build
	install -D -m 0755 bin/agent-guardrails $(HOME)/.local/bin/agent-guardrails

install-agy:
	mkdir -p $(HOME)/.gemini/config/plugins/agent-guardrails
	install -m 0644 plugins/agy/plugin.json $(HOME)/.gemini/config/plugins/agent-guardrails/plugin.json
	install -m 0644 plugins/agy/hooks.json $(HOME)/.gemini/config/plugins/agent-guardrails/hooks.json

install-omp:
	mkdir -p $(HOME)/.omp/agent/extensions
	ln -sfn $(CURDIR)/plugins/omp/agent-guardrails.ts $(HOME)/.omp/agent/extensions/agent-guardrails.ts

install-all: install-bin install-agy install-omp

install-timer:
	mkdir -p $(HOME)/.config/systemd/user
	install -m 0644 deploy/agent-guardrails-mine.service $(HOME)/.config/systemd/user/agent-guardrails-mine.service
	install -m 0644 deploy/agent-guardrails-mine.timer $(HOME)/.config/systemd/user/agent-guardrails-mine.timer
	systemctl --user daemon-reload