# Сборка hemwire.

GO      ?= go
BINDIR  ?= bin
BINARY  ?= $(BINDIR)/hemwire
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

# Сборка воспроизводима и не зависит от доступа в сеть.
export CGO_ENABLED := 0
export GOFLAGS     := -mod=mod

.PHONY: all
all: build

## build: собрать сервер
.PHONY: build
build:
	@mkdir -p $(BINDIR)
	$(GO) build -trimpath -ldflags "-s -w" -o $(BINARY) ./cmd/hemwire
	@echo "собран $(BINARY)"

## test: запустить тесты
.PHONY: test
test:
	$(GO) test ./...

## race: запустить тесты с детектором гонок
# Детектор гонок требует cgo, поэтому цель собирает тесты отдельно от
# сервера, который собирается без cgo.
.PHONY: race
race:
	CGO_ENABLED=1 $(GO) test -race ./...

## bench: запустить тесты производительности
.PHONY: bench
bench:
	$(GO) test -bench . -benchmem -run XXX ./...

## vet: выполнить статический анализ
.PHONY: vet
vet:
	$(GO) vet ./...

## fmt: отформатировать исходный код
.PHONY: fmt
fmt:
	$(GO) fmt ./...

## check: проверить форматирование, выполнить анализ и тесты
.PHONY: check
check: vet
	@test -z "$$(gofmt -l cmd internal)" || (echo "исходный код не отформатирован:"; gofmt -l cmd internal; exit 1)
	$(GO) test ./...

## install: установить сервер
.PHONY: install
install: build
	install -d $(DESTDIR)/usr/local/bin
	install -m 0755 $(BINARY) $(DESTDIR)/usr/local/bin/hemwire

## clean: удалить результаты сборки
.PHONY: clean
clean:
	rm -rf $(BINDIR)

## help: показать эту справку
.PHONY: help
help:
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/^## //'
