NAME ?= mottainai-pawaanpu
CLI_NAME ?= pawaanpuctl
# Optional components, in the main module and in the others.
COMPONENTS := pawaanpu-gateway pawaanpu-mcp pawaanpu-relay pawaanpu-hostd
MODULE_COMPONENTS := pawaanpu-tunnel pawaanpu-events
PROGRAMS := $(NAME) $(CLI_NAME) $(COMPONENTS) $(MODULE_COMPONENTS)
MODULES := integrations/pawaanpu-tunnel integrations/pawaanpu-events
MODULE := github.com/MottainaiCI/mottainai-pawaanpu
GOLANG_VERSION=$(shell go env GOVERSION)

override LDFLAGS += -X "$(MODULE)/internal/version.BuildTime=$(shell date -u '+%Y-%m-%d %H:%M:%S %Z')"
override LDFLAGS += -X "$(MODULE)/internal/version.BuildCommit=$(shell git rev-parse --verify -q HEAD || echo unknown)"
override LDFLAGS += -X "$(MODULE)/internal/version.BuildGoVersion=$(GOLANG_VERSION)"

DESTDIR =
UBINDIR ?= /usr/bin
SYSCONFDIR ?= /etc
SYSTEMDDIR ?= /usr/lib/systemd/system
INITDIR ?= /etc/init.d
CONFDIR ?= /etc/conf.d
LOGROTATEDIR ?= /etc/logrotate.d

.PHONY: all
all: build integrations

.PHONY: help
help:
	# make - build all the programs
	# make build - build only the daemon and the command line client
	# make integrations - build only the optional components
	# make <program> - build only one program:
	#   $(PROGRAMS)
	# make test - run the tests (as root they verify also the change of user)
	# make performance - measure throughput and latency
	# make lint - check the project code style
	# make proto - generate the code of the APIs (it requires protoc)

.PHONY: clean
clean:
	rm -rf dist/ $(PROGRAMS) coverage.txt

.PHONY: build
build: $(NAME) $(CLI_NAME)

.PHONY: integrations
integrations: $(COMPONENTS) $(MODULE_COMPONENTS)

# The targets are always executed: go build knows what is changed.
.PHONY: $(PROGRAMS)
$(NAME) $(CLI_NAME) $(COMPONENTS):
	CGO_ENABLED=0 go build -ldflags '$(LDFLAGS)' -o $@ ./cmd/$@

pawaanpu-tunnel: MODULE_DIR = integrations/pawaanpu-tunnel
pawaanpu-events: MODULE_DIR = integrations/pawaanpu-events
$(MODULE_COMPONENTS):
	cd $(MODULE_DIR) && CGO_ENABLED=0 go build -ldflags '$(LDFLAGS)' -o $(CURDIR)/$@ ./cmd/$@

.PHONY: test
test:
	go test -race ./...

# The other modules have their vendor, that contains also a copy of this module.
.PHONY: check-vendor
check-vendor:
	@set -e; for m in $(MODULES); do (cd $$m/vendor/$(MODULE) && find . -name '*.go' | while read -r f; do \
		cmp -s "$$f" "$(CURDIR)/$$f" || { echo "$$m/vendor: $$f is old, run make vendor"; exit 1; }; done); done

.PHONY: test-integrations
test-integrations: check-vendor
	set -e; for m in $(MODULES); do (cd $$m && go vet ./... && go test -race ./...); done

.PHONY: performance
performance:
	PAWAANPU_PERFORMANCE=1 go test -count=1 -v ./tests/performance

.PHONY: coverage
coverage:
	go test ./... -coverpkg=./internal/...,./pkg/client/...,./pkg/archive/...,./pkg/pki/...,./pkg/transport/... \
		-coverprofile=coverage.txt -race -covermode=atomic

.PHONY: lint
lint:
	@test -z "$$(find api cmd integrations internal pkg tests -name vendor -prune -o -name '*.go' -print | xargs gofmt -l | tee /dev/stderr)"
	go vet ./...

.PHONY: proto
proto:
	./scripts/genproto.sh

.PHONY: vendor
vendor:
	go mod tidy
	go mod vendor
	set -e; for m in $(MODULES); do (cd $$m && go mod tidy && go mod vendor); done

.PHONY: install
install:
	install -d $(DESTDIR)$(UBINDIR) $(DESTDIR)$(SYSCONFDIR)/$(NAME)
	install -d -m 0700 $(DESTDIR)$(SYSCONFDIR)/$(NAME)/tls
	install -d $(DESTDIR)$(SYSCONFDIR)/$(NAME)/profiles
	install -m 0755 $(NAME) $(CLI_NAME) $(DESTDIR)$(UBINDIR)/
	install -m 0644 configs/$(NAME).yml $(DESTDIR)$(SYSCONFDIR)/$(NAME)/config.yml.example

.PHONY: install-integrations
install-integrations:
	install -d $(DESTDIR)$(UBINDIR) $(DESTDIR)$(SYSCONFDIR)/$(NAME)
	install -m 0755 $(COMPONENTS) $(MODULE_COMPONENTS) $(DESTDIR)$(UBINDIR)/
	set -e; for c in gateway mcp relay hostd events; do \
		install -m 0644 configs/$$c.yml $(DESTDIR)$(SYSCONFDIR)/$(NAME)/$$c.yml.example; done

.PHONY: install-systemd
install-systemd:
	install -d $(DESTDIR)$(SYSTEMDDIR)
	install -m 0644 contrib/systemd/$(NAME).service contrib/systemd/pawaanpu-provision.service $(DESTDIR)$(SYSTEMDDIR)/

.PHONY: install-integrations-systemd
install-integrations-systemd:
	install -d $(DESTDIR)$(SYSTEMDDIR)
	install -m 0644 contrib/systemd/pawaanpu@.service contrib/systemd/pawaanpu-tunnel.service $(DESTDIR)$(SYSTEMDDIR)/

.PHONY: install-integrations-openrc
install-integrations-openrc:
	install -d $(DESTDIR)$(INITDIR)
	set -e; for c in gateway mcp relay hostd events; do \
		install -m 0755 contrib/openrc/pawaanpu-component.initd $(DESTDIR)$(INITDIR)/pawaanpu-$$c; done
	install -m 0755 contrib/openrc/pawaanpu-tunnel.initd $(DESTDIR)$(INITDIR)/pawaanpu-tunnel
	install -d $(DESTDIR)$(CONFDIR)
	install -m 0644 contrib/openrc/pawaanpu-tunnel.confd $(DESTDIR)$(CONFDIR)/pawaanpu-tunnel

.PHONY: install-openrc
install-openrc:
	install -d $(DESTDIR)$(INITDIR) $(DESTDIR)$(CONFDIR)
	install -m 0755 contrib/openrc/$(NAME).initd $(DESTDIR)$(INITDIR)/$(NAME)
	install -m 0644 contrib/openrc/$(NAME).confd $(DESTDIR)$(CONFDIR)/$(NAME)

# To choose the daemons: make install-logrotate LOGROTATE=pawaanpu-hostd
LOGROTATE ?= $(NAME)

.PHONY: install-logrotate
install-logrotate:
	install -d $(DESTDIR)$(LOGROTATEDIR)
	install -m 0644 $(addprefix contrib/logrotate/,$(LOGROTATE)) $(DESTDIR)$(LOGROTATEDIR)/

.PHONY: goreleaser-snapshot
goreleaser-snapshot:
	rm -rf dist/ || true
	GOVERSION=$(GOLANG_VERSION) goreleaser release --skip=validate,publish --snapshot --verbose
