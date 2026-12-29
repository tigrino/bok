# Builds Bok. "make help" lists the targets.

GO ?= go

# Leaves out the symbol tables, which makes the programs smaller.
GO_LDFLAGS ?= -s -w

# Settings from the user's environment that would change the result.
export CGO_ENABLED := 0
export GOTOOLCHAIN := local
export GOWORK := off
export GOFLAGS := -buildvcs=false

nebula := github.com/slackhq/nebula
nebula_version := $(shell sed -n 's|^[[:space:]]*$(nebula) v||p' go.mod)

# Make would expand the value when it passes the variable to a shell.
unexport BOK_VERSION

# The version and the names of the patches end up in shell commands, so other characters
# are refused. The names are only counted here and never passed to a shell.
version_chars := A-Za-z0-9.+~_-
quote = '$(subst ','\'',$(1))'
ifneq ($(value BOK_VERSION),$(shell printf %s $(call quote,$(value BOK_VERSION)) | tr -cd '$(version_chars)'))
$(error BOK_VERSION may contain only the characters $(version_chars))
endif
ifneq ($(shell find patches -name '*[!A-Za-z0-9._-]*' -exec printf x \;),)
$(error the file names in patches/ may contain only the characters A-Za-z0-9._-)
endif

# BOK_VERSION takes precedence, for example in packages. Git is only asked if this
# directory is itself a checkout, not if it was unpacked inside another one.
git_version = $(shell git describe --tags --match 'v*' --always --dirty 2>/dev/null | tr -cd '$(version_chars)')
version := $(patsubst v%,%,$(or $(BOK_VERSION),$(if $(wildcard .git),$(git_version)),0.0.0-unknown))

exe := $(if $(filter windows,$(GOOS)),.exe)
programs := build/bin/bok$(exe) build/bin/bok-cert$(exe)

# The directories are listed as well, since their time stamps show removed files.
sources := Makefile $(shell find cmd internal ! -name '*_test.go')

patches := $(sort $(wildcard patches/*.patch))
apply_patches = for p in $(patches); do patch -f -F0 -p1 -d $(1) <"$$p" || exit 1; done

# "go mod vendor" copies only packages that are imported somewhere.
imports = find cmd internal test -name '*.go' -exec sed -n \
	's|^\(import\)\{0,1\}[[:space:]]*[A-Za-z0-9_.]*[[:space:]]*"\([a-z0-9.-]*\.[a-z]*/[^"]*\)"$$|\2|p' {} + 2>/dev/null | \
	LC_ALL=C sort -u

# A copy of everything that determines the content of vendor/. It is written last,
# so an interrupted run leaves none and the next run starts again. Comparing the
# content also notices removed patches and ignores changed time stamps.
vendor_stamp := vendor/.bok-stamp
vendor_state = for f in go.mod go.sum $(patches); do echo "== $$f"; cat "$$f" || exit 1; done; \
	echo '== imports'; $(imports)

deb_files := $(wildcard LICENSE Makefile README.md build-tools cmd debian doc \
	go.mod go.sum internal patches test)

.PHONY: all vendor build test test-nebula test-net deb clean help
.PHONY: FORCE nebula-copy nebula-unit nebula-udp nebula-e2e
.DELETE_ON_ERROR:

# "make -j clean build" must not build while it deletes.
ifneq ($(filter clean,$(MAKECMDGOALS)),)
.NOTPARALLEL:
endif

all: build

vendor: $(vendor_stamp)

ifneq ($(shell ($(vendor_state)) 2>/dev/null | cmp -s - $(vendor_stamp) && echo same),same)
$(vendor_stamp): FORCE
endif
$(vendor_stamp):
	rm -rf vendor
	@mkdir -p build
	@($(vendor_state)) >build/vendor-stamp
	$(GO) mod verify
	$(GO) mod vendor
	$(call apply_patches,vendor/$(nebula))
	@mv build/vendor-stamp $@

build: $(programs)

# Changes only if a setting that affects the programs has changed.
build/settings: FORCE
	@mkdir -p build
	@{ echo '$(version)'; echo '$(GO_LDFLAGS)'; $(GO) env GOVERSION GOOS GOARCH \
		GO386 GOAMD64 GOARM GOARM64 GOEXPERIMENT GOFIPS140; } >$@.new
	@if cmp -s $@.new $@; then rm $@.new; else mv $@.new $@; fi

build/bin/bok$(exe): $(sources) $(vendor_stamp) build/settings
	$(GO) build -mod=vendor -trimpath -ldflags '$(GO_LDFLAGS) -X main.version=$(version)' -o $@ ./cmd/bok

build/bin/bok-cert$(exe): Makefile $(vendor_stamp) build/settings
	$(GO) build -mod=vendor -trimpath -ldflags '$(GO_LDFLAGS) -X main.Build=$(nebula_version)' -o $@ $(nebula)/cmd/nebula-cert

# The tests run twice, because those that count allocations are skipped with the race
# detector. It needs a C compiler and does not exist for every platform.
test: $(vendor_stamp)
	$(GO) vet -mod=vendor ./...
	$(GO) test -mod=vendor ./...
	@if reason=$$(CGO_ENABLED=1 $(GO) build -race runtime/race runtime/cgo 2>&1); then \
		echo "$(GO) test -race ./..."; \
		CGO_ENABLED=1 $(GO) test -mod=vendor -race ./...; \
	else \
		echo "WARNING: no tests with the race detector, it does not work here:" >&2; \
		printf '%s\n' "$$reason" >&2; \
	fi

test-nebula:
	$(MAKE) -k -j3 nebula-unit nebula-udp nebula-e2e

# "go mod vendor" leaves out test files, so the tests need a copy of the module. The
# module cache is read-only, and so is a copy that was interrupted.
nebula-copy:
	@if [ -d build/nebula-test ]; then chmod -R u+w build/nebula-test; fi
	rm -rf build/nebula-test
	@mkdir -p build
	$(GO) mod download $(nebula)
	$(GO) mod verify
	cp -R "$$($(GO) list -mod=readonly -m -f '{{.Dir}}' $(nebula))" build/nebula-test
	chmod -R u+w build/nebula-test
	$(call apply_patches,build/nebula-test)
	printf 'package udp\n\nfunc init() { WrapListener = func(c Conn) Conn { return c } }\n' \
		>build/nebula-test/udp/test_hook.go

nebula-unit: nebula-copy
	cd build/nebula-test && $(GO) test -count=1 $$($(GO) list ./... | grep -v '/nebula/udp$$')

nebula-udp: nebula-copy
	cd build/nebula-test && GO='$(GO)' ../../build-tools/test-nebula-udp

nebula-e2e: nebula-copy
	cd build/nebula-test && $(GO) test -count=1 -tags=e2e_testing ./e2e

test-net: build
	@if [ ! -x test/net/run ]; then \
		echo "test-net: test/net/run is missing or not executable" >&2; exit 1; fi
	test/net/run

# dpkg-buildpackage writes its results next to the source directory, so it runs on a
# copy inside build/.
deb: $(vendor_stamp)
	@if [ ! -f debian/rules ]; then echo "deb: debian/rules is missing" >&2; exit 1; fi
	@if ! command -v dpkg-buildpackage >/dev/null; then \
		echo "deb: dpkg-buildpackage is missing, install dpkg-dev" >&2; exit 1; fi
	rm -rf build/deb
	mkdir -p build/deb
	cp -a $(deb_files) vendor build/deb/
	cd build/deb && MAKEFLAGS= BOK_VERSION='$(version)' dpkg-buildpackage -us -uc -b $(if $(GOARCH),-a$(GOARCH))
	rm -rf build/deb

clean:
	@if [ -d build/nebula-test ]; then chmod -R u+w build/nebula-test; fi
	rm -rf build vendor

help:
	@echo 'make              build bok and bok-cert in build/bin/'
	@echo 'make vendor       download, verify and patch Nebula and its dependencies'
	@echo 'make test         vet and test Bok'
	@echo 'make test-nebula  run the tests of Nebula itself on the patched source'
	@echo 'make test-net     test real nodes in network namespaces'
	@echo 'make deb          build a Debian package in build/, with GOARCH=arm64 for arm64'
	@echo 'make clean        remove build/ and vendor/'
	@echo
	@echo 'Variables: GO (go command), GOOS and GOARCH (target system),'
	@echo 'GO_LDFLAGS (default -s -w), BOK_VERSION (default from git)'
