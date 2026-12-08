# Releases are 1.4.<commits on main>, so every commit has a higher one (1.3
# counted the commits of the repository the server came from, up to
# 1.3.204). An untracked file counts as dirty: go build compiles every .go
# file there.
VERSION ?= 1.4.$(shell git rev-list --count HEAD 2>/dev/null || echo 0)$(shell test -z "$$(git status --porcelain 2>/dev/null)" || echo -dirty)
COMMIT  := $(shell git rev-parse --short HEAD 2>/dev/null)
# A build with EXTRA says so (1.4.5-extra): it isn't a release, so it never
# updates itself to one without them.
LDFLAGS = -s -w -X main.version=$(VERSION)$(if $(strip $(EXTRA)),-extra)
BINDIR ?= $(HOME)/.local/bin
# macOS keeps what a program may reach on the local network by its code
# signature, and Go's linker signs every binary ad hoc as "a.out". install
# signs it under a name of its own: ad hoc, or with SIGN_AS from local.mk
# (an identity `security find-identity -p codesigning` lists), the only
# signature macOS follows from one build to the next.
SIGN_ID ?= com.zoxobit.zoxot.server
SIGN_AS ?= -
PORT ?= 7713
# dist signs SHA256SUMS.txt with this ssh-keygen key (set it in local.mk);
# its public half is ReleaseKeys in internal/host/update.go and release_key
# in scripts/install.sh.
RELEASE_KEY ?=
# EXTRA is .go files kept outside this repository (an agent's Lister, say)
# that build, install and test compile into internal/host through go's
# -overlay. dist never does: a release is this repository alone.
EXTRA ?=

-include local.mk

OVERLAY := $(if $(strip $(EXTRA)),-overlay build/overlay.json)
TESTENV := $(if $(strip $(EXTRA)),ZOXOT_EXTRA=1)

# What `make dist` builds: the server needs a Unix terminal (gtach), so no
# Windows build; Windows runs the Linux one under WSL.
DIST := linux/amd64 linux/arm64 linux/arm linux/riscv64 darwin/amd64 darwin/arm64

.DEFAULT_GOAL := help
.PHONY: help all build overlay install test check dist release demo clean

help:
	@printf '%s\n' \
		'  build        bin/zoxot for this computer' \
		'  install      build, then install into BINDIR (~/.local/bin), signed as SIGN_ID on macOS' \
		'  test         gofmt, vet, the installer'"'"'s syntax and the Go tests' \
		'  check        test' \
		'  dist         release archives, install.sh, SHA256SUMS.txt and its signature in dist/' \
		'  release      dist, then tag main vVERSION and publish it as a GitHub release' \
		'  demo         a throwaway server with sample sessions on PORT' \
		'  clean        remove bin/, build/ and dist/'

all: build

build: overlay
	go build $(OVERLAY) -ldflags '$(LDFLAGS)' -o bin/zoxot ./cmd/zoxot

# build/overlay.json puts each EXTRA file in internal/host.
overlay:
	@rm -f build/overlay.json
	@[ -z "$(strip $(EXTRA))" ] || { mkdir -p build && sep= && printf '{"Replace":{' >build/overlay.json && \
		for f in $(abspath $(EXTRA)); do [ -f "$$f" ] || { echo "EXTRA: no $$f" >&2; exit 1; }; \
			printf '%s"%s":"%s"' "$$sep" "$(CURDIR)/internal/host/$$(basename $$f)" "$$f" >>build/overlay.json; sep=,; done && \
		printf '}}\n' >>build/overlay.json; }

install: build
	mkdir -p "$(BINDIR)"
	@[ "$$(uname -s)" != Darwin ] || codesign --force --sign '$(SIGN_AS)' --identifier $(SIGN_ID) --timestamp=none bin/zoxot
	install -m 0755 bin/zoxot "$(BINDIR)/zoxot"

test: overlay
	gofmt -l ./cmd ./internal $(EXTRA) | (! grep .)
	sh -n scripts/install.sh
	go vet $(OVERLAY) ./...
	$(TESTENV) go test $(OVERLAY) ./...

check: test

# The archive's file belongs to root and carries no macOS metadata, in
# GNU tar's words on Linux and bsdtar's on macOS.
TAR_ROOT := $(shell tar --version 2>/dev/null | grep -q 'GNU tar' && echo '--owner=0 --group=0 --numeric-owner' || echo '--no-xattrs --no-mac-metadata --uid 0 --gid 0 --uname root --gname root')

# dist cross-builds each of DIST into dist/zoxot-VERSION-OS-ARCH.tar.gz
# (macOS is "macos"), with scripts/install.sh, VERSION.txt and SHA256SUMS.txt:
# a GitHub release's files.
dist:
	@[ -n '$(RELEASE_KEY)' ] || { echo 'dist signs the release: set RELEASE_KEY (in local.mk) to the release key'"'"'s file'; exit 1; }
	@[ -n '$(ALLOW_DIRTY)' ] || [ -z "$$(git status --porcelain)" ] || { echo 'commit first: the tree is dirty (ALLOW_DIRTY=1 to override)'; exit 1; }
	@[ -n '$(ALLOW_DIRTY)' ] || [ "$$(git rev-parse HEAD)" = "$$(git rev-parse main)" ] || { echo 'dist is for main, whose commits the version counts (ALLOW_DIRTY=1 to override)'; exit 1; }
	rm -rf dist bin/stage
	mkdir -p dist
	@set -e; for p in $(DIST); do \
		os=$${p%/*}; arch=$${p#*/}; name=$$os; [ $$os = darwin ] && name=macos; \
		dir=bin/stage/$$name-$$arch; mkdir -p $$dir; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch GOARM=6 go build -trimpath -ldflags '$(LDFLAGS)' -o $$dir/zoxot ./cmd/zoxot; \
		tar $(TAR_ROOT) -czf dist/zoxot-$(VERSION)-$$name-$$arch.tar.gz -C $$dir zoxot; \
		echo dist/zoxot-$(VERSION)-$$name-$$arch.tar.gz; \
	done
	install -m 0644 scripts/install.sh dist/install.sh
	cd dist && $$(command -v sha256sum >/dev/null && echo sha256sum || echo shasum -a 256) zoxot-$(VERSION)-* install.sh > SHA256SUMS.txt
	ssh-keygen -q -Y sign -f '$(RELEASE_KEY)' -n zoxot-release dist/SHA256SUMS.txt
	@printf 'zoxot namespaces="zoxot-release" %s\n' "$$(sed -n "s/^release_key='\(.*\)'$$/\1/p" scripts/install.sh)" > bin/allowed_signers
	ssh-keygen -Y verify -f bin/allowed_signers -I zoxot -n zoxot-release -s dist/SHA256SUMS.txt.sig < dist/SHA256SUMS.txt
	@echo '$(VERSION) $(COMMIT)' > dist/VERSION.txt

# release tags main as vVERSION and publishes dist/ as that GitHub release
# of GH_REPO (gh signed in with write access). main has to be there first.
# It never replaces a release: a fix is a new commit, so a new version.
GH_REPO ?= zoctl/zoxot
release: dist
	@case '$(VERSION)' in *-dirty) echo 'release: not from a dirty tree' >&2; exit 1;; esac
	@[ "$$(git ls-remote https://github.com/$(GH_REPO).git refs/heads/main | cut -f1)" = "$$(git rev-parse HEAD)" ] || \
		{ echo 'release: push main to github.com/$(GH_REPO) first' >&2; exit 1; }
	git tag -a 'v$(VERSION)' -m 'zoxot $(VERSION)'
	git push https://github.com/$(GH_REPO).git 'v$(VERSION)'
	gh release create 'v$(VERSION)' dist/* -R '$(GH_REPO)' --verify-tag --title 'zoxot $(VERSION)' --generate-notes

# A throwaway server with a few sessions on 127.0.0.1:$(PORT), state in
# build/demo.
demo: build
	PORT=$(PORT) ./scripts/demo.sh

clean:
	rm -rf bin build dist
