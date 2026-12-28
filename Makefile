PREFIX ?= /usr/local
DESTDIR ?=
SYSTEM_UNIT_DIR ?= $(PREFIX)/lib/systemd/system
USER_UNIT_DIR ?= $(PREFIX)/lib/systemd/user
SYSUSERS_DIR ?= $(PREFIX)/lib/sysusers.d
RELEASE_DIR ?= $(if $(CARGO_TARGET_DIR),$(CARGO_TARGET_DIR),target)/release

control := uu-linux-hybrid-controld
helper := uu-linux-hybrid-helper
host := uu-linux-hybrid-hostd
socket := $(host).socket
service := $(host)@.service
user_service := uu-linux-hybrid.service
group := uu-linux-hybrid.conf

.PHONY: build build-host install install-host uninstall uninstall-host check-layout

build:
	cargo build --locked --workspace --release

build-host:
	cargo build --locked --release -p $(host)

check-layout:
	@if test "$(abspath $(PREFIX))" = /usr/local; then \
		for path in /usr/local/lib/uu-linux-hybrid/hostd.state /etc/systemd/system/$(socket) /etc/systemd/system/$(service); do \
			if test -e "$(DESTDIR)$$path" || test -L "$(DESTDIR)$$path"; then \
				echo "检测到 $$path。请先核对已有 hostd 的归属，旧版清理见 compose/README.md。" >&2; exit 1; \
			fi; \
		done; \
	fi

# Installation only copies existing artifacts. Never build or activate services as root.
install:
	test -x "$(RELEASE_DIR)/$(control)"
	$(MAKE) install-host
	install -Dm755 "$(RELEASE_DIR)/$(control)" "$(DESTDIR)$(PREFIX)/bin/$(control)"
	install -Dm755 packaging/native-helper "$(DESTDIR)$(PREFIX)/bin/$(helper)"
	$(call install_unit,$(user_service),$(USER_UNIT_DIR))
	install -d "$(DESTDIR)$(USER_UNIT_DIR)/default.target.wants"
	ln -sfn ../$(user_service) "$(DESTDIR)$(USER_UNIT_DIR)/default.target.wants/$(user_service)"

install-host: check-layout
	test -x "$(RELEASE_DIR)/$(host)"
	install -Dm755 "$(RELEASE_DIR)/$(host)" "$(DESTDIR)$(PREFIX)/libexec/$(host)"
	install -Dm644 "packaging/sysusers.d/$(group)" "$(DESTDIR)$(SYSUSERS_DIR)/$(group)"
	install -Dm644 "packaging/$(socket)" "$(DESTDIR)$(SYSTEM_UNIT_DIR)/$(socket)"
	$(call install_unit,$(service),$(SYSTEM_UNIT_DIR))

# DESTDIR must never appear in the units' runtime paths.
define install_unit
	@set -eu; tmp=$$(mktemp); trap 'rm -f "$$tmp"' EXIT; \
	sed 's|@PREFIX@|$(PREFIX)|g' "packaging/$(1).in" > "$$tmp"; \
	install -Dm644 "$$tmp" "$(DESTDIR)$(2)/$(1)"
endef

uninstall: uninstall-host
	rm -f -- "$(DESTDIR)$(USER_UNIT_DIR)/default.target.wants/$(user_service)"
	rm -f -- "$(DESTDIR)$(PREFIX)/bin/$(helper)" "$(DESTDIR)$(PREFIX)/bin/$(control)" "$(DESTDIR)$(USER_UNIT_DIR)/$(user_service)"

uninstall-host: check-layout
	rm -f -- "$(DESTDIR)$(PREFIX)/libexec/$(host)" "$(DESTDIR)$(SYSUSERS_DIR)/$(group)" \
		"$(DESTDIR)$(SYSTEM_UNIT_DIR)/$(socket)" "$(DESTDIR)$(SYSTEM_UNIT_DIR)/$(service)"
