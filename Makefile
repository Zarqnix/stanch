# SPDX-License-Identifier: Apache-2.0
# Common targets: make, make test, make ci. See CONTRIBUTING.md.

UNAME := $(shell uname -s)
ifeq ($(origin CC),default)
CC := cc
endif
CLANG ?= clang
CLANG_TIDY ?= clang-tidy
CLANG_FORMAT ?= clang-format
BUILD ?= build
FUZZ_SECONDS ?= 20
COVERAGE_MIN ?= 90

WARN := -Wall -Wextra -Werror -Wshadow -Wconversion -Wstrict-prototypes -Wmissing-prototypes \
        -Wvla -Wformat=2 -Wundef
CPPFLAGS += -Iinclude -I.
OPT ?= -O2 -g -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2
CFLAGS_ALL = -std=c11 $(WARN) $(OPT) -fstack-protector-strong -fPIE \
             -ffile-prefix-map=$(CURDIR)=. $(CFLAGS)

ifeq ($(UNAME),Darwin)
CPPFLAGS += -D_DARWIN_C_SOURCE
CRYPTO := src/crypto/crypto_apple.c
LIBS := -framework Security -framework CoreFoundation
# The hardened runtime ignores DYLD_*, which could name libraries to load. The
# sanitizers need a library of their own, which it would refuse.
HARDEN = $(if $(findstring sanitize,$(CFLAGS)),,codesign --force --sign - --options runtime $@)
SANDBOX := src/sandbox/macos_seatbelt.c src/sandbox/macos_log.c
else
CPPFLAGS += -D_GNU_SOURCE
CRYPTO := src/crypto/crypto_openssl.c
LIBS := -lcrypto -pthread
SANDBOX := src/sandbox/linux_run.c src/sandbox/linux_helper.c src/sandbox/linux_init.c \
           src/sandbox/linux_plan.c src/sandbox/linux_namespaces.c src/sandbox/linux_landlock.c \
           src/sandbox/linux_seccomp.c
# The system's libraries come first, whatever LD_LIBRARY_PATH says: an empty part of
# it means the current folder, where a command could have left a libcrypto of its own.
LIB_DIRS := /usr/lib/x86_64-linux-gnu:/usr/lib/aarch64-linux-gnu:/usr/lib64:/usr/lib
LDFLAGS_ALL := -pie -Wl,-z,relro,-z,now,-z,noexecstack -Wl,--disable-new-dtags,-rpath,$(LIB_DIRS)
endif
LDFLAGS_ALL += $(LDFLAGS)

LIB_SRC := $(filter-out src/main.c,$(wildcard src/*.c)) src/crypto/ecdsa.c src/crypto/keystore.c \
           src/net/proxy.c \
           $(CRYPTO) src/sandbox/refusals.c src/sandbox/seatbelt_profile.c \
           src/sandbox/protect.c $(SANDBOX)
LIB_OBJ := $(LIB_SRC:%.c=$(BUILD)/%.o)
UNIT_OBJ := $(patsubst %.c,$(BUILD)/%.o,$(wildcard tests/unit/*.c))
FUZZERS := $(patsubst tests/fuzz/%.c,%,$(wildcard tests/fuzz/fuzz_*.c))
OWN_C := $(shell find src include tests -name '*.[ch]')
SCRIPTS := $(shell find tests tools packaging examples -name '*.sh')

.PHONY: all install dist test unit integration asan clang-build fuzz-smoke lint format tidy analyze coverage \
        ci clean install-lint-tools
.DELETE_ON_ERROR:

all: $(BUILD)/stanch

$(BUILD)/%.o: %.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS_ALL) -MMD -MP -c $< -o $@

$(BUILD)/stanch: $(BUILD)/src/main.o $(LIB_OBJ)
	$(CC) $(CFLAGS_ALL) $(LDFLAGS_ALL) $^ $(LIBS) -o $@
	$(HARDEN)

$(BUILD)/unit_tests: $(UNIT_OBJ) $(LIB_OBJ)
	$(CC) $(CFLAGS_ALL) $(LDFLAGS_ALL) $^ $(LIBS) -o $@

# Signs receipts without running anything. A test tool: never installed.
$(BUILD)/mkreceipt: $(BUILD)/tests/tools/mkreceipt.o $(LIB_OBJ)
	$(CC) $(CFLAGS_ALL) $(LDFLAGS_ALL) $^ $(LIBS) -o $@

# Linux only: makes the steps that set up a sandbox fail, one at a time.
$(BUILD)/failstep: tests/tools/failstep.c
	@mkdir -p $(@D)
	$(CC) -std=c11 $(WARN) $(OPT) $< -o $@

ifeq ($(UNAME),Linux)
TEST_TOOLS := $(BUILD)/failstep
endif

unit: $(BUILD)/unit_tests
	$(BUILD)/unit_tests

integration: $(BUILD)/stanch $(BUILD)/mkreceipt $(TEST_TOOLS)
	BUILD=$(abspath $(BUILD)) tests/integration/run.sh

test: unit integration

# "make && sudo make install". Ubuntu 24.04 needs the profile, and the file must
# belong to root. Older AppArmor versions neither need nor understand it.
PREFIX ?= /usr/local
install:
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 $(BUILD)/stanch $(DESTDIR)$(PREFIX)/bin/stanch
ifeq ($(UNAME),Linux)
	if [ -e /etc/apparmor.d/abi/4.0 ]; then \
	  install -d $(DESTDIR)/etc/apparmor.d && \
	  install -m 0644 packaging/apparmor/stanch $(DESTDIR)/etc/apparmor.d/stanch && \
	  { [ -n "$(DESTDIR)" ] || apparmor_parser -r /etc/apparmor.d/stanch; }; \
	fi
endif

# The archive of a release. The same commit gives the same bytes, so that anyone can
# build it again and compare (DESIGN.md section 9.5). No debugging data: it would
# make the result depend on the exact compiler.
dist:
	$(MAKE) BUILD=build/release OPT="-O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2" build/release/stanch
	tools/make-archive.py build/release/stanch dist

# --- Checks used by CI. Each has its own build directory, so -j is safe. ---

SAN := -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
asan:
	$(MAKE) BUILD=build/asan OPT="-O1 -g" CFLAGS="$(SAN)" test

clang-build:
	$(MAKE) CC="$(CLANG)" BUILD=build/clang test

build/fuzz/%: tests/fuzz/%.c $(LIB_SRC) $(wildcard include/stanch/*.h src/*/*.h src/*.h)
	@mkdir -p $(@D)
	$(CLANG) $(CPPFLAGS) -std=c11 $(WARN) -O1 -g -fsanitize=fuzzer,address,undefined \
	  -fno-sanitize-recover=all $< $(LIB_SRC) $(LIBS) -o $@

fuzz-%: build/fuzz/fuzz_%
	@mkdir -p build/corpus/$*
	build/fuzz/fuzz_$* -max_total_time=$(FUZZ_SECONDS) -timeout=5 -rss_limit_mb=1024 \
	  -print_final_stats=1 -artifact_prefix=build/fuzz/ build/corpus/$* tests/fuzz/corpus/$*

fuzz-smoke: $(FUZZERS:fuzz_%=fuzz-%)

format:
	$(CLANG_FORMAT) -i $(OWN_C)

lint:
	$(CLANG_FORMAT) --dry-run --Werror $(OWN_C)
	@# Nothing that was built belongs in the repository.
	@if git ls-files | grep -E '^(build|dist)/|\.(tar\.gz|o|a|so|dylib)$$'; then echo "built files are committed" >&2; exit 1; fi
	shellcheck $(SCRIPTS)
	tools/check-workflows.sh

TIDY := $(patsubst %.c,tidy/%,$(LIB_SRC) src/main.c)
tidy: $(TIDY)
.PHONY: $(TIDY)
$(TIDY): tidy/%: %.c
	$(CLANG_TIDY) --quiet --warnings-as-errors='*' $< -- $(CPPFLAGS) -std=c11

# The analyzer cannot see that fork() ends in _exit(), so these two files are
# exempt from the file descriptor leak check.
analyze: $(patsubst %.c,build/analyze/%.o,$(LIB_SRC) src/main.c)
build/analyze/src/gitstate.o build/analyze/src/cmd_selfcheck.o: ANALYZE_FLAGS := -Wno-analyzer-fd-leak
build/analyze/%.o: %.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) -std=c11 -O1 -Werror -fanalyzer $(ANALYZE_FLAGS) -c $< -o $@

# Security-critical code must stay above COVERAGE_MIN percent of lines.
coverage:
	rm -rf build/cov
	$(MAKE) BUILD=build/cov OPT="-O0 -g" CFLAGS="--coverage" test
	gcovr -r . build/cov --exclude tests --print-summary
	gcovr -r . build/cov --filter src/crypto/ --filter src/receipt.c --filter src/chain.c \
	  --filter src/policy.c --filter src/jcs.c --filter src/json.c --filter src/toml.c \
	  --exclude-unreachable-branches --fail-under-line $(COVERAGE_MIN)

install-lint-tools:
	tools/install-lint-tools.sh

# Everything that can run on one machine. Any missing tool is a failure.
ci:
	tools/ci.sh

clean:
	rm -rf build

-include $(shell find $(BUILD) -name '*.d' 2>/dev/null)
