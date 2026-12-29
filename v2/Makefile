CARGO ?= cargo
CFLAGS ?= -O2 -Wall -Wextra
CARGO_FLAGS := --locked --target-dir target
CARGO_BUILD = $(CARGO) build $(CARGO_FLAGS) --release
EXAMPLES := cve-examples
VP := bin/storage/vp
# One staged archive in $(VP) for each package archive in $(EXAMPLES).
ARCHIVES := $(patsubst $(EXAMPLES)/%,$(VP)/%,$(wildcard $(EXAMPLES)/CVE-*.tar.gz))

.PHONY: all gc-detection-agent vp-cli packages test clean FORCE
all: gc-detection-agent vp-cli bin/run-tetragon packages

gc-detection-agent: bin/gc-detection-agent
vp-cli: bin/vp-cli

# Let Cargo check for changes, or relink with the selected prebuilt archive
# even if it is older than an executable made with a different archive.
ifndef DARUST_LIB
DARUST_LIB := target/release/libdarust.a
$(DARUST_LIB): FORCE
	$(CARGO_BUILD) --lib
else
bin/gc-detection-agent: FORCE
endif

# System libraries as reported by:
#   cargo rustc --release --lib -- --print native-static-libs
bin/gc-detection-agent: main.c include/da_rust.h $(DARUST_LIB) Makefile
	mkdir -p $(@D)
	$(CC) $(CPPFLAGS) -Iinclude $(CFLAGS) -std=c11 -pthread $(LDFLAGS) -o $@ $< \
		$(DARUST_LIB) -lgcc_s -lutil -lrt -lm -ldl $(LDLIBS)

target/release/vpcli: FORCE
	$(CARGO_BUILD) --bin vpcli

bin/vp-cli: target/release/vpcli Makefile
	install -D -m 755 $< $@

# Starts Tetragon in Docker, for development.
bin/run-tetragon: run-tetragon
	install -D -m 755 $< $@

packages: $(ARCHIVES)

# Copy the archive, then extract it into a directory named after the package.
# The directory is replaced, so files dropped from a newer archive do not linger.
$(VP)/%.tar.gz: $(EXAMPLES)/%.tar.gz
	install -D -m 644 $< $@
	$(RM) -r $(VP)/$*
	mkdir -p $(VP)/$*
	tar -xzf $@ -C $(VP)/$*

test:
	$(CARGO) test $(CARGO_FLAGS)

clean:
	$(RM) bin/gc-detection-agent bin/vp-cli bin/run-tetragon
	$(RM) $(ARCHIVES)
	$(RM) -r $(ARCHIVES:.tar.gz=)
