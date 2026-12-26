CARGO ?= cargo
PYTHON ?= python3
CFLAGS ?= -O2 -Wall -Wextra
DETECTION_DIR := agents/detection
RUST_DIR := $(DETECTION_DIR)/rust
EXAMPLES := $(DETECTION_DIR)/cve-examples
STORAGE := bin/storage
VP := $(STORAGE)/vp
CVES := $(notdir $(patsubst %/manifest.yaml,%,$(wildcard $(EXAMPLES)/CVE-*/manifest.yaml)))
ARCHIVES := $(addprefix $(VP)/,$(addsuffix .tar.gz,$(CVES)))
POLICY := $(STORAGE)/policy.json
CARGO_BUILD = $(CARGO) build --locked --manifest-path $(RUST_DIR)/Cargo.toml --target-dir $(RUST_DIR)/target --release

.PHONY: all packages clean FORCE gc-detection-agent vp-cli
all: gc-detection-agent vp-cli bin/run-tetragon packages

packages: $(ARCHIVES) $(POLICY)

$(POLICY): $(DETECTION_DIR)/policy-example.json
	install -D -m 644 $< $@

# Native packages compile their objects and verify the archive in their own Makefiles.
# YAML-only packages use the same archive builder directly.
$(ARCHIVES): $(VP)/%.tar.gz: FORCE
	$(if $(wildcard $(EXAMPLES)/$*/Makefile),$(MAKE) -C $(EXAMPLES)/$* package)
	$(if $(wildcard $(EXAMPLES)/$*/Makefile),,$(PYTHON) $(EXAMPLES)/build-package.py $(EXAMPLES)/$*)
	install -D -m 644 $(EXAMPLES)/$*.tar.gz $@
	mkdir -p $(VP)/$*
	tar -xzf $@ -C $(VP)/$*

gc-detection-agent: bin/gc-detection-agent
vp-cli: bin/vp-cli

# Let Cargo check for changes, or relink with the selected prebuilt archive
# even if it is older than an executable made with a different archive.
ifndef DARUST_LIB
DARUST_LIB := $(RUST_DIR)/target/release/libdarust.a
$(DARUST_LIB): FORCE
	$(CARGO_BUILD) --lib
else
bin/gc-detection-agent: FORCE
endif

bin/gc-detection-agent: $(DETECTION_DIR)/main.c $(RUST_DIR)/include/da_rust.h $(DARUST_LIB) Makefile
	mkdir -p $(@D)
	$(CC) $(CPPFLAGS) -I$(RUST_DIR)/include $(CFLAGS) -std=c11 -pthread $(LDFLAGS) -o $@ $< \
		$(DARUST_LIB) -lelf -lz -lutil -lrt -lm -ldl $(LDLIBS)

$(RUST_DIR)/target/release/vpcli: FORCE
	$(CARGO_BUILD) --bin vpcli

bin/vp-cli: $(RUST_DIR)/target/release/vpcli Makefile
	install -D -m 755 $< $@

bin/run-tetragon: $(DETECTION_DIR)/run-tetragon
	install -D -m 755 $< $@

clean:
	$(RM) bin/gc-detection-agent bin/vp-cli bin/run-tetragon
	$(RM) $(POLICY) $(ARCHIVES)
	$(RM) $(foreach id,$(CVES),$(EXAMPLES)/$(id).tar.gz $(EXAMPLES)/$(id).tar.gz.sig)
