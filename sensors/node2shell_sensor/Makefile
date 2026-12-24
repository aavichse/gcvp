# node2shell_sensor -- mirrors php2shell_sensor and budibase_bypass_sensor
# Makefile templates.  Standalone loader (uprobe attach + ringbuf poll) +
# symres.c (libelf-based BrotliDecoderDecompressStream resolver).

CLANG   ?= clang
BPFTOOL ?= bpftool
ARCH    := $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/;s/armv7l/arm/')

# -I../common picks up sensor_bpf.h (BPF-side) and sensor_abi.h (both sides) --
# shared accept/recvmsg attribution machinery used by every sensor on the box.
BPF_CFLAGS := -g -O2 -Wall -target bpf -D__TARGET_ARCH_$(ARCH) -I. -I../common
USR_CFLAGS := -g -O2 -Wall -I. -I../common
USR_LDLIBS := -lbpf -lelf

.PHONY: all clean
all: node2shell_sensor node2shell_sensor.bpf.o

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

node2shell_sensor.bpf.o: node2shell_sensor.bpf.c vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -c node2shell_sensor.bpf.c -o node2shell_sensor.bpf.o

node2shell_sensor: node2shell_sensor.c symres.c symres.h \
                   derive_state_offsets_dyn.c derive_state_offsets_dyn.h
	$(CLANG) $(USR_CFLAGS) node2shell_sensor.c symres.c \
	        derive_state_offsets_dyn.c -o node2shell_sensor $(USR_LDLIBS)

clean:
	rm -f node2shell_sensor node2shell_sensor.bpf.o vmlinux.h
