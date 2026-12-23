# php2shell_sensor — doesn't use common/sensor_main runtime; has its own
# minimal loader (uprobe attach + ringbuf poll) + symres.c (libelf-based
# symbol resolution with dispatch-pointer fallback).  Still builds with
# the same clang/bpftool pipeline for install.sh compatibility.

CLANG   ?= clang
BPFTOOL ?= bpftool
ARCH    := $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/;s/armv7l/arm/')

# -I../common so we pick up sensor_bpf.h (BPF-side) and sensor_abi.h (both sides).
# The BPF object instantiates SENSOR_DEFINE_SERVER_MAPS() + SENSOR_SERVER_PROGS()
# for peer attribution; the userspace object pulls sensor_abi.h for struct
# sensor_peer / ATTR_* enums so the kernel<->user event struct stays in sync.
BPF_CFLAGS := -g -O2 -Wall -target bpf -D__TARGET_ARCH_$(ARCH) -I. -I../common
USR_CFLAGS := -g -O2 -Wall -I. -I../common
USR_LDLIBS := -lbpf -lelf

.PHONY: all clean install
all: php2shell_sensor php2shell_sensor.bpf.o

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

php2shell_sensor.bpf.o: php2shell_sensor.bpf.c vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -c php2shell_sensor.bpf.c -o php2shell_sensor.bpf.o

php2shell_sensor: php2shell_sensor.c symres.c symres.h
	$(CLANG) $(USR_CFLAGS) php2shell_sensor.c symres.c -o php2shell_sensor $(USR_LDLIBS)

clean:
	rm -f php2shell_sensor php2shell_sensor.bpf.o vmlinux.h
