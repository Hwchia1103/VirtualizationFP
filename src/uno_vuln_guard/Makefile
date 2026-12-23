CC ?= gcc
BPF_CLANG ?= clang
CFLAGS ?= -O2 -Wall -Wextra
LDFLAGS_BPF ?= -lbpf -lelf -lz

.PHONY: all clean

all: uno_vuln_guard.bpf.o vuln_guard_loader

uno_vuln_guard.bpf.o: uno_vuln_guard.bpf.c vuln_common.h
	$(BPF_CLANG) -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c $< -o $@

vuln_guard_loader: vuln_guard_loader.c vuln_common.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS_BPF)

clean:
	rm -f uno_vuln_guard.bpf.o vuln_guard_loader
