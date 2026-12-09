CC ?= gcc
BPF_CLANG ?= clang
CFLAGS ?= -O2 -Wall -Wextra
LDFLAGS_BPF ?= -lbpf -lelf -lz

.PHONY: all clean

all: runtime_sec.bpf.o sec_loader sec_attacker

runtime_sec.bpf.o: runtime_sec.bpf.c sec_common.h
	$(BPF_CLANG) -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c $< -o $@

sec_loader: sec_loader.c sec_common.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS_BPF)

sec_attacker: sec_attacker.c
	$(CC) $(CFLAGS) -static -o $@ $<

clean:
	rm -f runtime_sec.bpf.o sec_loader sec_attacker
