CC ?= gcc
BPF_CLANG ?= clang
CFLAGS ?= -O2 -Wall -Wextra
LDFLAGS_BPF ?= -lbpf -lelf -lz

.PHONY: all clean

all: ebpf_spectrum.bpf.o spectrum_loader

ebpf_spectrum.bpf.o: ebpf_spectrum.bpf.c spectrum_common.h
	$(BPF_CLANG) -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c $< -o $@

spectrum_loader: spectrum_loader.c spectrum_common.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS_BPF)

clean:
	rm -f ebpf_spectrum.bpf.o spectrum_loader
