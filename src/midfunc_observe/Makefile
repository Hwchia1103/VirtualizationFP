CC ?= gcc
BPF_CLANG ?= clang
CFLAGS ?= -O2 -Wall -Wextra
LDFLAGS_BPF ?= -lbpf -lelf -lz

.PHONY: all clean

all: midfunc_observe.bpf.o midfunc_loader open_workload

midfunc_observe.bpf.o: midfunc_observe.bpf.c midfunc_common.h
	$(BPF_CLANG) -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c $< -o $@

midfunc_loader: midfunc_loader.c midfunc_common.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS_BPF)

open_workload: open_workload.c
	$(CC) $(CFLAGS) -static -o $@ $<

clean:
	rm -f midfunc_observe.bpf.o midfunc_loader open_workload
