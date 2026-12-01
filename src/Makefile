CC ?= clang
BPF_CLANG ?= clang
CFLAGS ?= -O2 -Wall -Wextra
LDFLAGS_BPF ?= -lbpf -lelf -lz

.PHONY: all clean bench bpf loader

all: syscall_bench syscall_trace.bpf.o trace_loader

bench: syscall_bench
bpf: syscall_trace.bpf.o
loader: trace_loader

syscall_bench: syscall_bench.c
	$(CC) $(CFLAGS) -static -o $@ $<

syscall_trace.bpf.o: syscall_trace.bpf.c
	$(BPF_CLANG) -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c $< -o $@

trace_loader: trace_loader.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS_BPF)

clean:
	rm -f syscall_bench syscall_trace.bpf.o trace_loader
