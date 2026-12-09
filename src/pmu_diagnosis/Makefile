CC ?= gcc
BPF_CLANG ?= clang
CFLAGS ?= -O2 -Wall -Wextra
LDFLAGS_BPF ?= -lbpf -lelf -lz

.PHONY: all clean

all: pmu_diag.bpf.o pmu_loader

pmu_diag.bpf.o: pmu_diag.bpf.c pmu_common.h
	$(BPF_CLANG) -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c $< -o $@

pmu_loader: pmu_loader.c pmu_common.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS_BPF)

clean:
	rm -f pmu_diag.bpf.o pmu_loader
