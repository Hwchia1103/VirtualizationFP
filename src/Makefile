CC ?= gcc
BPF_CLANG ?= clang
CFLAGS ?= -O2 -Wall -Wextra
LDFLAGS_BPF ?= -lbpf -lelf -lz

MODULES := core_bench hook_spectrum midfunc_observe runtime_security pmu_diagnosis uno_vuln_guard

.PHONY: all clean $(MODULES)

all: $(MODULES)

$(MODULES):
	$(MAKE) -C $@ CC=$(CC) BPF_CLANG=$(BPF_CLANG) CFLAGS="$(CFLAGS)" LDFLAGS_BPF="$(LDFLAGS_BPF)"

clean:
	for m in $(MODULES); do $(MAKE) -C $$m clean; done
