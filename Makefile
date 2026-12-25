CLANG   ?= clang
CC      ?= cc
BPFTOOL ?= bpftool
PYTHON  ?= python3
BUILD   := build
BTF     ?= /sys/kernel/btf/vmlinux
ARCH    := $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')

.PHONY: all test lab docs clean
all: $(BUILD)/argosd

$(BUILD):
	mkdir -p $@

# Kernel types come from the running kernel; CO-RE relocates them at load time.
$(BUILD)/vmlinux.h: | $(BUILD)
	$(BPFTOOL) btf dump file $(BTF) format c > $@

$(BUILD)/argos.bpf.o: bpf/argos.bpf.c bpf/argos.h $(BUILD)/vmlinux.h
	$(CLANG) -g -O2 -Wall -target bpf -D__TARGET_ARCH_$(ARCH) -I$(BUILD) -Ibpf -c $< -o $@

$(BUILD)/argos.skel.h: $(BUILD)/argos.bpf.o
	$(BPFTOOL) gen skeleton $< name argos_bpf > $@

$(BUILD)/argosd: src/argosd.c bpf/argos.h $(BUILD)/argos.skel.h
	$(CC) -g -O2 -Wall -Wextra -I$(BUILD) -Ibpf $< -o $@ -lbpf -lelf -lz

test: ## Engine and rule tests, no root needed
	$(PYTHON) -m unittest discover -s tests -v

lab: ## Boot a throwaway VM, attack it, regenerate docs/RESULTS.md
	./lab/run.sh

docs: ## Regenerate the rule catalogue
	$(PYTHON) -m argos rules --markdown > docs/DETECTIONS.md

clean:
	rm -rf $(BUILD)
