APP     := execsnoop
CLANG   ?= clang
CC      ?= gcc
BPFTOOL ?= bpftool
ARCH    := $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')

CFLAGS  := -g -O2 -Wall
LDLIBS  := -lbpf -lelf -lz

.PHONY: all clean run

all: $(APP)

# Kernel type definitions generated from the running kernel's BTF (CO-RE)
vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

# 1. Compile the BPF program to BPF bytecode
$(APP).bpf.o: $(APP).bpf.c $(APP).h vmlinux.h
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) -c $< -o $@

# 2. Generate a skeleton header that embeds the bytecode
$(APP).skel.h: $(APP).bpf.o
	$(BPFTOOL) gen skeleton $< > $@

# 3. Build the user-space loader
$(APP): $(APP).c $(APP).h $(APP).skel.h
	$(CC) $(CFLAGS) $< -o $@ $(LDLIBS)

run: $(APP)
	sudo ./$(APP)

clean:
	rm -f $(APP) *.o *.skel.h vmlinux.h
