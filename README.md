# ebpf_example

A minimal eBPF project in C using libbpf and CO-RE, plus a user-space model of the
BPF ring buffer for learning how it works.

## Contents

| File | What it is |
|---|---|
| `execsnoop.bpf.c` | Kernel side: a `sched_process_exec` tracepoint that sends one event per exec through a ring buffer |
| `execsnoop.c` | User side: loads and attaches the program via the libbpf skeleton, prints events |
| `execsnoop.h` | Event struct shared by both sides |
| `Makefile` | Generates `vmlinux.h`, compiles to BPF bytecode, generates the skeleton, builds the loader |
| `ringbuf_demo.c` | Standalone C model of `BPF_MAP_TYPE_RINGBUF`: reserve/submit/discard, BUSY bit, double mapping |
| `store_queue_walkthrough.pdf` | Step-by-step walkthrough of a hardware ring buffer circuit, compared with `ringbuf_demo.c` |

## Requirements

Linux with BTF (`/sys/kernel/btf/vmlinux`). Tested on Fedora 44 under WSL2 (kernel 6.18).

```bash
sudo dnf install clang llvm libbpf-devel bpftool elfutils-libelf-devel zlib-devel make gcc
```

## execsnoop

```bash
make        # build
make run    # sudo ./execsnoop, Ctrl+C to stop
make clean
```

Example output:

```
TIME     PID     PPID    UID   COMM             FILENAME
08:19:44 1142    1106    1000  ls               /usr/sbin/ls
08:19:44 1143    1106    1000  uname            /usr/sbin/uname
```

## ringbuf_demo

No root or BPF needed:

```bash
gcc -O2 -Wall ringbuf_demo.c -o ringbuf_demo && ./ringbuf_demo
```

It shows out-of-order commits blocking the consumer, discarded records, a full
buffer dropping events, and a record wrapping past the end of the buffer.
