// SPDX-License-Identifier: GPL-2.0
/*
 * ringbuf_demo.c - a user-space model of the BPF ring buffer
 * (BPF_MAP_TYPE_RINGBUF), following the kernel's design in
 * kernel/bpf/ringbuf.c and libbpf's consumer in tools/lib/bpf/ringbuf.c.
 *
 * Build/run (Linux):  gcc -O2 -Wall ringbuf_demo.c -o ringbuf_demo && ./ringbuf_demo
 *
 * Key ideas:
 *  1. Two free-running 64-bit counters: prod_pos and cons_pos. They never
 *     wrap; the byte offset in the buffer is (pos & mask). Bytes in use =
 *     prod_pos - cons_pos.
 *  2. Every record = 8-byte header + payload, rounded up to 8 bytes.
 *     The header's len field carries two flag bits: BUSY and DISCARD.
 *  3. reserve() hands out space *in place* (zero-copy) and marks it BUSY.
 *     submit()/discard() clears BUSY. The consumer reads in order and
 *     stops at the first BUSY record, even if later ones are ready.
 *  4. The data pages are mapped twice, back to back, so a record that runs
 *     past the end of the buffer continues into the second mapping and
 *     stays contiguous in memory. No record is ever split in two.
 */
#define _GNU_SOURCE
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define RB_SIZE      4096u          /* must be a power of 2 (and page-sized here) */
#define RB_MASK      (RB_SIZE - 1)
#define HDR_SZ       8u
#define BUSY_BIT     (1u << 31)     /* same values as the kernel's BPF_RINGBUF_*_BIT */
#define DISCARD_BIT  (1u << 30)

struct rec_hdr {
	_Atomic uint32_t len;   /* payload length | BUSY_BIT | DISCARD_BIT */
	uint32_t pad;           /* kernel stores a page offset here */
};

struct ringbuf {
	/* In the kernel each position sits on its own page so the consumer
	 * page can be mapped writable and the producer page read-only. */
	_Atomic uint64_t cons_pos;  /* written only by the consumer  */
	_Atomic uint64_t prod_pos;  /* written only by producers     */
	uint8_t *data;              /* RB_SIZE bytes, mapped twice   */
};

static uint32_t round_up8(uint32_t n) { return (n + 7) & ~7u; }

/* ---------- setup: double-map the data area (as the kernel does) ---------- */

static int rb_init(struct ringbuf *rb)
{
	int fd = memfd_create("ringbuf", 0);
	if (fd < 0 || ftruncate(fd, RB_SIZE) < 0)
		return -1;

	/* reserve 2*SIZE of address space, then map the same pages into both halves */
	uint8_t *base = mmap(NULL, 2 * RB_SIZE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (base == MAP_FAILED ||
	    mmap(base, RB_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, 0) == MAP_FAILED ||
	    mmap(base + RB_SIZE, RB_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, 0) == MAP_FAILED)
		return -1;
	close(fd);

	rb->data = base;
	atomic_store(&rb->cons_pos, 0);
	atomic_store(&rb->prod_pos, 0);
	return 0;
}

/* ---------- producer side (the bpf_ringbuf_* helpers) ---------- */

/* bpf_ringbuf_reserve(): claim space and return a pointer into the buffer.
 * The kernel takes a spinlock here so producers on several CPUs serialize
 * on prod_pos. Only the claim is serialized: filling the record is not. */
static void *rb_reserve(struct ringbuf *rb, uint32_t size)
{
	uint64_t cons = atomic_load_explicit(&rb->cons_pos, memory_order_acquire);
	uint64_t prod = atomic_load_explicit(&rb->prod_pos, memory_order_relaxed);
	uint32_t total = round_up8(HDR_SZ + size);

	if (prod - cons + total > RB_SIZE)
		return NULL;                        /* full: caller drops the event */

	struct rec_hdr *hdr = (void *)(rb->data + (prod & RB_MASK));
	atomic_store_explicit(&hdr->len, size | BUSY_BIT, memory_order_relaxed);

	/* publish the new prod_pos; the consumer will see a BUSY header */
	atomic_store_explicit(&rb->prod_pos, prod + total, memory_order_release);
	return (uint8_t *)hdr + HDR_SZ;
}

/* bpf_ringbuf_submit() / bpf_ringbuf_discard(): flip the header out of BUSY.
 * The release store makes the payload writes visible before the flag clears. */
static void rb_commit(void *sample, int discard)
{
	struct rec_hdr *hdr = (void *)((uint8_t *)sample - HDR_SZ);
	uint32_t len = atomic_load_explicit(&hdr->len, memory_order_relaxed) & ~BUSY_BIT;

	if (discard)
		len |= DISCARD_BIT;
	atomic_store_explicit(&hdr->len, len, memory_order_release);
	/* the kernel would also wake up a sleeping consumer here (epoll) */
}

static void rb_submit(void *sample)  { rb_commit(sample, 0); }
static void rb_discard(void *sample) { rb_commit(sample, 1); }

/* ---------- consumer side (libbpf's ring_buffer__poll) ---------- */

typedef void (*rb_cb)(const void *data, uint32_t size);

static int rb_consume(struct ringbuf *rb, rb_cb cb)
{
	uint64_t cons = atomic_load_explicit(&rb->cons_pos, memory_order_acquire);
	int n = 0;

	for (;;) {
		uint64_t prod = atomic_load_explicit(&rb->prod_pos, memory_order_acquire);
		if (cons >= prod)
			break;                          /* empty */

		struct rec_hdr *hdr = (void *)(rb->data + (cons & RB_MASK));
		uint32_t len = atomic_load_explicit(&hdr->len, memory_order_acquire);

		if (len & BUSY_BIT)
			break;                          /* still being written: stop here */

		uint32_t size = len & ~(BUSY_BIT | DISCARD_BIT);
		if (!(len & DISCARD_BIT)) {
			cb((uint8_t *)hdr + HDR_SZ, size);
			n++;
		}

		cons += round_up8(HDR_SZ + size);
		/* hand the space back to producers */
		atomic_store_explicit(&rb->cons_pos, cons, memory_order_release);
	}
	return n;
}

/* ---------- demo ---------- */

static void print_cb(const void *data, uint32_t size)
{
	printf("    consumed: \"%s\" (%u bytes)\n", (const char *)data, size);
}

static void show(struct ringbuf *rb, const char *what)
{
	uint64_t p = atomic_load(&rb->prod_pos), c = atomic_load(&rb->cons_pos);
	printf("  [%-28s] prod=%-5llu cons=%-5llu used=%-4llu free=%llu\n", what,
	       (unsigned long long)p, (unsigned long long)c,
	       (unsigned long long)(p - c), (unsigned long long)(RB_SIZE - (p - c)));
}

static void *produce(struct ringbuf *rb, const char *text, uint32_t size)
{
	char *s = rb_reserve(rb, size);
	if (!s) {
		printf("    reserve(%u) for \"%s\" FAILED: buffer full, event dropped\n", size, text);
		return NULL;
	}
	snprintf(s, size, "%s", text);
	return s;
}

int main(void)
{
	struct ringbuf rb;
	if (rb_init(&rb)) {
		perror("rb_init");
		return 1;
	}

	puts("1) Out-of-order commit: the consumer waits at the first BUSY record");
	char *a = produce(&rb, "A", 32);
	char *b = produce(&rb, "B", 32);
	char *c = produce(&rb, "C", 32);
	show(&rb, "reserved A, B, C");
	rb_submit(c);
	rb_submit(a);
	show(&rb, "submitted C and A (B busy)");
	printf("    poll -> %d record(s)\n", rb_consume(&rb, print_cb));
	rb_submit(b);
	printf("    submit B, poll -> %d record(s)\n", rb_consume(&rb, print_cb));
	show(&rb, "after draining");

	puts("\n2) Discard: space is reclaimed but the consumer skips the record");
	char *d = produce(&rb, "D (discarded)", 64);
	char *e = produce(&rb, "E", 64);
	rb_discard(d);
	rb_submit(e);
	printf("    poll -> %d record(s)\n", rb_consume(&rb, print_cb));
	show(&rb, "after D discarded, E read");

	puts("\n3) Full buffer: reserve fails and the event is dropped");
	void *big[4];
	for (int i = 0; i < 4; i++) {
		char name[8];
		snprintf(name, sizeof(name), "big%d", i);
		big[i] = produce(&rb, name, 1500);
		if (big[i])
			rb_submit(big[i]);
	}
	show(&rb, "after 4 x 1500-byte reserves");

	puts("\n4) Wrap-around: a record crosses the end of the buffer");
	printf("    poll -> %d record(s)\n", rb_consume(&rb, print_cb));
	uint64_t at = atomic_load(&rb.prod_pos) & RB_MASK;
	char *w = produce(&rb, "WRAPPED", 1500);
	printf("    record starts at offset %llu and ends at %llu (> %u):\n"
	       "    it continues into the second mapping, so it stays one contiguous record\n",
	       (unsigned long long)at, (unsigned long long)(at + HDR_SZ + 1500), RB_SIZE);
	rb_submit(w);
	printf("    poll -> %d record(s)\n", rb_consume(&rb, print_cb));
	show(&rb, "final");
	return 0;
}
