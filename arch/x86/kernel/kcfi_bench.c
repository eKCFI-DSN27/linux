/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/printk.h>
#include <linux/syscalls.h>
#include <linux/types.h>

struct bench_ops {
    int (*binop)(int, int);
};

static int noinline add(int a, int b)
{
    return a + b;
}

struct bench_ops bench_ops = { .binop = add };

static __always_inline u64 start(void)
{
    u64 t;
    asm volatile(
        "lfence\n\t"
        "rdtsc\n\t"
        "shl $32, %%rdx\n\t"
        "or %%rdx, %0\n\t"
        "lfence"
        : "=a"(t)
        :
        // "memory" avoids reordering. rdx = TSC >> 32.
        // "cc" = flags modified by SHL.
        : "rdx", "memory", "cc"
    );

    return t;
}

static __always_inline uint64_t stop(void)
{
    uint64_t t;
    asm volatile(
        "rdtscp\n\t"
        "shl $32, %%rdx\n\t"
        "or %%rdx, %0\n\t"
        "lfence"
        : "=a"(t)
        :
        // "memory" avoids reordering. rcx = TSC_AUX. rdx = TSC >> 32.
        // "cc" = flags modified by SHL.
        : "rcx", "rdx", "memory", "cc"
    );

    return t;
}

SYSCALL_DEFINE0(kcfi_bench)
{
    volatile u64 s, e;
    int (*op)(int, int) = bench_ops.binop;

    preempt_disable();

    s = start();
    // tp hook
    op(0, 0);
    e = stop();

    preempt_enable();

    return e - s;
}
