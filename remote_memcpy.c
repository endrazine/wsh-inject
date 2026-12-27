/* remote_memcpy.c — invoke memcpy(dst,"bbbb",3) inside a running ELF target
 * via ptrace (x86-64 Linux), allocating the source buffer with a *remote*
 * malloc() rather than scribbling on the target's stack. Illustrative:
 * error checking and symbol resolution (memcpy_addr, malloc_addr, a writable
 * dst) are elided — resolve them from /proc/<pid>/maps + the dynamic symtab.
 * Caveat: calling malloc() in the target deadlocks if it was stopped while
 * holding the allocator lock; a robust tool checks the stop site first.
 * Build: gcc -O0 -Wall -Wextra remote_memcpy.c -o remote_memcpy            */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

/* Copy len bytes from buf into the target at addr, one word at a time. */
static void poke(pid_t pid, uintptr_t addr, const void *buf, size_t len)
{
    size_t i = 0;
    for (; i + sizeof(long) <= len; i += sizeof(long)) {
        long w; memcpy(&w, (const char *)buf + i, sizeof(long));
        ptrace(PTRACE_POKEDATA, pid, addr + i, (void *)w);
    }
    if (i < len) {                                   /* tail shorter than a word */
        long w = ptrace(PTRACE_PEEKDATA, pid, addr + i, 0);
        memcpy(&w, (const char *)buf + i, len - i);
        ptrace(PTRACE_POKEDATA, pid, addr + i, (void *)w);
    }
}

/* Make one call fn(a0,a1,a2) in the already attached+stopped target, using
 * the int3 planted at `trap` as the return site. Returns the call's rax. */
static uintptr_t remote_call(pid_t pid, struct user_regs_struct base, uintptr_t trap,
                             uintptr_t fn, uintptr_t a0, uintptr_t a1, uintptr_t a2)
{
    struct user_regs_struct r = base;
    r.rdi = a0; r.rsi = a1; r.rdx = a2;              /* args in registers */
    r.rsp = (base.rsp & ~0xFUL) - 8;                 /* 16-byte aligned call frame */
    ptrace(PTRACE_POKEDATA, pid, r.rsp, (void *)trap);   /* return address -> int3 */
    r.rip = fn;
    ptrace(PTRACE_SETREGS, pid, 0, &r);
    ptrace(PTRACE_CONT, pid, 0, 0);                  /* run         (ctx switch) */
    waitpid(pid, NULL, 0);                           /* RET hits int3 -> SIGTRAP */
    ptrace(PTRACE_GETREGS, pid, 0, &r);
    return r.rax;
}

/* Call memcpy(dst, src, n) inside `pid`; src is staged in a remote malloc'd
 * buffer. Returns memcpy's result (== dst). */
uintptr_t remote_memcpy(pid_t pid, uintptr_t memcpy_addr, uintptr_t malloc_addr,
                        uintptr_t dst, const char *src, size_t n)
{
    struct user_regs_struct saved;

    ptrace(PTRACE_ATTACH, pid, 0, 0);  waitpid(pid, NULL, 0);  /* attach + stop (ctx switch) */
    ptrace(PTRACE_GETREGS, pid, 0, &saved);                    /* save registers */

    long orig = ptrace(PTRACE_PEEKTEXT, pid, saved.rip, 0);    /* reuse rip as trap site */
    ptrace(PTRACE_POKETEXT, pid, saved.rip, (void *)((orig & ~0xFFL) | 0xCC));

    size_t len = strlen(src) + 1;
    uintptr_t buf = remote_call(pid, saved, saved.rip,         /* 1st remote call:        */
                                malloc_addr, len, 0, 0);       /*   buf = malloc(len)     */
    poke(pid, buf, src, len);                                  /* stage "bbbb" into heap  */
    uintptr_t ret = remote_call(pid, saved, saved.rip,         /* 2nd remote call:        */
                                memcpy_addr, dst, buf, n);     /*   memcpy(dst, buf, n)   */
    /* NB: buf is leaked in the target — a clean tool also remote-calls free(). */

    ptrace(PTRACE_POKETEXT, pid, saved.rip, (void *)orig);     /* restore original byte */
    ptrace(PTRACE_SETREGS, pid, 0, &saved);                    /* restore registers */
    ptrace(PTRACE_DETACH, pid, 0, 0);                          /* detach */
    return ret;
}

int main(int argc, char **argv)
{
    if (argc != 5) {
        fprintf(stderr, "usage: %s <pid> <memcpy_hex> <malloc_hex> <dst_hex>\n", argv[0]);
        return 1;
    }
    pid_t     pid = (pid_t)strtol(argv[1], NULL, 0);
    uintptr_t mc  = (uintptr_t)strtoull(argv[2], NULL, 16);
    uintptr_t mal = (uintptr_t)strtoull(argv[3], NULL, 16);
    uintptr_t dst = (uintptr_t)strtoull(argv[4], NULL, 16);

    uintptr_t r = remote_memcpy(pid, mc, mal, dst, "bbbb", 3);
    printf("memcpy returned %#lx\n", (unsigned long)r);
    return 0;
}
