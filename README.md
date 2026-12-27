# wsh-inject

Load [`wsh`](https://github.com/endrazine/wcc) (the Witchcraft Shell) into a
**running** process with [Frida](https://frida.re) and drive it with wsh/Lua over
that process's *own* address space. Functions are invoked in situ, against the
target's live, fully-initialised state — not a freshly loaded image.

> **Proof of concept, x86_64 Linux.** This is a research demonstrator accompanying
> the PhD thesis *Beyond Reachability: Cross-Architecture Binary Libification and
> Procedural Debugging for Vulnerability Assessment* (J. Brossard, CNAM/CEDRIC). It
> is deliberately minimal and not production-hardened.

## What it shows

`wsh` analyses binaries as an ordinary process — it invokes functions through
`dlopen()` and observes faults through `mprotect()`/`sigaction()`, and never claims
the kernel's single `ptrace` tracer slot. That makes it *composable* with the
standard toolchain. `wsh-inject.py` demonstrates the richest such composition:
Frida maps `libwsh.so` into a live target, and `libcall()` then executes the
target's own functions against its running state.

The only component that relies on `ptrace` is the **injection vector** (Frida uses
it to attach); this is orthogonal to the wsh fault oracle, which runs normally once
resident. Because wsh installs its own `SIGSEGV`/`SIGABRT`/… handlers, the injector
snapshots the host process's handlers and restores them around every wsh call, so
wsh owns those signals only while it is actually executing.

## Requirements

- x86_64 Linux.
- Python 3 and Frida: `pip install frida`.
- A built **`libwsh.so`** from the Witchcraft Compiler Collection
  (<https://github.com/endrazine/wcc>), built **with the `ctx.retptr` change** if you
  want `free()` and similar to work. Point `--lib` at it and `--scripts` at
  `wcc/src/wsh/scripts`.
- Permission to attach: the target's Yama `ptrace_scope` must allow attachment, or
  run with sufficient privilege:
  ```sh
  echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope
  ```

## Usage

```sh
pip install frida
./wsh-inject.py <pid> [file.lua] \
    [--lib /path/to/libwsh.so] [--scripts /path/to/wcc/src/wsh/scripts]
```

With no `file.lua`, you get an interactive `wsh[pid]>` prompt. `libwsh.so` stays
mapped in the target after the tool detaches.

## Worked example

Build and run the included `victim`, which exports `add_to_counter()` and
increments a global `counter` once a second:

```sh
gcc -O0 -g -rdynamic victim.c -o victim    # -rdynamic exports the symbols
./victim &                                  # prints "[victim <pid>] counter=N"
```

Resolve the function address (e.g. with Frida) and invoke it in the live process:

```sh
PID=$(pgrep -n victim)
cat > t2.lua <<'EOF'
print("counter",  libcall(ADDR, 0))        -- ADDR = &add_to_counter
print("add 5000", libcall(ADDR, 5000))
EOF
python3 wsh-inject.py "$PID" t2.lua
```

```
counter    1130
add 5000   6130
```

`libcall(add_to_counter, 0)` returns `1130` — the *live* value of `counter` at the
instant of injection, not the `1000` of a fresh load — and the call with `5000`
returns `6130`, confirming the invocation reads and mutates the running process's
actual global state.

## How it works

Frida maps `libwsh.so` into the target, runs `wsh_init()` / `wsh_getopt()` /
`wsh_loadlibs()`, then rebuilds `rescan()` from exported helpers
(`reload_elfs` + `parse_link_map_dyn(main link_map)` + `exec_luabuff`) so the
target's public symbols become callable wsh globals. Signal handlers are bracketed
around every wsh call as described above.

## The `ptrace` foil: `remote_memcpy.c`

`remote_memcpy.c` is the *other* way to invoke a function in a running process —
the classical `ptrace` tracer, included here as the foil that `wsh-inject.py` is
contrasted against in the thesis. It attaches to the target, stages the argument
with a **remote `malloc`**, hand-builds a call frame, drives `memcpy`
register-by-register, and regains control at the return via a planted `int3`:
~20 `ptrace`/`waitpid` syscalls and 5 process context switches across two
processes, versus a plain in-process `CALL` for the libified path. It also inherits
`ptrace`'s hazards — a re-entrancy deadlock if the target was stopped inside
`malloc`, and a leaked heap buffer unless a third remote call frees it.

```sh
gcc -O0 -Wall -Wextra remote_memcpy.c -o remote_memcpy
```

x86-64 Linux; error checking and symbol resolution (resolve `memcpy`/`malloc`
addresses and a writable `dst` from `/proc/<pid>/maps` + the dynamic symtab) are
elided — see the file header.

## Citing

If you use this in academic work, please cite the accompanying thesis and this
archived artifact (DOI to be added on Zenodo deposit).

## License

See `LICENSE`. Intended to match the license of the Witchcraft Compiler Collection.
