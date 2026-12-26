#!/usr/bin/env python3
"""
wsh-inject.py -- load wsh into a *running* process with Frida and run wsh/Lua
inside it, over that process's own address space.

    pip install frida
    ./wsh-inject.py <pid> [file.lua]
      [--lib /path/to/libwsh.so] [--scripts /path/to/wcc/src/wsh/scripts]

With no file, gives a small "wsh[pid]>" prompt. Proof of concept; x86_64 Linux.
Needs a wsh built with the ctx.retptr change if you want free() etc. to work.

How it works: Frida maps libwsh.so into the target, runs wsh_init()/getopt()/
loadlibs(), then rebuilds rescan() from exported helpers so public symbols
(getpid, ...) become callable. wsh installs its own SIGSEGV/SIGABRT/... handlers;
we snapshot the target's handlers and restore them around every wsh call, so wsh
only "owns" the signals while it is actually running. Nothing is detached from
the target: libwsh.so stays mapped after we leave.
"""
import argparse, frida, sys

AGENT = r"""
let L = null, api = null, m = null;
const keep = [];
const SIGS = [2, 4, 5, 6, 7, 8, 11, 14];   // INT ILL TRAP ABRT BUS FPE SEGV ALRM
const sets = {};
function str(s) { const p = Memory.allocUtf8String(s); keep.push(p); return p; }
function fn(n, r, a) { return new NativeFunction(m.getExportByName(n), r, a); }

rpc.exports = {
  init(lib, scripts) {
    m = Module.load(lib);
    const libc = Process.getModuleByName('libc.so.6');
    new NativeFunction(libc.getExportByName('setenv'), 'int', ['pointer','pointer','int'])
        (str('WSH_SCRIPTS'), str(scripts), 1);
    api = {
      sigaction: new NativeFunction(libc.getExportByName('sigaction'), 'int', ['int','pointer','pointer']),
      dlopen:    new NativeFunction(libc.getExportByName('dlopen'), 'pointer', ['pointer','int']),
      load:  fn('luaL_loadstring', 'int', ['pointer','pointer']),
      pcall: fn('lua_pcallk', 'int', ['pointer','int','int','int','pointer','pointer']),
      tostr: fn('luaL_tolstring', 'pointer', ['pointer','int','pointer']),
      settop:fn('lua_settop', 'void', ['pointer','int']),
    };
    // wsh_init() etc. replace the target's signal handlers; bracket them.
    this.save('target');
    fn('wsh_init', 'int', [])();
    const argv = Memory.alloc(16); keep.push(argv);
    argv.writePointer(str('wsh')); argv.add(8).writePointer(NULL);
    fn('wsh_getopt', 'int', ['int','pointer'])(1, argv);
    fn('wsh_loadlibs', 'int', [])();
    // rescan(): reload_elfs + parse_link_map_dyn(main link_map) + exec_luabuff,
    // so the target's public symbols become callable wsh globals.
    fn('reload_elfs', 'int', [])();
    fn('parse_link_map_dyn', 'int', ['pointer'])(api.dlopen(NULL, 2));
    fn('exec_luabuff', 'int', [])();
    this.save('wsh');
    this.restore('target');
    L = m.getExportByName('wsh').readPointer().readPointer();   // wsh->L (L is first field)
    return this.eval(
      "local t={} function print(...) for i=1,select('#',...) do t[#t+1]=tostring((select(i,...))) end t[#t+1]='\\n' end " +
      "function __flush() local s=table.concat(t,'\\t') t={} return s end");
  },
  save(who) { sets[who] = SIGS.map(s => { const b = Memory.alloc(512); api.sigaction(s, NULL, b); return b; }); },
  restore(who) { SIGS.forEach((s, i) => api.sigaction(s, sets[who][i], NULL)); },
  eval(code) {
    this.restore('wsh');
    try {
      let rc = api.load(L, str(code));
      if (rc === 0) rc = api.pcall(L, 0, 0, 0, NULL, NULL);
      let out = '';
      if (rc !== 0) out = 'ERROR: ' + api.tostr(L, -1, NULL).readUtf8String() + '\n';
      api.settop(L, 0);
      if (api.load(L, str("return __flush and __flush() or ''")) === 0 &&
          api.pcall(L, 0, 1, 0, NULL, NULL) === 0)
        out = api.tostr(L, -1, NULL).readUtf8String() + out;
      api.settop(L, 0);
      return out;
    } finally { this.restore('target'); }
  }
};
"""

ap = argparse.ArgumentParser()
ap.add_argument("pid", type=int)
ap.add_argument("file", nargs="?")
ap.add_argument("--lib", default="/usr/lib/x86_64-linux-gnu/libwsh.so")
ap.add_argument("--scripts", default="/usr/share/wcc/scripts")
a = ap.parse_args()

session = frida.attach(a.pid)
script = session.create_script(AGENT)
script.on("message", lambda msg, d: sys.stderr.write("frida: %s\n" % (msg.get("description") or msg)))
script.load()
rpc = script.exports_sync
sys.stdout.write(rpc.init(a.lib, a.scripts))

if a.file:
    sys.stdout.write(rpc.eval(open(a.file).read()))
else:
    print("wsh injected into pid %d. Ctrl-D to leave (libwsh.so stays mapped)." % a.pid)
    while True:
        try:
            line = input("wsh[%d]> " % a.pid)
        except EOFError:
            print(); break
        if line.strip():
            sys.stdout.write(rpc.eval(line))
session.detach()
