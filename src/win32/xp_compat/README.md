# Proof of concept: native agent on Windows XP and Server 2003

This code makes the 5.x Windows agent and its MSI custom actions run on Windows
XP SP3 and Windows Server 2003 (NT 5.1 and 5.2). It is a reference for a future
development, not code to merge as it is.

Windows Vista and Server 2008 do not need it: the regular agent runs there.

## How it works

- `xp_compat.c` replaces the functions introduced in Vista that the agent
  imports. Each one uses the Windows function when it exists and an alternative
  when it does not. `src/CMakeLists.txt` puts this object first in every link,
  so the linker does not take those imports from the system libraries. It also
  includes the stack protector functions that MinGW-w64 8 does not have.
- `xp_inet.c` implements `inet_pton()` and `inet_ntop()`.
- `curl-8.20.0-nt5.patch` removes the Vista functions from curl, and
  `build_curl.sh` builds it.
- The other changes are next to the code they fix. Most of them check the major
  version of Windows and keep the original behavior from version 6 on.

## Build

```
cd src
make deps TARGET=winagent
win32/xp_compat/build_curl.sh <curl-8.20.0.tar.gz> <new build directory>
make TARGET=winagent
```

`make deps` downloads curl already compiled, and `build_curl.sh` replaces it.
Run the script again after every `make deps`.

Use MinGW-w64 8 with GCC 10. With GCC 13, the compiler of the official image, the
agent builds but does not start on Windows XP: `libwinpthread-1.dll` imports
`GetTickCount64`.

The MSI used in the tests was the published 5.0.0 one with its files, its custom
action DLL and its version replaced. No MSI was built from the WiX sources.

## Known limits

- The default configuration reads no event log on these systems. Replace
  `eventchannel` with `eventlog` in `ossec.conf`. The manager also needs a
  decoder for those events.
- `block-ip` has no firewall method on these systems.
- The agent GUI does not start on Server 2003 because of the `loadFrom` lines of
  its manifest. This branch does not fix it.
- SCA does not see the 64-bit `System32` folder on Server 2003 x64.
- `curl` resolves names without a thread, so a slow DNS query can exceed the
  connection timeout.
- The curl changes are not limited to Windows. `lib/url.c` changes on every
  platform.
- `xp_RegGetValueW()` reads the wrong key for a `REG_EXPAND_SZ` value when a
  subkey is given. Fix it before reusing the function.
- During installation, the child processes inherit every inheritable handle,
  because these systems cannot restrict them. This needs a security review.
- There are no unit tests, and the agent built from this branch was not tested on
  Windows 7 or later.
