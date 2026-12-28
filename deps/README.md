# Dependencies

These directories are git submodules pinned to known versions used by the
BlackBerry 10 build and the interop/Tailscale test references. They are not
needed for the host build.

Initialize everything:

```bash
git submodule update --init --recursive
```

Or initialize only what you need:

```bash
# App / package layer (BB10 NDK 10.3.1.995, Qt 4.8, Cascades, packager)
git submodule update --init deps/bbndk-starter-kit

# Static OpenSSL 3.5 for BB10/QNX recipes and source
git submodule update --init deps/openssl deps/posix-tls deps/bb10-skills

# Custom BB10 gcc 9.3 toolchain (large repository, Git LFS)
git submodule update --init --depth 1 deps/BerryCore
git -C deps/BerryCore lfs pull

# Alternative community BB10 clang toolchain image
git submodule update --init deps/blackberry10-toolchain

# Test stand / interop references expected by Tunnel/daemon and Tunnel/engine
git submodule update --init refs/tailscale refs/headscale refs/amneziawg-go refs/amneziawg-tools
```

The scripts in `Tunnel/daemon/test/ts/` and `Tunnel/engine/test/interop/`
expect `refs/tailscale`, `refs/headscale`, `refs/amneziawg-go` and
`refs/amneziawg-tools` at the repository root.

`deps/BerryCore` is large and carries its toolchain archives through Git LFS.
Its `toolchain/` directory provides the `arm-blackberry-qnx8eabi-*` GCC 9.3
toolchain and `/root/bbndk/gcc9/bb10-gcc9` layout expected by
`Tunnel/daemon/build.sh cross` and `Tunnel/engine/build.sh cross`.

`deps/openssl`, `deps/posix-tls` and `deps/bb10-skills` provide the pinned
OpenSSL 3.5 source and QNX/BB10 static build recipes; the original project's
unpublished `bb-shared/net/deps/build-net.sh` is not included.
