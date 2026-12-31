# Tunnel

A VPN client for rooted BlackBerry 10 phones: WireGuard, AmneziaWG and Tailscale (with Taildrive folder sharing and Taildrop files), on an engine of its own. Current version: 1.6.0.

**Published as is. There is no support: issues and pull requests are closed on purpose. Take it, fork it, do
whatever you want with it.**

## What is here

- `Tunnel/` - the Cascades app, its background service, the root service `bbtunneld`, the C engine and the tests.
  `Tunnel/README.md` says how the app is installed and used. `Tunnel/daemon/README.md` and
  `Tunnel/engine/README.md` describe their modules and test commands. `Tunnel/docs/` holds the design notes and the
  working log, in Russian.
- `bb-shared/` - only the part of the author's shared BlackBerry 10 library that Tunnel builds with.
- `deps/` - build and test dependencies as git submodules: the BB10 NDK/toolchain pieces, OpenSSL sources and
  recipes, and the reference tools used by the interop tests. See `deps/README.md`.
- `refs/` - upstream Tailscale, Headscale and AmneziaWG clones pinned for the interop and Tailscale test stands.

The `Tunnel/` and `bb-shared/` folders have to stay side by side: the projects find `bb-shared` by a relative path.
The submodules are not needed for the host build; initialize only the ones you need with
`git submodule update --init <path>`.

## Building

On Linux or WSL, the engine and the daemon with their unit tests (gcc and OpenSSL 3.x):

    Tunnel/engine/build.sh host
    Tunnel/daemon/build.sh host

The app's C++ client tests need Qt 5 (`qtbase5-dev`):

    Tunnel/client/test/build.sh

The end-to-end and interop tests are Linux-only and run as root in WSL (network namespaces, `/dev/net/tun`, Go for
the reference builds); `refs/` must be initialized for those. Commands are in `Tunnel/daemon/README.md` and
`Tunnel/engine/README.md`.

For the phone:

    Tunnel/engine/build.sh cross
    Tunnel/daemon/build.sh cross
    cd Tunnel/BBTunnel
    bash ../../bb-shared/tools/build-bar.sh

That needs the BlackBerry 10 Native SDK 10.3.1, a gcc 9.3 cross compiler for BB10 and a static OpenSSL 3.5.
Their sources/unpacked toolchains are provided by the `deps/` submodules (see `deps/README.md`), but they are not
built automatically. The default paths in the scripts are the author's: set `QNX_HOST` and `QNX_TARGET` for
`build-bar.sh`, `TOOLCHAIN_ENV`, `BB10_OPENSSL` and `BB10_NDK_TARGET` for `build.sh`.

Running it needs a phone with root v4.

## CI and releases

GitHub Actions runs the host engine/daemon/client tests and builds the BB10 production `.bar` on every push and pull
request (`.github/workflows/ci.yml`). The `.bar` and its `SHA256SUMS.txt` are uploaded as a workflow artifact.

To publish a release, bump `<versionNumber>` in `Tunnel/BBTunnel/bar-descriptor.xml`, commit, then push a matching tag:

    git tag v1.6.0
    git push origin v1.6.0

The workflow checks that the tag matches the descriptor version, builds with `build-bar.sh -e production`, and attaches
the `.bar` and checksums to a GitHub Release. A manual `workflow_dispatch` run builds the artifact without releasing.
The build downloads the pinned BB10 NDK and GCC 9.3 archives and builds static OpenSSL 3.5 from `deps/openssl`; the
toolchain is cached between runs.

## License

MIT, see `LICENSE`. Code by others keeps its own license: see `THIRD-PARTY.md`.

WireGuard is a registered trademark of Jason A. Donenfeld, Tailscale is a trademark of Tailscale Inc. This project is
not made by them.
