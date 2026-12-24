# Tor for the app

Iceberg starts a Tor client on this computer so that its outside requests can leave without showing your IP address.
Iceberg does not ship or download Tor.

Status: the app starts Tor and the launch screen waits for it, but no request uses it yet. The Ethereum wallet client
talks to its RPC directly (a remote provider sees your IP), and routing the Starknet client's RPC requests through this
Tor client is planned work. Until then, treat every remote RPC as seeing your IP address.

**The app starts Tor.** At launch, when nothing answers on `127.0.0.1:9150`, the app looks for Tor at `ICEBERG_TOR_BIN`
if set, else `tor/tor/tor.exe` in the Iceberg folder (Linux: `tor/tor/tor`), else `tor` on PATH, and runs it with
[torrc](torrc) and the data directory `target/tor-state/tor` (output in `target/tor-state/tor.log`; the installed app
keeps them under its data folder). A launch screen shows Tor's progress and the engine starts once Tor reports 100 %.
The first bootstrap with an empty data directory took 85 seconds on one network and about 4 minutes on another, a
restart with the kept directory 3.3 seconds. The app stops that Tor when it exits, and Tor exits by itself if the app
crashes. Set `ICEBERG_TOR=off` to never start it.

When no Tor is found, Tor fails, it is not connected within 300 seconds, or you press **Continue without Tor**, the app
goes on with Tor off for that session. A Tor already answering on the port is used and left running.

## Linux and WSL

Install the distribution's `tor` package (0.4.8 or newer; apt verifies its signature). The app finds `tor` on PATH and
starts it. To run it by hand instead, from the Iceberg root:

```sh
make tor-run
```

Wait for `Bootstrapped 100%`. The data directory is `target/tor-state/tor`; keep it. The package also starts a system
service on port 9050, which Iceberg does not use.

## Windows

1. Download the Tor Expert Bundle and its `.asc` signature from <https://www.torproject.org/download/tor/>.
2. Verify it before unpacking. The signing key fingerprint is `EF6E 286D DA85 EA2A 4BA7 DE68 4E2C 6E87 9329 8290`;
   check it against the [Tor Project's instructions](https://support.torproject.org/tbb/how-to-verify-signature/).

   ```powershell
   gpg --auto-key-locate nodefault,wkd --locate-keys torbrowser@torproject.org
   gpg --verify tor-expert-bundle-<version>.tar.gz.asc tor-expert-bundle-<version>.tar.gz
   ```

3. Unpack it so that `tor\tor.exe` from the bundle lands at `tor\tor\tor.exe` in the Iceberg folder (ignored by git),
   or set `ICEBERG_TOR_BIN` to its path. The app then starts it. To run it by hand instead, from the Iceberg root:

   ```powershell
   New-Item -ItemType Directory -Force target\tor-state\tor
   tor\tor\tor.exe -f packaging\tor\torrc --DataDirectory "$PWD\target\tor-state\tor"
   ```

No version or hash is pinned in this repository. Record the version you verified, and update it when Tor releases
security fixes.

## Settings

The Tor client's settings are in [torrc](torrc). Ports 9150 and 9151 are also Tor Browser's: if it runs on the same
computer, change them in torrc and in `TOR_SOCKS_ADDR` (`src/iceberg_frontend/src/tor.rs`; a test checks they match).
