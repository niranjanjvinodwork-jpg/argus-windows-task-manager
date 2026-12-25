# Building Argus for Windows

This repository is a copy of **[Ray-lea/Argus](https://github.com/Ray-lea/Argus)** (`v0.9.2`, AGPL-3.0-or-later) with two additional Windows 11 Task Manager backend modules in `crates/argus-core`:

- [`crates/argus-core/src/wait_chain.rs`](crates/argus-core/src/wait_chain.rs) — Thread wait chain analysis & deadlock detection via Windows Wait Chain Traversal (`advapi32.dll`).
- [`crates/argus-core/src/kernel_dump.rs`](crates/argus-core/src/kernel_dump.rs) — Live kernel memory dump capture via `NtSystemDebugControl` (`SysDbgGetLiveKernelDump`, requires Administrator + `SeDebugPrivilege`).

I/O priority, memory (page) priority, Efficiency Mode (EcoQoS), persistent auto-apply rules, 30-day history, file lock drag-and-drop, ports/connections, SMART disk health, and PawnIO CPU temperature/power sensors are already included upstream.

## Option 1: Build Automatically via GitHub Actions (No Local Windows Setup)

The repository already includes [`.github/workflows/package.yml`](.github/workflows/package.yml), which builds unsigned portable `argus.exe` and NSIS setup installers (`Argus_*_{arch}-setup.exe`) with SHA-256 checksums on Windows runners:

1. Push this repository to your GitHub account.
2. Open **Actions → Package → Run workflow**.
3. Choose `x64` (standard Windows 10/11 PCs), `arm64`, or `all`.
4. Download the `Argus-<arch>-<sha>` artifact when the run completes.

> **Note:** Unsigned builds may trigger a Windows SmartScreen warning until code-signed with your own certificate.

## Option 2: Build Locally on Windows 10 22H2 / Windows 11

### Prerequisites

- **Rust** `1.100.0` or newer (`stable-x86_64-pc-windows-msvc` or `stable-aarch64-pc-windows-msvc`)
- **Visual Studio Build Tools** with the **Desktop development with C++** workload
- **Node.js** `24.24+` (or `26.15+`) and **pnpm** `12.30.1`
- A GPU/driver supporting DirectX 11

### Commands (PowerShell)

```powershell
# Development mode (auto-rebuilds on change)
.\start.bat

# Release executable (outputs target\release\argus.exe)
.\start.bat build

# Or directly with Cargo
cargo build --release -p argus --locked

# Run full Windows test suite
cargo test --workspace --locked
```

## Cross-Platform Verification (Linux / macOS)

The pure-logic and domain crates compile and pass tests off Windows:

```bash
cargo test -p argus-core -p argus-view-logic -p argus-plugin --locked
```
