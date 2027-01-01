# Development test status

## CI build #1 — PASS (2027-01-01)

Commit tested: `1303df11b1a046390b7fa2bcdf66ddadd3cc4bb3`.

[GitHub Actions run #1](https://github.com/BrainFix/Keenetic-Network-Diagnostic/actions/runs/53186961727)

- PASS: Go tests and go vet (Go 1.22.12).
- PASS: shell and JavaScript syntax.
- PASS: isolated diagnostic core integration tests (mock API, tcpdump, conntrack; accelerated timers): install, start targeted IPv4, rejection of duplicate start, ring rotation, incident/restart/recovered marks, automatic stop and archive, Mihomo / conntrack filtering, archive overwrite protection, start for all devices without PCAP, manual stop, uninstall confirmation and removal.
- PASS: Linux ARM64 cross-build and upload of private test artifact.
- NOT RUN: BusyBox ash on real router, actual packet capture, real resource/disk pressure, browser integration and TLS/LAN access. Direct LAN TLS is not implemented. Xray is currently observed through OS-level metrics, not its routing internals.

[Private CI artifact](https://github.com/BrainFix/Keenetic-Network-Diagnostic/actions/runs/53186961727/artifacts/18420856263) (expires after 7 days). No release published. Not yet validated on KN-2710.
