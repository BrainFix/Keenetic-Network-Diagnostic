# Test status — 1.1.0-dev.2

CI PASS: [build run](https://github.com/BrainFix/Keenetic-Network-Diagnostic/actions/runs/53188482886), tested commit `0773d6b2c6a68397eff99ba7e3ac89c8b9f30666`.

- Go unit tests/vet including LAN access conditions, certificate and archive deletion.
- Shell and JS syntax, simulated diagnostic core integration, ARM64 cross-build, self-extracting installer payload and checksums.
- Not tested on actual Keenetic: LAN socket binding, Entware boot integration, TLS browser interoperability, installer execution, actual PCAP and resource limits.
- [Private test artifact](https://github.com/BrainFix/Keenetic-Network-Diagnostic/actions/runs/53188482886/artifacts/18420769945), retained for seven days. No release published.
