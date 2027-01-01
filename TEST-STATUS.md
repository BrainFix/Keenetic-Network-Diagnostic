# Test status — 1.1.0-dev.6

Selectable raw storage limit (256/512/1024 MiB), live usage and stop reason, dynamic archive/disk reserve, nonblocking web stop and longer archive download deadline. PASS: local shell/JS syntax, network/UI/storage regressions and simulated core lifecycle. The initial CI exposed duplicate numbering under concurrent marks; the fix uses atomic boot-scoped locks without stealing active locks. [Development CI](https://github.com/BrainFix/Keenetic-Network-Diagnostic/actions/runs/53214497555) passed Go tests/vet, core tests (continued recording above old threshold, 256 MiB automatic stop, recovery, concurrent marks), network and storage tests (132 MiB incompressible archive, low-space raw preservation), UI tests, ARM64 cross-build and installer validation. [Publication](https://github.com/BrainFix/Keenetic-Network-Diagnostic/actions/runs/53214678806) verified the public installer download; [test distribution](https://github.com/BrainFix/Keenetic-Network-Diagnostic/tree/f4405dd0c7019e858acf3e4422c48a81e8bece65/1.1.0-dev.6). Real Keenetic verification pending. No official release.

## Previous versions

### Test status — 1.1.0-dev.5

Repeated incident marks: one preserved pre-incident window, numbered timestamps, no automatic post-mark timer; web status shows count and most recent mark. PASS: local shell/JavaScript syntax and simulated core/network/UI regressions. [Development CI](https://github.com/BrainFix/Keenetic-Network-Diagnostic/actions/runs/53194663516) passed Go tests/vet, shell syntax, simulated rotation/numbered concurrent marks/manual stop/archive/uninstall, network and UI regressions, ARM64 cross-build and installer validation. [Publication](https://github.com/BrainFix/Keenetic-Network-Diagnostic/actions/runs/53194847503) verified the built artifact and public download; [test distribution](https://github.com/BrainFix/Keenetic-Network-Diagnostic/tree/18ee0a67d952ffdcb3c670018e8133c2fbc3ceff/1.1.0-dev.5). Real Keenetic verification pending. No official release.

## Previous version

### Test status — 1.1.0-dev.4

PASS: [development CI](https://github.com/BrainFix/Keenetic-Network-Diagnostic/actions/runs/53192299398), tested commit `7fbb48b62eb8e3bd3117d468412a85c6f355f051`. Go tests/vet (device names, ARP, auto interface arguments, password, TLS, archive controls), shell/JS syntax, simulated diagnostic core (manual stop after marking, rotation, active uninstall), auto LAN/WAN route tests, 512 KiB regression (complete snapshots and explicit truncation), ARM64 cross-build and self-extracting installer checks passed. [Public test distribution](https://github.com/BrainFix/Keenetic-Network-Diagnostic/tree/3782fcdc78d261c093af7aa6260739295daf2fe6/1.1.0-dev.4) verified via unauthenticated download and matching checksum. Real Keenetic device list, route auto-detection, manual post-incident observation and heavy conntrack collection remain to be tested. No official release.
