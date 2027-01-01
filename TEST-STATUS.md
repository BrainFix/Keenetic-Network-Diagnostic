# Development test status

- PASS: dash syntax for core and package installer.
- PASS: Node JavaScript syntax.
- PASS: isolated shell integration test (mocked curl, tcpdump, ip, iptables, netstat and conntrack; accelerated times): install, start targeted IPv4, rejection of duplicate start, ring rotation, incident/restart/recovered marks, automatic stop and archive, Mihomo / conntrack filtering, archive overwrite protection, start for all devices without PCAP, manual stop, uninstall confirmation and removal.
- NOT RUN: Go compilation, Go tests/vet, ARM64 binary construction (compiler unavailable in current environment).
- NOT RUN: BusyBox ash on real router, actual packet capture, real resource/disk pressure, browser integration and TLS/LAN access. Browser UI is a development source, not a verified product.
- GitHub Actions workflow prepared but not executed. No releases created.
