# Roadmap & TODO

## Planned (Post-0.1.0)

- Wire up batch query file mode (`-f <file>`), using the existing exit code `8` (`QdigError::BatchError`).
- Emit `NSID` and `EDE` fields in `+json` output to match text mode.
- Add IPv6 root hints to `+trace` for IPv6-only hosts without specifying `@server`.
- Add optional IDNA / punycode encoding for internationalized domain names.
- Evaluate optional Cargo features (off by default to keep zero-dep base builds clean) for DNS-over-TLS (`+tls`) and DNS-over-HTTPS (`+https`).
- Add `.deb` and `.rpm` packaging plus release checksums when cutting tagged binaries.
- Add `TSIG` query signing only if real-world user demand justifies pulling in crypto dependencies behind an opt-in feature flag.
- Replace Windows `ipconfig /all` text parsing with a cleaner locale-independent check if non-English Windows reports parsing mismatches.

## Intentionally Out of Scope

- Full BIND9 zone-file authoring or authoritative/recursive server duties.
- Full cryptographic DNSSEC chain validation (use `delv` or a validating local resolver).
- Replacing `dig`'s entire legacy flag surface (`+yaml`, `AXFR`/`IXFR` zone transfer workflows, multi-query command chaining in one call).
