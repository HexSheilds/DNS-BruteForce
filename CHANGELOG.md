# Changelog

## 1.2.1 - 2026-12-22
- Add a versioned `subdomain-takeover-handoff.json` contract for Phase 2 consumption.
- Preserve all discovered hosts, including resolved and unresolved hosts, with DNS enumeration evidence where available.
- Keep takeover vulnerability assessment out of DNS-BruteForce; the handoff provides evidence only.


- Add a unified final inventory covering Passive, Static, and Dynamic candidates.
- Preserve resolved, unresolved, and not-checked DNS states separately.
- Merge source provenance across Passive providers, Static wordlists, AltDNS, and DNSGen.
- Align report and metadata aggregate counts with the final inventory while retaining Passive-stage legacy counters.
- Treat incomplete resolution stages as `not_checked` instead of assuming unresolved.
- Determine successful discovery runs from the complete candidate inventory, not only resolved results.


## 1.2.0 — Dynamic input and final-result integrity

- Always build Dynamic input from the union of Static Resolved and Passive Resolved results; remove Passive discovery-count thresholds and fallback behavior.
- Treat missing Static or Passive input files as empty and skip Dynamic with `no_results` when both sources are empty.
- Run AltDNS, DNSGen, and passive DNS providers sequentially with independent wordlists; preserve partial artifacts when a generator fails and do not resolve an incomplete candidate set.
- Merge Dynamic resolved results with both Static and Passive resolved results without dropping either source.
- Report Static-only, Passive-only, Dynamic-only, overlap, and combined unique result counts and output paths.
- Clarify that HTTPS/SVCB are reported as unsupported by the current Node.js resolver adapter.
- Update documentation to match the current workflow.

## 1.1.0 — Workflow and DNS inventory update

- Make Passive Discovery the default baseline for every scan; Static wordlists remain opt-in.
- Add DNS record inventory for supported record types, bounded CNAME-chain capture, and per-query DNS status.
- Add regression coverage for Passive baseline selection and Dynamic workflow behavior.
- Add an installable `dns-bruteforce` CLI executable.

## 1.0.0 — Initial public release

- Standalone Linux-first CLI for passive and active DNS subdomain discovery.
- Static methods: Crunch and Assetnote; Passive Discovery is the default baseline.
- Optional Dynamic discovery with independent AltDNS and DNSGen wordlists.
- Automatic Preflight validation before discovery.
- Automatic acquisition of missing Assetnote and Dynamic wordlists and generation of the Crunch wordlist when required.
- Sequential execution, resumable chunk processing, and JSON/TXT reporting.
