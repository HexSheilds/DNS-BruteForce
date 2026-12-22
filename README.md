# DNS-BruteForce

A standalone, CLI-first DNS subdomain discovery and brute-force tool. It combines passive subdomain discovery, optional static wordlist-based brute forcing, optional dynamic permutation-based discovery, DNS resolution, DNS record enumeration, and structured reporting.

The project is designed for authorized security assessments and domain reconnaissance.

---

## Features

- Passive subdomain discovery using Subfinder and Findomain.
- Optional Amass passive discovery.
- Static DNS brute forcing using Crunch and/or Assetnote wordlists.
- Optional dynamic subdomain generation using AltDNS and DNSGen.
- DNS resolution using ShuffleDNS and MassDNS.
- Wildcard DNS detection and filtering.
- Separate tracking of resolved, unresolved, and not-checked candidates.
- DNS record enumeration for discovered hostnames.
- CNAME chain inspection and analysis.
- JSON and human-readable TXT reports.
- Per-run output directories to preserve previous results.
- Chunk-based processing and checkpoint files.
- Preflight checks for required tools, wordlists, and configuration.
- Single-domain and multiple-domain input support.

## Requirements

### System requirements

- Linux environment.
- Node.js 22 or newer.
- npm 10 or newer.
- Internet connectivity for passive discovery and wordlist downloads.
- Write permission in the project directory.

### Required external tools

| Tool | Purpose |
|---|---|
| ShuffleDNS | DNS bruteforce and resolution orchestration |
| MassDNS | High-performance DNS resolution |
| sort | Sorting and deduplication of wordlist data |

### Passive discovery tools

At least one enabled passive discovery provider should be installed.

| Tool | Purpose | Default state |
|---|---|---|
| Subfinder | Passive subdomain discovery | Enabled |
| Findomain | Passive subdomain discovery | Enabled |
| Amass | Passive subdomain discovery | Disabled |

### Static discovery tools

| Tool | Required when |
|---|---|
| Crunch | Crunch-based static discovery is selected |
| curl | Required when the project needs to download a missing wordlist |

### Dynamic discovery tools

When `--dynamic` is enabled, both tools are required:

- AltDNS
- DNSGen

Their wordlists are maintained separately and are not merged into a shared wordlist.

---

## Installation

Clone or extract the project:

```bash
git clone <repository-url>
cd DNS-BruteForce
```

Install Node.js dependencies:

```bash
npm ci
```

Make sure the required external tools are installed and available in your system `PATH`.

Run the preflight check before starting a scan:

```bash
npm run preflight -- example.com
```

For a scan that uses Static and Dynamic discovery:

```bash
npm run preflight -- example.com crunch,assetnote --dynamic
```

Preflight checks the selected execution requirements, including external tools, configuration, resolvers, and required wordlists.

If a required wordlist is missing or invalid, the preflight process checks the configured download source and validates the resulting file. If automatic retrieval cannot provide a valid wordlist, follow the displayed instructions to provide a replacement source.

---

## Usage

### CLI help

```bash
npm run help
```

### Scan one domain

```bash
npm run dns-bruteforce -- example.com
```

Passive discovery runs by default.

### Enable Static discovery

Use Crunch:

```bash
npm run dns-bruteforce -- example.com --methods crunch
```

Use Assetnote:

```bash
npm run dns-bruteforce -- example.com --methods assetnote
```

Use both:

```bash
npm run dns-bruteforce -- example.com --methods crunch,assetnote
```

### Enable Dynamic discovery

```bash
npm run dns-bruteforce -- example.com --dynamic
```

Dynamic discovery can also be combined with Static methods:

```bash
npm run dns-bruteforce -- example.com --methods crunch,assetnote --dynamic
```

### Scan multiple domains

Create a text file containing one root domain per line:

```text
example.com
example.org
example.net
```

Blank lines and lines beginning with `#` are ignored.

Run:

```bash
npm run dns-bruteforce -- --domains-file domains.txt
```

With Static and Dynamic discovery:

```bash
npm run dns-bruteforce -- --domains-file domains.txt --methods crunch,assetnote --dynamic
```

Domains are processed sequentially. Each domain receives its own independent run directory and reports.

### Preflight for multiple domains

Run preflight separately for each domain before starting a multi-domain scan:

```bash
npm run preflight -- example.com
npm run preflight -- example.org
npm run preflight -- example.net
```

---

## Discovery workflow

### 1. Passive discovery

Passive discovery collects candidate subdomains from the enabled providers.

The default enabled providers are:

- Subfinder
- Findomain

Amass is available but disabled by default.

Provider outputs are collected separately and then aggregated into a deduplicated passive candidate list.

### 2. Static discovery

Static discovery is optional.

Supported methods:

- Crunch
- Assetnote

Selected wordlists are processed and resolved results are collected. When multiple Static methods are selected, their results are combined and deduplicated.

### 3. Dynamic discovery

Dynamic discovery is optional and runs only when `--dynamic` is supplied.

The process uses:

1. The available Static and Passive resolved subdomains as input.
2. AltDNS to generate permutation candidates.
3. DNSGen to generate additional candidates.
4. A combined candidate list.
5. ShuffleDNS and MassDNS to resolve generated candidates.

AltDNS and DNSGen are executed sequentially. Their source wordlists remain independent.

Dynamic results are compared with the Static and Passive baseline to identify new and overlapping results.

### 4. Final inventory

The final inventory combines the available discovery results and records the DNS state of each candidate.

Each hostname is classified as one of:

- `resolved`
- `unresolved`
- `not_checked`

Discovery-source information is preserved in the inventory.

### 5. DNS record enumeration

DNS records are enumerated for the discovered hostnames.

Supported record types:

- A
- AAAA
- CNAME
- NS
- MX
- TXT
- SOA
- CAA
- SRV
- PTR

HTTPS and SVCB are included in the report structure but are marked as `unsupported` by the configured Node.js DNS Resolver API.

The enumerator also inspects CNAME chains, including chain depth, termination status, loops, multiple targets, and query errors.

---

## Wordlists

Wordlists are stored under:

```text
wordlists/dns/brute-force/
```

The project separates Static and Dynamic wordlist sources.

### Static wordlists

Static wordlists are used by the selected Static discovery methods.

Relevant directories include:

```text
wordlists/dns/brute-force/static/
wordlists/dns/brute-force/assetnote/
wordlists/dns/brute-force/crunch/
```

The combined Static wordlist is generated when required and is not intended to be committed as a large generated artifact.

### Dynamic wordlists

AltDNS and DNSGen use separate wordlist locations:

```text
wordlists/dns/brute-force/dynamic/sources/altdns/words.txt
wordlists/dns/brute-force/dynamic/sources/dnsgen/words.txt
```

Do not merge these two files. Each tool consumes its own source wordlist.

### Resolvers

DNS resolver configuration and resolver files must be valid before execution.

Use preflight to check resolver availability and configuration.

---

## Output directory structure

Every execution creates a unique run directory.

The base output path is:

```text
results/dns/brute-force/static/<domain>/<run-id>/
```

Example:

```text
results/
└── dns/
    └── brute-force/
        └── static/
            └── example.com/
                └── run-20261222120000000/
```

The run ID is generated for each execution. If a directory with the same ID already exists, a suffix is added to avoid overwriting existing results.

Previous run directories are preserved.

All paths below are relative to the individual run directory unless otherwise stated.

---

## Main output files

### Reports and metadata

| File | Description |
|---|---|
| `report.json` | Complete machine-readable execution report, including stages, status, counts, warnings, and errors. |
| `report.txt` | Human-readable execution report with stage summaries, result counts, inventory paths, DNS enumeration information, and warnings/errors. |
| `metadata.json` | Run metadata. |
| `dns-records.json` | Structured DNS record enumeration report. |
| `dns-records.txt` | Newline-delimited list of hostnames whose address-resolution status is `resolved`. |
| `takeover-handoff.json` | Structured hostname inventory and DNS evidence, including discovery sources, DNS status, record data, and CNAME analysis. |

### Passive discovery outputs

| File | Description |
|---|---|
| `subfinder.txt` | Raw Subfinder output. |
| `findomain.txt` | Raw Findomain output. |
| `amass.txt` | Raw Amass output, when enabled. |
| `passive-discovered.txt` | Deduplicated passive discovery candidates. |
| `passive-resolved.txt` | Passive candidates successfully resolved. |
| `passive-unresolved.txt` | Passive candidates that did not resolve successfully. |
| `passive-candidates.json` | Structured passive candidate data and associated information. |
| `passive-wildcard-ips.txt` | Wildcard-related IP information collected during passive resolution. |

Provider output files are created for the configured providers. A provider may produce an empty file if it returns no results.

### Static discovery outputs

| File | Description |
|---|---|
| `crunch-resolved.txt` | Resolved results produced by Crunch. |
| `assetnote-resolved.txt` | Resolved results produced by Assetnote. |
| `static-combined-resolved.txt` | Combined and deduplicated Static resolved results. |
| `crunch-wildcard-ips.txt` | Wildcard-related IP information for Crunch processing. |
| `assetnote-wildcard-ips.txt` | Wildcard-related IP information for Assetnote processing. |
| `static-combined-checkpoint.json` | Static processing checkpoint information. |

Method-specific files are produced when the corresponding method is selected and executed.

### Final inventory outputs

| File | Description |
|---|---|
| `final-inventory.json` | Complete structured inventory of discovered hostnames, DNS states, and discovery-source information. |
| `final-resolved-subdomains.txt` | Hostnames classified as resolved in the final inventory. |
| `final-unresolved-subdomains.txt` | Hostnames classified as unresolved in the final inventory. |
| `final-not-checked-subdomains.txt` | Hostnames that were discovered but not checked successfully. |

The three TXT inventory files are subsets of the final inventory. Their entries are deduplicated.

### Dynamic discovery outputs

These files are produced when Dynamic discovery is enabled.

| File | Description |
|---|---|
| `dynamic-input-subdomains.txt` | Input hostnames used for dynamic candidate generation. |
| `dynamic-altdns-candidates.txt` | Candidates generated by AltDNS. |
| `dynamic-dnsgen-candidates.txt` | Candidates generated by DNSGen. |
| `dynamic-combined-candidates.txt` | Combined and deduplicated Dynamic candidates. |
| `dynamic-resolved-subdomains.txt` | Dynamic candidates successfully resolved. |
| `dynamic-wildcard-ips.txt` | Wildcard-related IP information from Dynamic resolution. |
| `static-only-subdomains.txt` | Static results not present in the Dynamic result set. |
| `passive-only-subdomains.txt` | Passive results not present in the Dynamic result set. |
| `dynamic-new-subdomains.txt` | Dynamic results absent from both Static and Passive results. |
| `static-dynamic-common-subdomains.txt` | Dynamic results also present in Static or Passive results. |
| `final-resolved-with-dynamic.txt` | Combined resolved results from Static, Passive, and Dynamic discovery. |

---

## Chunk processing files

Large input sets are processed in chunks.

### Static chunks

Static chunk directories are created under:

```text
chunks/chunk-000001/
chunks/chunk-000002/
```

Each Static chunk directory can contain:

| File | Description |
|---|---|
| `input.txt` | Input candidates assigned to the chunk. |
| `resolved.txt` | Successfully resolved hostnames from the chunk. |
| `log.txt` | Chunk execution log. |
| `summary.json` | Structured chunk execution summary. |
| `wildcard-ips.txt` | Wildcard-related IP information for the chunk. |

Static checkpoint information is stored at:

```text
static-combined-checkpoint.json
```

### Dynamic chunks

Dynamic chunk files are stored under:

```text
chunks/
├── input/
│   ├── chunk-0001.txt
│   └── chunk-0002.txt
├── output/
│   ├── chunk-0001.txt
│   └── chunk-0002.txt
└── manifest.json
```

| Path | Description |
|---|---|
| `chunks/input/` | Dynamic chunk input files. |
| `chunks/output/` | Dynamic chunk resolution output files. |
| `chunks/manifest.json` | Dynamic chunk manifest, including processing status and metadata. |
| `logs/chunks/` | Dynamic chunk-specific execution logs. |

Chunk files are generated as needed. Their presence depends on the selected methods and the amount of input data.

---

## Logs

Execution logs are stored in:

```text
logs/
```

Important log files include:

| File | Description |
|---|---|
| `logs/subfinder.log` | Subfinder execution details. |
| `logs/findomain.log` | Findomain execution details. |
| `logs/amass.log` | Amass execution details, when enabled. |
| `logs/dynamic-altdns.log` | AltDNS execution details. |
| `logs/dynamic-dnsgen.log` | DNSGen execution details. |
| `logs/dynamic-shuffledns-resolve.log` | Dynamic ShuffleDNS resolution details. |
| `logs/chunks/` | Dynamic chunk execution logs. |

Static chunk-specific logs are stored inside their respective chunk directories as `log.txt`.

---

## Understanding execution status

The overall execution status is available in `report.json` and `report.txt`.

Common status values include:

| Status | Meaning |
|---|---|
| `success` | The selected execution stages completed successfully. |
| `partial_success` | Some stages or operations did not complete fully, but usable results may be available. |
| `failed` | The execution failed. |
| `no_results` | A stage completed without producing results. |

A successful execution does not necessarily mean that every discovered hostname resolved.

Review the following fields before interpreting a run:

- `overallStatus`
- `stages`
- `resultSummary`
- `warnings`
- `errors`

For partial or failed executions, inspect the stage-level status and associated logs to understand which operations were incomplete.

---

## Testing and validation

Run the automated test suite:

```bash
npm test
```

Run project validation:

```bash
npm run check
```

Run both:

```bash
npm test && npm run check
```

The test suite validates CLI behavior, discovery components, DNS resolution, inventory generation, reporting, and other project functionality.

---

## Project commands

| Command | Purpose |
|---|---|
| `npm run help` | Display CLI help. |
| `npm run preflight -- <domain>` | Check execution requirements. |
| `npm run dns-bruteforce -- <domain>` | Run Passive discovery. |
| `npm run dns-bruteforce -- <domain> --methods crunch` | Run Passive and Crunch discovery. |
| `npm run dns-bruteforce -- <domain> --methods assetnote` | Run Passive and Assetnote discovery. |
| `npm run dns-bruteforce -- <domain> --dynamic` | Run Passive and Dynamic discovery. |
| `npm test` | Run automated tests. |
| `npm run check` | Validate project files. |

---

## Important notes

- Use this tool only on domains you own or are explicitly authorized to assess.
- Passive discovery is enabled by default.
- Static discovery methods are optional.
- Dynamic discovery is disabled unless `--dynamic` is supplied.
- Dynamic discovery requires both AltDNS and DNSGen.
- AltDNS and DNSGen wordlists must remain separate.
- External tools must be installed and available in `PATH`.
- Preflight should be run before starting a scan.
- Each run is stored in a separate directory.
- Large generated wordlists, runtime results, logs, and local environment files should not be committed to the repository.

## License

See the `LICENSE` file in the repository.
