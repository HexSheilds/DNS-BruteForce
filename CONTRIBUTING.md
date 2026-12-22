# Contributing

1. Use Node.js 22+ and npm 10+.
2. Install dependencies with `npm ci`.
3. Run `npm test` and `npm run check` before submitting a change.
4. Keep discovery methods sequential unless a design change is discussed and tested.
5. Do not commit generated wordlists, scan results, logs, credentials, or local environment files.
6. Keep AltDNS and DNSGen wordlists separate; do not introduce a Dynamic wordlist merge.
7. Add or update tests for behavior changes and document new configuration options in `README.md`.
