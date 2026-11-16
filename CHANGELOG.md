# Changelog

<!-- Generated with the help of GitHub Copilot, result corrected. -->

## v0.0.1

- Added the `isa-dnsproxy` executable with command-line options for the DoH
  upstream, listening address and port, timeout, zone files, blocklists, and
  insecure TLS mode.
- Added asynchronous DNS service over both UDP and TCP, including TCP
  length-prefixed messages, multiple requests per connection, idle timeouts,
  graceful signal handling, and startup/shutdown diagnostics.
- Added DNS query validation and response construction for the required
  query-processing verdicts, including `FORMERR`, `NOTIMP`, `REFUSED`, and
  dropped messages.
- Added zone-file loading and validation with all registered IANA types.
- Added case-insensitive hierarchical blocklist matching with support for
  hosts-style input and startup diagnostics for malformed entries.
- Added DNS-over-HTTPS POST forwarding with request limiting, timeout and TLS
  handling, upstream response validation, client-ID restoration, and
  `SERVFAIL` fallback.
- Added EDNS-aware UDP response truncation and authoritative/local response
  generation.
- Added flushed query logging in the required format and automated tests for
  blocklists, zones, local resolution, and logging.

### Known limitations

- Maximum 70 concurrent upstream requests are supported.
- The idle TCP connection timeout is hard-coded to 10 s.
- Zone file grammar is limited: wildcard records, `$INCLUDE`, or
  multi-line records are not supported.
