# DNS proxy with DoH forwarding and filtering

<!-- Created with the help of GitHub Copilot.
The result was viewed & edited by a human. -->

## Overview

`isa-dnsproxy` is a DNS proxy that forwards queries from Do53 clients
to a DoH upstream resolver, while filtering queries based on
local zone files and blocklists.

It can block ads, trackers, and malware domains,
and is also suitable for testing DNS clients and DoH resolvers without the need
for a full DNS server.

Client features:
- TCP and UDP transports
- EDNS-aware UDP truncation

Upstream features:
- DNS-over-HTTPS POST forwarding, only HTTPS/1.1

General features:
- Local authoritative answers from zone files
- Case-insensitive hierarchical blocklist matching
- Logging of every query and its verdict
- Graceful startup and shutdown with diagnostics

## Build and run

The project uses the `python` language devShell, as reported by:

```sh
make NixDevShellName
```

Build the executable and run the automated tests with:

```sh
make
make test
```

The command-line syntax is:

```text
./isa-dnsproxy -u DOH_URL [-p PORT] [-a ADDRESS] [-z ZONEFILE]...
                 [-b BLOCKLIST]... [-w TIMEOUT] [--insecure]
./isa-dnsproxy -h | --help
```

`-u` is mandatory and must be an `http://` or `https://` DoH URL. The optional
arguments are:

- `-p PORT`: UDP and TCP listening port, 1..65535; default `53`.
- `-a ADDRESS`: literal IPv4 or IPv6 listening address; default is all local
  addresses.
- `-z ZONEFILE`: local zone file; repeatable.
- `-b BLOCKLIST`: domain blocklist; repeatable.
- `-w TIMEOUT`: upstream timeout in whole seconds, 1..3600; default `3`.
- `--insecure`: disable TLS certificate and hostname verification.

Example (see [`spec/examples/`](./spec/examples/)):

```sh
./isa-dnsproxy \
  -u https://cloudflare-dns.com/dns-query \
  -p 5300 \
  -z spec/examples/home.lan.zone \
  -b spec/examples/ads.txt
```

## Develop

These are steps for manual development and testing of the program.

1. Initialize a Python virtual environment:
  ```sh
  python3 -m venv .venv
  source .venv/bin/activate
  ```
2. Install dependencies:
  ```sh
  pip install -r requirements.txt
  ```
3. Run:
  ```sh
  python -m src.main <ARGS>
  ```
4. Test:
  ```sh
  python -m pytest <ARGS>
  ```

Note: running PyTest strictly requires using `python -m pytest` instead of raw
`pytest` so that it finds the sources.

## Main design decisions

The program loads command-line arguments, blocklists, and zone files before
constructing or starting the proxy. This makes configuration and file-format
errors fail before the first listening socket is created; configuration errors
exit with `EX_CONFIG`, while socket startup errors are reported as
`EX_UNAVAILABLE`.

`DnsProxy` composes the local resolver, blocklist, and upstream resolver behind
one request processor. It owns one UDP transport and one TCP server on the
configured address and port, and reports the listening sockets only after both
transports have started successfully. Local and blocked queries can therefore
be handled without involving the upstream, while only queries that need
recursive resolution use the DoH component.

Because `asyncio`'s UDP transport API does not support dual-stack operation,
the assignment's requirement to support the unspecified address was fulfilled
by implementing a custom `UdpServer` class that manually configures the
IPv6/IPv4/dual-stack properties of the listening socket.
Just like the standard TCP server, it handles each incoming datagram
in a separate coroutine, so that each request can be cancelled gracefully.

Zone file and DNS request parsing is done using the `dnspython` library for
simplicity.
However, the program validates the format before the actual parsing, so that it
strictly follows the assignment requirements, and it only supports a subset of
the formats, as specified in the assignment.

Forwarding is done manually using the `httpx2` library because the built-in
`dnspython` forwarding functionality is not configurable, it followed HTTP
redirects and used special environment variables not specified
in the assignment.

## Concurrency architecture

This program uses Python's built-in concurrency mechanism of
`async`/`await` and the `asyncio` standard library.
This mechanism uses stackless coroutines, where each coroutine is a state
machine that keeps its execution state and local variables on the heap.

The program runs the asyncio's event loop with `asyncio.run()` on a single
thread, and each incoming TCP/UDP connection automatically creates
a new coroutine running inside that event loop in that thread.

Each asynchronous I/O operation uses an `await` statement to suspend
the coroutine until the operation is complete,
allowing the event loop to run other coroutines in the meantime.
Thus a slow upstream server or a slow client does not block the entire program,
and the program can handle many concurrent connections efficiently.

The most notable concurrency design decision is how the tasks are cancelled:
when the program receives a signal, the signal handler calls `DnsProxy.stop()`,
which cancels all running tasks. In each task, the `asyncio.CancelledError`
exception is raised at the next `await` statement, and the task can handle
the exception to clean up resources and exit gracefully.

## Libraries

- [dnspython](https://github.com/rthalley/dnspython) 2.9.2 (ISC license):
  DNS message parsing, validation, and serialization.
- [httpx2](https://github.com/pydantic/httpx2) 2.16 (BSD-3-Clause license):
  HTTP/1.1 client for DoH forwarding and TLS certificate verification.
- [pytest](https://github.com/pytest-dev/pytest) 9.2.0 (MIT license):
  automated testing framework.

## DNS message handling

<!-- TODO: Explain validation order, supported verdicts and response flags,
question/OPT handling, DoH request and response validation, client-ID
replacement, and UDP truncation rules for EDNS and non-EDNS queries. -->

## Zones and local resolution

<!-- TODO: Explain the zone-file subset and validation, how zones and records
are stored and looked up, longest-apex selection, CNAME chain handling,
negative SOA responses, and any optional record types supported. -->

## DoH resolver verification

<!-- TODO: Name the public DoH resolver tested against, give its URL, and
document how POST, application/dns-message content negotiation, TLS
certificate verification, HTTP/1.1 behavior, and response correctness were
verified. -->

## Testing

<!-- TODO: Document the automated test command, environment and dependency
versions, test topology, covered normal and edge cases, representative input
and expected/actual output, and comparison with dig or another DNS tool. -->

## Network capture

<!-- TODO: Add a tcpdump or tshark excerpt showing one client DNS query and
the corresponding HTTPS exchange with the upstream, and explain how the
capture was made without exposing credentials or unrelated traffic. -->

## Known limitations

- The proxy only supports a maximum of 70 concurrent upstream requests.
  This is to avoid DoH server overload and to limit memory usage.

## References

- R. Arends, R. Austein, M. Larson, D. Massey, S. Rose. RFC 4035: Protocol Modifications for the DNS Security Extensions, 2005. https://www.rfc-editor.org/info/rfc4035/
- B. Wellington, O. Gudmundsson. RFC 3655: Redefinition of DNS Authenticated Data (AD) bit, 2003. https://www.rfc-editor.org/info/rfc3655/
- DAMAS, Joao, GRAFF, Michael and VIXIE, Paul. RFC 6891: Extension Mechanisms for DNS (EDNS(0)), 2013. https://www.rfc-editor.org/rfc/rfc6891
- MOCKAPETRIS, Paul. RFC 1034: Domain Names - Concepts and Facilities, 1987. https://www.rfc-editor.org/rfc/rfc1034
- MOCKAPETRIS, Paul. RFC 1035: Domain Names - Implementation and Specification, 1987. https://www.rfc-editor.org/rfc/rfc1035
- GUSTAFSSON, Andreas. RFC 3597: Handling of Unknown DNS Resource Record (RR) Types, 2003. https://www.rfc-editor.org/rfc/rfc3597

## Use of AI

- Gemini with ISA Project Gem:
  + Makefile; result reviewed and corrected
  + code review & bug fixing
  + work planning (completed/pending task points, time-to-finish estimation)
  + study of DNS, used RFCs, and the task
  + study of Python language and its standard libraries (argparse, asyncio)
  + naming (code identifiers and modules)
  + mentoring questions (including checking my answers)
- Gemini:
  + study of used libraries (dnspython, pytest) and their code
- GitHub Copilot
  + code review & bug fixing
  + test data generation
- ChatGPT:
  + tech stack selection
    (based on DNS library ecosystem and language async features)