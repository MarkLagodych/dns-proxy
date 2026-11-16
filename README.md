# DNS proxy with DoH forwarding and filtering

<!-- Created with the help of GitHub Copilot.
The result was reviewed & edited by a human. -->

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

The resolver first performs lightweight header and question checks, then lets
`dnspython` parse the complete message. Parsing errors are represented by
specific exceptions so the resolver can distinguish dropped messages from
invalid ones and select the corresponding response code. A question that was
read successfully before a later parse error is retained for the response and
logging.

All responses constructed by the proxy go through one `make_response()`
function. It accepts either a fully parsed query, or the original bytes plus a
partially parsed question for invalid input. It copies the client ID, opcode,
and relevant recursion flags, adds the response flags, and optionally adds
local answer/authority records and a bare EDNS record.

For a valid query, resolution checks the local zones first, then the blocklist,
and only then forwards the original DNS wire message to DoH with its ID set to
zero. The returned message is checked for a valid response and matching
question before the client's ID is restored. Upstream failures, invalid
responses, cancellation, and the request limit are represented as forwarded
`SERVFAIL` responses.

The UDP path uses the same `truncate_response()` helper for generated local
responses and accepted upstream responses, rather than truncating DNS
sections in place. If the selected limit is exceeded, it builds a new message
containing the original header and question with `TC` set, preserving EDNS
only when the query had it. TCP responses bypass this truncation step.

## Zones and local resolution

Zone files are validated against the required restricted master-file syntax
before being parsed by `dnspython`. The validation checks directives, the origin,
the first SOA record, owner scope, TTL consistency, address and domain values,
and mandatory record data. The resulting `dnspython` `Zone` objects retain the
record sets and their original TTLs; `dnspython` supports all registered IANA
record types, while this project gives explicit validation rules to the
mandatory types.

Loaded zones are indexed by their canonical apex labels. A query is answered
from the longest matching apex, so nested zones take precedence over their
parent zone; duplicate apexes are rejected during startup. Names and
record-data targets are canonicalized when responses are built, and relative
targets are emitted as absolute names.

For a matching name, the resolver returns the requested record set or all
record sets for `ANY`. A name with another record type, or a name that exists
only as an ancestor of a record, gets `NOERROR` with the zone SOA in the
authority section. A missing name gets `NXDOMAIN` with the same negative SOA,
whose TTL is limited by the SOA minimum.

For non-`CNAME` and non-`ANY` queries, CNAMEs are followed for at most eight
hops while targets remain in loaded zones. Each CNAME is included once; a
loop, an external target, or the hop limit ends the chain with `NOERROR`
without adding a negative SOA.

## Used DoH resolvers

The public Google DNS server (https://dns.google/dns-query) was used.
Its correct behavior was verified during debugging by inspecting its
response message and DNS data payloads.

## Testing

The tests are fully automated and can be run with the following command:

```sh
make test
```

Only individual unit tests for offline features are implemented,
so the testing environment is not required to have network access.

## Network capture

Commands used for capturing:
```sh
sudo tcpdump -i any -nn 'port 5300 or (port 443 and host 8.8.8.8)'
```
```sh
./isa-dnsproxy -u https://8.8.8.8/dns-query -p 5300
```
```sh
dig @127.0.0.1 -p 5300 www.fit.vut.cz A
```

The captured communication:

1. The client request:
```
23:03:04.754106 lo    In  IP 127.0.0.1.36975 > 127.0.0.1.5300: UDP, length 55
```
2. The upstream communication (shortened for brevity):
```
23:03:04.895058 wlp3s0 Out IP 192.168.0.31.42094 > 8.8.8.8.443: Flags [S], seq 2618765324, win 64240, options [mss 1460,sackOK,TS val 3501172855 ecr 0,nop,wscale 7], length 0
23:03:04.915403 wlp3s0 In  IP 8.8.8.8.443 > 192.168.0.31.42094: Flags [S.], seq 885263237, ack 2618765325, win 65535, options [mss 1412,sackOK,TS val 1360549793 ecr 3501172855,nop,wscale 8], length 0
23:03:04.915435 wlp3s0 Out IP 192.168.0.31.42094 > 8.8.8.8.443: Flags [.], ack 1, win 502, options [nop,nop,TS val 3501172876 ecr 1360549793], length 0
23:03:04.917519 wlp3s0 Out IP 192.168.0.31.42094 > 8.8.8.8.443: Flags [.], seq 1:1401, ack 1, win 502, options [nop,nop,TS val 3501172878 ecr 1360549793], length 1400
...............
23:03:05.038133 wlp3s0 In  IP 8.8.8.8.443 > 192.168.0.31.42094: Flags [P.], seq 5721:6767, ack 1922, win 1045, options [nop,nop,TS val 1360549917 ecr 3501172979], length 1046
23:03:05.041145 wlp3s0 Out IP 192.168.0.31.42094 > 8.8.8.8.443: Flags [F.], seq 1922, ack 6767, win 614, options [nop,nop,TS val 3501173001 ecr 1360549917], length 0
```
3. The client response:
```
23:03:05.044067 lo    In  IP 127.0.0.1.5300 > 127.0.0.1.36975: UDP, length 59
```
4. The TCP connection teardown:
```
23:03:05.056642 wlp3s0 In  IP 8.8.8.8.443 > 192.168.0.31.42094: Flags [F.], seq 6767, ack 1923, win 1045, options [nop,nop,TS val 1360549935 ecr 3501173001], length 0
23:03:05.056722 wlp3s0 Out IP 192.168.0.31.42094 > 8.8.8.8.443: Flags [.], ack 6768, win 614, options [nop,nop,TS val 3501173017 ecr 1360549935], length 0
```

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

## AI usage

- Gemini with ISA Project Gem:
  + Makefile; result reviewed and corrected
  + code review & bug fixing
  + work planning (completed/pending task points, time-to-finish estimation)
  + study of DNS, used RFCs, and the task
  + study of Python language and its standard libraries (argparse, asyncio)
  + naming suggestions (code identifiers and modules)
  + mentoring questions (including checking my answers)
- Gemini:
  + study of used libraries (dnspython, pytest) and their code
- GitHub Copilot
  + code review & bug fixing
  + test data generation
  + documentation generation; result reviewed and corrected
- ChatGPT:
  + tech stack selection
    (based on DNS library ecosystem and language async features)