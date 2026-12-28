# Safe fetch vectors

How a verifier fetches a DID document, a did:webvh log or a status list: which
addresses it may connect to, what it asks for, and what it makes of the bytes
that come back. Python's `vouch.net` and `vouch.did` made every answer, except
the address table, which is described below.

```
PYTHONPATH=. python test-vectors/safe-fetch/generate.py          # write them
PYTHONPATH=. python test-vectors/safe-fetch/generate.py --check  # are they up to date?
```

| Language | Command |
|---|---|
| Python | `pytest tests/test_calling_vectors.py` |
| Rust core | `cargo test --test interop_safe_fetch` |

The limits: 1 MiB for a DID document or a log, 5 MiB for a status list, and
10 seconds for one fetch, from the lookup to the last byte. A redirect is
never followed.

Two flags appear in all three files:

- `mayRefuse`: Python takes this, and a stricter reader may refuse it.
- `freeWords`: Python refuses this in words of its own libraries. Check only
  that it is refused (and, in `urls.json`, at which stage).

## addresses.json

Which addresses one lookup may give before anything is connected to.

| Member | What it is |
|---|---|
| `ips` | The addresses one lookup gave. |
| `expect` | `{"allowed": true}`, or `{"allowed": false, "address": ...}` with the first address that is refused. One refused address refuses them all. An empty list is refused, with `address` null. |

`refused` is the table every language uses:

- an IPv4 address in one of the `ipv4` ranges is refused;
- an IPv6 address in one of the `ipv6ByIpv4` ranges (IPv4-mapped, and NAT64)
  is judged by the IPv4 address in its last 32 bits;
- any other IPv6 address is refused when it is in one of the `ipv6` ranges, or
  outside `ipv6Global`;
- text that is not exactly one address is refused: a zone (`%eth0`), a space
  or line break, a leading zero, hex or a single number, brackets, a name.

`pythonDiffers` names the lines where CPython's own `ipaddress` table gives
another answer on at least one release from 3.9 to 3.13. The Python test
expects those lines to differ.

## urls.json

What one fetch asks for.

| Member | What it is |
|---|---|
| `kind` | `document` (a did:web DID document), `log` (a did:webvh log) or `statusList`. |
| `did`, `url` | The DID, or the status list's URL. |
| `hosts` | `network.fetchHosts`, when the policy names hosts. Hosts are compared in lower case, and a name with no port is the same as that name on port 443. |
| `expect` | See below. |

`expect` is either the fetch:

| Member | What it is |
|---|---|
| `url` | The URL that is fetched. |
| `host`, `port` | The host to look up (lower case, an IPv6 address without brackets) and the port to connect to. |
| `accept` | The Accept header for this kind. |
| `maxBytes` | The largest body for this kind. |
| `request` | The request to send, as text: ASCII, each line ending in CR LF. |

or a refusal, `{"refusal", "stage"}`. At stage `fetchUrl` it is refused before
any lookup. At stage `lookup` Python refused it when it looked the host up: an
IP address that is not public, or a name no resolver holds. A reader may
refuse those earlier. In these cases every name is looked up to `lookedUp`.

The checks for a status list come in this order: the hosts list, then https
with a host that holds no `@`, `\` or space, then `https://` as written, then
the address.

## answers.json

### answers

The bytes of one answer to a GET, read as Python reads them.

| Member | What it is |
|---|---|
| `kind` | The kind of fetch. `limits` holds its body limit, and `url` the URL. |
| `parts` | The bytes: each part is the bytes in `b64`, `count` times over (once with no `count`). |
| `expect` | `{"status": 200, "bodyB64"}` (past 1024 bytes, `bodyLength` and `bodySha256` instead), `{"status": n}` for any other status, whose body is not read, or `{"refusal"}`. A fetch takes only status 200. |
| `beforeEnd` | `same`: Python gives the same answer before the connection closes. `more`: it waits for more bytes, or for the end. |

The rules: a status line of `HTTP/1.0` or `HTTP/1.1`, three digits and an
optional reason; every line ends in CR LF; the status line (without its line
end), each header line (with its line end) and the empty line's line end are
16 KiB at most together; a header name is made of token characters;
Content-Length, Transfer-Encoding and Location appear once at most; the only
transfer encoding is chunked, and never together with a length; a length is 1
to 12 digits; a chunk size is 1 to 8 hex digits on a line of at most 1024
bytes, and anything after `;` is passed over; trailers are 16 KiB at most;
all the bytes received are at most the body limit and 32 KiB. For a DID
document, a body with neither a length nor chunks runs to the end of the
connection. A log or a status list must have a length or chunks, so one cut
short by a dropped connection cannot pass as whole. Bytes after a whole answer
are passed over.

### bodies

What a body of 200 must be for its kind.

| Member | What it is |
|---|---|
| `kind` | `document` or `statusList`. A log is read by the did:webvh rules (`test-vectors/did-webvh`). |
| `parts` | The body, as above. |
| `expect` | `{"text"}` (past 1024 bytes, `textLength` and `textSha256`), or `{"refusal"}`. |

Before the body is parsed: it may nest 512 deep at most, counted outside
strings (a reader may stop at 128, so those deeper cases carry `mayRefuse`), and it may hold 100,000 values at most for a document, 10,000 for a
status list, counted as every `,`, `[` and `{` in the bytes, inside strings
too. Then a document is UTF-8 JSON with no member name given twice, and a
status list is a UTF-8 JSON object.
