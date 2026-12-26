# Sidecar client vectors

The exact bytes a client sends to the signing sidecar, and where to, or why it
sends nothing. The Python `SidecarClient` made the file:

```
PYTHONPATH=. python test-vectors/sidecar-client/generate.py          # write it
PYTHONPATH=. python test-vectors/sidecar-client/generate.py --check  # is it up to date?
```

| Language | Command |
|---|---|
| Python | `pytest tests/test_calling_vectors.py` |
| Rust core | `cargo test --test interop_safe_fetch` |

## requests.json

| Member | What it is |
|---|---|
| `url` | The sidecar's address. |
| `token` | The bearer token, or null for none. |
| `tokenSaved` | True when the token came from the saved file (`~/.vouch/sidecar-token`), not from the caller. |
| `method`, `path` | The request, such as `POST` and `/sign`. |
| `body` | The JSON body, or null. |
| `expect` | `{"host", "port", "tls", "bytesB64"}`: connect to `host` and `port` (over TLS when `tls`, checking the certificate for `host`) and send the bytes, with `"privateOnly": true` when only a nearby address may get them (see below). Or `{"refusal"}`: nothing is sent. |

`answer` is what the stand-in sidecar answered.

The rules:

- The address is `http://` or `https://` with a host and a port from 1 to
  65535. Slashes at its end are dropped, and the path goes after the rest.
- An address that holds a user name or a password is refused, and its text is
  not shown.
- This machine is `localhost`, 127.x.x.x written as four plain numbers, or
  `::1` (any way of writing it). Every other spelling of these addresses,
  such as `[::ffff:127.0.0.1]`, `127.1` or `127.0.0.1.`, is another host. The
  cases in `../sidecar-token-hosts/vector.json` pin this rule.
- `localhost` is reached with no name look-up: at 127.0.0.1, then at ::1,
  with `Host: localhost` as written. The look-up could answer with another
  machine, and the token would go there. The core's `sidecarRequest` gives
  these two addresses as `addresses`.
- A token the caller gave goes over https to any host. Over plain http it
  goes only to a nearby sidecar: this machine, a private or link-local
  address, or a name of one word with no dot such as `vouch-sidecar`. It is
  refused for plain http to any other host.
- For a token over plain http to a one-word name, `privateOnly` is true: look
  the name up, keep only the addresses that are loopback (127/8, ::1),
  private (10/8, 172.16/12, 192.168/16, fc00::/7) or link-local (169.254/16,
  fe80::/10), and send nothing when none is left. A search domain or a name
  server can send such a name to the internet.
- A saved token goes only to this machine, over http or https. To any other
  host the request goes without it.
- A token must be printable ASCII.
- The body is compact JSON, with every character outside ASCII escaped.
- The headers come in this order: `Host` (with the port unless it is the
  scheme's own), `Accept-Encoding: identity`, `Content-Length` (when there is
  a body), `Accept: application/json`, `Connection: close`, `Content-Type:
  application/json` (when there is a body), and `Authorization: Bearer
  <token>`.

No proxy is used and no redirect is followed.

A case with `mayRefuse` (an address with a query or a fragment, or a loopback
address written in an unusual way) is sent as Python sends it, and a stricter
client may refuse it.
