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

## requests.json

| Member | What it is |
|---|---|
| `url` | The sidecar's address. |
| `token` | The bearer token, or null for none. |
| `tokenSaved` | True when the token came from the saved file (`~/.vouch/sidecar-token`), not from the caller. |
| `method`, `path` | The request, such as `POST` and `/sign`. |
| `body` | The JSON body, or null. |
| `expect` | `{"host", "port", "tls", "bytesB64"}`: connect to `host` and `port` (over TLS when `tls`, checking the certificate for `host`) and send the bytes. Or `{"refusal"}`: nothing is sent. |

`answer` is what the stand-in sidecar answered.

The rules:

- The address is `http://` or `https://` with a host and a port from 1 to
  65535. Slashes at its end are dropped, and the path goes after the rest.
- An address that holds a user name or a password is refused, and its text is
  not shown.
- A token goes over https, or over plain http only to this machine:
  127.x.x.x, `::1`, an IPv4-mapped loopback address, or `localhost`. A token
  the caller gave is refused for plain http to any other host. A saved token
  is left out instead, and the request goes without it.
- A token must be printable ASCII.
- The body is compact JSON, with every character outside ASCII escaped.
- The headers come in this order: `Host` (with the port unless it is the
  scheme's own), `Accept-Encoding: identity`, `Content-Length` (when there is
  a body), `Accept: application/json`, `Connection: close`, `Content-Type:
  application/json` (when there is a body), and `Authorization: Bearer
  <token>`.

No proxy is used and no redirect is followed.

A case with `mayRefuse` (an address with a query or a fragment) is sent as
Python sends it, and a stricter client may refuse it.

`waitingFor` names the cases the client in this tree does not make yet. They
come from the client on the branch it names, and the Python test expects them
to fail until that branch is in this tree.
