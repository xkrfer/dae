# XHTTP configuration reference

dae supports all three VLESS XHTTP transfer modes over HTTP/2 with REALITY or TLS.
TCP and ordinary VLESS UDP use the same transport. HTTP/1.1, HTTP/3, and
independent download settings are unsupported.

## Node link

The same `vless://` URI works in subscriptions, named inline nodes, and the node
API's `link` field. No XHTTP-specific dae section is required.

This example uses a documentation address, a dummy UUID, and the public test key
from RFC 7748. It is not a working server. Replace the endpoint, UUID, SNI, public
key, short ID, and path with the server's values.

```dae
node {
	xhttp-test: 'vless://11111111-2222-3333-4444-555555555555@192.0.2.10:443?type=xhttp&mode=stream-one&security=reality&sni=cover.example&fp=chrome&pbk=hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo&sid=&path=%2Fxhttp&support-x25519mlkem768=true&extra=%7B%22xmux%22%3A%7B%22hMaxRequestTimes%22%3A%22600-900%22%2C%22hMaxReusableSecs%22%3A%221800-3000%22%2C%22maxConnections%22%3A3%7D%7D'
}
```

## URI fields

| Field | Supported values and behavior |
| --- | --- |
| `type` | `xhttp`. |
| `security` | `reality` or `tls`. Plaintext is unsupported. |
| `mode` | `stream-one`, `stream-up`, `packet-up`, or `auto`. Absent and `auto` select `stream-one` with REALITY and `packet-up` with ordinary TLS. |
| `flow` | Empty or absent. XTLS Vision is unsupported with XHTTP. |
| `encryption` | `none` or absent. VLESS Encryption is unsupported. |
| `headerType` | `none` or absent. HTTP header camouflage is unsupported. |
| `path` | Server path, URL-encoded as a query value. The transport adds leading and trailing slashes to the path and preserves its query. |
| `host` | HTTP authority. Defaults to `sni`, then the server address. This does not change the connection endpoint. |
| `sni` | TLS server name. Defaults to `host`, then the server address. |
| `fp` | TLS fingerprint. `chrome` supports the explicit hybrid REALITY policy. |
| `pbk` | REALITY public key, encoded as unpadded base64url. The decoded key is 32 bytes. |
| `sid` | REALITY short ID as up to 16 hexadecimal characters, with an even length. Empty is supported when the server allows it. |
| `spx` | REALITY spider path. Preserved when dae exports or clones the node. |
| `alpn` | Absent, `h2`, or a comma-separated list containing `h2` and optionally `http/1.1`. XHTTP still uses HTTP/2 only. |
| `support-x25519mlkem768` | REALITY policy described below. Unsupported with ordinary TLS. |
| `extra` | URL-encoded JSON object. Supports `xmux`, an empty `headers` object, and the packet-up fields described below. |

Unknown or duplicate XHTTP query fields are rejected. URL-encode the whole JSON
value of `extra`, including its braces, quotes, and separators.

## Transfer modes

| Mode | Upload | Download |
| --- | --- | --- |
| `stream-one` | One streaming POST. | The same POST's response. |
| `stream-up` | One streaming POST. | A separate GET, paired by session ID. |
| `packet-up` | Sequential, size-bounded POSTs with sequence numbers. | A separate GET, paired by session ID. |

All three modes use HTTP/2. `auto` selects a mode based on `security`.
It does not negotiate a mode with the server. Set `mode` explicitly when the server
requires a different mode.

## REALITY and ML-KEM

`support-x25519mlkem768` controls the REALITY ClientHello.

- Absent retains adaptive compatibility with classical and hybrid handshakes.
- `true` keeps a usable X25519MLKEM768 key share and disables classical-hello
  fallback. A fingerprint without that share fails rather than dropping the policy.
- `false` removes the hybrid group and does not retry with hybrid support.

Only lowercase `true` and `false` are accepted. An empty value is invalid.
This setting enables or disables hybrid support. It does not require the server
to select the hybrid group, and it does not enable VLESS Encryption.

Ordinary TLS must negotiate `h2`. Authenticated REALITY can return an empty ALPN
even when the client offered `h2`. dae accepts that result and uses HTTP/2,
matching Xray's REALITY transport behavior.

## Connection reuse

The example's decoded `extra` is:

```json
{"xmux":{"hMaxRequestTimes":"600-900","hMaxReusableSecs":"1800-3000","maxConnections":3}}
```

`hMaxRequestTimes` limits requests per connection. `hMaxReusableSecs` limits the
age at which a connection accepts new streams, in seconds. Each accepts a
nonnegative integer or an inclusive integer range such as `"600-900"`.
Zero disables that limit.
Reversed ranges and negative values are invalid.

`maxConnections` is a positive integer. It bounds physical connections per
dialer, including connections that are waiting for existing streams to finish.
Retirement stops new streams without interrupting active streams. When the pool
is full, a new stream can wait for a retiring connection to drain.

`stream-up` and `packet-up` require `maxConnections` of at least 2, even without
request or age rotation. The pool reserves an upload connection slot so download
GETs cannot consume the capacity their uploads need. This rule also applies when
TLS `auto` selects `packet-up`.

Without an explicit `maxConnections`, `stream-one` defaults to one physical
connection and split modes default to two. Request and age limits are disabled
unless configured. Clones own separate pools. Pools do not share sockets across
encoded network settings, including different socket marks.

## Packet-up settings

`packet-up` also accepts these fields in `extra`. They are valid with ordinary
TLS when `mode` is absent or `auto`. Other modes reject them.

| Field | Behavior |
| --- | --- |
| `scMaxEachPostBytes` | Maximum bytes in each upload POST. Accepts an integer or an inclusive integer range. Absent or zero uses 1,000,000 bytes. A non-default range must start above zero. |
| `scMinPostsIntervalMs` | Minimum interval between upload POSTs, in milliseconds. Accepts a nonnegative integer or an inclusive integer range. Absent or zero uses 30 ms. A range starting at zero with a positive upper bound disables pacing. |

Reversed ranges, negative values, and fractional values are invalid. For example,
the following decoded `extra` limits upload POSTs to 4096-8192 bytes and uses a
1-2 ms interval, with request rotation and two connection slots:

```json
{"scMaxEachPostBytes":"4096-8192","scMinPostsIntervalMs":"1-2","xmux":{"hMaxRequestTimes":2,"maxConnections":2}}
```

## Unsupported options and peer limitations

dae rejects HTTP/3 ALPN, nonempty custom headers, separate `downloadSettings`,
and undeclared `extra` or `xmux` fields. Custom padding and metadata or data
placement options are unsupported. HTTP/1.1 transport is unsupported.
An empty `extra.headers` object is accepted.
Mihomo's `xhttp-opts.reuse-settings` is not a dae configuration block. The
equivalent supported reuse values belong in the URI's `extra.xmux` object.

Xray 26.11.9 does not forward XHTTP upload EOF as TCP `CloseWrite` in its freedom
request-copy path. A target that waits for TCP FIN before replying can therefore
return no response. The client's local HTTP/2 half-close behavior does not remove
this end-to-end limitation. HTTPS transfers and ordinary UDP DNS do not require
that FIN-dependent exchange.

Packet-up has no upload-EOF signal on the wire. Its `CloseWrite` drains accepted
upload data and keeps the download GET open. If the peer does not finish, the
application must close the session to terminate it.

## Node identity after upgrade

dae derives API node IDs from exported links. The REALITY export fix preserves
`pbk` and `sid`, including an empty short ID, so existing REALITY node IDs change
after upgrade. `spx`, the explicit ML-KEM policy, XHTTP `mode`, and `extra` also
survive export and cloning. Different public keys, policies, transfer modes, or
reuse settings produce different node IDs. An absent mode stays absent in the
exported link, even though the transport selects a concrete mode.

Refresh cached API node IDs after the upgraded configuration loads. Inline node
names and the original share links remain usable.
