# Helper protocol

`culvert-helper` is the only part that runs as root. An app starts it with `pkexec`, writes JSON lines to its standard input and reads JSON lines from its standard output. Closing standard input, or the app dying, turns the VPN off and restores DNS.

An installed helper lives at `/usr/lib/culvert/culvert-helper`. In a checkout it is `target/release/culvert-helper`.

## App to helper

The first line starts the connection:

```json
{"config": "<profile text>", "names": {"mode": "automatic", "servers": [], "domains": []}, "all_traffic": false}
```

- `config` is an OpenVPN or WireGuard file; the helper tells them apart. It must hold only allowed settings with certificates inline, as produced by `culvert_core::profile::prepare`. The helper refuses anything else.
- `all_traffic` sends websites and IPv6 through the VPN, and uses only its DNS. Leaving it out means false.
- `mode` is `automatic`, `custom` (uses `servers`, and `domains` if given) or `leave`.

Later lines:

```json
{"command": "answer", "realm": "Auth", "username": "sam", "password": "secret"}
{"command": "disconnect"}
```

Leave `username` null when only a password was asked for.

## Helper to app

| Event | Fields | Meaning |
| --- | --- | --- |
| `state` | `state`, `detail`, `address` | Connection state, in OpenVPN's words for both kinds: `RESOLVE`, `TCP_CONNECT`, `WAIT`, `AUTH`, `GET_CONFIG`, `ASSIGN_IP`, `ADD_ROUTES`, `CONNECTED`, `RECONNECTING`, `EXITING` |
| `password` | `request` | OpenVPN needs a sign-in, or refused one. See below |
| `names` | `plan`, `servers`, `domains`, `detail` | DNS result: `everything`, `both`, `only-domains`, `not-answering`, `internal-only`, `not-provided`, `untouched`, `failed` |
| `internet` | `path` | Sent once per connection. Where websites go: `vpn`, `partly` (IPv6 goes around it) or `outside` |
| `traffic` | `received`, `sent` | Bytes so far, about every two seconds |
| `log` | `line` | One line of output from the VPN program |
| `problem` | `code`, `detail` | `openvpn-missing`, `pkexec-missing` (Flatpak only), `busy`, or `profile` with an explanation in `detail` |
| `fatal` | `detail` | The VPN gave up |
| `ended` | | Everything is cleaned up. The process exits next |

`request` is one of:

- `Need 'Auth' username/password`, `Need 'Private Key' password` or `Need 'HTTP Proxy' username/password`. The quoted word is the `realm`.
- The same with ` SC:<flags>,<prompt>` at the end when a one-time code is asked together with the password. Answer with password `SCRV1:<base64 password>:<base64 code>`. Show the code while typing if bit 1 of the flags is set.
- `Verification Failed: 'Auth'` when a sign-in was refused. A new `Need` follows.
- `Verification Failed: 'Auth' ['CRV1:<flags>:<state>:<base64 username>:<prompt>']` when a code is needed as a second step. Answer the next `Need` with that username and password `CRV1::<state>::<code>`.

If `pkexec` itself exits with 126 or 127 before any event, permission was refused.
