# Node TLS and certificate management

The panel always connects to the node, and to the maintenance service
(node-serviced), over TLS. Both listeners read `SSL_CERT_FILE` and `SSL_KEY_FILE`.
API-key authentication is required in every setup.

The node installer creates a long-lived self-signed certificate. The panel
trusts it by pinning its SHA-256 fingerprint. There is no ACME client in the node
installer. If you want a publicly trusted certificate (Let's Encrypt or any other
CA), obtain and renew it yourself and install it as a custom certificate.

## Panel verification

The panel picks the verification from the saved node fields:

| Saved fields | Verification |
| --- | --- |
| `certificate_sha256` set | Pinned leaf certificate (recommended) |
| Otherwise `server_ca` set | Legacy PEM: the saved PEM is trusted in addition to the system trust store |
| Neither | System trust store (publicly trusted certificates only) |

`certificate_sha256` is the SHA-256 of the complete leaf certificate in DER form,
not of the public key or the PEM file. A pin takes precedence over PEM. A pinned
connection also checks the certificate dates and that its SANs contain the node
address the panel uses. A failed check stops the connection; the panel never
falls back to a weaker policy.

Main and maintenance ports must present the same leaf certificate when pinned.

## Adding a node

### Install from the panel (recommended)

In the panel, open **Add Node > Install**, choose a name and core, and enter the
address the panel will use to reach the node (IP or DNS name). Ports, protocol
and the maintenance service are under **Protocol and ports**. The panel shows one
command. Run it as root in Bash on a fresh server. It:

1. Downloads `pg-node.sh` from GitHub and checks its SHA-256 before running it.
2. Installs the node, creates a self-signed certificate with the entered address
   in its SANs, and generates the API key on the server.
3. Registers the node with the panel over verified HTTPS, sending the API key
   and certificate fingerprint.

The command contains short-lived, single-use credentials (30 minutes). Treat it as
private: it can stay in shell history.

Automatic registration needs a panel URL with a certificate the node trusts
through its system store. If the panel cannot be reached or verified, the local
install still completes and the installer prints a connection string instead.

### Connection string

A connection string looks like `pasarguard://<base64url>`. It contains the node
address, ports, protocol, API key and certificate fingerprint. Paste it into
**Add Node > Paste string**; the panel shows a preview before import.

The string contains the API key. Keep it out of chats, logs and support tickets,
and import it only over HTTPS or an SSH tunnel.

To print the string on a node (for example after an unattended install, or for an
existing node with a compatible self-signed certificate):

```sh
sudo pg-node connection-string ADDRESS
```

`ADDRESS` is the IP or name the panel uses for this node. The command reads the
local `.env`, the maintenance service state and the certificate on disk. It needs
Python 3 and OpenSSL.

### Manual setup

**Add Node > Manual** keeps the full form. Choose the verification there:

- **SHA-256 fingerprint**: paste the fingerprint from a trusted source, for
  example from an SSH session on the node:

  ```sh
  openssl x509 -in /var/lib/pg-node/certs/ssl_cert.pem -outform DER | sha256sum
  ```

- **Trusted certificate**: only for a certificate from a public CA.
- **Legacy PEM certificate**: kept for older setups.

Do not take a fingerprint from a network probe of the node without comparing it
with the value from the node itself.

## Installer certificate options

| Option | Result |
| --- | --- |
| (default), `--self-signed` | Self-signed EC P-256 certificate, valid 10 years, SANs from the detected public IPs plus `--san-entries` |
| `--san-entries DNS:name,IP:addr` | Extra SAN entries for the self-signed certificate |
| `--cert-path PATH --key-path PATH` | Copy your own certificate and key (use both) |

Files are stored under the instance data directory, by default
`/var/lib/pg-node/certs/ssl_cert.pem` and `ssl_key.pem`. The key is owner-only.
Routine `update` commands keep the existing certificate files.

## Existing nodes

Existing nodes keep working without changes.

To move a node from legacy PEM to a pin, open the node in the panel and use
**Verify saved PEM and switch to fingerprint** under the PEM warning. The panel
hashes the saved PEM (it must be a single self-signed certificate), checks the pin
live on all enabled ports, and only then saves the fingerprint and clears the PEM.
If the check fails, the PEM stays unchanged.

## Certificate rotation

`pg-node renew-cert` creates a new self-signed key and certificate, so the
fingerprint changes. Afterwards:

1. Restart the node, or send `SIGHUP` (see below).
2. Update the fingerprint in the panel (edit the node, SHA-256 fingerprint).

For a custom certificate, replace the files at the configured paths, then reload.
Keep the old pair until the panel connects with the new one. If the panel pins the
custom certificate, update the pin as well; with **Trusted certificate**, renewals
need no panel change.

### Certificate hot reload

The node validates the configured certificate/key pair, including certificate
dates, at startup. Send `SIGHUP` to the node process after replacing the configured
files with a consistent pair. REST and gRPC use the same in-memory certificate
holder. Reloads validate the full supplied chain and key before atomically
publishing the replacement. Failed reloads retain the active pair. Logs report the
active leaf's SHA-256 fingerprint and expiry on startup and after each reload
attempt.

Listeners, established connections, and streams remain running during reload and
are not closed at certificate expiry. New connections validate the certificate
under the client's saved trust policy. With external TLS (`TLS_ENABLED=false`),
`SIGHUP` logs a no-op. Reload the external TLS server separately.

Node-serviced supports the same signal for its maintenance certificate. This
feature does not schedule renewals or regenerate self-signed certificates.
Installing this support requires an initial service restart.

## External TLS termination

This is an advanced setup: a web server on the node host terminates TLS and
forwards to private plaintext node listeners. Set up the web server and its
certificate before changing the panel endpoints. Use one of the nginx snippets
below inside its `http {}` configuration:

- [REST and maintenance](../examples/nginx/rest.conf).
- [gRPC and maintenance](../examples/nginx/grpc.conf).

The snippets keep separate public service and maintenance ports (62050 and 62051)
and forward to private ports 62150 and 62151. Configure the node environment:

```dotenv
TLS_ENABLED=false
NODE_HOST=127.0.0.1
SERVICE_PORT=62150
API_PORT=62151
SERVICE_PROTOCOL=grpc
# Keep the existing API_KEY. Use SERVICE_PROTOCOL=rest with rest.conf.
```

Set the frontend certificate paths and server name in the snippet, then validate
and reload nginx using your deployment's normal procedure. Its two TLS listeners
must present the same leaf certificate when the panel uses a pin. Configure the
panel with the TLS frontend's address, service port, and maintenance port. Keep
the existing endpoints at `/`; endpoint-specific hostnames and arbitrary base
paths are not supported. The installer does not set this up; edit `.env` and the
web server yourself.

The examples preserve API-key headers, long-running responses, HTTP/2 gRPC,
request streaming, and the node's 64 MiB gRPC limit. The maintenance body limit
is 1 MiB. The maintenance service needs a node-serviced release with private
backend support (`TLS_ENABLED`).

With TLS disabled, certificate files are not loaded. A missing `NODE_HOST`
defaults to `127.0.0.1`. Explicit values must be literal addresses from IPv4
loopback, `::1`, RFC1918 IPv4, or IPv6 unique-local ranges. IPv4-mapped IPv6 is
normalized first. Public, wildcard, link-local, multicast, scoped, malformed,
and other special-use addresses are rejected. Hostnames, including `localhost`,
are rejected in plaintext mode. Invalid `TLS_ENABLED` values fail startup.

The example Compose deployment uses host networking, so a web server on that
host can reach loopback. With separate containers, arrange private backend
networking and bind to an allowed private address reachable from the frontend.
Do not publish backend ports on public interfaces. Review firewall rules, NAT,
and container publishing: a private listener cannot prevent another component
from forwarding it publicly. Expose only the frontend TLS ports to panel clients.

## Rollback

Keep the old certificate pair and the old panel fields before changing either.
Verify both normal and maintenance operations after each change. An older panel
only understands `server_ca`: restore a usable PEM before going back to it, and
restore node TLS before using older node or maintenance binaries.

## Tests

Node CI runs direct TLS and private listener tests and the nginx snippets,
including REST streaming and gRPC streaming.
