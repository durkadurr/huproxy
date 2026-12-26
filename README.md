# HUProxy

* Copyright 2017 Google Inc.
* Copyright 2026 Thomas Habets <thomas@habets.se>

HTTP(S)-Upgrade Proxy — Tunnel anything (but primarily SSH) over HTTP
websockets.

## Why

The reason for not simply using a SOCKS proxy or similar is that they tend to
take up an entire port, while huproxy only takes up a single URL subdirectory.

There's also
[SSL/SSH multiplexers](http://www.rutschle.net/tech/sslh.shtml)
but they:

1. Take over the port and front both the web server and SSH, instead of letting
   the web server be the primary owner of port 443.
2. For SSH don't look like SSL for packet inspectors, because they're not.
3. Hide the original client address from the web server (without some
   [interesting iptables magic](https://github.com/yrutschle/sslh#transparent-proxy-support)).
4. Only allow connecting to the server itself, not treat it as a proxy jumpgate.

## Setup

### nginx

#### Create user

```bash
sudo htpasswd -c /etc/nginx/users.proxy thomas
```

#### Add config to nginx

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
         '' close;
}

server {
    # ... other config
    location /proxy {
        auth_basic "Proxy";
        auth_basic_user_file /etc/nginx/users.proxy;
        proxy_pass http://127.0.0.1:8086;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        # proxy_set_header Connection "upgrade";
        proxy_set_header Connection $connection_upgrade;
    }
    # ... other config
}

```

huproxy logs when a session starts and ends, with client address,
destination, duration and bytes each way. The `X-Forwarded-For` header is
logged if present. To also log the user that nginx authenticated, have nginx
set a header and name it with `-user_header`:

```nginx
        proxy_set_header X-Remote-User $remote_user;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
```

```bash
./huproxy -user_header X-Remote-User
```

Headers are only as trustworthy as the proxy setting them; a client that can
reach huproxy directly can send anything.

Start proxy:

```bash
./huproxy
```

Start proxy with specific <IP:port>:

```bash
./huproxy -listen 10.1.2.3:8086
```

Only allow some destinations (default is to allow any). `-allow` may be
repeated. A destination is a host name, an address or a prefix, followed by a
port number, or by `*` for any port. Write IPv6 addresses and prefixes in
brackets:

```bash
./huproxy -allow shell.example.com:22 -allow '[2001:db8::1]:22'
./huproxy -allow '192.0.2.0/24:22' -allow '[2001:db8::/32]:*'
```

How a request is compared with the list:

* Host names are compared case-insensitively and are not resolved. The client
  must use the same name, and a name never matches an address or a prefix. A
  name in `-allow` is made of letters, digits, `-`, `_` and `.`, and cannot
  end in a number: `010.0.0.1` is neither a name nor an address. So
  a prefix only applies when the client sends an address. With the `%h` of
  the client examples below, that is when ssh was given an address.
* Addresses are compared as addresses, however they are written. An
  IPv4-mapped IPv6 address (`::ffff:192.0.2.1`) is the IPv4 address.
  Addresses with a zone (`fe80::1%eth0`) are not supported.
* What the proxy connects to is the name, address and port that matched,
  not the client's spelling of them.
* Ports are compared as numbers. With a list in place a request must name the
  port by number, not by service name.
* A prefix allows every address in it, including the loopback and link-local
  addresses of the proxy host itself if they are inside it. All of IPv4 and
  all of IPv6 are two destinations, `0.0.0.0/0` and `[::/0]`.

## Client key authentication

huproxy and huproxyclient can authenticate each other with X25519 keypairs
provisioned before connecting. This does not replace TLS or SSH. It binds
the client identity to a key held by huproxy itself, and encrypts the tunnel
between huproxyclient and huproxy with AES-256-GCM. huproxy still decrypts
and opens plain TCP to the destination.

Generate a keypair for the server and one per client with `huproxy-keygen`:

```bash
huproxy-keygen -out /etc/huproxy/server
huproxy-keygen -out ~/.huproxy/client
```

Each invocation writes `<prefix>.key` (PKCS#8 PEM, mode 0600) and
`<prefix>.pub` (one line of base64). Copy `client.pub` to the server and
`server.pub` to the client. Add each allowed client public key to
`/etc/huproxy/authorized_keys`, one line per key with an optional label.

```bash
printf '%s alice\n' "$(cat client.pub)" > /etc/huproxy/authorized_keys
```

Start the server with both flags. It refuses the handshake before dialing
any destination when the client key is not in `authorized_keys`, and logs
the label or, when no label is set, an eight-character key fingerprint.

```bash
huproxy -x25519_key /etc/huproxy/server.key -authorized_keys /etc/huproxy/authorized_keys
```

Configure the client with its private key and the pinned server public key.

```bash
ssh -o 'ProxyCommand=./huproxyclient -x25519_key ~/.huproxy/client.key -server_key /etc/huproxy/server.pub wss://proxy.example.com/proxy/%h/%p' shell.example.com
```

The handshake uses fresh ephemeral X25519 keys on each connection, so
session traffic stays confidential even if a static private key is later
stolen. Private key files must have mode 0600 or stricter, since group and
other read permissions are refused. Keys may also be raw base64 32-byte
values such as those produced by `wg genkey`, and public keys may be PKIX
PEM such as those produced by `openssl pkey -pubout`.

All proxy hosts that serve one pool must share the server keypair when
clients use `-server_key` and the proxy redirects between hosts. A redirect
to a host with a different server key fails server authentication, because
the client pins one server public key.

Key authentication can be combined with HTTP Basic Auth or OAuth2. The HTTP
credentials go to the front proxy and the X25519 handshake runs after the
WebSocket upgrade. `-handshake_timeout` on huproxyclient sets the deadline
for that handshake (default 10s).

## Running

These commands assume that HTTPS is used. If not, then change "wss://"
to "ws://".

```bash
echo thomas:secretpassword > ~/.huproxy.pw
chmod 600 ~/.huproxy.pw
cat >> ~/.ssh/config << EOF
Host shell.example.com
    ProxyCommand /path/to/huproxyclient -auth=@$HOME/.huproxy.pw wss://proxy.example.com/proxy/%h/%p
EOF

ssh shell.example.com
```

Or manually with these commands:

```bash
ssh -o 'ProxyCommand=./huproxyclient -auth=thomas:secretpassword wss://proxy.example.com/proxy/%h/%p' shell.example.com
ssh -o 'ProxyCommand=./huproxyclient -auth=@<(echo thomas:secretpassword) wss://proxy.example.com/proxy/%h/%p' shell.example.com
ssh -o 'ProxyCommand=./huproxyclient -auth=@$HOME/.huproxy.pw wss://proxy.example.com/proxy/%h/%p' shell.example.com
```

An OAuth2 token can be given with `-token`, read from a file with
`-token=@<filename>`, or printed by a command with `-token_cmd`. The command
is run through the shell (`cmd /C` on Windows) for every connection, so it
can refresh the token. If it fails or prints nothing, huproxyclient exits.

```bash
ssh -o 'ProxyCommand=./huproxyclient -token=@$HOME/.huproxy.token wss://proxy.example.com/proxy/%h/%p' shell.example.com
ssh -o 'ProxyCommand=./huproxyclient -token_cmd="get-token --audience huproxy" wss://proxy.example.com/proxy/%h/%p' shell.example.com
```

The proxy can redirect the client to another host. This is useful when
several proxy hosts share one address: each host redirects new connections
to its own name, so that a long session stays on that host even if the
shared address moves to another one.

huproxyclient follows one redirect, and sends the credentials to the new
host too. It refuses a redirect that:

* Goes to another host that is not in the same registered domain. The
  registered domain is the public suffix plus one label, so
  `proxy.example.com` may redirect to `node1.example.com`, but not to
  `node1.example.net`, and not to `example.com` itself.
* Changes between TLS and no TLS.
* Has a username or password in its URL.

Example for nginx, in the `server` block of the shared name:

```nginx
    location /proxy/ {
        return 307 https://node1.example.com$request_uri;
    }
```

If remote server uses self-signed or invalid certificate then use `-insecure_conn`, for example:

```bash
ssh -o 'ProxyCommand=./huproxyclient -insecure_conn wss://proxy.example.com/proxy/%h/%p' shell.example.com
```

To close sessions after a maximum length, start huproxy with `-max_session`,
for example `-max_session 12h`.

## Building and container images

`make build` builds `bin/huproxy`, `bin/huproxyclient`, and
`bin/huproxy-keygen`. `make check` checks formatting, runs `go vet`, and
runs the test suite. `make test` and `make lint` are available separately.

The image is named `huproxy` and tagged `YYYY.MM.DD-<short commit>`, and the
binaries report that tag as their version. `REGISTRY` and `OWNER` are empty
by default, so `make docker-build` only creates a local image. Set them to
push. `PROJECT`, `VERSION`, and `PLATFORM` can be overridden the same way.

```bash
make docker-tag      # print the image name
make docker-build    # build the local image huproxy:<tag>
make docker-push REGISTRY=ghcr.io OWNER=<your name>   # build and push
make docker-run      # run it on 127.0.0.1:8086
```

`docker-build` and `docker-push` refuse a dirty working tree, because the
tag names the committed code. Set `ALLOW_DIRTY=1` to override that check.
The runtime image is distroless and runs as UID 65532 (`nonroot`), with
`/huproxy`, `/huproxyclient`, and `/huproxy-keygen` at the root. Arguments
after the image name replace the default command, which listens on
`0.0.0.0:8086`, so pass `-listen` whenever you pass other flags.

Key files mounted into the container must be readable by UID 65532. For
example, `chown 65532:65532 /etc/huproxy/server.key` with mode `0600`, and
mount `/etc/huproxy` read-only. The image contains an empty `/etc/huproxy`
owned by that user, so a named volume mounted there can be filled by the
image's own `huproxy-keygen`. When the owner of a mounted file cannot be
changed, run an init step as UID 65532 that copies the keys into a writable
volume.

```bash
docker run --rm -p 127.0.0.1:8086:8086 \
  -v /etc/huproxy:/etc/huproxy:ro \
  "$(make docker-tag)" \
  -listen 0.0.0.0:8086 \
  -x25519_key /etc/huproxy/server.key \
  -authorized_keys /etc/huproxy/authorized_keys
```

