# ecsn-rendezvous

A hole-punching coordinator on its own: castor's `--rendezvous` without the bridge. Two nodes
behind NATs connect to it, each registers a slot derived from both keys, and when one asks for the
other's slot the coordinator tells both to connect to each other at the same moment, each from the
port it reaches the coordinator from. Same messages as castor (`punchreg`, `rendezvous`, `punch`,
`punchfail`, service bit 26), over the v2 transport (BIP 324), as `ecsn::punch` describes them.
It keeps nothing but the slots of the connections open, and logs the outcome each client reports
(`punchres`) and the log lines it sends (`punchlog`, below).

## Build

```sh
just rendezvous      # target/x86_64-unknown-linux-musl/release/ecsn-rendezvous, static
```

The binary is linked statically against musl (its C, libsecp256k1, compiled by zig), so it runs on
any x86_64 Linux.

## On a server

Copy the binary, open its TCP port (8335 by default) in the server's firewall, and run it:

```sh
ecsn-rendezvous --listen 0.0.0.0:8335          # --network: bitcoin (default), testnet4, signet, regtest
```

The network only picks the magic of the v2 transport and of the slots; clients must use the same.
Logs go to stdout (`RUST_LOG`, `info` by default). As a systemd service:

```ini
# /etc/systemd/system/ecsn-rendezvous.service
[Unit]
Description=ECSN hole-punching coordinator
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/ecsn-rendezvous --listen 0.0.0.0:8335
DynamicUser=yes
Restart=always

[Install]
WantedBy=multi-user.target
```

The server must see the clients' addresses as their NATs map them: no TCP proxy or load balancer
in front of it, and no NAT of its own between it and the Internet.

## Why not a Cloudflare Worker

A punch needs the public address *and port* that each client's NAT chose for its connection to the
coordinator, since the partner connects to exactly that. A Worker never sees it: Cloudflare's edge
ends the client's TCP connection and hands the Worker an HTTP request (or a WebSocket), with the
client's IP in `CF-Connecting-IP` but not its source port. A Worker also cannot accept raw TCP
(`connect()` only opens outgoing sockets), so it could not speak the v2 transport either.

## Trying it

`ecsn-host` runs the client alone (`ecsn::punch_client`) toward one partner:

```sh
ecsn-host --key a.key --show-key                           # creates a.key, prints its public key
ecsn-host --network bitcoin --key a.key --partner <b's key> --coordinator <server>:8335
```

The coordinator and both clients must be on the same network (`ecsn-host` is on regtest by
default): the v2 transport keys its garbage terminator with the network's magic, so a mismatch
shows as a handshake that never ends.

`just punch-netns` runs the coordinator and two such clients behind real Linux NATs (masquerade, and
a firewall that drops what comes in unasked), in network namespaces without root: a NAT each
(`two`), or both behind one (`same`).

`punch-test` is the same client on NUCLEO-H743ZI2 and NUCLEO-F767ZI boards (`just punch-test`);
`just punch-pair <server>:8335` builds the two of a test behind other people's NATs, a key each,
and `just punch-flash h743` and `just punch-flash f767` write them.

## A board's log

A board away from its debugger (at a friend's, with only power and a network) sends its log to the
coordinator (`punchlog`), which prints it line by line under the target `board`, after the board's
address and user agent:

```
INFO board: 203.0.113.7:51322 /ecsn-punch-test:NUCLEO-F767ZI/: 0.000 INFO ecsn_punch_test: /ecsn-punch-test:NUCLEO-F767ZI/, reset by power on
INFO board: 203.0.113.7:51322 /ecsn-punch-test:NUCLEO-F767ZI/: 2.103 INFO ecsn_punch_test: address 192.168.1.42/24 by DHCP after 2 s, gateway Some(192.168.1.1), DNS [192.168.1.1]
```

The board keeps its log in a ring of 8 KiB until it reaches the coordinator, so its start arrives
too. Its first line says what reset it (power on, the reset button, the watchdog, software), and
after a panic the next line is the panic's message. `RUST_LOG=board=info` keeps only the boards'
lines; `journalctl -u ecsn-rendezvous | grep board:` finds them under systemd.
