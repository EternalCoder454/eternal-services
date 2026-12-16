# eternal-services

The servers behind Eternal Client's friends list and world sharing.

- **`eternal-friends`**: sign-in through Mojang's `hasJoined` (the
  player's Microsoft token never comes here), friends, requests and blocks in
  SQLite, a WebSocket hub for presence and invites, and Ed25519-signed tickets
  for shared worlds. Plain HTTP; put Caddy or nginx in front for TLS and pass
  `--trust-proxy`.
- **`eternal-relay`**: carries a shared singleplayer world's connections
  between its host and invited friends. It checks tickets with the friends
  server's public key and keeps no database, so relays can be added or moved
  without touching the friends server's data.

The wire types are the `eternal-friends-proto` crate in the Eternal Client
repository (a path dependency in `Cargo.toml`; pin it by git revision for a
deploy). The full design is the client's `docs/eternal/FRIENDS_PLAN.md`.

## Running

```bash
cargo run --release -p eternal-friends -- --listen 127.0.0.1:8080 --relay relay-us-1.example.net:25600 --trust-proxy
```

On first start it writes `relay-signing.key` (keep it private and backed up)
and logs the public key. Give that to each relay:

```bash
cargo run --release -p eternal-relay -- --listen 0.0.0.0:25600 --ticket-key <public key hex>
```

Every option also reads an environment variable (`--help` lists them).

## Testing

```bash
cargo test --workspace
```

`eternal-friends/tests/flow.rs` runs the server against a stand-in for
Mojang's session server: sign-in, requests, presence privacy, blocks, invites
and relay tickets. `eternal-relay/tests/relay.rs` runs a relay with a host and
guests.
