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
repository. Locally, `Cargo.toml` uses a path dependency; for a VPS deploy once
Eternal Client is pushed to Forgejo, replace that line with a pinned git `rev`:

```toml
eternal-friends-proto = { git = "https://repository.eterneon.net/eterneon/Eternal-Client.git", rev = "<commit>", features = ["sign"] }
# Or over SSH:
# eternal-friends-proto = { git = "ssh://git@repository.eterneon.net:2222/eterneon/Eternal-Client.git", rev = "<commit>", features = ["sign"] }
```

The full design is the client's `docs/eternal/FRIENDS_PLAN.md`.

## Running

Print (or generate) the 64-char hex Ed25519 public key for relays:

```bash
PUB_KEY=$(cargo run --release -p eternal-friends -- --key relay-signing.key --print-public-key)
```

Start `eternal-friends` and `eternal-relay`:

```bash
cargo run --release -p eternal-friends -- --listen 127.0.0.1:8080 --relay relay-us-1.eterneon.net:25600 --trust-proxy
cargo run --release -p eternal-relay -- --listen 0.0.0.0:25600 --ticket-key "$PUB_KEY"
```

Check health:

```bash
curl -fsS http://127.0.0.1:8080/health
# {"ok":true}
```

Every option also reads an environment variable (`--help` lists them). Both
binaries handle `SIGINT` and `SIGTERM` cleanly (`eternal-friends` checkpoints
the SQLite WAL with `PRAGMA wal_checkpoint(TRUNCATE)` on exit).

## Deployment

Production `systemd` units, Caddy config, daily SQLite backup timer, and an
idempotent VPS installer live under `deploy/`. See `deploy/VPS_DEPLOY.md`.

## Testing

```bash
cargo test --workspace
```

`eternal-friends/tests/flow.rs` runs the server against a stand-in for
Mojang's session server: sign-in, requests, presence privacy, blocks, invites
and relay tickets. `eternal-relay/tests/relay.rs` runs a relay with a host and
guests.
