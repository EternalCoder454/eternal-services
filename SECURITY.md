# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub/Forgejo issue or post in Discord for suspected security vulnerabilities.

Instead, email **zachary@eterneon.net** privately with:
- A clear description of the issue and affected component (`eternal-friends`, `eternal-relay`, `eternal-telemetry`, E2EE protocol, authentication, or client/launcher).
- Steps to reproduce or a proof of concept.
- Potential impact and any suggested mitigation.

We aim to acknowledge reports within 48 hours and work with you on a coordinated fix and disclosure timeline.

## Scope

In scope for `eternal-services`:
- `eternal-friends`: Mojang `hasJoined` session verification, session token handling, WebSocket framing, rate limiting, and E2EE envelope validation / key directory integrity.
- `eternal-relay`: Ed25519 ticket verification, room isolation, and DoS / memory-exhaustion defenses.
- `eternal-telemetry`: Payload validation, admin bearer-token authentication, rate limits, and zero-IP privacy guarantees.

## Supported Versions

Only the latest commit on `main` (and the currently deployed production services at `friends.eterneon.net`, `relay-us-1.eterneon.net`, and `telemetry.eterneon.net`) receives security updates.
