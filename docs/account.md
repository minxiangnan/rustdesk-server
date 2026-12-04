# Accounts and same-account trust

This is a clean-room account service for the open-source RustDesk client. RustDesk Server Pro is closed source and is not used here: no Pro binary, schema, or source is copied. The HTTP shapes come from the open-source client's calls, and the later milestones follow the public console docs at <https://rustdesk.com/docs/en/self-host/rustdesk-server-pro/console/>.

`hbbs` and `hbbr` stay the ID and relay servers. `hbbs-api` is a separate program. It does not replace them.

## What this version does

- Username and password accounts. The first account is the admin. There is no default password.
- A device is bound when that account logs in on it. Logging out removes it from the other devices' lists.
- The existing client **Accessible devices** tab lists those devices. `GET /api/users` and `GET /api/peers` return the caller's own account only.
- The green online dot is still hbbs answering `OnlineRequest`. `status: 1` in the API means the device is enabled, which is what the client already expects. It is not the online dot.
- The legacy address book (`GET`/`POST /api/ab`) is stored per account. `POST /api/ab/personal` stays 404, which is the client's signal to remain in legacy mode.
- Devices on the same account can connect without the remote password when the controlled device allows it. That switch is on after login until the user turns it off.

## Trust

The controller asks `POST /api/account-trust/token` with only the target id. The server fills in the controller's device id from the login session. The token is not a username.

The payload is exactly this JSON, then an Ed25519 signature over those bytes:

```json
{"v":1,"from":"<controller device id>","to":"<target device id>","exp":0,"jti":"..."}
```

The token lives 60 seconds and can be used once. The controlled device checks the signature against the public key it stored at login, checks that `to` is its own id and `from` is the peer id in the login message, then `POST /api/account-trust/verify`. If either check fails, or the API cannot be reached, the connection falls through to the normal password or click prompt. RustDesk's own 2FA still runs when it is enabled.

The peer id inside the login message is chosen by the controller. The signature is the credential. A stolen token works once, until it expires, and only for the device it names. It travels inside the existing encrypted session to that device.

Turn the switch off on the controlled device and it stops accepting these tokens. The server is told as well, so it stops issuing them. If that call fails, the device still refuses locally.

### What trust does not skip

macOS still asks for Screen Recording, Accessibility, and Input Monitoring. Android still asks for screen-capture consent, and input still needs the accessibility service. Those are operating-system prompts. An account cannot bypass them.

## Build and run

```bash
cargo build --release --manifest-path api/Cargo.toml
./target/release/hbbs-api --data-dir /var/lib/hbbs-api
```

The binary listens on `0.0.0.0:21114` unless `--listen` is set. Tested with Rust 1.100.1. The Dockerfile uses `rust:1.100-bookworm`.

Create the admin without putting the password on the command line:

```bash
printf '%s' 'a-long-password' | hbbs-api --data-dir /var/lib/hbbs-api user add --name alice --admin
```

`HBBS_API_PASSWORD` or `--password-file` also work. `HBBS_API_ALLOW_REGISTER=1` opens `/api/register` after the first user. Leave it unset on a home server and add people with the command above.

Passwords are Argon2id (19 MiB, 2 iterations, 1 lane). Only the hash is stored. Eight wrong passwords for the same username from the same address, within 15 minutes, get `429` before another hash is computed. `HBBS_API_TRUST_PROXY=1` is required before `X-Forwarded-For` is trusted, and only the first address is used. Leave it off unless the reverse proxy overwrites that header.

The trust seed is `account_trust.key` in the data directory, mode `0600` on Unix. `account_trust.pub` is the public half. Deleting the seed makes every client log in again so it can pin the new key.

## Ports, HTTPS, and DDNS

Forward these to the machine running hbbs and hbbr:

| Port | Use |
| --- | --- |
| 21115/tcp | NAT type test |
| 21116/tcp and 21116/udp | ID and hole punching |
| 21117/tcp | Relay |

21118 and 21119 are only for the browser client. Do not publish 21114. Terminate HTTPS on 443 and proxy to `127.0.0.1:21114`.

```
your-name.example.net {
    reverse_proxy 127.0.0.1:21114
}
```

On each client:

- ID server: `your-name.example.net`
- Key: the contents of `id_ed25519.pub` from the hbbs data directory
- API server: `https://your-name.example.net`

The client would otherwise derive `http://your-name.example.net:21114`. Do not use that. The trust public key is pinned from the login response, and a plain HTTP connection can be rewritten by anything on the path.

Start hbbs with the relay name, not a cached public IP:

```bash
hbbs -r your-name.example.net:21117
```

Keep the DDNS TTL at 60 seconds or less. `RELAY_HOST=your-name.example.net docker compose -f docker-compose.account.yml up -d --build` publishes 21115, 21116, and 21117, and publishes the API only on `127.0.0.1:21114`.

Relay bandwidth is already above a 1 MB/s uplink at the hbbr defaults. Nothing there is changed.

## Client

Log in with the username and password. The device shows up for the other devices on that account under Accessible devices. The password screen on desktop, and the Account section on Android, has **Let devices on this account connect without a password**. It is on until set to off. Logging out clears the token and the pinned key.

The connection carries the token in `LoginRequest.account_trust_token` (protobuf field 20). Older clients leave it empty and use the password as before.

## Security notes

- A missing user takes the same Argon2 check and returns the same 401 text as a wrong password.
- Heartbeats and sysinfo updates do not create devices. Both the id and the uuid stored at login have to match.
- The same id with a different uuid is rejected, so a different installation cannot take over an id. The same id and the same uuid can move to another account; that is the same installation logging in as someone else, and the previous session for that device is revoked.
- Strategy pushes cannot write `enable-account-trust`, `account-trust-pubkey`, or `account-access-token`.
- The access token is 32 random bytes. The database stores its SHA-256. It expires after 30 days.
- Usernames are 1–64 characters from `A-Za-z0-9._-`. Passwords are 8–128 characters.

## Manual test

Use a real hostname and a real certificate. Install the client build from the account-trust branch on two devices.

1. Start hbbs, hbbr, and hbbs-api. Create one user. Set the ID server, the key, and `https://...` as the API server on both devices.
2. Log in as that user on both. Each device appears under Accessible devices on the other. The green dot follows hbbs, so a device on the same LAN with a working ID server should light up.
3. From device A, connect to device B. B should connect without its RustDesk password and without the accept click. On macOS, the Screen Recording prompt still appears the first time. On Android, the screen-capture prompt still appears.
4. Turn the switch off on B and connect again. B should ask for the password or a click, whichever it was using.
5. Turn the switch back on. Connect once more. It should succeed without the password.
6. Log out on A. A disappears from B's list. Connecting the other way asks for the password.
7. Enter the wrong password eight times, then a ninth. The ninth should be rejected as too many attempts, and the right password for a different username should still work.
8. Add a peer in the address book on A, restart A, and confirm the peer is still there.
9. Stop hbbs-api and connect. The connection should ask for the password instead of hanging for more than a few seconds.

## Tests run here

`cargo +stable test --manifest-path api/Cargo.toml` covers registration, the closed register, the 401 wording, the rate limit, the device list, heartbeat and sysinfo not creating devices, the legacy address book, logout, id takeover, the trust token, replay, the wrong target, the other account, an expired token, the trust switch, the password hash, and the CLI. A Dalek signature is also checked with libsodium, which is what the client uses to verify.

The Rust client was not compiled here. This machine has no Flutter, libvpx, or libopus, and the client's `libs/hbb_common` submodule is not checked out. The client changes are untested until a desktop or Android build runs the manual list above.

## Milestones after this one

Each of these should be its own change. They are not in this version.

1. **Shared address books.** The client already calls `/api/ab/personal`, `/api/ab/settings`, and `/api/ab/shared/profiles`, then the peer and tag routes. Returning 200 from `/api/ab/personal` switches the client out of legacy mode, so that route has to land together with the rest. The public docs and the client's `ShareRule` use read-only (1), read/write (2), and full control (3), with user, then group, then everyone when more than one rule matches.
2. **Web console.** Same port 21114: users, user groups, devices, device groups, and which groups can reach each other. The client already calls `GET /api/device-group/accessible` and ignores a 404.
3. **Strategies.** One effective strategy per device. The public docs put the device above the user, and the user above the device group. The client already applies `strategy.config_options` from the heartbeat and already refuses the dangerous keys.
4. **Audit.** The client posts `/api/audit/{type}` for connections, file transfer, and alarms, and retries for about two minutes because a Pro server remembers the nonce for five minutes. Store them, answer 2xx, and expire them. Console actions are written by the server itself. The docs describe a retention period, with 0 meaning keep forever.
5. **Account 2FA and email.** The login UI already handles `tfa_check`, `email_check`, and `verificationCode`. TOTP can be added on the account. Email needs SMTP that the operator configures; without it there is nothing to send.
6. **OIDC.** The client already calls `/api/login-options`, `/api/oidc/auth`, and `/api/oidc/auth-query`. LDAP is not a separate call in this client. A later password check can ask a directory and still return the same access token. That needs a real directory to test, so it is not part of the OIDC work.
7. **Relays.** hbbs already takes several relays with `-r`. A console can store that list. This program should not start hbbr processes; that stays an operating-system or compose concern.

## Not implemented, and why

- **Custom client generator.** Pro's console builds and signs Windows, macOS, and Android clients. That needs their builder, signing keys, and a build for each OS. This repository does not have those. The open client can already import a custom config, and milestone 3 pushes settings without rebuilding a client.
- **License activation and licensed-device limits.** Those are the commercial Pro service. This server does not phone home and does not enforce a license count.
- **A default `admin` / `test1234` account.** The public console docs mention that default. Shipping a known password would be unsafe, so the first account or `hbbs-api user add` is the bootstrap instead.
