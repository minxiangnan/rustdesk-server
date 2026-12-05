# Accounts and same-account trust

This is a clean-room account service for the open-source RustDesk client. RustDesk Server Pro is closed source and is not used here: no Pro binary, schema, or source is copied. The HTTP shapes come from the open-source client's calls, and the later milestones follow the public console docs at <https://rustdesk.com/docs/en/self-host/rustdesk-server-pro/console/>.

`hbbs` and `hbbr` stay the ID and relay servers. `hbbs-api` is a separate program. It does not replace them.

## 快速开始

登录就是用户名和密码。OIDC 可以以后再配，家里用不到。

1. 复制环境文件，只在 `.env` 里写密码。这个文件已被 git 忽略，不要把真实密码提交进仓库。

```bash
cp .env.example .env
```

`.env` 里至少有这几项。`HBBS_API_ADMIN_PASSWORD` 在示例里是空的，填一个至少 8 位的密码：

```
DATABASE_URL=sqlite://./db_v2.sqlite3
RELAY_HOST=your-name.example.net
HBBS_API_ADMIN_USER=minxiangnan
HBBS_API_ADMIN_PASSWORD=
```

2. 启动。第一次启动时，如果这个用户还不存在，会用 Argon2id 建成管理员。用户已经存在时不会改他的密码，日志里只出现用户名。

```bash
docker compose -f docker-compose.account.yml up -d --build
```

3. 路由器转发 `21115/tcp`、`21116/tcp`、`21116/udp`、`21117/tcp`。不要把 `21114` 暴露到公网。Caddy 把 HTTPS 转到本机 API：

```
your-name.example.net {
    reverse_proxy 127.0.0.1:21114
}
```

4. 每台设备（Windows、macOS、Android）在登录框里填三样：服务器 `your-name.example.net`、用户名、密码。

   - 服务器地址前面的 `https://` 可以不写，会自动补上。
   - HTTPS 在 443 端口时不用写端口。
   - 宽带封了 443、改用别的端口时写上端口，比如 `your-name.example.net:8443`。不要把 HTTPS 放在 21114 上，客户端会把 `https://…:21114` 改成 443。

   登录成功后，客户端向账号服务要 ID 服务器、中继服务器和 Key（hbbs 数据目录里的 `id_ed25519.pub`）并自动填好，不用手填。之后它会实际连一次 ID 服务器（21116）和中继服务器（21117），连不上就提示是哪个地址。

## What this version does

- Username and password accounts. The first account is the admin. There is no default password.
- A device is bound when that account logs in on it. Logging out removes it from the other devices' lists. The server keeps what an admin set on the device (disabled, group, strategy, note), so signing in again does not undo it.
- The existing client **Accessible devices** tab lists the caller's devices, plus devices an access rule grants. With no rule, `GET /api/users` and `GET /api/peers` still return only the caller, including when that caller is the admin.
- The green online dot is still hbbs answering `OnlineRequest`. `status: 1` in the API means the device is enabled, which is what the client already expects. It is not the online dot.
- The legacy address book (`GET`/`POST /api/ab`) is still stored per account. The first call to `POST /api/ab/personal` copies it into My address book when that book is empty, then the client uses the shared-book API. See [Shared address books](#shared-address-books).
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

`HBBS_API_ADMIN_USER` and `HBBS_API_ADMIN_PASSWORD`, both set, create that admin on startup when the user is missing. An existing user's password is not changed. The log line names the user and not the password.

Passwords are Argon2id (19 MiB, 2 iterations, 1 lane). Only the hash is stored. Eight wrong passwords for the same username from the same address, within 15 minutes, get `429` before another hash is computed. `HBBS_API_TRUST_PROXY=1` is required before `X-Forwarded-For` is trusted, and the right-most address, the one the proxy appended, is the one that is limited. Leave it off unless a reverse proxy appends that header.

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

On each client, type the server address, the username, and the password in the sign-in dialog. After the sign-in, the client asks `GET /api/client-config` for:

- the ID server and relay server, from `HBBS_API_ID_SERVER` and `HBBS_API_RELAY_SERVER`. Compose sets both from `RELAY_HOST`.
- the key, read from `id_ed25519.pub` in the data directory hbbs shares with the API.

It then saves them with the API address, and opens a TCP connection to the ID server and the relay to check that this device reaches them.

The settings are taken only over https, or plain http to a loopback or private address, because they decide which server and key the device trusts.

A build that hides the server settings keeps its own servers. A server without `/api/client-config` leaves the settings made by hand.

Without an address in the dialog, the client would derive `http://your-name.example.net:21114`. Do not use that. The trust public key is pinned from the login response, and a plain HTTP connection can be rewritten by anything on the path.

Start hbbs with the relay name, not a cached public IP:

```bash
hbbs -r your-name.example.net:21117
```

The `rustdesk/rustdesk-server` image on Docker Hub only accepts that value as `-r=your-name.example.net:21117`. Compose passes it that way. A binary built from this repository accepts either spelling.

Keep the DDNS TTL at 60 seconds or less. `RELAY_HOST=your-name.example.net docker compose -f docker-compose.account.yml up -d --build` publishes 21115, 21116, and 21117, and publishes the API only on `127.0.0.1:21114`.

Relay bandwidth is already above a 1 MB/s uplink at the hbbr defaults. Nothing there is changed.

## Client

Log in with the username and password. The device shows up for the other devices on that account under Accessible devices. The password screen on desktop, and the Account section on Android, has **Let devices on this account connect without a password**. It is on until set to off. Logging out clears the token and the pinned key. The client does not send the account token to hbbs, only to the API server, and it uses same-account trust only when the API server is reached over https (or at a loopback or private address) and the connection to the other device is encrypted, which needs the Key from step 4 to be set.

The connection carries the token in `LoginRequest.account_trust_token` (protobuf field 20). Older clients leave it empty and use the password as before.

## Security notes

- A missing user takes the same Argon2 check and returns the same 401 text as a wrong password.
- Heartbeats and sysinfo updates do not create devices. Both the id and the uuid stored at login have to match.
- The same id with a different uuid is rejected, so a different installation cannot take over an id. The same id and the same uuid can move to another account; that is the same installation logging in as someone else, and the previous session for that device is revoked.
- Strategy pushes cannot write `enable-account-trust`, `account-trust-pubkey`, or `account-access-token`.
- The access token is 32 random bytes. The database stores its SHA-256. It expires 30 days after it was last used. Using it, or a heartbeat from the device it is bound to, pushes the end back, so a signed-in device that keeps running stays signed in. Same-account trust is checked with the controlled device's own token, so a fixed 30 days would have ended trust on an unattended machine a month after sign-in.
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

## Shared address books

`POST /api/ab/personal` returns `{guid}` and the client leaves legacy mode. `POST /api/ab/settings` returns `max_peer_one_ab: 0`, so the client does not apply a license cap. This server still refuses a book past 2000 devices, 200 tags, or 100 rules, and a user past 50 shared books.

My address book is only the signed-in user. An admin does not see it. A shared book is created with `POST /api/ab/shared` or `hbbs-api ab add --name NAME --owner USER`. The name `My address book` and `Legacy address book` are rejected so they cannot collide with the client's own entries.

Rules are read-only (1), read/write (2), and full control (3). A user rule replaces a group rule, and a group rule replaces everyone, even when the more specific rule is weaker. Among several groups, the highest permission is used. The owner is full control. An admin with no matching rule is full control on a shared book; an explicit rule for that admin still wins. Full control can rename, delete, and add rules. Read/write can edit devices and tags. Read-only can view them and use the saved password.

The book password is returned as `info.password` to anyone who can see the book, and a device password is returned on that device. The client uses the device password first. Personal entries keep `hash` and drop `password`. Shared entries keep `password` and drop `hash`. A successful peer or tag change is HTTP 200 with an empty body, which is what the client treats as success.

```bash
hbbs-api group add --name ops --data-dir /var/lib/hbbs-api
hbbs-api group member add --group ops --user bob --data-dir /var/lib/hbbs-api
hbbs-api ab add --name Office --owner alice --password-file /path/to/secret --data-dir /var/lib/hbbs-api
hbbs-api ab rule add --guid GUID --type group --group ops --permission ro --data-dir /var/lib/hbbs-api
```

The shared-book password is read from `--password-file` only. Groups are admin-only over HTTP (`Admin only`, not the string the device list treats as a Pro upgrade). There is no recycle bin: deleting a device removes that entry.

### Manual test: shared address books

1. Log in on a client that already has a legacy address book. After this server is updated, My address book should contain those devices.
2. On the server, add a shared book and a read-only rule for a second user. That user should see the book, the book password, and be unable to add a device.
3. Change that user's rule to read/write. Adding a device, a tag, and an alias should succeed, and a rename of the book should fail.
4. Add a full-control group rule and a read-only user rule for the same person. The user rule should win.
5. Turn the API off. The address book should show the last error instead of a password prompt from this feature. Connecting to a device still uses the normal prompt.

## Web console

Open `http://127.0.0.1:21114/console` on the API port and sign in as an admin. The page is served by `hbbs-api`. The token stays in the browser tab's session storage and is sent as `Authorization: Bearer`. A non-admin gets `Admin only`.

The console can add users, set a password, disable an account, and refuse to disable or demote the last admin. It can add user groups and device groups, put users in a user group, and assign a device to a user, a device group, a note, or disabled. Disabling a device hides it from the client lists and turns off same-account trust for that device until it is enabled again.

Access follows the public console docs, not a copied schema:

- A user group's **accessed-from** list says who can see that group's members' devices. Type 0 is a user group. Type 2 is a user.
- A user group's **access-to** list says what its members can see. Type 0 is a user group. Type 1 is a device group.
- A device group's **accessed-from** list uses type 0 and type 2.

Being in a group does not share anything by itself. A grant is one step: Staff can see Servers, and Servers can see a third group, does not let Staff see that third group. Names are matched without regard to case. The client device-group list is `GET /api/device-group/accessible` and returns `{total, data:[{name}]}`.

The address-book section creates a shared book owned by the signed-in admin and edits rules through the same `/api/ab/shared` calls the client uses. Personal books are not listed. An explicit rule on the admin still wins over the admin's default full control.

Assigning a device to another user moves it in these lists. The next login on that device sets the owner back to the account that logged in. The device group and note stay.

### Manual test: web console

1. Create the first account and open `/console`. Sign in. The users page should list that account and no password.
2. Add a second user and sign that user in on a second client. The first client's Accessible devices tab should show only the first account.
3. Create a user group, add the second user, and set "Users who can access these users" to the first account. The first client should then show the second device. A third account with no rule should still see only itself.
4. Create a device group, assign the first device to it, and set "Users who can access" to the second account. The second client should show that device under the group name.
5. Disable the second user. That user's login should fail with the same incorrect-password error, and the device should leave the first client's list. Disabling the last admin should be refused.
6. In Address books, add a shared book and a read-only rule for the second user. That user should see the book in the client and be unable to add a device.

## Strategies

One strategy applies to a device. A strategy set on the device replaces one set on the user, and a strategy set on the user replaces one set on the device group. The console stores the options. The heartbeat answers `strategy.config_options` and `modified_at` only when that stamp differs from the `modified_at` the client sent, so the client does not apply the same options on every heartbeat.

The option names are the client's own settings, such as `approve-mode` and `enable-clipboard`. Options that would replace the server address, the relay, the key, account trust, or a credential are refused. The client also drops those if they are sent.

The client overlays the keys it receives. A key removed from the strategy stays on the device until the strategy sets that key to an empty value and the client has no built-in default for it.

### Manual test: strategies

1. In the console, save a strategy with `approve-mode=password` and assign it to your user.
2. Restart the client, or wait for the next heartbeat. The device's approval mode should follow that strategy.
3. Assign a different strategy to that device. The device strategy should replace the user strategy, not merge with it.
4. Put the device in a device group, clear the device and user strategies, and assign a strategy to the group. The group strategy should apply.
5. Try to save `relay-server` or `enable-account-trust`. The console should refuse.

## Audit

A signed-in device posts `POST /api/audit/conn`, `/api/audit/file`, and `/api/audit/alarm`. The body is the client's JSON, including `id`, `uuid`, and `nonce`. Success is an empty HTTP 200. The same nonce is stored once, including a retry after the five minutes a Pro server remembers it. A device that has not logged in is rejected, so an anonymous post is not stored.

`GET /api/audit/conn/active?id=&session_id=` returns the connection's id as a JSON string. The client uses that id to `PUT /api/audit` with a note at the end of the connection. The note update requires the controller to be signed in.

Records are kept for 180 days unless the console sets another number. 0 keeps them until the database is deleted. The Audit page lists the latest 100.

### Manual test: audit

1. Connect from one signed-in device to another. After the connection ends, the console Audit page should show a connection open and a connection close for that device.
2. Transfer a file. A file row should appear.
3. If the client asks for a note at the end, save one. The row should show that note.
4. Turn the API off during a connection and start it again within a minute. The client retries, and the row should still appear once.

## Authenticator and email

After a correct password, an account with an authenticator gets `type: email_check` and `tfa_type: tfa_check`. The client sends the 6-digit code back with the `secret` from that response and no password. The code is valid for the current 30-second step and one step either side. A wrong code can be tried again until the limit of 8 failures in 15 minutes. The secret works once.

Email is used only when that account has no authenticator and an admin turned on "Require email code". The server mails a 6-digit code if the Sign-in page has a mail server. Without one, that login is refused rather than skipping the check. `tls: none` sends the code in cleartext and is there for a mail server you run yourself. The mail password is stored in the database and is not shown again; leaving the password blank keeps the saved one.

The console is admin-only, so an admin starts authenticator setup and sees the secret once. Confirming a code turns it on. Turning it off takes effect on the next login.

### Manual test: authenticator and email

1. Open Sign-in, choose Set up authenticator, and add the secret to an authenticator app. Enter the current code and confirm.
2. Sign out of the client and sign in again. It should ask for the authenticator code, then show the device list.
3. Enter a wrong code once. It should stay on the code prompt. The right code should then sign in.
4. To use email instead, turn the authenticator off, save an email address, turn on Require email code, and save a mail server. The next sign-in should email a code and accept it.

## OpenID Connect

The client asks `GET /api/login-options`. Each saved login service is returned as `oidc/` plus its name, which adds a button on the sign-in dialog. The client then calls `POST /api/oidc/auth` and opens the returned URL. The browser comes back to `/api/oidc/callback`. The client polls `GET /api/oidc/auth-query` until the sign-in is finished. Until then the response says `No authed oidc is found`, which is the text the client waits on.

The account is keyed by the login service and its subject. A preferred username that already belongs to someone else is not reused, so this sign-in cannot take over a password account. The first account on an empty server, including one created this way, is the admin.

The issuer URL and the redirect URL must be `https`, or `http` on `127.0.0.1` or `localhost`. The token and userinfo addresses published by the issuer must stay on that same origin. The client secret is stored in the database and is not shown again.

LDAP is not a separate call in this client. Checking a password against a directory would need a directory server to test against, and this change does not include one.

### Manual test: OpenID Connect

1. At the login service, register a client whose redirect URL is `https://your-name.example.net/api/oidc/callback` (the same origin as the API server set in the client; 21114 is not published).
2. On the OIDC page, save the name, issuer URL, client id, client secret, and that redirect URL.
3. In the client, the sign-in dialog should show that name. Choose it, sign in at the login service, and close the browser window. The client should show the device list.
4. Sign in again with the same login service. It should be the same account, not a second one.

## Relays

The Relays page stores addresses such as `relay.example:21117`. It shows the `hbbs -r` value with those addresses separated by commas, which is the form `hbbs` already accepts. Saving an address does not start `hbbr` and does not change the relay's speed. Restart `hbbs` with that `-r` value after a change. `hbbr` itself is still started the way it is today, by the operating system or by compose.

### Manual test: relays

1. On the Relays page, add `relay.example:21117`. The page should show `hbbs -r relay.example:21117`.
2. Add a second address. The shown command should list both, separated by a comma.
3. Restart hbbs with that `-r` value. A connection that needs a relay should use one of those addresses.
4. Remove an address and restart hbbs again. The removed address should no longer be offered.

## Milestones after this one

Each of these should be its own change.

1. **Shared address books.** Done.
2. **Web console.** Done.
3. **Strategies.** Done.
4. **Audit.** Done.
5. **Account 2FA and email.** Done.
6. **OIDC.** Done. LDAP is not a client call and is not included; it would need a directory to test.
7. **Relays.** This change.

## Not implemented, and why

- **Custom client generator.** Pro's console builds and signs Windows, macOS, and Android clients. That needs their builder, signing keys, and a build for each OS. This repository does not have those. The open client can already import a custom config, and the strategy milestone pushes settings without rebuilding a client.
- **License activation and licensed-device limits.** Those are the commercial Pro service. This server does not phone home and does not enforce a license count.
- **A default `admin` / `test1234` account.** The public console docs mention that default. Shipping a known password would be unsafe, so the first account or `hbbs-api user add` is the bootstrap instead.
