<p align="center"><img src="assets/icon.svg" width="128" alt="Postern icon"></p>

<h1 align="center">Postern</h1>
<p align="center"><b>The small gate in your wall that only your people know about.</b></p>

---

A **postern** is the small side gate in a castle wall. The main gate stays shut,
and the postern lets trusted people in quietly. That's what this project does for
a homelab: one box that answers three questions.

| Question | Pillar | What it is |
|---|---|---|
| **Who are you?** | Identity | LDAP directory + SSO (OIDC/SAML) on top |
| **What can you reach?** | Network | A firewall that understands users and apps, not just IPs and ports |
| **Where do you click?** | Portal | A friendly launcher showing each person only their apps |

The icon shows the same idea. The shield is the wall/firewall, the lit arched door is the
portal, and the keyhole is identity.

## Status

**Pre-alpha, working.** Everything below runs today:

| Page | What it does |
|---|---|
| **My apps** | Each person sees the apps their groups allow, with live up/down status |
| **People** | Add people, reset passwords, remove them |
| **Groups** | Create your own groups ("Family", "Movie night", ...). Only **Admins** is built in |
| **Apps** | The apps you already host: status every 30 s with 90 days of history (calendar, timeline, response-time graph, outage list), and guided "sign in with Postern" setup |
| **Network** | Devices found on your LAN, your own categories (internet only, blocked, ...), owners |
| **Firewall** | Who can reach what (with reasons), the rules in plain English, the generated nftables |
| **Invites** | Links that let someone create their own account in a group |

The firewall runs in **preview mode** unless Postern runs on your network's gateway. See [docs/FIREWALL.md](docs/FIREWALL.md).

## Run (Docker)

```sh
./scripts/gen-secrets.sh
cp postern.example.yaml postern.yaml
docker compose up -d --build
```

Open `http://<this machine>:8088`. On first run Postern asks you to create your own account,
and you become the first admin. (Setup is only offered on your home network and closes once an admin exists.)
LLDAP's built-in `admin` (password in `secrets/lldap_admin`) still works as a recovery login.

**Point your apps' LDAP settings at `ldap://<this machine>:3890`.** That's Postern, which passes everything to
LLDAP and records which app signed whom in. Each app's page in Postern has the connection details and
can make the app its own read-only login.

## Layout

```
cmd/postern/          entrypoint
internal/config/      postern.yaml (connection settings only)
internal/store/       apps, categories, devices (data/state.json)
internal/directory/   LLDAP client: people, groups, passwords, app logins
internal/ldapproxy/   LDAP port for apps; records sign-ins per app
internal/health/      app status checks
internal/history/     status history (data/history, 90 days) + outage analysis
internal/firewall/    device discovery, policy compiler, nftables
internal/portal/      web UI
```

## Architecture

- **Backend:** Go, single static binary
- **Directory:** [LLDAP](https://github.com/lldap/lldap) stores people and groups. Postern wraps it and owns the UX ([why](docs/DIRECTORY.md))
- **Firewall:** policy compiled to nftables; enforced in gateway mode ([details](docs/FIREWALL.md))
- **Frontend:** server-rendered HTML, no build step

See [docs/ROADMAP.md](docs/ROADMAP.md) for the phased plan.
