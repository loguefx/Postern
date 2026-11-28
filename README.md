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
| **Traffic** | Postern can be your network's DNS server: see which sites each device looks up (live, by hour, by device), subscribe to ad/tracker/malware block lists, allow exceptions, give your apps and devices names (`jellyfin.home`), send lookups out encrypted (DNS over HTTPS/TLS), and remember answers for speed |
| **Network map** | Every device on your network and exactly which devices can reach each other (and why). Limit a device to chosen devices. Turn on **VLANs** in Settings to split the network into separate networks (IoT, Guests…), drag devices between them and choose which networks may reach which; Postern enforces it in gateway mode |
| **Family controls** | Pause the internet for a device or a person with one click, block site groups (social media, video, games…) per device category, and set bedtimes |
| **Settings** | Notifications to your phone (ntfy) and by email |
| **Firewall** | Who can reach what (with reasons), the rules in plain English, the generated nftables |
| **Invites** | Links that let someone create their own account in a group |
| **Code** | Lightweight git hosting: clone and push over HTTP with your Postern login, browse files, history, compare branches, edit and commit in the browser, and see every change as a clean inline or side-by-side diff. Plus **issues**, **pull requests** (review, checks, merge or squash) and **Actions** (runs your `.github/workflows`) |

### Traffic (DNS)

Postern answers DNS on port 53. Set your router's DHCP **DNS server** to Postern's address and the
**Network → Traffic** page shows every device's lookups, with a guided setup and an "is it working?" check.
Lookups are forwarded to Cloudflare and Quad9 by default; **Traffic → Settings** switches to encrypted
DNS (HTTPS or TLS) with one click, turns on block lists (HaGeZi, StevenBlack, OISD…; updated daily),
and lists the names Postern answers itself. Only local-network devices are answered, and history is
kept for `dns.keep_days` (30) in `data/dns`. Admins only.

**Pause and bedtime** work through DNS on any network, and also through the firewall when Postern is the
gateway. In gateway mode Postern also counts **bandwidth per device**.

### Code (git repositories)

Admins create repositories on the **Code** page and choose which groups can use them. People in those groups
(and admins) can clone and push with their Postern username and password:

```sh
git clone http://<this machine>:8088/git/<name>.git
```

- **Sign-in for git:** HTTPS with a personal access token (made on your Account page; read-only or read-and-push, with an expiry), or SSH with a key you add there (`ssh://git@<this machine>:2222/<name>.git`). Admins can turn passwords off for git entirely.
- **Branch protection:** require pull requests, passing checks and an approving review; block force-pushes and deletion. Enforced for pushes over HTTPS and SSH (a `pre-receive` hook), web edits and merges.
- **Code review:** comment on any line in "Files changed", then Approve, Request changes or Comment.
- **Releases and tags:** release notes, uploaded files, and zip/tar.gz downloads of any branch or tag.
- **Mirroring:** import from GitHub (or any HTTPS git server), optionally as a read-only mirror kept in sync hourly; or push every change to another server as an off-site backup.
- **Notifications:** pull requests, reviews, comments and failed workflows, to ntfy and by email.

Repositories live in `data/repos/<name>.git` as plain bare git repos, so they're easy to back up or move.
Issues, pull requests and workflow runs are kept beside each one (`postern.json`, `postern-runs/`).

**Actions** read the same `.github/workflows/*.yml` files as GitHub: push, pull_request and
workflow_dispatch triggers, jobs with `needs`, `if`, `env`, `strategy.matrix`, `container`/`runs-on`,
and `run` steps. `actions/checkout` is built in; `actions/setup-go/-node/-python/-java` pick a matching
Docker image; other marketplace actions are skipped with a note. Jobs run in Docker
(`actions.executor: auto`, mount `/var/run/docker.sock` as shown in `compose.yaml`), or directly on the
host with `executor: shell` for repositories you trust. Repository secrets are masked in logs.
Postern needs the `git` command (the Docker image includes it).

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
internal/dns/         DNS server for the network + lookup history
internal/actions/     workflow parser and job runner (Docker or shell)
internal/keys/        git access tokens and SSH keys
internal/sshgit/      git over SSH
internal/notify/      ntfy and email notifications
internal/repos/       git repositories: browse, history, diffs, web commits
internal/portal/      web UI
```

## Architecture

- **Backend:** Go, single static binary
- **Directory:** [LLDAP](https://github.com/lldap/lldap) stores people and groups. Postern wraps it and owns the UX ([why](docs/DIRECTORY.md))
- **Firewall:** policy compiled to nftables; enforced in gateway mode ([details](docs/FIREWALL.md))
- **Frontend:** server-rendered HTML, no build step

See [docs/ROADMAP.md](docs/ROADMAP.md) for the phased plan.
