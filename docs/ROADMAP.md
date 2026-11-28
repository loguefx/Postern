# Postern roadmap

## MVP: Identity + Portal + Catalog
Useful on day one, and you don't have to replace your router.
- [x] LLDAP as the directory, managed by Postern: groups + bind accounts reconciled on startup *(verified against LLDAP stable, 2026-11-27)*
- [x] Sign-in against the directory (signed session cookie, CSRF protection)
- [x] Admin UI: add people, set groups, reset passwords, remove
- [x] Plain-language groups ("Family", "Friends", "Admins", "Media viewers"), with the raw LDAP names behind an *advanced* toggle
- [x] Groups you create yourself (only Admins is built in)
- [x] Apps you already host: status checks + directory usage per app (via Postern's LDAP port)
- [x] Per-app read-only directory login on request
- [x] Personalized launcher showing only the tiles the user can reach
- [x] Live status per tile (up / slow / having problems / down)
- [x] Status history: calendar by day, timeline, response-time graph, "what happened" outage list with plain-language reasons (90 days)

## v2: SSO & self-service
- [ ] OIDC provider (+ SAML) on the same directory
- [ ] MFA: passkeys, TOTP, push approval via companion app
- [x] Invite links → self-signup into a chosen group *(pulled into MVP)*
- [ ] Guest / temporary accounts with auto-expiry
- [ ] Self-service: password reset, avatar, sessions & devices
- [ ] Auth reverse proxy (forward-auth) for apps with no login
- [ ] Automatic HTTPS (Let's Encrypt) + per-app subdomains
- [ ] PWA / mobile-friendly portal

## v3: Firewall mode *(pulled forward; preview works, enforcement needs a gateway box)*
- [x] Rules in terms of people, groups and apps → compiled to nftables (validated with `nft -c`)
- [x] Device discovery (ARP sweep + reverse DNS)
- [ ] Device fingerprinting (MAC vendor, open ports, mDNS)
- [x] Your own categories with a network rule each
- [ ] Category schedules ("no internet after 11pm")
- [x] Identity-aware access: signing in to Postern ties the device to the person
- [x] Quarantine: new devices can default to "Internet only"
- [ ] VLAN setup for real isolation in gateway mode
- [x] "Why was this blocked?" explainer (per device and per app)
- [ ] Geo-blocking + CrowdSec-style threat feeds
- [ ] Admin dashboard + activity timeline

## v4: Reach & ecosystem
- [ ] WireGuard with per-user QR codes, revoked along with the account
- [x] DNS server with per-device lookup history, live view and a network-wide block list *(pulled forward)*
- [ ] DNS filtering with per-category blocklists and subscribed lists (ads, trackers, adult)
- [ ] Policy simulator ("who loses access to what?")
- [ ] Docker labels / Proxmox API watcher ("New app detected: add & secure?")
- [ ] Setup wizard that asks about intent and generates directory + groups + policy
- [ ] Plugin system / community recipe marketplace
