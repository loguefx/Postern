# Postern Firewall

## What it does

1. **Finds devices.** Every 5 minutes Postern nudges each address on your LAN so the kernel
   learns who's there, then reads the ARP table (IP + MAC) and looks up names.
2. **Knows whose device it is.** Either you set an owner, or someone signs in to Postern
   from that device (good for 12 hours). No VPN app needed.
3. **Categories you make.** Each category has one rule: *Internet and home network*,
   *Internet only* (quarantine), *Home network only*, or *Blocked*. New devices follow the
   "New devices" rule, which can be *Internet only* for automatic IoT quarantine.
4. **App rules from groups.** A device may reach an app if its person is in a group allowed
   into that app (Admins: everything). Everyone else is turned away at the app's port.
5. **Explains itself.** Every allow/block has a plain reason ("tester isn't in Movie Club"),
   shown on the Firewall page and on each device's page.

The result is one nftables table, `inet postern`, replaced atomically on each change.

## Preview vs enforcing

- **Preview (default):** rules are compiled and shown, never applied. Safe on any machine.
- **Enforcing (`firewall.enforce: true`):** Postern applies the table every minute when it
  changes. Do this **only on the box that routes your network** (gateway mode), with
  `cap_add: [NET_ADMIN]` in compose.yaml.

## Gateway mode: what the hardware needs to look like

A firewall can only filter traffic that passes through it:

```
internet ── modem ── [Postern box: WAN port | LAN port] ── switch / Wi-Fi ── your devices
```

- The Postern box needs **two network ports** and becomes your router (or sits between router and LAN).
- **Same-network caveat:** devices on one network segment talk to each other directly. To enforce
  app rules between your devices and your app server, the server must be on its **own VLAN/subnet**
  behind Postern. The Firewall page warns about any app that isn't.

## Not done yet

- DHCP/DNS on the gateway (Postern relies on your router for those today)
- VLAN setup helper, per-category schedules ("no internet after 11pm"), geo-blocking, threat feeds
- WireGuard and DNS filtering (v4)
