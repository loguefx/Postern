# Postern Directory

LLDAP stores people and groups. Postern is the friendly front end for it, and the only thing
that talks to LLDAP directly (LLDAP listens on 127.0.0.1 only).

## In plain words

LDAP is a shared phone book of people and groups. When someone signs in to an app like
Jellyfin, the app asks the phone book "is this password right, and which groups is this person in?".

## Groups

- You create every group yourself. Group names are what LDAP sees too (`cn=Movie night,ou=groups,...`).
- **Admins** is the only built-in group. Its members manage Postern and can use every app.
  It can't be renamed or deleted, and you can't remove yourself from it.
- LLDAP's own `lldap_*` groups are hidden.

## Apps and the directory

- Apps connect to **Postern's** LDAP port (`:3890`). Postern forwards every byte to LLDAP unchanged
  and watches sign-in (bind) requests, so the Apps page can show which apps use the directory,
  who signed in through each, and how many attempts failed.
- "Set up sign-in" on an app's page creates the app's own read-only login (`svc_<app>`, in
  LLDAP's `lldap_strict_readonly` group, random password in `data/secrets/`) and shows a
  step-by-step guide. Guides use the app's **own field names in its own order**
  (Jellyfin has a dedicated guide; other apps get a general one listing common field names).
- The guide's filter is built from the app's "Who can use it" groups plus Admins, so the
  Home tiles, the app sign-in and the firewall all follow the same choice.
- "Can they sign in?" does exactly what the app does (signs in as the app's login and
  searches with the app's filter), so its answer matches what the app will decide.
- Sign-ins are matched to an app by its login account first, then by address, so apps
  behind a reverse proxy are still recognized.

## Sign-in

- People sign in to Postern with their directory username and password (checked by LDAP bind).
- Sessions are HMAC-signed cookies (`data/session.key`), re-checked against LLDAP on every request.
- Each sign-in also tells the firewall whose device that address is (see FIREWALL.md).

## Why wrap LLDAP instead of forking it

We get LLDAP's updates for free, and everything that makes Postern friendlier lives in Postern.
We'd fork only if LLDAP's API blocked something we need.
