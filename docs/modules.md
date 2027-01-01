# Modules and presets

A *module* is one service with everything it needs: its containers, its
configuration files, the ports and names it uses, and its settings. A
*profile* is the shape of a whole machine. A *preset* is a ready-made list of
modules inside the `node` profile.

`kiwi-modules modules -v` prints the settings of every module with their
defaults. That output is the reference; this page says what each module is
for.

## Profiles

| Profile | What it is |
|---|---|
| `master` | The entry point of the network: the WireGuard server, a second VPN hop through a commercial provider, Pi-hole as DNS and a Tor proxy for the mesh. |
| `node` | A machine on the VPN. It takes a preset or any list of modules. |
| `bare` | Only the admin user, SSH and automatic updates. No stack. |

The profiles `node-gw` and `node-cloud` are the presets `gateway` and `cloud`
as profiles of their own. They are kept for files that already use them.

## Presets of the node profile

| Preset | Modules |
|---|---|
| `gateway` | `mesh`, `dns`, `dhcp-relay`, `reverse-proxy`, `gateway`, `portainer` |
| `cloud` | `mesh`, `reverse-proxy`, `cloud`, `vault`, `portainer` |
| `cloud-gateway` | both of the above |
| `minimal` | `mesh`, `reverse-proxy` |

A node is on the VPN through `mesh`. It has `vpn-client` in its place when

- it runs `onion`, `xmpp`, `tor`, `downloader` or `btcpay`: these run in the VPN client's network (`tor` and `onion` not with
  `without_vpn`). Such a machine has no direct connections to the others at its site and one master at a time;
- its `vpn-client` block has settings, or its own `modules:` list names `vpn-client`.

## Modules

**The master routes; your data lives on the nodes.** The master is usually a rented server you do
not fully trust: by default it runs only what moves traffic (the VPN, DNS, the Tor proxy, the
reverse proxy that hands public names on to nodes). Services that keep data run on a node at
home and are reached over the VPN, or from the Internet through the master's proxy, which
passes the encrypted connection on without reading it. Everything can run on a master if you
choose; nothing that keeps data does by default.

"Runs on" says which profile may use the module.

| Module | Runs on | What it does |
|---|---|---|
| `vpn-server` | master | WireGuard connects devices, desktops and nodes to the network. Give the path to the server's `wg0.conf` file, for example `server_config: secrets/gate.conf`. A device can be in several VPN groups (`member_of`): what they give is added up, and what one of them blocks (`block` in a group) stays blocked. A device without a group in `no_group_subnet` reaches the names (DNS) and nothing else. A machine that waits at boot is reached at its own VPN address, port 22 (`unlock_tunnels`: the last /20 of the VPN subnet). A second master in use translates its own range to the VPN subnet for phones with the plain WireGuard app (`phones_subnet`). Two masters in use have a link to each other (`other_master`, UDP 51823): a machine or device that only one of them hears is reached through the other one too. A PC that is at home comes through its site's gateway node with its own VPN address: for a ticket the control node signed (`home_key`, TCP port `home_port` on the VPN) the master takes the address from that node, and gives it back when the PC connects from elsewhere. |
| `vpn-client` | master, node | gluetun, the tunnel of the machine: to the master on a node, to a commercial VPN on the master. |
| `dns` | master, node | Pi-hole, a resolver that blocks advertising, for the mesh or the LAN. What is typed into Pi-hole itself (allow and deny lists, clients, blocklists, local names, settings) is in the machine's backup; its query log and its table of devices are not. The DNS keeps running through a backup and a restore; it pauses for about a second when a restore changes a setting. *Restore all* leaves a Pi-hole alone into which a list, a client, a group or a local name was typed; settings alone do not count. `kiwi-stack restore dns` replaces everything with what the backup has. |
| `reverse-proxy` | master, node | nginx with TLS, with one address per service that the other modules announce. See [The key in memory](#the-key-in-memory-with-several-linked-networks). |
| `accounts` | master, node | Kanidm: one account for the network's services, a sign-up page with invite codes and requests, links instead of email; Forgejo signs people in with it. On the VPN only. |
| `accounts-public` | master, node | A second Kanidm for people who sign up from the Internet, with a database and a sign-up page of its own. It signs them in to Forgejo and Nextcloud and gives nobody rights. |
| `authenticator` | master, node | 2FAuth: the codes of your two-factor logins in a page of your own, for the VPN only. |
| `tor` | master, node | A Tor SOCKS5 proxy for the clients in the mesh. |
| `onion` | master, node | Sites of the machine as Tor hidden services, for people who are not on the VPN. Tor uses the VPN client if present. Without one, Tor uses the machine's own connection on a hosted master (`at_home: false`, the default) or when you set `without_vpn: true`. Otherwise Tor has no network. On a direct connection your internet provider can see that you use Tor. |
| `fail2ban` | master, node | Bans addresses that keep failing to log in: over SSH, and at public sites, where each app says what a wrong login looks like in its log. Never a visitor for loading a page, never the network's own addresses. Comes by itself with a node whose sites strangers reach. |
| `portainer` | master, node | Portainer CE, a web page for the containers on the machine. |
| `backup` | master, node | Saves the machine's data with restic, encrypted, to a node that runs `backup-server`, every night. With `restore_test: weekly` it also tests a restore of one part each week. An app restored from before a rotation of the service secrets gets the ones in force. |
| `backup-server` | node | Stores the backups of other machines: restic's REST server behind the reverse proxy. kiwi-server reads single files out of a backup here, also when the machine it is from is gone (`kiwi/backup-open.sh`). |
| `cache` | node | Keeps container images and Debian packages that the machines on the LAN would each fetch from the Internet. |
| `cloud` | node | Nextcloud, from the containers of the AIO project without its master container. `company: true` keeps what a company's tax documents need (see below). |
| `vault` | node | Vaultwarden, a password manager that works with the Bitwarden apps. |
| `opencloud` | node | OpenCloud, files and sharing. |
| `immich` | node | Immich, photos and videos from your phone. |
| `paperless` | node | Paperless-ngx, scanned documents with text recognition and search. |
| `git` | node | Forgejo, git hosting with a web page. Git over SSH has a port of its own, 2223. |
| `btcpay` | node | BTCPay Server with its own Bitcoin node (pruned by default): invoices, and a point-of-sale page as a shop, at `pay.<hostname>`; with `onion`, a hidden service. With a public name or a hidden service it opens once it has an admin. Its four containers share the VPN client's network. `network: regtest` is a chain of one's own for trying it. |
| `paste` | master, node | A pastebin (PrivateBin): a page to put a text or a file on and pass its link along; encrypted in the browser. `paste.<hostname>` for the mesh; public with `paste_domain` on a master, or a hidden service with `onion`. |
| `firefox-sync` | master, node | Your own Firefox Sync server (Mozilla's syncstorage-rs with PostgreSQL) at `ffsync.<hostname>`: what Firefox syncs is stored on this machine. The login still goes through a Mozilla account. x86-64 only. |
| `games` | node | Game servers: Minecraft (Java and Bedrock), Enshrouded, Abiotic Factor, Zandronum, Valheim, Factorio, Satisfactory, Palworld, Terraria, or any other from an image (`catalog`). One container and one folder per entry of `servers`; their ports open at home and at the node's VPN address. `sleep: N` stops a server after N minutes without players; the first who tries to join wakes it. |
| `ai` | node | A language model at home at `ai.<hostname>`, reached from the home network and through the VPN only. As Unsloth Studio, for a machine with a big graphics card, or with `engine: llama` as llama.cpp's server alone, for a machine with a small graphics chip or none. |
| `xmpp` | node, master | Jabber (ejabberd): chats, rooms, files and message history. One service with up to three doors: the VPN (`jabber.<hostname>`), the Internet (`xmpp_domain`, a public name) and Tor (`onion: { services: { jabber: {} } }`: the page and port 5222 at the hidden address). `separate: true` runs two instead, an internal and a public one, that do not exchange messages. By default, people use an invite code or ask for an account at `/join`. `/register` redirects to `/join`. With `registration: true`, anyone can sign up there or in an XMPP app after a CAPTCHA. |
| `downloader` | node | Transmission and JDownloader. They share the VPN client's network, so they have no connection without the tunnel. |
| `sftp` | node | An SFTP server on its own port, to fetch downloads from the LAN or the mesh. |
| `mesh` | node | The machine's one VPN address by the kernel's WireGuard: an interface to each master in use, the VPN subnet through the first one that answers, and the machines at the same site as direct WireGuard peers at their LAN addresses (`direct: false` turns that off; UDP port `site_port`, 51830). A managed PC on its site's LAN is a peer there too, for its own VPN address alone, and is answered where it was heard last. On a gateway node every PC of the network is one, and what it sends to the VPN and, with a full tunnel, to the Internet goes on from there. It follows a master whose name gets another address, and moves to a standby master after three minutes. A master that stands at the same site (kiwi-server names it so) is dialled at its LAN address, and at its public endpoint after two misses there. From the VPN it opens the same ports as `vpn-client`: 80 and 443, SSH (`mesh_ssh`), what the machine's apps name, and what `vpn_ports` adds. An app that needs the VPN has it through `mesh`. On a machine with an app that runs in the VPN client's network, `vpn-client` takes its place (see above). |
| `gateway` | node | Routes LAN clients that use this machine as their gateway through the VPN client, or with `mesh` through the machine's own WireGuard: the VPN subnet through the master that answers, a machine at the same site directly, the Internet through the first master (the second's while the first does not answer). With `mesh` it also carries the PCs that are at home: they keep their VPN address, and their VPN group's rules hold here as at the masters. |
| `vip` | node | Two nodes share one LAN address for DNS or the default gateway. If the node holding the address fails, keepalived (VRRP) gives it to the other node. In firewalld and ufw, VRRP is allowed from the other node's address (`peers`) only. |
| `dhcp-relay` | node | Passes the LAN's DHCP requests on to Pi-hole, so that Pi-hole can be the LAN's DHCP server. |
| `netboot` | node | Installs the machines of its LAN over the network (PXE): a machine marked for a reinstall gets its installer by its MAC address, once, then it starts from its disk again. UEFI machines start through their operating system's signed shim and GRUB (Secure Boot on or off), BIOS machines through iPXE; a machine's own file goes over HTTPS only, checked against the network's CA. Proxy DHCP: the router keeps handing out the addresses, and every other device on the LAN gets no answer from it. Where Pi-hole hands out the leases on the same machine, Pi-hole answers the network boot instead. |
| `tang` | node, master | Tang servers, which let the encrypted machines of the network unlock their disks at boot without anyone typing a key. One can answer laptops away from home too (`public`), through a master's public port. |
| `control` | node | The control node: kiwi-server with web pages, at `control.<domain>`, reachable from the mesh; and a status page without a login at `status.<hostname>` (`status_page: false` switches it off). |
| `control-spare` | node | A second machine that can become the control node: it receives the network data, encrypted, and waits. A person takes over on its page, `control-spare.<domain>`. |
| `nostr-relay` | node, master | strfry, a nostr relay, behind the reverse proxy. A hub keeps its data on it. |
| `hub` | node, master | A hub built on kiwi-framework (Armory or your own fork) as a container behind the reverse proxy. |
| `turn` | master | coturn, a TURN server for the calls in a hub's chat when two people's networks allow no direct path. It passes the browsers' encrypted media on and keeps nothing. Each call gets a login that expires (`hub.ice_hours`, 12 by default). A hub on the same master finds it, kiwi-server names it to a hub on a node. |

### How Tang handles stopped rings

On a standalone machine, `tang.stopped` keeps each listed home ring ready with automatic starts and restarts disabled.
In a fleet, kiwi-server keeps the service running and gives it an empty machine list.
It answers no machine automatically, but you can still use Unlock disk.

The renderer checks who supplies `StackSpec.secrets`.
A local `machine.Secrets` object or no provider means standalone, even if the machine has a seed.
It treats an external provider as the kiwi-server fleet, which must manage the machine list.

### Database dumps after an app is removed

Before a backup, an app can write a database dump to `kiwi/backup/dumps/MODULE` in the
stack folder. Only root can read it. The dump goes to each backup server with the
part of the app that is frozen during the backup.

After you remove the app, the nightly backup keeps that local folder until its newest
file is at least 90 days old. It deletes the folder only if a backup server still lists
every file of it, with the same size and time, in one completed snapshot of this machine.
If no server can confirm that, the local copy stays. The check runs again the next night.

The copy also stays while the app is kept ready here for another machine, or has a folder in
`kiwi/backup/holds`, a pending import or a mark from a restore
or move. A restore and a backup of one app leave these copies alone. When the nightly
run deletes a copy, it logs the app's name and the date of the newest file in UTC.

### How long logs with addresses are kept

Three modules keep logs that name the addresses of people and devices. Each one has a setting
for how many days they are kept. kiwi-server fills these settings in from the fleet's `privacy:`
setting; in a machine file you set them yourself. `0`, the default, leaves everything as it was.
When the days are taken away again, the copies they left are deleted, so nothing stays longer
than before.

| Setting | What is kept that many days | With `0` |
|---|---|---|
| `dns.query_days` | Pi-hole's query log: which device asked for which name. Its table of devices: address, MAC address and host name. Under 6 days, Pi-hole's text log is not written at all, neither the queries nor, with DHCP on, the leases, because Pi-hole keeps that file about six days by itself. | 91 days, Pi-hole's own default |
| `reverse-proxy.logs_days` | nginx's log files on a machine with public sites, which fail2ban reads. | today's file and yesterday's copy |
| `fail2ban.logs_days` | What fail2ban remembers of the addresses it banned, its own log, and the copy of sshd's log it reads (looked at once a day, so up to a day longer). An address stays in its database these days plus three times its last ban; an address banned for good (a ban of `-1`) stays for good. | a day in its database, up to eight weeks of its log, a day of sshd's |

### The key in memory with several linked networks

kiwi-server can link networks that have the same domain, `home` for example. All of them call your machine by the same
name, and the devices of each one trust only the certificate that their own network signed. So nginx picks the certificate
by the address a connection comes from, and it then has to read the machine's TLS key at each connection, not once at its start.

The key's file belongs to root, and nginx's processes may not read it. With two or more such networks, nginx's start script
therefore puts a copy into the memory of its container, at `/dev/shm/kiwi-alias/privkey.pem`. Only nginx's own processes can
read it. It is written again at each start and is never on the disk. With one such network or none, there is no copy.

## Accounts for people from outside

The network's own people, its admins and the logins of its managed desktops are in the
`accounts` app. It answers on the VPN only: a name outside the network's domain or an
onion service for it is an error. People from the Internet sign up in a second app:

```yaml
node:
  modules: [vpn-client, reverse-proxy, accounts, accounts-public, git]
  reverse-proxy: { public: true }
  accounts-public:
    accounts_hostname: id.example.org      # a public name, required
```

- The two share nothing: no database, no password, no invite code. They can run on one
  machine or on two.
- Forgejo and Nextcloud take both, each as a way to sign in. A person from outside never
  becomes someone else by choosing their name: Nextcloud gives them a user ID of its own,
  and Forgejo asks for the password of a user who has the name already.
- The public accounts give no rights: no admins, no desktop login.
- In Nextcloud people from outside are in the group `public`, the network's own people in the
  group `network`. A Nextcloud that has a group of one of these names already is not
  connected: delete that group first.
  - What was for everyone there (`shared_folders`, `read_only_folders`, other external
    storage, Talk) is for `network` once the public accounts are connected. A folder an
    admin makes later without a group is `network`'s too. To open a folder to people from
    outside, name the group `public` for it in the external storage settings.
  - People from outside receive what others share with them, and share nothing themselves,
    not by link either. Nextcloud gets no email address of them and offers them nobody's
    name, except of somebody in `public` who enters an address in their own profile.
  - Nextcloud's address book of all accounts is switched off once, because it would show
    people from outside each other's names and addresses. To have it back, run
    `occ config:app:set dav system_addressbook_exposed --value=yes`.
  - A user made by hand in Nextcloud joins `network` with the next restart, unless they are
    or were in `public`. People who sign in with another provider of your own do not: add
    them yourself.
- In Forgejo a person from outside sees only the repositories they were added to. With
  `git.public_accounts_open: true` they see what every signed-in person sees: public
  repositories and profiles, also with `private` on, and those with the visibility
  *limited*. Switched off again, it counts for each of them from their next sign-in.
  - This is for people who come with a public account. With `git.registration: true` anyone
    can make a user in Forgejo itself, and such a user is not limited.
  - Whether a person is limited (*restricted*) follows the account they signed in with. An
    admin's own setting of it lasts until that person's next sign-in.

## An app through the VPN

Every app has the setting `through_vpn` (off by default). With it, what the app opens
on the Internet leaves through this machine's VPN client: through the master, or
through a commercial VPN where the VPN client is connected to one.

```yaml
node:
  modules: [vpn-client, reverse-proxy, firefox-sync]
  firefox-sync:
    through_vpn: true
```

- While the VPN is down, or its container is stopped, the app has no Internet. It
  never goes out past the VPN, also not while the machine starts.
- Switched on by a change that waits for the update window (podman), it begins with the
  restart in that window. The apply says so.
- The way in stays as it is: its page, its ports, its name.
- The machine's own networks are reached directly: the other apps, the LAN and the
  VPN's addresses. That includes the names it looks up, at the network's DNS server.
- The machine needs the `vpn-client` module.

`downloader` and `btcpay` always use the VPN client's network and have no such setting.
`tor` and `onion` have `without_vpn` instead. The reverse proxy, DNS, the control node
and other parts of the network have no `through_vpn` setting. Neither does `turn`,
which runs on the machine's own network.

## A public name, and the way there from the VPN

A public name leads through the master for everyone, also at home and on the VPN. Three
apps with a public name therefore answer at a second name, which only the VPN knows and
which leads to the machine directly:

| App | Its name on the VPN |
|---|---|
| `paste` | `paste-public.<hostname>` |
| `paperless` | `paperless-public.<hostname>` |
| `btcpay` | `pay-public.<hostname>` |

`paste.<hostname>` and the like still send the browser on to the public name. Sign in to
Paperless with the network's accounts at the public name: the accounts app knows that
address only. A link made at the second name (a paste, an invoice, a shared document) opens
on the VPN only: make what goes to strangers at the public name. An app with one address of its own (Forgejo, Nextcloud, Kanidm) has no such
name. In your own module it is `vpn_name: NAME` in the `nginx` section.

The master does not forward `git.ssh_port` or `cloud.talk_port` for a public web name.
Use the node's VPN address for Git over SSH. For Talk, callers need a route to the node's TURN port over TCP and UDP.

## A hub

A node runs a hub: add `nostr-relay` and `hub` to its modules (a master can
too). `examples/hub.yaml` in the repository shows it. As it comes, the hub is
private: its relay is reachable through the mesh only; a public name for it
comes in through the master, which passes the connection on to the node. The settings
`public_relays` and `public_mounts` of the `hub` module open a public area,
for example a chat on public relays.

## Nextcloud for a company

A company that keeps tax documents in Nextcloud has to keep them unchanged and
readable for years. In Germany the GoBD say so: a change or a deletion must
leave a trace, and the tax office must be able to read every document. The
setting `company: true` of the `cloud` module sets Nextcloud up for this:

- The audit log (Nextcloud's app `admin_audit`) stays on. It records every
  sign-in and every file opened, changed, shared or deleted, with the person
  and the address. It is the file `audit.log` beside `nextcloud.log`.
- Every deleted file and every earlier version of a file is kept for 3650
  days (ten years), then deleted. Nextcloud does not delete deleted files
  sooner to make room. For versions, see the known gaps below.
- The activity, which people see in Nextcloud, is kept for 90 days.
- `nextcloud.log` and `audit.log` are rotated at 100 MB.
- The app for end-to-end encryption is not installed, because the server and
  the tax office cannot read end-to-end encrypted files.

```yaml
node:
  cloud:
    company: true
    activity_keep_days: 30      # a setting of its own changes one value
```

The settings `audit_log`, `versions_keep_days`, `trash_keep_days`,
`activity_keep_days` and `log_rotate_mb` change one value each, with or
without `company`. Without them Nextcloud keeps its own values. A new
Nextcloud from the AIO containers has the audit log on, keeps versions and
deleted files for 30 days at most (versions fewer when space runs low), the
activity for 30 days, and rotates its logs at 10 MB.

The unit `kn-cloud-retention.service` sets these values after every start of
the stack and writes only those that differ. Known gaps:

- Nextcloud has a space rule for versions that no number of days stops.
  For a person with a quota, it deletes the oldest versions of their files
  (all but the newest two of a file) when the versions take more than half
  of the free quota. The days hold for people without a quota, or with
  room to spare in it.
- On a Nextcloud that already has end-to-end encryption, the app is turned
  off only when the unit can read that nobody keeps a key in it. When people
  keep keys, or when it cannot tell, the app stays on and the unit's log
  says why: the people's encrypted folders would be out of their reach.
- A setting turned off again, or set back to 0, leaves the last value in
  Nextcloud.
- Nextcloud is no archive. People can still delete a version or empty their
  trash; the audit log records it.
- Nextcloud keeps one rotated log, `audit.log.1`. Older audit logs are only
  in the backups, for as long as the backup server keeps them. If the audit
  log is rotated twice between two backups, the records in between are lost.
  Take a `log_rotate_mb` that a day of the audit log does not fill twice.
- This is not legal advice. A tax advisor says whether a company's set-up
  meets the GoBD, and the company still writes its own process documentation
  (Verfahrensdokumentation).

## Nextcloud and the accounts

With the `accounts` app, Nextcloud uses the account's permanent 36-character ID (UUID)
as its user name. People see display names, and the list of users shows the ID as the
account name. After a rename the files, shares and sync clients stay as they are.
A new account with an old name starts empty.

To let someone on another Nextcloud share files with you, open *Personal settings*,
choose *Sharing* and copy your **Federated Cloud ID**. Give them the whole address,
for example `c8a9b915-3c45-4fd0-b512-99da30dcb23b@cloud.example.org`. The part
before `@` is your account ID. Your sign-in name will not work there.

For somebody in a linked network with the same domain as yours, `home` for example, put your network's outside name into the address:
`c8a9b915-3c45-4fd0-b512-99da30dcb23b@cloud.papaya.berg-k7mq.home`. Nextcloud's settings page shows it without that name,
and the other network would look for it on a machine of its own.

When you set up WebDAV by hand, use the ID as the user name and in the address
`https://cloud.<hostname>/remote.php/dav/files/<id>/`. Copy the address from *Files*,
under *Files settings*, *WebDAV*. Make an app password in *Personal settings*, *Security*.
The Nextcloud apps for desktops and phones sign in on the web page and need no ID.

## When a person leaves

An app that signs people in with the network's accounts keeps its own sessions, API tokens and
SSH keys. Five apps have a script for them in `~/docker/kiwi/people/`, which kiwi-server runs on the app's machine when an account is
disabled, enabled or deleted, and when it leaves the group `admins`. It knows people by the id
of their account.

```
APP.sh end ID…        no access any more
APP.sh begin ID…      access again
APP.sh noadmin ID…    no admin any more, in open sessions too
```

| App | `end` | After `begin` |
|---|---|---|
| Nextcloud (`cloud`) | The user is disabled. Sessions and app passwords are gone, public links stop. **What they shared with colleagues is not reachable either.** | Files and shares are back. Sync clients sign in again. |
| Forgejo (`git`) | No login, session, API token or Git access. API tokens are gone. | The login works again, with the SSH keys and with sessions that are still open. |
| Immich (`immich`) | Sessions, API keys and an own password are gone. Public links close. | They sign in again. Their links open as they were. |
| Paperless (`paperless`) | The user is not active. Sessions, the API token and an own password are gone. Share links close. | They sign in again. Their links open as they were. |
| Vaultwarden (`vault`) | The user is disabled and every device is signed out. Needs a plain `vault.admin_token`. | They sign in again. |

No script deletes data. In Forgejo a user who was there before and linked their account to it
counts too: its own password does not let them in either. An `argon2` hash in `vault.admin_token` does not let the script in: then
the account in Vaultwarden is disabled by hand on its admin page, and until then the master
password still works there.

A script answers with a line for each id it knows, and with `done` at the end:

| Line | Meaning |
|---|---|
| `changed ID` | It was changed now. |
| `already ID` | It was so before. |
| `open ID links N` | N public links of this person stay open. |
| `open ID byhand` | A person has to do it in the app. |
| `open ID shared` | Another account signs in as this user too. The user stays on, and a person has to look. |

An unknown id changes nothing, and neither does a call without ids. The exit code 75 means that
the app does not run or could not look up who the ids are: ask again later. Any other code but 0
is a failure. A script that could not look never answers `done`. An app of
your own takes part with such a script as `kiwi/people/APP.sh` in its module's files.

## Nextcloud and uploads that are cut off

Nextcloud writes a new version of a file over the old one. If the upload is cut
off in the middle, the file keeps what had arrived, and the sync clients take
that over. The fault is Nextcloud's own (nextcloud/server, issue 62853), and no
release has the fix yet.

When Nextcloud stops for an update, an apply, a switchover or a restart, it
takes no new requests and gives those that run up to two minutes to end. The
reverse proxy keeps an upload until it has all of it, and only then does
Nextcloud write it. An upload that is still on its way when the stop comes
fails, and the file stays as it was: the client has to send it again. An upload
that Nextcloud is writing has the two minutes, whatever the client's connection.
A file whose writing takes longer is cut off. So is one during a power cut or a
crash. Two things help then: the file's versions in Nextcloud, and the backup,
which keeps earlier versions of every file.

## From Immich 3 to 4

Since `immich` 1.5.0 the module runs Immich 4 with PostgreSQL 19. The first start
changes the database of an Immich 3: seconds for a few photos, minutes for a big
library. Immich does not answer until that is done.

Immich 3 refuses a database that Immich 4 has opened, so changing the images back is
not enough. An apply or an update that brings version 4 backs Immich up first. On a
machine without the `backup` module, copy the photos and the database yourself before.

What else changes:

- A phone needs version 3 or newer of the Immich app.
- Machine learning downloads new models when it is first used (about 900 MB).
- The old database stays beside the new one for 14 days, as `14.bak` in the volume
  `immich_db`. Until then it takes its space twice.
- A backup of an Immich 3 can still be restored. The database is changed at the next start.

To stay with Immich 3 for now, set its images in the machine's file before the update:

```yaml
node:
  immich:
    image: ghcr.io/immich-app/immich-server:v3
    ml_image: ghcr.io/immich-app/immich-machine-learning:v3
    db_image: ghcr.io/immich-app/postgres:14-vectorchord0.4.3-pgvectors0.2.0
```

### Back to Immich 3

Version 3 comes back with everything as it was before the update. What was added or
changed since is lost to it: new photos stay on the disk, but Immich 3 does not know
them. Set the three images above first. Then, within the 14 days, put the old database
in place of the new one and apply the machine again (with Docker: `docker` for `podman`):

```bash
sudo kiwi-stack stop
sudo podman run --rm -v immich_db:/v --entrypoint bash \
  ghcr.io/immich-app/postgres:14-vectorchord0.4.3-pgvectors0.2.0 \
  -c 'cd /v && test -d 14.bak && rm -rf 19 && mv 14.bak/* . && rmdir 14.bak'
```

Later than that, the backup from before the update is the way. Apply the machine with
the three images: the database does not start on the new data, and the apply says so.
Then put the backup back, with a time right after it was made:

```bash
sudo kiwi-stack snapshots immich
sudo kiwi-stack restore --at "2026-12-22 18:35 UTC" immich
```

## Write your own module

A module is a directory `modules/<name>/` with a `module.yaml` and its
templates. The format is the same as in kiwi-server and is described there:
[Modules](https://kiwi-network.eu/docs/server/modules/).

## Modules from elsewhere

A module that is not part of kiwi-modules (your own, or one from a community
repository) comes from a folder with a directory per module:

```bash
kiwi-modules render machine.yaml -o out --source personal=~/src/my-modules
```

`--source NAME=FOLDER` can be given more than once. Such a module never takes
the name of a built-in module, nor of another source's; `kiwi-modules modules`
says which source each one is from. kiwi-server fetches its fleet's sources
itself, pinned to a commit (`kiwi-server sources FLEET add`).
