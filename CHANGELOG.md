# Changelog

## 0.260.0 — Only a gateway node carries its LAN into the VPN

- **WireGuard interfaces (mesh) 0.10.7: only a gateway node carries its LAN into the VPN.** On every other machine what comes in by a card of its own
  neither goes on into the VPN nor reaches the machine at its VPN address. That counts for a VLAN, bond or bridge on a card as well. The machine itself,
  its virtual machines and its containers use the VPN as before, and its apps answer at its LAN address as before. A router that sends the VPN
  subnet to a machine needs the app Gateway there.
- **The rules for the ports open on the VPN** are loaded after `nftables.service`, and again within ten seconds when its rules were flushed.
- **Accounts 1.10.11, accounts-public 1.0.9**: the help of *Require 2FA* says what it means for an account that has only a password.

## 0.259.2 — Nextcloud sees each device's own address

- **Files (Nextcloud) 2.10.1** sees each device's own address again. Since an update of Nextcloud's web server image every device counted as
  127.0.0.1: one with an old app password locked the sync clients of everybody out, and the log named nobody.

## 0.259.1 — Accounts name the account's id

- **Accounts 1.10.10** names the account's id with each reset link and each login, read under the same lock. Kiwi Server uses it to tell the right person
  about a reset link, also when two accounts had one name after each other.

## 0.259.0 — The masters' link after a key switch

- **Accounts 1.10.9, accounts-public 1.0.8** confirm *enable* and *disable* only when Kanidm answers after the change, with the same account. Before, an
  *enable* was confirmed without an answer.
- **VPN server 1.23.1**: after a switch of a master's key the link between two masters no longer stays away for up to two minutes when both keys
  shook hands in the same second.

## 0.258.0 — Accounts answer with the account's id

- **Accounts 1.10.8** answers *enable*, *disable* and *delete* with the account's id too, and changes nothing when Kanidm does not say it. So
  kiwi-server tells two accounts apart that had the same name one after the other.
- **A Tang forward (`unlock_relay`) to a port above 65535 is refused** before anything is applied. The firewall took no rule for it, and the VPN
  server stayed closed.

## 0.257.0 — Tang servers for laptops away from home

- **Tang 1.1.0: a Tang server at home can be publicly available (`public`), for laptops away from home.** A second container answers them, with a
  folder of its own: only the keys of the laptops chosen for it, never a machine's. It ends each connection after 5 seconds, on Debian too, where AppArmor lets no process in the container end another. A key that
  a person opened goes 20 seconds after it was first asked for. Off by default.
- **VPN server 1.23.0 forwards public Tang ports through `unlock_public`.**
  If the firewall refuses the per-address rate limit, public ports stay closed, the status lists `public-limit`, and the limit is tried again every 30 seconds.
  The master checks `public.ports` separately from home DNS and closes a removed port within five seconds.
  Use `unlock_public_closed` to keep a port out of that file.
- **A Tang forward (`unlock_relay`) takes valid IPv4 addresses only.** With 10.8.0.256 the firewall refused its rules and the VPN server closed.

## 0.256.0 — Devices can join with a passkey

- **Accounts 1.10.7** tells kiwi-server when the ways an account can log in with have changed (as a checksum), so a device can join with a passkey, or
  a password with a second factor, while *Require 2FA* is off. It writes down every reset link. Where it cannot, it makes none.

## 0.255.1 — Unlock disk works with a switched-off Tang server

- **Tang 1.0.4: a Tang server that is switched off in Kiwi Server runs on and answers no machine.** Its machine stopped it about a minute after the
  switch. *Unlock disk* could not reach it then, and a machine without a second Tang server or Boot SSH needed its LUKS password at its screen.
  With kiwi-modules alone, `stopped` works as before.

## 0.255.0 — Linked networks with the same domain

- **Reverse proxy 1.6.2: several linked networks with the same domain, `home` for example, all open your pages without a warning.** Each one's devices
  now get the certificate that their own network's CA signed. Before, only the first one's did. The web server of a machine with two or more such
  linked networks restarts once. Nothing changes elsewhere.
- **Files (Nextcloud) 2.10.0: people of two linked networks with the same domain share folders with each other.** Each Nextcloud gave the other one
  an address that both networks have, so the other one asked itself. It uses its outside name towards such a network now, as in
  `cloud.papaya.berg-k7mq.home`. Nextcloud restarts once when the first such network is linked and when the last link ends. Nothing changes elsewhere.
- **VPN server 1.22.5:** on a master with a second master, with a linked network of the same VPN subnet or with its Internet exit there, the other
  containers cannot send with an address of a linked network either. The VPN server restarts once there.
- **Authenticator 1.0.4 and OpenCloud 1.0.4 start on a machine where another user has the ID 1000**, as on many cloud images: their empty
  data folders go to the ID the app runs as. Folders with files in them stay as they are.

## 0.254.0 — A Podman master restarts without 180 s of waiting

- **VPN server 1.22.4: the names of a linked network that has the same VPN subnet resolve.** The DNS answers of that network's master were
  dropped, because they come from an address this master has too. The setting that lets them in never took effect inside the container.
  The VPN server restarts once on a master with such a link, and on one whose Internet exit is a linked network. Nothing changes elsewhere.
- **A Podman master restarts in about 40 seconds again.** Since 0.252.0 every restart took three minutes longer: the stack's stop waited for a unit
  that stops only after the network, and the network waited for the stack.

## 0.253.0 — Two masters without Pi-hole tell each other whose turn it is

- **VPN server 1.22.3:** the list that two masters give each other also says whose turn it is to restart or update. Before, only Pi-hole said it, so a
  master whose Pi-hole was stopped or missing could not tell the other one.
- **Backup 1.8.4** checks again after a failed pause. If the database may still be writing, that app's backup fails.

## 0.252.0 — Devices are back at once after a master restarts, old database copies go

- **VPN server 1.22.2: after a master restarts, its devices are back at once.** With Podman some took up to two minutes (127 to 133 seconds
  in six runs, 0 to 6 seconds now): what they sent while the VPN server was still starting kept them on a dead path. That traffic is now
  dropped until the VPN server runs. The kernel setting for all UDP traffic, which was shortened for this, stays as the system has it.
  On Docker, where devices are back after 5 to 6 seconds, nothing changes.
- **VPN server 1.22.2: on a master with Docker the link to the other master comes back after a restart.** It stayed away until the next
  apply, so a device that only one master heard could not be reached from the other one.
- **Backup 1.8.3** deletes a removed app's local database dumps once the newest file is 90 days old.
  The nightly run first checks that a backup server still has every file of it, with the same size and time.
  The local copy stays if the check fails or the app is on hold, awaiting import, being restored or moving.

## 0.251.0 — The offsite copy after a night that was cut off, two masters and quiet devices

- **A restore from the offsite copy no longer fails after a night that was cut off (backup-server 1.9.3).** When the line or the power
  went in the middle of a file, its first half stayed at the other place. A restore of that machine's backups could not decrypt it and
  ended with an error, although every backup was there. A backup server that was lost then did not get its backups back by itself.
- **SFTP:** rclone keeps an unfinished file under a temporary name (`NAME.5fa13189.partial`). These files are left out of every restore
  and every comparison now. One that is older than a day is deleted at the end of a night's copy that went well.
- **WebDAV:** rclone writes under the real name at once. Before its first file, each night now writes a record at the other place: what it
  sends for the first time, and what it sends again because it is damaged or gone there. A night that ended well closes the record. A restore
  leaves out an unreadable file only when an open record shows that no backup needs it, and names it. When the record cannot be written,
  nothing goes there that night, and the copy counts as failed.
- **A restore says when a file is missing.** It checks every file against its name, the SHA-256 of what it holds, and looks for the files that
  the record has on their way. Without this check, a pack that was damaged at the other place and whose second sending was cut off was
  missing after a restore without a word. Now the automatic return stops, `backup-offsite.sh restore NAME DIR` ends with an error, and both
  name every missing or damaged file, one per line. All the others are in `DIR`. A repository without its `config` counts as not whole.
  When the other place does not answer for the record, the restore says so and counts as failed: try it again.
- `backup-offsite.sh restore NAME/snapshots DIR` still fetches a part of a repository, without this check. `DIR` may be relative.
- **A backup that ends while a night makes its list** goes there whole or not at all. Before, its index could go without its pack, and the
  night still said that all was done.
- **A loss after a first copy that was cut off:** no backup had been completed at the other place yet. The new store says so, puts what
  is there aside into `.gone` for 30 days, and does not take packs without a backup for its repository.
- **The first night of a new backup server that has no backup yet** no longer counts as a failed copy. A store that is empty although a copy ran
  before, or although something lies at the other place, still does.
- **A night sends what the store held when it began.** A backup made meanwhile goes the next night.
- **What a night sends is on the store's list before it goes.** After a power cut in the middle of a copy, files that had gone there were
  in no list, and when this store lost them later the next copy said "up to date". Now it counts as failed and says so.
- A copy that an earlier version made has no record yet: until the next night a file cut off under its real name stops a restore, as before.

- **Accounts (accounts 1.10.6, accounts-public 1.0.7):** a removed app's or machine's sign-in client is deleted at the accounts too.
  `accounts.sh login NAME` says whether a second factor is required and there, and `factors` also who still has a password alone
  (kiwi-server 2.452.0 asks for it at the next login).
- **VPN groups: "everything" includes what linked networks share,** with and without the Internet, also inside the network's own range.
  What a group blocks stays blocked.
- **A second master with Docker** starts its Pi-hole at the first try: Docker's own resolver is no longer turned to the DNS that waits for it.
- **Every login says whose it is:** a person's own, the admins' shared one or a program's (`kind`, `used_by`, `sso` of the `logins` in
  module.yaml). Where people sign in with the network's accounts, a shared login is marked as the one for emergencies.
- **Paperless:** the network's admins are superusers with their own accounts, looked at with every login. Someone who was made a superuser
  inside Paperless and is no admin of the network is a normal user after the next login with single sign-on.
- **XMPP:** nobody can register the name of an admin.
- **Two masters (vpn-server 1.22.1):** a lone keepalive no longer counts as a device in use, so the two agree sooner where a quiet phone is.
  One that reaches the other master only goes over the link after 30 seconds.
- **Forgejo runs as the owner of its data folder** (git 1.4.0). A folder that belongs to another number than 1000 works without a setting.

## 0.250.0 — Linked networks change without a VPN restart

- **Linked networks: a change of what they may reach no longer restarts the VPN (vpn-server 1.22.0).** The master takes the new
  rules over while it runs. Open connections that stay allowed go on, what is no longer allowed ends at once.
- **Offsite copy after a rebuild (backup-server 1.9.2):** when a clean-up ran on the rebuilt machine before its first copy, the copy
  failed for good, also after `backup-offsite.sh fewer`. It goes on now by itself.
- `backup-offsite.sh fewer NAME` covers what was missing when it was said, also from an earlier store of that machine. A backup that
  came later is not covered. When something else is missing then, the copy stops, deletes nothing and says how to go on.

## 0.249.0 — The offsite copy checks what arrived

- **The nightly offsite copy counts as done only when a look at the other place shows no difference (backup-server 1.9.1).**
  After a broken connection or a power cut at the other place, files could be cut short there while the copy said "done"; the next
  night repaired it. Now what is missing or has another size is sent again the same night, three rounds at most. If something still
  differs then, the copy says that it is not complete.
- On an SFTP server, a full place and the end of the nightly window no longer count as a failed copy.

## 0.248.0 — Control node without the VPN, a pinned VPN client

- **`controller_lans` no longer locks the page of a control node without the VPN (control 1.10.4, control-spare 1.2.3).** The
  machine's own network does not count there, because it is the page's own way in. Controllers in other LANs keep their access.
- **The VPN client's image is pinned to gluetun v3.41.4 (vpn-client 1.2.4).** Until now it was the moving tag `v3`. A new version
  comes with a kiwi-modules release.
- Public accounts (accounts-public 1.0.5) name the sign-up page only while sign-up is on.
- Game servers (games 1.8.2): the script that wakes a server no longer has a part for masters, where games do not run.

## 0.247.0 — Virtual IP and BTCPay hardened, health checks

- **Virtual IP (vip 1.2.3).** In firewalld and ufw, VRRP is allowed from the other machine's address only, and before the apps start.
  The standby no longer takes the address for a moment at each start. An empty password is refused. A password may have spaces and
  signs like `#` and `!`; a `"` in it is left out. The image is `keepalived:2.3-kiwi6`.
- **BTCPay (btcpay 1.4.1).** With a public name or a Tor address it opens once it has an admin. Its database asks every connection for
  a password (`btcpay.db_password`, generated). The upgrade of its database to a new PostgreSQL version works under podman.
- **Update cache (cache 1.1.4).** The image cache keeps no more than its size, a size of 0 is refused, and both caches ask the
  network's DNS.
- **Health checks.** An update that leaves the virtual IP, the network boot server (netboot 1.0.4) or the DHCP relay (dhcp-relay
  1.2.3) dead goes back to the image before. JDownloader (downloader 1.4.1) has a health check.
- **DNS (dns 1.8.1).** A master in RAM has the Mullvad SOCKS5 names a minute after its boot.

## 0.246.0 — Several VPN groups per device, groups closed one by one

- **Several VPN groups per device (vpn-server 1.21.0):** `member_of` puts a device into several groups at its one address. What they give is added up. `block` in a group refuses machines, services, ports, `internet`, `peers` or `admin`, whatever another group gives. Devices in `no_group_subnet` reach the names (DNS) and nothing else.
- With a linked network that has this network's own VPN subnet, devices of a group reach each other again when the group does not name that network.
- VPN server: one rule that the kernel refuses, or one damaged entry in the groups' file, closes its own group only. Before, a refused rule could keep the whole VPN down.
- Gateway (1.4.2): the VPN stays closed for the LAN whenever the rules of the LAN groups are not in the firewall, also after a reload of firewalld. The LAN's Internet and SSH go on. A full disk during an apply no longer takes the LAN's Internet away.
- Backup (1.8.2): the restore test fails for a copy whose files all lie outside the folders the app has now, and when the backup server's answer failed.

## 0.245.0 — Firewalls closed from the start, linked networks for machines, admin pages closed to the Internet

- **VPN server:** its firewall starts closed and opens as a whole. It starts on a kernel without IPv6 or without a table nothing needs. One partner network that cannot be set up no longer stops the others, and a route that failed is tried again.
- **Mesh:** a change to a key or a peer that a power cut interrupted is finished at the next start.
- **Gateway:** the LAN stays behind the VPN as long as the gateway is on, also while the machine starts and while a group's rules cannot be read.
- **Linked networks:** a machine reaches the linked network's services itself, and Nextcloud shares work between two linked networks.
- **Backups:** A backup waits for a restore that is just finishing. A look into a backup (list, search, download) is served by the backup server.
- **Admin pages** with a public name are closed to the Internet; one switch per page opens it.
- **ufw:** on a server with ufw, only the ports Kiwi needs are opened.
- **Accounts:** which second factors count, and who has one, can be asked. A setup that failed is tried again, also in Git, Immich, chat and calls.
- Repairs in Git, Immich, games, the update caches, chat, calls and the network boot server, each with a test.
- **Mesh 0.10.6 and VPN client 1.2.3** open `vpn_ports` in active ufw for VPN traffic only, including direct connections at home. If you turn ufw on later, the next apply adds the rules. Your own rules take priority. Removing a port or the app removes only the rules Kiwi added, even while ufw is off.
- Admin pages close to the Internet and Tor on the next apply, even with a public name. To open one, set `public_admin: true` in `portainer`, `dns`, `vault`, `xmpp` or `downloader`. Both downloaders share the switch. Vaultwarden and Jabber keep their user pages open.
- On Docker, use the service's name on the machine itself. Requests through a published port that Docker forwards without the visitor's address get the same access as the Internet.

## 0.244.0 — Pi-hole's own lists in the backup

- **Pi-hole's own lists are in the backup** (backup 1.8, dns): blocklists, allowed and blocked names, groups and clients that somebody set in Pi-hole's own page come back with a restore. Kiwi's own entries are left out, they come from the settings. A restore that was cut off goes on where it was.
- **Jabber** (xmpp 2.1.0): `history_days` deletes older messages for real, once a day, also ones not yet delivered. The default is now 0: nothing is deleted.
- **Fail2ban** (1.0.4): a list of own jails that is empty is refused, and an IPv6 address is taken only as a whole.
- The restore test no longer says now and then on a busy machine that an app is not restored from here. The same kind of search is repaired for Nextcloud's sign-in, the direct VPN connections at home, and Vaultwarden's people.

## 0.243.0 — Offsite copies delete only what a clean-up took

- **Backup server 1.7.3**: at the offsite place only the files go that a clean-up here took, noted one by one (`pruning`, `forgot`, `pruned`: the control node does it from kiwi-server 2.449.0 on). When any other pack, index or snapshot is missing here, nothing is deleted there and the copy counts as failed until somebody looked. Before, only the loss of more than half was noticed. After a `restic forget` or `prune` by hand: `backup-offsite.sh fewer NAME`.
- After a clean-up that was cut off, nothing is deleted at the offsite place until the next one has gone through. That is no failure. Network backups there that are newer than the newest one here stay.
- The offsite copy works with Ubuntu 26.04's `sort`, which leaves an old file as it is when nothing comes in: there, files a clean-up had taken away were said to be lost.
- **Backup 1.7.5**: a restore by name does not put this machine's older copy over an app whose move from another machine broke off. After a power cut at the end of a restore the app's services start again. A service that a person masked stays masked.
- **Control 1.10.2**: the status page and the public registry pass on who asks, as every other page does.
- **Reverse proxy**: a location of a module can name an address in `proxy:`.

## 0.242.0 — Accounts made as asked, Tor's check

- **Accounts 1.10.2, public accounts 1.0.2**: a new account is made as it was asked for, or not at all: a disabled one is never enabled for a moment, and one that could not be finished is taken away again.
- **Tor 1.2.3**: the health check asks the address and port of `tor.socks_bind`. With another port than 9050 the app counted as unhealthy, and each update went back to the earlier image.
- **Backup server 1.7.2**: a backup client whose name starts with a dot is refused where an offsite copy is set, because the nightly copy leaves such names out.

## 0.241.0 — Web server hardening

- **Web server (reverse-proxy)**: one site's name can no longer keep the others from starting: names are checked before they are written into the configuration, and names up to 253 characters fit.
- **Certificates**: a site's certificate and its key are always replaced together. A reload that failed is asked for again on the next run, and the web server starts with the machine's own pair when a pair does not match.
- **Public machines**: the way to the network's status page and registry is told to the VPN and to private addresses only. The redirect from a site's VPN name follows the site's access rules.
- **Settings**: `allow_from`, `controller_lans` and `rate_limit` are checked before an apply.

## 0.240.0 — Plain WireGuard only, ports for the VPN, safer restores

- **Backups (backup 1.7.4, backup-server 1.7.1)**: a machine without a backup history of its own makes its first backup only once every backup server answers. A server that is silent no longer counts as an empty one.
- **Restore**: a restore cut off by a power cut leaves no app unmarked on half of its data. Restore all leaves an app alone whose data here is newer than its last backup; restoring it by name works as before.
- **Offsite copy**: a repository fetched from the copy counts only once it is complete on the disk, and a prune holds only for the repository it pruned.
- **Restore test**: a backup server that did not answer half way is written down, and the service fails when its result cannot be written.
- **VPN server (vpn-server 1.19.0)** runs plain WireGuard in our own image. The web page and its login are gone. Set `vpn-server.server_config` to your `wg0.conf` file or put it in `secrets/wg-easy/<name>.conf`.
- **Mesh (mesh 0.10.4, vpn-client 1.2.2)** opens `vpn_ports` in firewalld for the VPN's addresses, so a program on the machine answers there too. Taking a port off the list removes only the rules Kiwi added.
- **VPN server**: a linked network given by name is looked up while the VPN already runs, and again every minute until it answers, so a name that does not resolve holds up neither the VPN nor another link. In `endpoint` only an IPv6 address goes in square brackets.
- **Access rules**: a name in `dns_records` says whether it is a machine or a page, so a group that may reach a page does not reach the machine of the same name.
- **Tor**: SOCKS is off, and said so, where a page already uses its port on the VPN.
- **Netboot (netboot 1.0.3)**: the image with 0.239.0's repair has a tag of its own, `1-kiwi5`, so every machine fetches it.
- **Two masters**: a phone that sends its keepalive to both in the same second is reached through the first master again after the link between them starts anew.

## 0.239.0 — Linked networks, VPN groups and the mesh cover exactly what they name

- Hardening of a master's VPN rules: what a group may reach and what a linked network is shared cover exactly what they name; a refusal stands before every local grant; groups, isolated subnets and links are checked before anything is rendered
- Linked networks: each partner's rules cover exactly the addresses WireGuard gives it, also when one VPN subnet lies inside another; translated ranges must have the same size; a second exit is refused by name; a group reaches a linked network that is seen here at another address
- VPN peers: a cut against a machine's next key takes both of its keys out; a changed wg0.conf is loaded only when it came out whole; a removed key takes away only the peer it belongs to
- Mesh: the addresses of a master that is given by name take turns until one answers, IPv6 ones too; the rules of the PCs at home go only once no PC is a peer any more; stopping the app keeps the check of the VPN's source addresses
- VPN client: SSH, 80, 443 and the forwards are opened in the network's own tunnel only; it takes the mesh app's standby masters and says that it moved only when the new address is in its file
- Second master: its phone range counts as the VPN's own (Nostr relay, fail2ban); groups of the home network on a gateway node hold for its range too
- Ports in a compose file's long form reach the quadlet unit and the check for ports used twice; `expose` reaches the unit
- Pi-hole's page on a master is reached on its loopback port also without the reverse proxy; a setting named `listen` that is a list is no address to bind to
- SFTP on SSH's port gives a warning; a virtual address without its address is named; Tang without a ring writes no broken firewall rule
- kiwi-modules without kiwi-server: only the secrets of what is turned on are asked for; a plain VPN server says that it needs its wg0.conf
- Two drills refuse to run outside a VM's own network namespaces, as the others do

## 0.238.1 — 0.238.1: a master opens nothing towards its exit tunnel

- Hardening: a master's VPN client opens nothing towards its exit tunnel. What lets the members in through a node's tunnel (80 and 443, their redirect to the reverse proxy) was written on a master too; a master's sites answer in the VPN server's network namespace. What an administrator names by hand stays.

## 0.238.0 — 0.238.0: mesh lets an install over the VPN be set up

- **Mesh (mesh 0.10.2): a machine installed over the VPN is set up through its one-time tunnel again.** The rule that keeps the VPN's addresses off other cards lets in SSH to that tunnel's own address, until the setup's end.

## 0.237.0 — A new device's key is loaded at once

- **VPN server (vpn-server 1.17.0):** a new wg0.conf is loaded at once when kiwi-server asks, and the server says which one it has loaded, so a phone's own key works the moment its join is answered.

## 0.236.1 — The reverse proxy's log, hardened

- **Reverse proxy (reverse-proxy 1.5.9):** hardening of what its log keeps of a request.

## 0.236.0 — A master at home is dialled at its LAN address

- **A master at home (mesh 0.10.0):** a machine that stands at a master's own site dials that master at its LAN address, which the control node names. Many routers do not send their own public address back into the LAN. If the master does not answer there twice, the tunnel goes back to the public endpoint; the LAN address is tried again after a minute, then after twice as long each time, up to a quarter of an hour. A try keeps the address the tunnel had, and while it runs the VPN goes through the other master.
- **Gateway (gateway 1.4.1):** the way out to a master keeps its public address beside its LAN one.

## 0.235.0 — Offsite copy in a nightly window, aware of the offsite host's space

- **Offsite copy (backup-server 1.7.0):** the copy to the offsite host runs within a nightly window ("Copy until", 07:00) and goes on the next night. It stops before the offsite host is full (Offsite space, or what WebDAV says) and reports how it ended. The newest network backups go there too, compared byte for byte, so that the offsite host alone can bring a network back. Nothing is deleted there on a list of this store that could not be read whole, and a full night deletes only what is past its 30 days.
- **Backups (backup 1.7.3, backup-server 1.6.4):** the copy at another place never writes over a file of a repository, and copies a damaged one there again; restic errors other than files that went away fail the run; an app that came back on a rebuilt machine is written down before it starts; a move takes every part of an app; the restore test takes the database and the files of one run.
- **LAN cache (cache 1.1.0):** it says its machine's LAN address, so that the machines of its site find it without a fixed address.
- **Linked networks (vpn-server 1.16.2):** a linked network whose master is named by an IPv6 address gets its link. Before, the last part of the address was taken for the port.
- **Spare control node (control 1.10.1, control-spare 1.2.1):** the control node and its spare reach each other's /api/charge over the local network, also when the VPN is away.

## 0.234.0 — Disable closes public links too

- **When a person is disabled (immich 1.8.0, paperless 1.6.0):** their public links are closed, and Enable opens them again with the end dates they had. Nothing is deleted. Links of a user who was already inactive in Paperless stay as they are and are named.
- **A new Immich (immich 1.8.0):** its sign-up for the first admin and its database restore answer 404 at the web address. Kiwi makes the admin inside the machine, so no visitor can be there first.
- **Onion services (onion 1.1.3):** Tor starts with a new data folder too, and its health check asks what this Tor really has. On Docker an apply waited more than five minutes for it.

## 0.233.0 — An app waits for its data disk

- **An app whose data disk is missing stays down (backup 1.7.2):** each app with a folder outside the stack asks for its disk before it starts, and it is neither backed up nor restored while the disk is not mounted. Needs kiwi-stack 0.9.93.
- **An upload ends before Nextcloud stops (cloud 2.8.2):** a stop of the whole stack stops Nextcloud before its proxy and its database.
- **A home that reaches the master over IPv6 is never banned (fail2ban):** its address was cut at the first colon, so the master could lock the network's own home out of its public names.
- **Two masters (mesh):** a machine that had reached the second master through the first one goes back to its direct way. Before, it could stay on the way through the first one for good, and the second master's web pages did not answer from there.

## 0.232.1 — At home with two masters

- **At home with two masters (vpn-server 1.16.1):** where a site's gateway node reaches one master through the other, a phone or PC at home renews its place at both, whatever its group may reach, and may ping both.
- **Restore on a rebuilt machine (backup 1.7.1):** an app that something else starts while the restore stops it is stopped again. Before, nothing of it was restored and the next try came an hour later.

## 0.232.0 — A phone at home

- **A phone at home (mesh 0.9.0, control 1.10.0, control-spare 1.2.0):** a phone that is at home reaches the machines there through its site's gateway node and keeps its one VPN address and its one name server. The gateway node answers names with its own DNS server; where it has none, or it does not answer, a master does. Needs kiwi-server 2.428.0 and Kiwi for Android with the same feature; without them nothing changes.

## 0.231.0 — A PC at home through its site's gateway node

- **PC at home (vpn-server 1.16.0, mesh 0.8.0, gateway 1.4.0):** a PC that is at home keeps its one VPN address, and its site's gateway node is the other end of its VPN there. The PC shows the masters a ticket the control node signed; away from home they are the other end again. Its traffic keeps the group rules it has at the masters. Needs kiwi-server 2.427.0; without its key nothing changes.

## 0.230.1 — The VPN on Fedora CoreOS and uCore

- **Fedora CoreOS and uCore (mesh 0.7.1):** a node on a system without systemd-networkd gets its VPN: the mesh app sets up its interfaces itself there.
- **A standby master that becomes the only first master (mesh 0.7.1):** the machines are connected to it at once. The answer to their first attempt was dropped, and the VPN to it came back up to 15 seconds late.

## 0.230.0 — PCs at home reach the nodes over the LAN

- **PCs at home (mesh 0.7.0):** a managed PC on its site's LAN reaches the nodes there directly over the LAN, encrypted, at the same VPN addresses. Only its own address comes in, and it goes to the node itself only. Needs kiwi-server 2.425.0, which names the PCs to the nodes.

## 0.229.1 — A PC's own tunnel leaves a gateway node straight

- **A gateway node and a PC with a VPN of its own (gateway 1.3.3):** the PC's tunnel to a master goes straight out through the LAN's router again. Beside the mesh app it went into the node's own tunnel, one inside the other: slower, and in a lab the PC reached no master from home.

## 0.229.0 — DNS over TLS on every master; a restored app gets the secrets in force

- **A restored app gets the service secrets in force (backup 1.7.0):** also when its backup is older than the last *Rotate service secrets*. After a restore of one app, of a whole machine, and of an app that moved. A backup holds none of these secrets, only a sum. Needs kiwi-server 2.424.0.
- **DNS on a master without a VPN client (dns 1.6.0):** Pi-hole's questions to the Internet's resolvers go over TLS (Cloudflare, port 853), as they do through a VPN client. The hosting provider no longer reads the names the network looks up. Blocking stays as it is. A provider that blocks port 853: empty *Fallback resolvers over TLS*.

## 0.228.0 — Two masters have a link; the control page by its own name

- **Two masters in use have a link to each other (vpn-server 1.15.0, mesh 0.6.3):** a machine or device that only one of them reaches is reached through the other one too, by the same VPN groups. The link is WireGuard on UDP 51823, which has to be open at one of the two masters at least. Needs kiwi-server 2.423.0.
- **Access rules reach a page with a name of its own (vpn-server):** a VPN group or a linked network that is given such a page, the control page for one, gets it. A phone joins with its QR code from outside the LAN again.
- **Forgejo, when a person leaves:** its script no longer gives up when another file in /tmp goes at that moment.

## 0.227.0 — A device that is cut off stays off

- **A device that was cut off stays off (vpn-server 1.14.0):** also when the VPN server loads its peers again or starts anew. kiwi-server 2.422.0 writes the list it goes by.
- **Admin services of a VPN group (vpn-server 1.14.1):** a group with everything and *Admin services* opens them on the master also with `admin_from_mesh` off. Pi-hole's own page on the master follows the same switch: a group with everything but without *Admin services* no longer opens it.

## 0.226.0 — Mesh app and gateway: a failed start is an error

- **Mesh app and gateway (mesh 0.6.2, gateway 1.3.2):** an apply in which one of them does not start ends with an error; until now it was a warning.
- **Two masters (mesh 0.6.2):** a machine records which of the two gives it no answer, and since when. kiwi-server 2.421.0 shows it.

## 0.225.0 — The proxy's log has no queries

- **The proxy's log has no queries (reverse-proxy 1.5.8):** the access log names the path of a request and of the page before it, never what stands behind the `?`. A link that signs somebody in or resets a password can no longer be read there.
- **Accounts (accounts 1.10.1, accounts-public 1.0.1):** the same for their own sites, and their errors go to the error file only.

## 0.224.0 — When a person leaves, and one address per name

- **When a person leaves (accounts 1.10.0):** Nextcloud, Forgejo, Immich, Paperless and Vaultwarden each bring a script that ends, opens or lowers a person's access by the id of their account. kiwi-server runs it when an account is disabled, enabled, deleted or leaves `admins` (from 2.419.0). No script deletes data (cloud 2.8.0, git 1.3.0, immich 1.7.0, paperless 1.5.0, vault 1.3.0).
- **VPN server 1.13.2:** a second master with a linked network answers a name with one address again, not with the one of its range for phones as well.

## 0.223.0 — One address per machine, every app through the VPN, public accounts

- **One address per machine (mesh 0.6.0, gateway 1.3.1):** both masters' interfaces carry it, and the VPN goes through the master that answers. Machines at one site are WireGuard peers at their LAN addresses and talk directly (`direct`, `site_port`). The mesh app moves to a standby master, follows a master's DNS name and waits for the clock at boot, as the VPN client does. A phone that changes the master while it only receives keeps its connection. Needs kiwi-server's part.
- **One address through both masters (vpn-server 1.13.1, dns 1.5.0):** a machine's boot system answers at an address of its own (port 22) on every master. A second master translates its range for phones with the plain WireGuard app (`phones_subnet`). Every master answers names at 10.8.254.53, so a phone that moves between two masters keeps its name server. Needs kiwi-server's part.
- **Plain WireGuard is the VPN server's default;** `wg_easy: true` brings wg-easy.
- **The mesh app opens the same ports as the VPN client.** More ports with `vpn_ports`, on both (vpn-client 1.2.0).
- **A new node is on the VPN by the mesh app:** the presets have `mesh` in place of `vpn-client`. A machine with onion, xmpp, tor, downloader or btcpay stays on the VPN client, and so does one whose VPN client has settings.
- **Every app can go through the VPN** (`through_vpn`): what it opens on the Internet leaves through the machine's VPN client, or not at all.
- **Public accounts**, a new app: accounts for people from the Internet, apart from your own. The network's own accounts app answers on the VPN only.
- **Nextcloud, people by their account's id (accounts 1.8.0):** a renamed account keeps its files, and a new account with an old name starts empty. WebDAV by hand needs the id as the user name; the Nextcloud apps sign in on the web page as before.
- **Nextcloud:** sign-in with the network's accounts works right after a restart of the machine.
- **The apps' passwords follow a new seed** (kiwi-server's *Rotate service secrets*): the admin's password in Nextcloud, Immich and Paperless, while it is still the generated one. A password a person gave the admin stays theirs. Also Talk's TURN, signaling and recording secrets, the password of Nextcloud's full text search, and Firefox Sync's database password and server secret. The keys that encrypt data keep their value (2FAuth, Forgejo, the backups), and so do the admin passwords of BTCPay, OpenCloud, Portainer and Unsloth Studio, which are changed in the app.
- **`rotate:` commands** get the value from before in `$OLD`, and end with 0 only when the new one works in the app.
- **VPN server:** a machine that gets a new WireGuard key right after its master started again is no longer left out for up to two minutes.

## 0.222.0 — Public apps the short way on the VPN; the control page keeps its former names

- **Public apps, the short way from the VPN:** PrivateBin, Paperless and BTCPay with a public name answer at `<app>-public.<machine>` on the VPN as well, without the way through the master.
- **Control, former names:** the control page is served at its names from before while a desktop still uses them (kiwi-server fills in `former_hostnames`).
- **VPN server, linked networks (vpn-server 1.11.0):** the two masters tell each other over the link what each needs to know of the other: its CA, the certificates it signed for the other network's machines, which CA of the other one it knows. A small server in the VPN server's network (`fed-link`, port 51824) answers on the link only, and tells each linked network its own part and no other. Nothing secret. kiwi-server fills it in (`link_info`) and reads the answers.
- **Accounts 1.7.1:** Nextcloud follows at the next sign-in when Admin is turned on or off at an account.
- **fail2ban, a restart keeps sshd's log:** `kn-sshd-log.service` emptied the file fail2ban reads at each of its starts, so a restart of the unit took the failed logins of the last hours from fail2ban's sight (kiwi-stack restarted it at every update). It is emptied only once it has grown past 5 MB, or when its first entry is older than `fail2ban.logs_days` (a day where that is not set).
- **A misspelt `each:` is an error:** a module whose `each:` names no setting, or one without entries, is refused; it made nothing before and said nothing.
- **Docs:** the way back from Immich 4 to Immich 3.

## 0.221.0 — The offsite copy keeps its history through a power cut; user names stay with their person

- **Accounts 1.7.0, a user name stays with its person:** everyone could change their own user name on Kanidm's page, and Nextcloud knows people by it: whoever took the name of a person who had left opened that person's files. People change it themselves only with `self_rename` on now. Their display name stays theirs: Kanidm has one rule for both, so it has a page of its own, `https://<accounts name>/display-name`, also in each person's list of apps. The sign-up page's container serves it (kiwi-server's control image) and runs without a sign-up page too.
- **Accounts, the name of a deleted account stays noted:** `accounts.sh create` says until when a name was in use, for kiwi-server to warn; `accounts.sh forget NAME` takes the note out again, when no app keeps anything of that person. It is noted before the account goes, and the sign-up page only reads the notes.
- **Offsite copy, a move that was cut off comes to its end:** a store put aside into `.gone` whose move finished without being noted (a power cut, or a server that ended it after rclone had given up) ended two nights later with the new store moved over the old one: the old history could not be opened any more, and the run said it went well. The note holds the sum of the old store's config now, and nothing goes to that name while it stands. Tried with the power cut before every command of the move.
- **Backup 1.6.2, a restore that broke off:** the nightly messages name the machine the app's data is on, not a command that brings the older copy. A backup run fails while the disk of an app's folder is not mounted (1.6.1).
- **Hub, `require_signed`** (off): notes from people who sign are read only when they are signed. The hub runs kiwi-framework 0.37.1.
- **TURN, expiring logins:** the login a hub gives out is made from the `turn` app's secret and ends after 12 hours; before, it was a fixed name and password. `turn.username` and `turn.password` are gone; a hub on another machine gets the secret from kiwi-server 2.416.0 or newer.

## 0.220.0 — A backup before a new version; Immich 4 with a way back; a spare control node's app

- **VPN server, a machine that is getting a new WireGuard key stays reachable (vpn-server 1.8.1):** every change of `wg0.conf` put its address back on the first key until the machine sent something, up to 27 seconds for a quiet one. The address stays with the key that has it.
- **Control, an image that does not answer goes back:** the control page and the public page carry `kiwi.update.go-back`. Their unit names a kiwi-server release, and that release's image is built anew every Saturday; an update that brought one whose page does not answer went on with it, and the network's control page was away. kiwi-stack puts the image before back and leaves that one alone while the registry has it.

## 0.219.0 — Fewer questions to the masters

- **Mesh, a master is asked whether it stops only when it does not answer a ping** (kiwi-stack 0.9.86). One question every 10 seconds went into its Pi-hole's log, which keeps 91 days: 48 MB for each machine.
## 0.218.0 — back within a second after a restart, names while a master is away

- **Mesh, one of two masters away:** while a master is about to stop (kiwi-stack 0.9.85 says so) or does not answer, this machine and its containers ask the other master for the network's names. The first name took 5 seconds before, and in a container every name took 3.
- **Back within a second after a restart:** a container with a fixed address keeps its hardware address too. podman gave each new container another one, and the machine and the containers beside it went on sending to the old one for 25 to 45 seconds: every restart of the proxy, of a VPN server or of an app cost that. Measured on a test network: 0.14 s now. Every container restarts once with this release.

## 0.217.0 — netboot alarm, a new machine's first contact, TURN bandwidth

- **Netboot, the second request:** said once an hour for each machine, and not after a transfer that broke off (its own installer asks again then).
- **TURN, bandwidth:** a call session gets at most 3 Mbit/s each way (`session_kbps`), and all of them together a limit of your choice (`total_mbps`, off by default). Everybody who visits a hub has its TURN login, so one of them could take the master's uplink (kiwi-framework's security scan, December 2026).
- **Control, a new machine's first contact:** `/api/agent/first-key` is reachable as a report is (kiwi-server: install media carry a key of their own, not the machine's).
- **Netboot, a second request for a machine's install file is said:** also after the file went, which is when somebody else took it first (the security scan of 20 Dec 2026). The netboot node reports it, and a request for another machine's file that was refused, with the address that asked; the control node raises the alarm. The install file still goes only once. Image `netboot:1-kiwi3`.

## 0.216.1 — admins are admins in Immich

- **Accounts, fixed:** since 0.215.0 an admin was told to Immich as "admin" and as "user" at once. Who is in a group is now read as Kanidm writes it; `accounts.sh members` and `accounts.sh group` showed every group empty for the same reason. When everyone is an admin, nobody is kept as "no admin". When Kanidm does not answer, nothing changes.

## 0.216.0 — backups that are whole, restores that cannot lose data

- **Backups, a rebuilt machine:** it waits until its backups are there, however often its backup runs. It took "nothing there yet" for "restored" at the second look, and its empty apps became the newest backup. After one app was restored by hand, the others are waited for too. An app that moved here, came back already, or was started anyway is not overwritten by the automatic restore. A machine whose first backup was not whole no longer takes itself for a rebuilt one.
- **Backups, what counts as good:** a run fails, and says why, when a folder is gone or empty that has something in the last backup (its disk?), when a disk gives read errors, or when a database could not be stopped for its copy. Such runs counted as good. Emptied on purpose: `kiwi/backup.sh emptied APP`.
- **Backups, several servers:** one that was set up anew and is still empty no longer stops every restore and backup, and the one that does not answer is named.
- **Restore, one run:** a database and its files are restored from one and the same run. Two broken runs, one with the database and the next with the files, were taken for a whole one.
- **Restore, an app whose restore broke off stays down,** also after a power cut in the middle. It was started on half of its data; a Nextcloud then tells every computer that the rest was deleted. Restore it again, or start it on what is there: `kiwi/backup.sh start-anyway APP`. Needs kiwi-stack 0.9.82 on a machine with docker. Whether a backup fits the app's folders is asked before anything stops.
- **Copy at another place:** a store that lost more than half of a machine's backups is not followed any more: nothing is deleted there, and the copy counts as failed until somebody looked (`backup-offsite.sh fewer NAME`, when it was on purpose). What the copy deletes is kept there for 30 days, in `.gone`.

## 0.215.0 — linked networks, sealed notes, Immich's admins

- **Security, nostr-relay 1.3.0:** sealed notes to a member need no sign-in, and nothing counted them: one person could fill the relay's disk. One address may leave 300 an hour now, a member gets ten times that from all strangers together (setting: Sealed notes from strangers).
- **Security, reverse-proxy 1.5.5:** a linked network that may not reach an app could still open that app's addresses with rules of their own (Vaultwarden's `/admin`, the hub's calendar), and one the app is shared with reached its admin area. Both are refused.
- **Linked networks' names (vpn-server 1.7.2):** each partner has workers of its own, so one that does not answer holds up nobody else's names.
- **Security, immich 1.4.0:** a new Immich has its admin from the start (`admin@` and its name, the password under Logins). Until now whoever opened it first became the admin. An Immich you have already keeps its admin.
- **Security, accounts 1.5.0:** who is taken out of `admins` is no admin in Immich any more from their next login there. Immich changes a role only when it is told one.

## 0.214.0 — secrets, uploads and refusals after a security scan

- **Security, linked networks (vpn-server 1.7.1):** the link's private WireGuard key was in `start.sh`, which every user of the master can read. It has a file of its own now, for root only. If others can log in to your master: make a new key after the update and send your partners the new card. The VPN server restarts once.
- **Security, proxy (reverse-proxy 1.5.4):** a VPN group that may not reach an app could still open that app's addresses with rules of their own (Vaultwarden's `/admin`, the hub's calendar). They are refused there too.
- **Security, uploads:** every app says how much may be sent to it; the control page takes 65 MB, its open addresses for reports 600 KB and 1 MB. Before, anything without a value of its own was unlimited. A module of yours without `client_max_body_size` stays unlimited, as before.
- **Security, paste 1.0.2:** the limit of one paste in ten seconds counted by an address the visitor could make up.
- **Security, linked networks' names:** a flood of questions for a partner's names took a thread each on the master. A fixed number of workers answers them now.
- **Security, podman:** a service's login inside a longer setting (Paperless with accounts) could end up in a unit file every user can read, when it was short or had a quote in it.

## 0.213.0 — the offsite copy makes its folder itself

- **backup-server 1.5.3:** the offsite copy makes its folder at a WebDAV place (an address that ends in a folder) itself. Without the folder, every copy failed.

## 0.212.0 — a machine whose VPN is down sets it up again

- **mesh 0.3.2:** a machine whose VPN interface is gone, down or without its address sets it up again within a minute. Nobody could reach it to do that. To keep it off on purpose, stop `kn-mesh-watch` first.

## 0.211.0 — a new Nextcloud has time to install itself

- **cloud 2.3.3:** a new Nextcloud has 15 minutes to install itself, and one that was updated to rebuild its database. Its health check called it unhealthy after 90 seconds: the first apply of a machine failed although all went well, and an update could have gone back to the old image half way.

## 0.210.0 — a restore says that it runs

- **backup 1.4.4:** a restore leaves a mark while it stops and starts apps. `kiwi-stack verify` (0.9.80) waits for it: an apply that runs at the same time no longer fails because the apps are stopped for it.

## 0.209.0 — backups after a rebuild, a restore and a move

- **backup-server 1.5.2:** a folder without a repository in the store no longer makes the nightly run delete that machine's backups from the offsite copy. A new store whose repositories came back only in part asks for the rest again, also after a night's copy.
- **backup 1.4.3:** a restore puts nothing under a container that still runs. A rebuilt machine whose backups are not back yet waits, instead of calling an empty restore done and backing its empty apps up as the newest state. A module with a database and files gets both back from one run, never a newer database beside older files. A move takes the backup made after the app stopped (`restore --from MACHINE --after SECONDS`), whatever the two machines' clocks say.

## 0.208.0 — a database brought to a machine stays

- **cloud 2.3.2:** a Nextcloud that came to a machine by a switchover, a move or a restore keeps its database: the database image deletes the data folder at its first start on a machine, and Nextcloud then ran on an empty one.

## 0.207.0 — a password per Abiotic Factor server

- **games 1.8.0:** an Abiotic Factor server without a password gets one of its own, made from the network's seed (its image otherwise joins with the word "password"); `server_passwords` holds them, shown on the game page. Other games stay open without one. A map setting with `generate_each` and no `generate_hash_of` now makes one secret per entry.

## 0.206.0 — nc_scan waits only for a known container

- **backup 1.4.2:** nc_scan waits only for a container the runtime knows (up to 5 min while it starts); a restore no longer waits 5 minutes for one that does not exist (kiwi-server's restore test with a stand-in runtime timed out).

## 0.205.0 — shellcheck in nc_scan

- **backup 1.4.1:** nc_scan's loop variable named `_` (shellcheck SC2034 failed kiwi-server's check of every rendered backup.sh).

## 0.204.0 — unlock tunnels, files scan after a restore

- **backup 1.4.0, cloud 2.3.1:** a module's backup block may say `after_restore:` (commands run once the module came back and its services run again); the cloud app runs Nextcloud's files scan there (`nc_scan`), so files uploaded while a backup ran (in its folders, not yet in the database's dump made first) are taken in after a restore (kiwi-server backlog 210: the drill on kiwi2 found 6 such files of ~105, nothing lost).
- **vpn-server 1.7.0:** `unlock_tunnels` (a list of ports): the master forwards those ports (multiport, in chunks) from its VPN address to its stack bridge's address, where a machine's boot system's tunnel listens, with source NAT to the container — only from the control node's VPN address, groups with admin: true, and the plain VPN subnet while admin_from_mesh is on; nothing from the Internet (kiwi-server backlog 209, unlock from outside, after a security review). Unset: nothing changes.

## 0.203.0 — the AI model kept loaded

- **ai 1.3.0:** `ai.model` keeps a model loaded: llama.cpp loads it at its start, and with Unsloth Studio `kn-ai-model.service` loads it after every start of the container (and again when the setting changes; a model someone loads on Studio's page meanwhile is left alone). `studio_context` (131072) and `studio_key` (the Studio API key, from the store) go with it; the machine's report carries the models Studio lists. kiwi-server backlog 41.

## 0.202.0 — containers ask for names

- **Names asked:** `StackSpec(name_servers=…)` (resolver.stack_spec passes it): a machine that asks for names gives its app containers `dns: [own Pi-hole?, its site's gateway, the masters…, 1.1.1.1]` instead of a copy of the host's hosts file (kiwi-server backlog 4, PR 6). Without it, as before.

## 0.201.0 — access from both masters' VPN subnets

- **Two masters, access:** with the mesh app every allow of the VPN subnet names each master's (the control page, admin areas of vault, hub, xmpp, the proxy's own), and a VPN group's deny names the same place in each master's range (`mesh_subnets`, the `parallel` filter). The control page answered 403 to everyone who came through the second master (kiwi2, 18 Dec 2026).

## 0.200.0 — mesh is the VPN an app wants

- **Two masters:** with the mesh app, an app that requires vpn-client has the VPN through mesh; only an exit app (downloader, BTCPay) still brings the VPN client. Before, cloud, paste and the others brought gluetun back beside kiwi-mesh-a with the same WireGuard key, and the master's peer flapped between the two (kiwi2, 18 Dec 2026).

## 0.199.0 — games woken from home or the VPN, SCIM accounts without a link

- **accounts 1.4.2:** `accounts.sh create NAME DISPLAY MAIL --no-link` makes no reset link: kiwi-server's SCIM API makes accounts that way, since a link nobody reads stayed valid for a day.
- **games:** only people at home or on the VPN wake a sleeping server (his choice, 18 Dec 2026). What a master hands on from the Internet keeps a running server awake but no longer wakes one, so the Internet's scanners stop waking public servers on well-known ports. The log says once a sleep that such a knock came. On a master, only the VPN wakes one. Anyone else starts it at the game page.

## 0.198.0 — the gateway reads its own app folder

- **gateway 1.2.2:** the VPN client's config is read from the node's own app folder (docker_dir, container prefix), not a guessed /home/*/docker.

## 0.197.0 — the gateway lets LAN tunnels reach the masters

- **gateway 1.2.1:** a LAN host's own tunnel reaches the masters: UDP to each master's WireGuard endpoint (from the VPN client's config, or the mesh's peers) leaves through the LAN's router, past table 128 and the LAN-to-LAN drop; everything else keeps to the VPN. A desktop whose kill switch keeps its tunnel on the gateway's LAN (kiwi-killswitch 0.3.2) had none (kiwi2, 18 Dec 2026).

## 0.196.0 — SCIM operations, the cloud summary

- **cloud:** its summary names Nextcloud instead of an analogy (kiwi-server's docs check).
- **accounts 1.4.1:** `accounts.sh` for kiwi-server's SCIM API (Entra ID, Okta): `update` (display name, email address), `disable`/`enable` (Kanidm's account expiry), `groups`, `group GROUP make|delete|add|remove`; `create` takes an email address. Kanidm's own groups (`idm_*`, `system_*`, `domain_*`) are refused, also by `member`.

## 0.195.0 — the tech group for desktop roles

- **accounts 1.4.0:** the group `tech` (Unix attributes, like `computers` and `admins`): on the network's managed desktops a terminal and KVM, no sudo (kiwi-server's desktop roles).

## 0.194.0 — Forgejo 17, registry 3, Python 3.15

- cache: **registry 3.1.4** (from 2.8.3) for the pull-through mirrors. It serves what 2.8.3 cached; tried with images cached by the old
  one and new ones fetched through the new one.
- git: **Forgejo 17** (from 15). Tried on 15's data with the module's settings: repository, files and issues kept, a commit after the
  update, no complaint about the settings. 16 stopped trusting every proxy by default; the module names the stack's network itself.
- vpn-server: the link's small DNS (fed-dns.py) on **Python 3.15** (from 3.13); its tests pass on both.
- paperless: Gotenberg stays at 8: version 9 renames the fields Paperless sends (paperless-ngx#14839), and Paperless itself pins 8.38.

## 0.193.0 — newer BTCPay Server and Tika, a gateway that cleans up after itself

- btcpay: **BTCPay Server 2.5.0** (from 2.4.7) with NBXplorer 2.6.27, as its own set-up pins them together.
- paperless: **Apache Tika 3.4.0** (from 3.3.1), which reads the text out of Office files.
- gateway: one switched between `vpn-client` and `mesh` takes out the firewall rules of its other way. Switched back from mesh it kept
  them until its next restart.
- Tried: a shop with its wallet and a paid invoice on a test chain through the update, and a new invoice paid after it; the same files read
  by both Tikas; the gateway's rules with the real kernel.

## 0.192.0 — newer images for nine apps, most of them for security

- authenticator: **2FAuth 9.1.0** (from 9.0.1), three security releases in a row. The most serious ones need its reverse-proxy login, which we do not use.
- opencloud: **OpenCloud 9.3.0** (from 9.0.0) and paperless: **Paperless-ngx 3.6.1** (from 3.6.0), with security fixes.
- dns: **CoreDNS 1.15.0** (from 1.12.4) in front of a node's Pi-hole, with the fixes of eight releases.
- backup: **restic 0.20.0**; backup-server: **rest-server 0.15.0** and **rclone 1.76.1**. They read and write the repositories there are.
- turn: **coturn 4.19.2**; two settings it no longer knows are gone (what they switched off is off by default). reverse-proxy: certbot 5.12.0.
- Tried on the test network with data in them: the update, a backup with the old tools and one with the new, a document deleted and
  restored, names with the VPN on and off, a call relayed.

## 0.191.0 — a VPN group's Internet is the Internet alone

- vpn-server: **a group that has Internet no longer gets to the master's own containers and its host** at their addresses inside the stack
  network, such as Portainer's page past the switch *Admin services*. A group with everything and the admin services keeps that.
- vpn-server: **without an exit, a group's Internet no longer includes private addresses**: the LAN of a master at home, or a hosting
  provider's internal services. A group that reaches everything keeps that too. With an exit these addresses leave through its tunnel, as before.
- `tests/netns/groups-rules.sh` shows both with the real kernel.

## 0.190.0 — Kanidm 1.12.4, and the weekly look for newer images reports again

- accounts: **Kanidm 1.12.4** (from 1.12.1). 1.12.3 closes a hole rated high: a person of the accounts could log in over SSH as a local user
  where a machine asks Kanidm for SSH keys. No machine or desktop that kiwi-server sets up does that, so nobody was open to it.
- downloader: Transmission 4.1.5, the image's newest build.
- The weekly check for newer images writes its list also when a registry does not answer. It ended before it wrote anything, so no issue was
  opened.

## 0.189.0 — a machine's one-time way in reaches nothing

- **vpn-server**: every group may answer the control node. Only answers: nothing can open a connection to it by this. So the one-time VPN
  key on a machine's install media can live in a group that reaches nothing; until now it was in no group and reached everything on the VPN.
  Tried with the real kernel: `tests/netns/groups-rules.sh`.

## 0.188.0 — access rules load while the VPN runs, and Nextcloud signs people in again

- vpn-server: what each group of the VPN may reach stands in a file of its own (`groups.rules`), which the running server loads again
  when it changes, all rules at once. Before, the rules were part of its start script: a machine added to the network, or another
  rule, needed a restart of the VPN server, and that waits for the master's maintenance window. Until then only a group with
  everything reached the new machine.
- cloud: with the network's accounts connected, Nextcloud may ask servers at private addresses. The accounts are one: Nextcloud 35
  refused to ask them, and *Login with accounts* ended at "Could not reach the OpenID Connect provider".

## 0.187.0 — a rebuilt control node keeps the network it got

- backup: a machine that was rebuilt brings its apps back from its backups by itself. The control node's own data came back
  that way too, from last night, over the network it had just got from its newest network backup or from a controller: settings
  changed since went back, and SSH host keys of the lost machine returned. It is left alone now while it holds a network
  (`not_over` in a module's `backup`); by hand, `kiwi-stack restore control` brings it back as before.

## 0.186.0 — a lost backup server gets its backups back by itself

- backup-server: one that is installed anew and still empty asks its offsite copy once, and gets back every repository it holds.
  Then the machine restores its own apps from them. Before, a person had to know a command for it, and a network with a single
  machine at home had its data nowhere else. When the other place does not answer, it is asked again every ten minutes. A
  backup server that has a repository already is not asked.

## 0.185.0 — Nextcloud gets its apps, whenever the app store answers

- A new Nextcloud asks the app store for its apps once, in its first minute. When the store did not answer then, calendar, contacts,
  notes, tasks, Deck and Office were missing for good, and Client Push started anew every fifteen seconds. Its
  installation waits for the store now, two minutes at most, and `kn-cloud-apps.service` fetches what is missing after
  a start. An app its admin removed stays removed.

## 0.184.0 — ten more containers say whether they are well

- Tor, the relay for calls (coturn), SFTP, Tika, BTCPay with its Bitcoin node and NBXplorer, the local AI (llama.cpp and
  Studio) and a linked network's DNS have a health check: an apply waits until they answer, the pages show one that
  does not, and an update that leaves one unwell goes back where that is safe.

## 0.183.0 — containers of your own on a gateway reach the Internet

- gateway: a container on any network but the stack's (one of your own in Portainer, a plain `podman run`) got no answer
  from outside: answers came in on the LAN card, and the gateway sent them into the VPN. Devices at home go through the
  VPN as before.

## 0.182.0 — a new Nextcloud installs itself again

- cloud: a new Nextcloud failed its first installation since 0.11.0 ("Cannot write into config directory") and then
  restarted for ever. The container engine made Nextcloud's config folder, as root, for the file kiwi-server mounts into
  it. It gets its owner before the installation now, and one that failed so starts over by itself. A Nextcloud that
  runs already was never affected.
- backup-server: the copy at another place works on a gateway (its container had no connection to the outside there), at
  an account that has no such folder yet (the first copy makes it), and at an SFTP server with a host certificate,
  as every machine of a kiwi network is.
- backup-server, accounts: what their helper containers print no longer lands in the machine's journal. With podman
  the outside account's password, in rclone's reversible form, and the accounts' reset links and client secrets did.

## 0.181.0 — "opens on the VPN only", said in words

- reverse-proxy: a page that an address rule refuses (the device is not on the VPN, or in a VPN group that may not open
  it) says so and what to do, instead of "403 Forbidden nginx". An app's own 403 passes as it is. A machine with names
  open to the Internet keeps the bare 403.

## 0.180.0 — every app in one line

- **Every module says in one short line what it does for a person** (`summary` in module.yaml, at most 60 characters):
  the lists people pick apps from showed the first sentence of the description, written for developers and cut.

## 0.179.0 — one machine for files and gateway

- **The node role has a preset `cloud-gateway`**: Nextcloud and Vaultwarden, and the home's DNS server and route through
  the VPN, on one machine. The first network of most homes has one machine, and it could be one or the other only.

## 0.178.0 — stateless apps may go back after a bad update

- **An update goes back only where nothing migrates.** kiwi-stack takes a container back to the image it had when
  the new one is not well only where it says `kiwi.update.go-back: "true"`. Those that keep no data a newer image
  could migrate say it: nginx, the VPN client, the VPN server with plain WireGuard (not wg-easy), the link DNS, the
  resolver in front of Pi-hole, Tor, the onion services, Tang, the moving address, the DHCP relay, netboot, the
  caches, TURN, the hub, SFTP, Paperless's Gotenberg and Tika, and ai with llama.cpp. Not Pi-hole (it migrates
  gravity.db and its config), not fail2ban (its ban database), not an app with a database or data of its own. A
  test lists them, so a new container is classified on purpose. Podman's units now carry compose labels (`Label=`).
  reverse-proxy 1.5.1, dns 1.4.1, vpn-client 1.1.3, vpn-server 1.6.1, tor 1.2.1, onion 1.1.1, tang 1.0.3, vip 1.1.1,
  dhcp-relay 1.2.1, netboot 1.0.1, cache 1.0.2, turn 1.0.1, hub 1.3.1, sftp 1.1.1, paperless 1.2.1, ai 1.2.1.

## 0.177.0 — a moving address that holds while any master answers

- vip 1.1.0 (keepalived image 2.3-kiwi4): **the moving address checks each master.** `check_ping` is a list:
  with two masters in use kiwi-server fills in each one's VPN address, the first one first, and the route check
  passes while one of them answers (the image's check-ping.sh, one address a ping). iputils' ping took a second
  address as a hop of a source route, so two addresses always failed. One address, as fleets set it, stays one.
- mesh 0.3.1: **the WireGuard interfaces take the tunnels' MTU.** mesh.sh ignored the config's `MTU` line, so
  kiwi-mesh-* ran at 1420 rather than the network's wg_mtu (1376). Each interface's .network file now sets
  `MTUBytes`: the config's MTU, else wg_mtu; `networkctl reconfigure` sets it on an interface that is there.

## 0.176.0 — a gateway with mesh, DNS with every master

- dns 1.4.0: **a node's Pi-hole asks every master in use.** With two masters (the mesh app) the resolver in front
  of Pi-hole forwards to both in order, with its health check, then to the fallbacks; dnsmasq lists both for the
  network's names and a partner's. The second master's address sits where the first one's sits in its own range.
  With one master the order is as before. The network's names are kept 30 s by those who asked (`local-ttl=30`).
  No `use-stale-cache` line: Pi-hole 2026.11.0 writes it itself (`dns.cache.optimizer`, 3600 s), and a second one
  stopped its DNS (illegal repeated keyword).
- gateway 1.2.0, mesh 0.3.0: **the gateway works with the mesh app** (two masters in use). It no longer pulls in
  vpn-client; it needs vpn-client or mesh, and is refused with neither. With mesh, the LAN goes through the machine's
  own WireGuard: each master's VPN subnet through its interface, the Internet through the first master's, from the
  machine's address there (masquerade), the MSS clamped on the machine. When the first master does not answer, the
  watch moves the LAN's Internet to the second, and back. mesh.sh gives each peer 0.0.0.0/0 on a gateway and puts
  the LAN's routes into the gateway's table 128 only: the machine's own Internet stays on its line. With vpn-client
  the gateway is as before.

## 0.175.0 — no daily VPN restart on the own master

- **No daily VPN restart on a node whose tunnel goes to the network's own master** (backlog 76, the research of
  13 Dec 2026, the owner's yes): `daily_vpn_restart` is empty by default there; with a VPN provider it stays
  07:00, for a fresh exit address. A time set on the machine still counts. kiwi-stack 0.9.60 removes the timer
  that was there.

## 0.174.0 — more images pinned

- ai 1.2.0: **the AI's images are pinned** (backlog 85): llama.cpp's server by its build `b13235` (plain, Vulkan,
  CUDA), Unsloth Studio by the digest its tag has today. They no longer change under a running machine; the
  defaults move with kiwi-modules releases.
- nostr-relay 1.2.0: **the relay has a health check** (backlog 11): strfry answers on its port, asked once a minute.
  The image Kiwi builds has python3 for it; another image without python3 gets no check.

- **More built-in apps have pinned images** (backlog 7): Nextcloud AIO `20261202_125732` (cloud 2.3.0), Transmission
  `4.1.5-r0-ls374` and JDownloader `v26.12.1` (downloader 1.3.0), Firefox Sync `0.25.2` (firefox-sync 1.2.0),
  Paperless `3.6.0` (paperless 1.2.0), Portainer `2.45.5`, the version `lts` points at today (portainer 1.1.0);
  Armory and jmcombs/sftp, which have no version tags, by their digest (hub 1.3.0, sftp 1.1.0).
  Vaultwarden still follows `latest-alpine` and the ten game servers follow `latest`, `official-latest` or `stable`,
  so an image update can bring a new version without a kiwi-modules release.
- **A weekly check for newer images** (`.github/workflows/image-pins.yml`, Mondays): `tools/image-pins.py` asks the
  registries (skopeo, reading only) whether a pin has a newer version of the same shape or a digest moved, and keeps
  one issue "Newer images to pin" up to date; it closes it when all pins are the newest. Nothing is changed by it.

- **The spine's images are pinned** (backlog 7, his yes of 13 Dec 2026): Pi-hole `2026.11.0` (dns 1.3.0), certbot
  `v5.11.0` (reverse-proxy 1.5.0), dhcphelper `2026.12.02` (dhcp-relay 1.2.0) and Tor `0.4.9.18` (tor 1.2.0,
  onion 1.1.0) instead of `latest` or no tag. A new upstream release no longer reaches a machine by surprise at its
  next pull; the default moves with each kiwi-modules release, and Update network brings it. The LAN cache's mirror
  list carries the pinned tags too.
- **A spine container that stays unhealthy is killed and started again** on podman machines (backlog 11): nginx
  (reverse-proxy), Pi-hole (dns) and the VPN server (vpn-server 1.6.0) get `x-kiwi-health-on-failure: kill`, which
  becomes `HealthOnFailure=kill` in their quadlets, and systemd starts them again. Docker machines ignore the mark.

## 0.173.0 — controllers from the LAN

- control 1.4.0: **`controller_lans`**: networks from which a controller (Kiwi with its token) reaches the control
  node when the VPN is away (the research of 13 Dec 2026, B6). The proxy lets them in; the control app takes only a
  controller's token from there (kiwi-server 2.355.0), never the page's login. Empty unless set.

## 0.172.0 — the Tang gate never empty while a name resolves

- vpn-server 1.5.1: **the Tang gate is never empty while a name resolves** (the review of 13 Dec 2026): the chain was
  flushed before `relay_names` were looked up, so for those seconds every 30 s a new connection met the DROP. The
  addresses are gathered first, then the chain is filled anew.

## 0.171.0 — a home's dynamic name opens the Tang gate

- vpn-server 1.5.0: **`relay_names`: a home's dynamic name opens the Tang gate** (the research of 13 Dec 2026). The
  gate in front of the Tang servers and port forwards on a master let through only the addresses WireGuard peers last
  came from; a home whose address changed in a power cut waited at boot with every machine locked, and none could
  open it. The names' addresses, looked up every 30 s, get through as well. Empty unless set.
- netboot: **a machine that no longer waits always says why**: its event is written before its files go (a look in
  between found it gone with no word; CI failed on it twice on 13 Dec 2026).

## 0.170.0 — the spine survives a greedy app, nginx logs cut in a flood

- reverse-proxy 1.4.3: **nginx's log files are cut when a flood makes them large** (the research of 13 Dec 2026):
  hourly, a file past 50 MB keeps its last 20,000 lines, in place (nginx appends on, fail2ban reads on). Before, they
  were emptied once a day only, and a master in RAM keeps them in memory.
- **The network's spine is the last the kernel stops** when memory runs out (the research of 13 Dec 2026): the VPN
  client, the VPN server, Pi-hole and nginx run with `oom_score_adj: -500` (podman: `--oom-score-adj`), so a greedy app
  goes first and the network stays reachable. No limit on any app, nothing refused.

## 0.169.0 — own names lead to the proxy, helper images kept, prune by the control node

- backup-server 1.4.0: **`prune_every`** (week, day or off; a week unless said): how often the control node prunes
  the server by its `keep_*` rules by itself (kiwi-server 2.350.0). Before, only a timer on a PC did.
- **The images a part's scripts run are the stack's** (the research of 13 Dec 2026): restic (backup), certbot (a
  reverse proxy with public names), rclone (backup-server's offsite copy) and Kanidm's tools (accounts) were pulled at
  first use, so a night's backup needed a registry, and a tight disk's prune took them again. A module names them in
  `helper_images:`; they are pulled at the apply and kept by the prune, as the containers' images.
- **A machine's own names lead to its proxy** (the research of 13 Dec 2026, seen on crumble): a master's own names
  pointed at 127.0.0.1 in its `/etc/hosts`, where nothing answers (its proxy lives in the WireGuard server's network
  and publishes 443 for public names only). Its services' names now lead to that container's address, or to the
  proxy's `listen` address when one is set; the machine's own name stays at 127.0.0.1.

## 0.168.0 — restores that wait for their server, copies of more images

- backup 1.3.1: **a backup server that does not answer is not "nothing stored"** (the research of 13 Dec 2026): a
  rebuilt machine whose server was away took the silence for an empty history, marked itself restored without
  restoring anything, and its next backup put its empty state on top. Now the restore stops before anything stops,
  names the server and is tried again; with several servers, one away stops it too (it could hold the freshest copy).
  The restore test says so instead of "nothing stored yet".
- **The copies of Docker Hub's images cover a master and the usual parts** (the research of 13 Dec 2026): Tor,
  Portainer, Vaultwarden, Kanidm, sftp, PostgreSQL, Valkey, coturn and PrivateBin join `images/mirror/images.txt`
  (Tor was on Docker Hub only, and a master in RAM pulls every image at every boot). The daily copy job now fails
  when a copy failed, so a mirror that goes stale is seen. A test keeps the core modules' images in the list.

## 0.167.0 — yearly snapshots for a company's records

- backup-server 1.3.0: `keep_yearly` (default 0), the years of snapshots kiwi-server's prune keeps: 10 for a company's
  books and records (GoBD, §147 AO).

## 0.166.0 — the VPN server without wg-easy, when a master asks for it

- vpn-server 1.4.0: `wg_easy` (on by default). Off, the master runs plain WireGuard: no wg-easy, no API, no web page
  (wg.<master>), no 51821. Its `wg0.conf` is kiwi-server's, rendered from the network's data
  (`secrets/wg-easy/<name>.conf`, the setting `server_config`); `run.sh` brings it up with the image's wg-quick and loads
  a changed one into the running interface (`wg syncconf`), so a new peer drops nobody and nothing restarts. `start.sh`
  stays wg0's PostUp. kiwi-server's docs/design/wireguard-plain.md (the owner, 12 Dec 2026).

## 0.165.0 — the control node's open store outlives an update

- quadlet: `x-kiwi-host-dirs`, host folders a container binds, made before each of its starts (`ExecStartPre`).

- control 1.3.0: the open secret store lives in the machine's memory (`/dev/shm/kn-control`, bound into the container
  as `KIWI_STORE_RAM`), made before each start of the container (`x-kiwi-host-dirs`, also after a reboot). An update or a restart of the container keeps
  it open; a reboot of the machine closes it. Before, every update closed it, and a closed control node refuses the
  machines' reports (the owner, 12 Dec 2026). Needs kiwi-server 2.342.

## 0.164.0 — the control node collects its finished SSH connections

- control 1.2.3: `init: true`. The control node's process was the container's first one, and the SSH connections that
  go on in the background (ControlPersist) became zombies when they ended, about a thousand a day, until the container
  could start no process (the lab, 12 Dec 2026: 2042 after three days, at podman's limit of 2048). The role installs
  catatonit on Debian for `init: true` already.

## 0.163.0 — a rebuilt machine that had backups waits for them

- backup 1.3.0: `had_backups` (filled in by kiwi-server: a backup of this machine succeeded once). A rebuilt
  machine that finds no backup of itself on any backup server then waits ("Rebuilt: waiting") instead of starting
  an empty history that the bring-back from the offsite copy would skip (the recovery audit, 9 Dec 2026, G2).

## 0.162.0 — the offsite copy never loses a repository by itself

- **backup-server 1.2.0: the copy at the other place never loses a repository by itself.** Before, the nightly
  `rclone sync` deleted at the other place every repository the store did not hold, so a backup server installed
  anew erased its offsite copy at 05:30 while (or before) `bring-back` brought it home. Now:
  - while the copy holds a repository this store has not, it is brought up to date without deleting anything there,
    and says which (`bring-back` brings them; `backup-offsite.sh forget NAME` for one gone on purpose);
  - a repository here that is another one than the copy's of that name (its `config` differs: a machine installed
    anew that began an empty one) is left out both ways: the copy keeps its history;
  - `bring-back` copies each repository into a hidden folder and gives it its name only when whole, and the nightly
    copy waits while it runs (one lock).

## 0.161.0 — backup-server reads its client list live

- **backup-server 1.1.0: a new backup client works within 30 seconds, with no restart.** Its list of clients
  (`htpasswd`) lies in a folder of its own (`PREFIX-backup-server/users/`), which the server mounts: rest-server reads
  the file again when it changes. Before, the file was mounted alone and kept the inode it had, so a new client was
  refused until the server restarted, which kiwi-server's engine held for the server's maintenance window. The
  change itself restarts the server once (its mount moves).

## 0.160.0 — netboot: reinstall a machine over the network

- **netboot: machines of the LAN install themselves from the network** (kiwi-server docs/design/local-first.md,
  2). A new module for a node: proxy DHCP and TFTP (dnsmasq) that answer the network boot (PXE) of a machine
  only while it waits for a reinstall, and HTTP and HTTPS servers on the LAN address that give each waiting
  machine its installer by its MAC address.
  - **Secure Boot stays on**: UEFI firmware gets its operating system's signed loaders by TFTP, shim (signed by
    Microsoft) and GRUB (signed by Fedora or Debian), which check the kernel: Fedora's out of Fedora CoreOS's own
    root file system (erofs-utils), Debian's from its netboot installer, checked by SHA256SUMS. BIOS firmware gets
    iPXE. Both fetch only public files over HTTP.
  - **A machine's own file over HTTPS only**: its Ignition or preseed (password hash, SSH keys, LUKS password) the
    installer itself fetches over HTTPS (`https_port`, 8443), the certificate checked against the network's CA,
    which kiwi-server issues for the node's LAN address (`tls_fullchain`, `tls_privkey`, `address`: Generated).
    It stays in RAM, goes only to the address whose MAC it is, and only once; then the machine starts from its
    disk. Without a certificate the app takes no installer with such a file.
  - **Pi-hole as the LAN's DHCP server**: on a machine whose Pi-hole hands out the leases (dns `dhcp_enabled`, with
    `dhcp-relay`), Pi-hole's own dnsmasq answers the network boot instead: the dns app adds the PXE lines and reads
    the waiting machines from a file the netboot app writes (`dhcp-hostsdir`); netboot then runs TFTP only. Before,
    netboot refused to share a machine with `dhcp-relay`.
  - `netboot.py lines`: what the app holds and whose installer went, for the machine agent's report (kiwi-server's
    control node then knows a machine took its installer).
  The installers' shared files are fetched once, checked against their checksums. Its image is `images/netboot`
  (ghcr.io/derlocke-ng/netboot). Tried in a lab on a VM host: a CoreOS VM with Secure Boot on (OVMF with
  Microsoft's keys) and an encrypted Debian VM with Secure Boot on installed themselves through shim and GRUB;
  machines that wait for nothing get no answer (`dhcp-ignore`).
  - After a review (8 Dec): a machine's own file is taken before it is sent, so a second request gets nothing
    (410), also one at the same time (four parallel GETs of live.ign all answered before; Debian's preseed went
    five times); a file that went only in part ends the wait. A machine waits a day at most, whatever time its
    installer names (none, NaN or infinite: refused). A new installer for a MAC that does not come takes the one
    before it with it. Why Pi-hole's `dhcp-no-override` for every answer is harmless is written beside it.
  - After a re-review: an installer that breaks off while its own file goes (a reset connection) ends the wait,
    with the event `broken`; before, the send's error skipped that, and the machine kept waiting for a file that
    never goes again. Where kiwi-server says the machine's kernel and podman take it (`noswap`, Generated), the
    RAM the installers wait in is never swapped out (tmpfs `noswap`; never with docker, which refuses it).

## 0.159.0 — The VPN server sets the host's route of the mesh at each start

- **The VPN server sets the host's route of the mesh at each of its starts.** On a master the proxy and DNS
  live in the VPN server's network namespace; restarted alone (by hand, after a crash, by an update) it took
  its stack network and the host's route of the mesh with it, and the master reached no machine of the mesh
  until the next start of the whole stack (lab, 8 Dec 2026: gate's own reports to the control node stopped).
  The quadlet of the container the host routes the mesh through (the VPN server on a master, the VPN client
  on a node) runs `kiwi-stack mesh-route` after each start (kiwi-stack 0.9.51). Only with the podman
  runtime and only on the mesh.

## 0.158.0 — A VPN group reaches of the master only what it was given

- **vpn-server: a group reaches of the master only what it was given.** Before, every group of the VPN reached
  every port that answers at the master's own addresses (its mesh address, its address on the stack network),
  not only DNS: Tor's SOCKS port, Jabber, NTP, Pi-hole's own page on 8081, a ring on the master. Now each group
  gets the answers to what the master starts, the names (DNS, 53) and ping; Tor's SOCKS port when it may use
  the internet; Jabber on the master (5222, 5223) when it has every app or every node, as before; the admin
  pages (51821, 80, 443 and Pi-hole's page) with `admin`; the rest only when its reach gives the master: `all`,
  its name, an address or range that holds its mesh address, or one port (`NAME:5222`, TCP). The rest is
  dropped. `kiwi-join`, kiwi-server's group of the phones' one-time VPN peers (internet off), gets the names
  and ping only. Nodes and devices outside every group are untouched. Tried with the rendered rules in
  throwaway network namespaces (a test) and on a lab master: probes from devices in three groups.

## 0.157.0 — Titles and help follow the word list

- **Titles and help follow the word list** (kiwi-server's naming round of 8 Dec 2026): titles say what runs, in
  the standard term — *DNS server (Pi-hole)*, *Reverse proxy (nginx)*, *Tang server (NBDE)*, *Virtual IP (VRRP)*,
  *Onion services (Tor)*, *Tor SOCKS proxy*, *VPN client (gluetun)*, *VPN server (wg-easy)*, *Backup (restic)*,
  *Backup server (restic)*, *Package and image cache*, *WireGuard interfaces*, *Control node (kiwi-server)*,
  *Hub (kiwi-framework)*, *Nostr relay (strfry)*, *XMPP (ejabberd)*, *Downloads (Transmission, JDownloader)*,
  *Portainer*, *Pastebin (PrivateBin)*, *fail2ban*, *Gateway (policy routing)*, *BTCPay Server*,
  *Local AI (llama.cpp)*. Labels are the word itself (*Host name*, *Data directory*, *Listen address*,
  *Account group*, *Registration*, *Offsite URL*…); help says app for what runs on a machine, VPN for the mesh,
  network for the fleet, Tang server for a ring, onion service for a hidden service, linked network for a partner.
  Module names, setting keys, outputs and files stay as they are. The login labels follow the titles (*DNS server
  (Pi-hole)*, *Portainer*, *VPN server (wg-easy)*, *BTCPay Server*, *XMPP (ejabberd)*).

## 0.156.0 — mesh: the old route into the VPN client goes

- **mesh: a machine moved from vpn-client to the mesh part loses the old route into the VPN client.** Its
  stack now says the mesh range with no container to route it through, so kiwi-stack takes the route away
  (lab, 8 Dec 2026: the control node kept "via 172.128.0.2 dev podman1" and was out of reach through the
  first master).

## 0.155.0 — mesh: a node's address from its first master's config

- **mesh: a node's address comes from its first master's config**, as vpn-client's did. A control node moved
  from vpn-client to the mesh part (two masters) failed validate for a missing `vpn_ip` (lab, 8 Dec 2026).

## 0.154.0 — an empty part's restore test is untested, not failed

- **backup: an empty part's restore test is untested, not failed.** A Pastebin nobody used yet has a copy
  with no files; the weekly test called that a failure (lab, 8 Dec 2026), a false alarm every week. When
  the copy holds no bytes at all, the result is untested, with the reason; files a copy holds that do not
  come back stay a failure.

## 0.153.0 — TLS after BSI, Nextcloud for a company, restore tests, how long logs with addresses are kept

- **A security policy, an SBOM with every release, and a weekly image scan** (proposal 10 of kiwi-server's
  docs/design/compliance.md, the basics of the EU Cyber Resilience Act). `SECURITY.md` says how to report a
  vulnerability privately, how fast the answer and the fix come, that only the newest release gets fixes, and
  how fixes are announced. `.github/workflows/sbom.yml` attaches CycloneDX SBOMs made by Syft to each release:
  one of the tree, and one of each of this repository's own images (tang, strfry, ejabberd, keepalived) at the
  tag the modules use. `.github/workflows/image-scan.yml` scans those images with Trivy every Monday and after
  an image is pushed; it only reports, to the run's summary and the Security tab. New actions are pinned to
  commits. The changelog test now skips this "Unreleased" heading.
- **reverse-proxy: a TLS profile after BSI TR-02102-2** (`tls_profile: bsi`; the default `standard`
  renders the config of before, byte for byte). For every site of the machine: TLS 1.2 and 1.3, AES-GCM
  only (no ChaCha20, no CBC, no RSA key exchange), the groups the TR lists (secp256r1/384r1/521r1,
  Brainpool, ffdhe3072/4096) after the hybrids with ML-KEM it means to recommend (SecP256r1MLKEM768,
  SecP384r1MLKEM1024), signatures with PSS or ECDSA (no PKCS#1 v1.5), the server's order first. Not
  X25519, which the TR does not list: a browser that pairs ML-KEM only with X25519 uses a classical curve
  alone then. Checked with `nginx -t` and handshakes against `nginx:1-alpine` (nginx 1.31.9, OpenSSL 3.5.9).
- **cloud: Nextcloud for a company** (kiwi-server's `docs/design/compliance.md`, proposal 7; GoBD
  Rz. 107–111 and 134, GDPR Art. 5). `company: true` keeps the audit log (`admin_audit`) on and
  written at every log level, keeps every file version and every deleted file 3650 days, the activity
  90 days, rotates `nextcloud.log` and `audit.log` at 100 MB, and leaves end-to-end encryption out: a
  new Nextcloud never gets the app, one that has it loses it only when it is sure that nobody keeps a
  key in it. `audit_log`, `versions_keep_days`, `trash_keep_days`, `activity_keep_days` and
  `log_rotate_mb` change one value each, with or without `company`. `kn-cloud-retention.service` sets
  them after every start of the stack and writes only what differs. Without these settings nothing
  changes: no unit, the same files. Known gaps: deleted files wait out their days, but Nextcloud's
  space rule for versions is not stopped by any number of days. For a person with a quota it deletes
  the oldest versions (all but the newest two of a file) when they take more than half of the free
  quota, so the days hold for people without a quota or with room to spare. Nextcloud keeps one
  rotated log (`audit.log.1`): what is rotated twice between two backups is lost.
- **cloud: the audit log is rotated where it is written.** Nextcloud rotates `audit.log` by the
  app's own setting, the AIO containers write it by the system's; with the audit log setting on,
  the two are the same.
- **cloud: one writer of Nextcloud's config.php at a time.** occ writes the whole file from what it
  read when it started, so two units setting values at once lose one of them.
  `kn-cloud-retention.service` and `kn-cloud-accounts.service` take turns (`flock` on
  `/run/kn-cloud-config.lock`).
- **backup: restore tests that run by themselves** (`backup.restore_test: weekly`; the default
  `off` changes nothing). Once a week one part's newest copy is restored into a scratch folder of its
  own under `/var/tmp`, checked and deleted. The part's own data is never touched and nothing stops.
  The test checks that restic read every file back, that as many bytes came back as the copy holds,
  that the copy is not empty, and that a part's database dump (`pg_dumpall.sql`) is whole: its last
  line says it is complete. The machine keeps a twentieth of its disk free for its own work (at least
  1 GiB, at most 10 GiB). A part that does not fit is read through with `restic dump` and not written;
  a database part that does not fit is noted as not tested, which is no failure. restic's own lock is
  taken, so a prune from home waits for the test. The parts take turns, the one tested longest ago
  first; one that failed is tried again the next day. A test holds the backup's lock from start to
  end: it runs only after the machine's first backup of its own (a rebuilt machine restores first, a
  master in RAM never tests at boot), waits up to six hours for a backup or a restore that runs, and
  is stopped by one that starts (a test started by hand is not; the backup then says so). A test that
  missed its turn so is noted in `kiwi/backup/restore-test.missed`. A stopped test's scratch folder
  goes at once (`ExecStopPost`, 30 minutes to delete a big one), and leftovers go first thing at the
  next test. Each part's last result is a line in `kiwi/backup/restore-test`, with counts and fixed
  words and without a file's name, for kiwi-server's recovery report. `kn-backup-test.timer` asks every
  day, two hours after the backup; `backup.sh test-due` decides. By hand: `kiwi/backup.sh restore-test
  [PART]`. Module version 1.2.0. GDPR Art. 32(1)(d), BSI CON.3 (kiwi-server's
  `docs/design/compliance.md`, proposal 4).
- An enum setting takes an unquoted `off`, `on`, `no` or `yes`, which YAML reads as false or true, as
  the option it was written as.
- **How long logs with addresses are kept, in days** (kiwi-server's `privacy:` setting, proposal 1 of
  its design `docs/design/compliance.md`). Three new settings, which kiwi-server fills in; `0` is the
  default and keeps every log as before.
  - `dns.query_days`: Pi-hole's query log (`FTLCONF_database_maxDBdays`) and its table of devices
    (`FTLCONF_database_network_expire`). Under 6 days its text log (`pihole.log`, kept about six days by
    Pi-hole's own rotation) is not written either: no queries (`FTLCONF_dns_queryLogging=false`) and,
    with DHCP on, no leases (`quiet-dhcp`, `quiet-dhcp6`, `quiet-ra`). An `FTLCONF_` of the same name in
    `extra_env` wins.
  - `reverse-proxy.logs_days`: nginx's log files on a machine with public sites. A script,
    `kiwi/nginx-logs.sh`, shifts the daily copies and deletes the ones older than the days set, also
    those left from a longer setting; `0` keeps today's file and yesterday's copy, as before.
  - `fail2ban.logs_days`: what fail2ban remembers of banned addresses (`dbpurgeage` in
    `fail2ban.d/kiwi.local`) and its own log, turned over daily instead of weekly (an init script
    writes the container's logrotate file and deletes copies older than the days set). fail2ban's purge
    keeps an address these days plus three times its last ban; one banned for good (-1) stays.
  - **Rendered for every machine, also one that never sets it:** when the days are taken away again,
    the copies they left are deleted. `<prefix>-nginx-logs.service` (machines with public sites) gets an
    `ExecStartPre` that deletes nginx's copies older than yesterday's, and fail2ban's `51-kiwi-files`
    deletes copies of its log beyond the image's seven (a restart of fail2ban at the next apply). Where
    the days were never set there are no such copies: nothing else changes.
  The journal of each machine is kiwi-server's to limit; with podman it holds the containers' output too.

## 0.152.2 — fail2ban reads Nextcloud's log where it is

- **cloud: fail2ban reads Nextcloud's log where it is.** The jail followed `/mnt/ncdata/nextcloud.log`;
  Nextcloud AIO writes `/var/www/html/data/nextcloud.log` (its entrypoint sets `logfile` there), so no
  wrong login was ever seen.

## 0.152.1 — the timeout that works

- **vpn-server: an unanswered UDP flow is forgotten after 3 s** (`kn-wg-conntrack.service` sets
  `net.netfilter.nf_conntrack_udp_timeout` to 3; answered flows keep 120 s). 0.152.0's nftables
  `ct timeout` for the WireGuard port did not attach on the lab's Debian 13 master: a new flow still got
  30 s. With the setting, a desktop whose tries had been tracked without the forward reached the
  master again 20 s later. The nftables file of 0.152.0 is gone.

## 0.152.0 — a master's VPN server is heard again at once after a restart

- **vpn-server: a WireGuard try that got no answer is forgotten after 2 s** (`kn-wg-conntrack.service`, an
  nftables table `kiwi_wg_ct` for the WireGuard port and the federation's). While the VPN server's container
  was stopped, peers kept trying; their tries were tracked without the forward to the container and, renewed
  every few seconds, never expired: the master no longer heard that peer after it ran again. In the lab a
  desktop came back after 10 s with it, not at all in 3 minutes without. Answered flows keep their times.

## 0.151.0 — a master started again has its nodes back at once

- **mesh: a packet to each master every 10 s** (`kn-mesh-watch.service`). A node behind a NAT sent
  keepalives only, which do not make WireGuard shake hands anew: a master whose VPN server started
  again got the node back only at its next key renewal, more than a minute later in the lab. Now
  within about 25 s. The ranges are read from the interfaces' routes.

## 0.150.0 — the mesh part: the machine's own WireGuard to each master

- **mesh: a node's place on each master in use by the kernel's WireGuard** (kiwi-server's design
  "two masters, both in use"). `kiwi/mesh.sh` writes systemd-networkd files per master
  (`kiwi-mesh-a`, `kiwi-mesh-b`): the key and preshared key in files of their own, AllowedIPs and
  the route only that master's range, from the machine's address there, so its own Internet stays
  as it is; NetworkManager leaves the interfaces alone. `kn-mesh.service` runs it before the stack.
  The ranges and the second master's config come from kiwi-server. Tried in its lab: a site on the
  node reached by name through either master while the other was off.

## 0.149.0 — game servers pause, the download station is kept, databases are dumped

- **games: the servers pause while their worlds are read**, so a save in progress is never copied
  half-written. A restore of a part whose folders have all moved from one kind of snapshot to the
  other falls back to the older kind (worlds were read with the servers running before).
- **downloader: a backup.** Transmission's and JDownloader's own folders always; the download
  folder with `backup_downloads: true` (off: downloads can be large). The incomplete folder,
  `*.part` files and JDownloader's logs and tmp stay out.
- **backup: `before:` commands**, once per run before anything is read; one that fails marks the
  run as failed (retried), the part's files are still stored. `dump_postgres CONTAINER` writes a
  `pg_dumpall` (plain SQL, 0600) into the part's folder in the same snapshot: cloud, immich,
  paperless, firefox-sync and btcpay use it, so a restore survives a PostgreSQL major version.

## 0.148.0 — a named master with a standby

- **vpn-client: the switch to the standby reaches the VPN client of a node whose master is named.**
  The client reads `wg0.resolved.conf` there; the switch wrote `wg0.conf` only and restarted the
  client, which stayed on the master's address. Now kiwi-stack (0.9.48) writes the resolved config
  from it and restarts the client.

## 0.147.0 — a restore that empties nothing; backups that hold everything of a part

- **backup: a restore puts back only what the snapshot holds.** A folder a part has had since the
  snapshot (a Nextcloud share added later, a sign-up page's folder) was mounted with the others,
  and `restic restore --delete` emptied it. Now it is left as it is and named; a snapshot that
  holds none of a part's folders, or whose contents cannot be read, puts nothing back and says why.
- **accounts and xmpp: the sign-up page's folder is in their backup** (the invite codes given out,
  the requests waiting, its key to Kanidm).
- **sftp: its own folder is in its backup** when it has no `sftp_dir` and no download station.

## 0.146.0 — a machine may fetch its pieces; a master that is named

- **control: `/api/pieces/` is open to machines as `/api/report` is.** kiwi-server's engine lets
  a machine fetch what it should run from the control node. The request is signed with the
  machine's own key, the answer too, and the secrets among it are sealed for that machine, so
  the proxy needs no login and no address rule for it. Without the rule the control node's own
  proxy answered 403.
- **vpn-client: `endpoint_named`.** gluetun takes only an address for the master in its
  WireGuard config; with a name (a dynamic DNS name) a node's VPN client ended at once. For a
  node whose client config names its master, kiwi-server sets `endpoint_named`, and the VPN
  client mounts `wg0.resolved.conf`, which kiwi-stack 0.9.47 writes on the machine with the
  name's address and keeps current. Without the setting nothing changes.

## 0.145.0 — a part that is off keeps its settings; a partner's values are quoted

- **A module that is off keeps its settings.** A block for a module that is not in `modules:` was
  an error ("module paste is not enabled here; add it to modules:"). A settings form that
  switches a part off saves the list without it and leaves its settings: the file was refused,
  so a part with a setting of its own could not be switched off. The settings now wait:
  nothing of the module is rendered, and switched on again it has them. `host.waiting` names
  such modules. A key that is no module's is an error as before.
- **vpn-server**: a partner's values (its endpoint, link key, mesh, the addresses it comes from)
  are quoted wherever they stand in a command of the start script; a partner's name stays on its
  comment line. They come from the partner's card, from someone else, and the endpoint stood in
  the `wg set` line as it was written. A value of the usual form renders as before.
- **vpn-server, dns**: a partner whose name, endpoint, public_key, mesh, domain or dns holds a
  character that is not its own is refused before anything is rendered.
- A template test `whole`: the whole value matches and nothing follows it (`match` with a
  pattern ending in `$` lets a line break at the end through).

## 0.144.0 — the network's accounts log in to its managed computers

- **accounts**: Kanidm gets the groups `computers` (who may log in to the network's managed
  computers) and `admins` with Unix attributes; a login there takes the person's password (a
  passkey does not reach a login screen). `accounts.sh desktop NAME on|off` lets a person log in
  there; making someone an admin gives them a Unix account too (sudo on those computers). The
  computers themselves are set up by kiwi-server's client agent (kanidm-unixd), 2.332.0.

## 0.143.0 — everything of a person's computer through the control page

- **control**: every path under `/api/client/` is open to every VPN group and to home, as
  `/api/client-report` is: kiwi-server's client agent (docs/design/clients.md) reports, fetches
  its profile (the network's CA, its VPN) and joins there, each request signed with its key or
  holding a one-time code.

## 0.142.0 — the lean AI answers to the fleet's model name

- **ai** (1.1.1, engine llama): llama.cpp lists a model by the quant at the end of its file's
  name, in capitals: `user/model:UD-Q4_K_S` as `user/model:Q4_K_S`, `q8_0` as `Q8_0`. A request
  with the fleet's own name found no model, and kiwi-server loaded the first one in the list
  instead (on lemonaide an audio model it could not load, 28 Nov 2026). `models.ini` now gives
  such a model the fleet's name as an alias: both names work, and `/v1/models` shows the
  fleet's under `aliases`. Tried with llama.cpp's own image: a model named `…:UD-Q4_K_XL`
  answers by that name and by `…:Q4_K_XL`, and its `UD-` file is the one downloaded.

## 0.141.0 — a person's computer reports to the control node

- **control**: `/api/client-report` is open to every VPN group, as `/api/report` is: a person's
  computer (kiwi-server's client agent, docs/design/clients.md) reports there, signed with its
  own key, also from a group without the admin pages, like a pentest system's.

## 0.140.0 — a new site no longer restarts Pi-hole

- **dns**: the fleet's names are a hosts file of their own (`kn-pihole/names/kiwi.hosts`, at
  `/etc/kiwi-names` in the container) that dnsmasq watches. A new or removed site rewrites the
  file, and the running Pi-hole reads it again within a second. Before, the names went in as
  `FTLCONF_dns_hosts`, and every such change restarted Pi-hole on every DNS machine of the
  network: a moment without names for the whole home. The first apply with this release
  restarts Pi-hole once (its settings change); the names it had from the variable go with it.
  Pi-hole's admin page no longer lists them under "Local DNS records".
- **module.yaml**: an output can say `live: true`: its part reads the file again by itself, so
  kiwi-stack (0.9.46, `KS_STACK_LIVE`) restarts nothing when it changes. The names of parts
  that can move (`kn-pihole/moving/kiwi.hosts`) are marked so too.
- Tried by hand in a Pi-hole 6 container: the file replaced and the file changed in place were
  both read at once, a removed name was gone, and the names of the old variable did not stay
  in `pihole.toml` once it was left out.

## 0.139.0 — the moving address stays when both machines see the same fault

- **vip** (keepalived image 2.3-kiwi3): a check that fails (the Pi-hole here answers no name;
  the master does not answer through this machine) no longer puts the machine into FAULT. It
  lowers its priority by more than the pair's gap, so the other machine takes the address, as
  before. When both fail the same check at the same moment, the one that holds the address
  keeps it. Until now both gave it up: when the master's VPN server restarted (28 Nov 2026),
  both gateways lost their route to it in the same second and the home had neither DNS nor a
  gateway for 17 seconds, though both Pi-holes answered all the time. The image's pair test
  shows both cases (images/keepalived/test-pair.sh). The vip container restarts once with the
  apply.

## 0.138.0 — the lean AI says when it left the card

- **ai** 1.1.0, `engine: llama` with a graphics card: llama.cpp plans where a model goes and
  leaves 1024 MiB of the card free for other programs. On a card another program holds, a
  model then went to the processor without a word (lemonaide beside Studio, 28 Nov 2026: 210
  tokens/s instead of 436). New setting `ai.card_free_mb` (default 1024, llama.cpp's own):
  less, like 256, lets a small model onto such a card. And the log of `kn-ai` now says where
  each model went: "offloaded 19/19 layers to GPU", or 0 of them for the processor (one step
  more detail in llama.cpp's log, about 30 lines more per request, no request's text). Tried
  on lemonaide beside Studio with both values. The AI container of a lean machine restarts
  once with the apply that brings it.

## 0.137.0 — three quieter logs

Found by reading the machines' own logs of a day (28 Nov 2026).

- **downloader**: Transmission shares the VPN client's network, where no router answers a
  request to open a port, and it went on asking every eight seconds: two lines in the machine's
  log each time, twenty thousand a day. Its setting for that is switched off before it starts
  (a small script the image runs, `kiwi/transmission/10-kiwi.sh`). Transmission restarts once.
- **control**: a machine's report is bigger than nginx keeps in memory, so each one went
  through a file on the disk, with a warning in the log, three a minute. The reports' address
  keeps up to 256 kB in memory.
- **tang**: a ring's health check asks every five minutes, not every minute. tang writes each
  request into the log as an error line.

## 0.136.1 — the changelog of 0.134.0 put right

- Words only. The entry of 0.134.0 and a comment in the vpn-client's template said the nodes'
  tunnels were set up anew on 27 Nov 2026 because the master's way out was away. The logs say
  otherwise: the provider renumbered the home's Internet line. Both texts are corrected. The
  comment also lies in the compose file on a machine: that file changes with the next apply,
  and nothing restarts.

## 0.136.0 — the log says who woke a sleeping game server

- **games** 1.5.0: when a sleeping server wakes, the sleep service's log names where the knock
  came from: an address at home or on the VPN, or "outside the home, through the master" for
  what the master hands on (`journalctl -u kn-games-sleep`). A public server on a well-known
  port is knocked on by the Internet's scanners all day and hardly sleeps (seen on a public
  Minecraft server, 28 Nov 2026); until now the log only said "a player knocked".

## 0.135.0 — the accounts are asked before their new config is written

- **accounts**: a `preflight` with Kanidm's own config test (`kanidmd configtest`), asked on the
  machine before an apply writes anything (kiwi-stack 0.9.42, which runs a program directly
  where an image has no shell: `run: "exec PROGRAM ARGS"`). A Kanidm that does not start means
  no sign-in at any service that uses the accounts.

## 0.134.0 — a node's tunnel stays up when its check of the Internet fails

- **vpn-client** with one fixed server (`vpn_provider: custom`, a node's tunnel to its master):
  gluetun no longer sets the tunnel up anew when its own check fails (`HEALTH_RESTART_VPN=off`).
  That check asks names on the Internet through the tunnel, and a failed one set the tunnel up
  anew every six seconds, cutting everything that used it. A tunnel set up anew reaches the
  same server with the same keys: nothing was gained. Seen on 27 Nov 2026, when the provider
  renumbered a home's Internet line at 03:01: six machines set their tunnels up anew 76 times
  each; the line was back at 03:09, the mesh only at 03:14, and the master's backup of that
  night failed at its first try. (Corrected in 0.136.1: this entry first named the master's way
  out as the cause of that night.) The same happens when only the master's way out is away and
  the mesh itself is fine. Tried on two machines with the way to the Internet cut inside the
  tunnel: before, 23 restarts in a minute and the mesh broke off; now none, and 230 of 230
  pings to the master answered. `extra_env: {HEALTH_RESTART_VPN: "on"}` brings the old
  behaviour back. The container restarts once with the apply.

## 0.133.0 — Satisfactory's game lies outside the backup

- **games** 1.4.0, Satisfactory: the image keeps the game inside its one folder (`/config`),
  and so it went into every backup. Now `/config/gamefiles` is a folder of its own,
  `kn-games-files/<server>/gamefiles`, as for the other games. A server that exists downloads
  the game once more at its next start, or move `kn-games/<server>/config/gamefiles` there
  before the apply. Its health check is the server's own answer on its API port.

## 0.132.0 — Minecraft servers and Firefox Sync say whether they work

- **games** 1.3.0: a game of the catalog may name `health`, a command in its image that ends
  with 0 while the server takes players. Minecraft (Java) has it (`mc-health`). A server asleep
  is not asked; one that still loads its mods is not counted for fifteen minutes.
- **firefox-sync**: the sync server's own heartbeat as its health check.

## 0.131.0 — the accounts and the sign-up pages say whether they work

- A health check for **accounts**: Kanidm's own (`kanidmd scripting healthcheck`; Kanidm 1.12
  moved it there from `kanidmd healthcheck`), run directly, as the image has no shell. And for
  the sign-up pages of **accounts** and **xmpp** (their `/join/healthz`). Tried in the running
  containers, then applied on two machines: healthy.

## 0.130.0 — a modded Minecraft has a place for its server pack; three more health checks

- **games** 1.2.0: the catalog's Minecraft (Java) mounts
  `<docker folder>/kn-games-files/<server>/modpacks` at `/modpacks`. A modded server names its
  pack there: `env: {TYPE: NEOFORGE, VERSION: "1.21.1", GENERIC_PACK: /modpacks/pack.zip}`. A
  server of an older setup that ran the same image with `data` and `modpacks` beside each other
  is taken over by moving the two folders (kiwi-server's tests/drills/minecraft-takeover.sh).
  Minecraft servers restart once with the apply that brings this.
- A health check for **xmpp** (both servers: they take clients' connections), **hub** and
  **opencloud** (their pages answer). Tried in the running containers first.

## 0.129.0 — health checks for the caches and five more services

- A health check for **cache** (each registry cache, the package cache, the file cache),
  **downloader** (Transmission), the databases of **firefox-sync** and **btcpay**, the learning
  part of **immich** and the converter of **paperless** (Gotenberg). Each command was tried in
  the running containers first. These containers restart once with the apply that brings them.

## 0.128.0 — thirteen parts say whether they work

- A health check for the services of **reverse-proxy**, **dns** (Pi-hole), **vault**,
  **fail2ban**, **backup-server**, **vpn-server**, **control** (the page and the public pages),
  **tang** (every ring), **git**, **paste**, **authenticator**, **immich** (server, database,
  cache) and **paperless** (server, database, cache). Podman does not take over the check an
  image brings: on the machines of one network 88 of 107 containers had none, so the status,
  the runbook and a careful apply saw "running" and no more. Each command was tried in the
  running containers first. Nothing acts on an unhealthy service by itself; it is named.
  These containers restart once with the apply that brings the checks.

## 0.127.0 — the proxy is asked before its new config is written

- **module.yaml `preflight`**: a list of `{service, run}`. Before an apply writes the stack,
  kiwi-stack (0.9.40) runs the command in a throwaway container made like the service's new
  one, with the new files; a command that fails stops the apply while everything on the machine
  is as before. In the bundle: `KS_STACK_CHECKS`.
- **reverse-proxy** 1.4.0 asks `nginx -t`. An nginx that refused its config was found until now
  when it did not start again, with every site of the machine gone. With public names its start
  script answers (`KIWI_CHECK`), after the stand-in certificates it also makes at a real start.

## 0.126.3 — the golden bundle's list of folders

- Tests only: the golden bundle's `meta.txt` lacked the folder `kiwi`, which the cloud module's
  new script (0.126.1) brought. kiwi-server compares that line too.

## 0.126.2 — an apply of the machine with the accounts no longer waits two minutes

- **accounts**: the setup that runs with every apply waited for Kanidm with `kanidmd healthcheck`,
  a command Kanidm 1.12 no longer has. The wait never ended early: two minutes at every apply of
  that machine, 139 of 177 seconds on quince. It asks Kanidm's status page now
  (`https://<its address>:8443/status`) and goes on as soon as it answers.

## 0.126.1 — Talk forgets a name the Nextcloud no longer has

- **cloud**: after a change of its name (`nc_hostname`, or data taken over from an installation
  under another name) Talk kept the old signalling, STUN and TURN servers beside the new ones,
  the old ones first, so a call tried a server that is gone. With `talk: true` a unit
  (`kn-cloud-talk.service`) takes out, after every start of the stack, what is not under the
  Nextcloud's present name. Found when a v1 Nextcloud's data was taken over in a rehearsal.

## 0.126.0 — the local AI: one Top-K for every request

- **ai**: `top_k` fixes Studio's Top-K for every request, whatever the page or a program asks
  (`UNSLOTH_SAMPLING_TOP_K`). 0, the default, fixes nothing. Studio runs a model it has no preset
  for without a limit, and the sampling then holds the card back. Tried on an RX 9070 XT with
  `top_k: 20`: a request without Top-K writes 47.4 tokens per second instead of 44.8
  (Tiel-Coder 35B `UD-Q4_K_S`), and 127 instead of 91 with the quant that fits the card whole
  (`UD-Q2_K_XL`); a request that asks for Top-K 0 is as fast.

## 0.125.0 — a lean local AI

- **ai**: `engine: llama` runs llama.cpp's server alone in place of Unsloth Studio: the same API
  and a small chat page, from an image under 1 GB, for a machine with a small graphics chip or
  none. `gpu` takes `vulkan` (any chip with a Vulkan driver, `/dev/dri` goes into the container;
  `amd` means the same here) and `none` (the processor alone); `nvidia` takes the CUDA image.
  `models` names them as on Hugging Face (`user/model:quant`): the first is loaded at the start,
  another with the request that names it, one in memory at a time. A model nobody asked for
  `idle_minutes` (10) leaves the memory and comes back with the next request. `context` and
  `threads` bound what it takes. Its key comes from the fleet's seed (`api_key`) and is among the
  logins. llama.cpp's tools, agent mode, MCP proxy and tunnel stay off. The models are kept where
  Studio keeps them, in Hugging Face's layout. A machine with Studio renders as before.
  Tried: a 270M model on a Debian node's processor (key, page, API, sleep and wake through the
  reverse proxy); the Vulkan image under Podman with SELinux on a Radeon RX 9070 XT; on a
  Ryzen 7 PRO 5750G's graphics chip a 4B model writes 17 tokens per second, an 8B one 9.5.
  Not tried: `gpu: nvidia`.

## 0.124.0 — stopped rings

- **tang**: `stopped`, the rings that answer nobody now (kiwi-server's switched rings: auto-unlock off
  for the machines whose own ring it is). kiwi-server stops them and keeps them stopped.

## 0.123.4 — the local AI's login is listed

- **ai**: Studio's login (user `unsloth`, its password from the seed) is in `kiwi-server logins`,
  the control page and the app. It was missing.

## 0.123.3 — the local AI starts

- **ai**: `gpu: amd` takes `unsloth-rocm:studio` (the `latest` tag starts only Python, with Studio
  half installed). Studio starts alone, not through the image's launcher, which also starts
  JupyterLab: `--no-cloudflare` always (not even its page's "Remote access" opens a tunnel) and
  `--disable-tools` unless `tools: true`. The initial password only while none is stored.
  Tried on an RX 9070 XT: Studio up, tunnel off, tools off, the API refuses a request without a key.

## 0.123.2 — a lean gateway

- The `node-gw` profile and the node's `gateway` preset no longer carry `downloader` and `sftp`:
  a gateway does not need them (the owner, 23 Nov 2026). Add the modules where wanted; a machine
  with its own module list keeps it.

## 0.123.1 — the cache serves no empty layers

- **cache**: the registry mirrors run without their in-memory descriptor cache. When a layer
  that several images share expired, the registry deleted its data for all of them while that
  cache still said it was there: the mirror answered 200 with an empty body, and a new machine
  could not pull nginx. Now it looks on its disk and fetches a missing layer again (tried with
  registry 2.8.3: served empty with the cache, fetched again without it).

## 0.123.0 — a local AI

- **ai**: Unsloth Studio, its page and its OpenAI-compatible API (`/v1/...`) at `ai.<hostname>`, for
  the addresses kiwi-server fills in from `ai.listen` (the LAN, the VPN; never public). `gpu: amd`
  (the ROCm image, `/dev/kfd` and `/dev/dri`) or `nvidia` (the CUDA image, CDI). The models in a
  folder of their own (not backed up), Studio's data in a volume (backed up). Studio's own tools
  cannot be switched off in its container: they run inside it.
- podman: `ipc` and `ulimits` of a service become `PodmanArgs=--ipc=` and `Ulimit=`.

## 0.122.0 — another exit every day

- vpn-client `reconnect: "07:00"`: a daily timer runs `kiwi-stack vpn-restart`; with
  `server_countries` or `server_cities` the provider gives a random server of those at every
  connect, so the exit changes every day (as the owner's v1 master does with a 07:00 restart and
  six Mullvad cities). Empty: as before.

## 0.121.1 — a ring on a 32-bit board

- tang: the image is built for 32-bit ARM too (linux/arm/v7: Banana Pi M1/M2 and other Allwinner
  boards), as `ghcr.io/derlocke-ng/tang:15-kiwi7`. A small board on a battery holds a ring that
  comes up by itself after a power cut.

## 0.121.0 — a way out per group

- vpn-server: a partner's `exit` can be a list of the VPN's groups (`exit: [family, phones]`):
  only those groups' clients leave to the internet over the link, each with its own kill switch;
  the other clients leave by this master's own way. A group the VPN does not have is refused at
  the render. `exit: true` stays the whole network.

## 0.120.0 — one Pi-hole at a time hands out leases

- dhcp-relay `follow`: with the site's moving address (vip) filled in, only the machine that holds
  it relays the LAN's DHCP to its Pi-hole (follow.sh checks every 2 seconds). Both Pi-holes keep
  the whole range; the one that takes over gives a device the address it asks for again, since
  Pi-hole's DHCP is authoritative. Halves of the range on both at once gave a device another
  address at nearly every restart, each Pi-hole refusing the other's leases (kiwi-server's
  tests/drills/dhcp-pair.sh). Without `follow` the relay runs as before.

## 0.119.1 — install images that a server sends on to a mirror

- cache files: a server that answers with a redirect to a mirror (Debian's cdimage does for every
  ISO) is followed by the cache itself, and the image is kept under the address that was asked;
  before, the client fetched the mirror itself and nothing was kept. Only the cache's own lifetimes
  count, never a server's cache headers (a redirect it marked cacheable was kept without its
  address). Tried: the netinst from the Internet once (80 s), then from the cache in half a second.

## 0.119.0 — install images from the LAN

- cache: `files` (on unless set false) keeps install images for the LAN at
  `cache.<hostname>/files/<server>/<path>`, from a fixed list of servers (Fedora CoreOS's builds,
  Debian's cdimage and archive, Fedora's downloads), over TLS checked against the system's CAs.
  What says which image is the newest (a stream's JSON, SHA256SUMS) is asked again every time;
  an image is kept 90 days after its last use, `files_size` (20g) at most.

## 0.118.0 — a store back from its offsite copy

- backup-server: `kiwi/backup-offsite.sh bring-back [NAME...]` brings every repository the copy at
  the other place holds, and this store has not, back into the store (a store installed anew after
  its machine was lost). A repository the store has already is left as it is.

## 0.117.1 — the moving address said again

- vip: the machine that holds the address says again every 30 seconds whose it is (gratuitous ARP,
  and three times when it takes it): a device that kept an old entry learns it without asking.
  Image `ghcr.io/derlocke-ng/keepalived:2.3-kiwi2`.

## 0.117.0 — a moving address

- The `vip` module: keepalived on the host's network holds an address that two machines of a site
  share (VRRP, unicast to the other machine, a password). It gives the address up when its Pi-hole
  does not answer a name or, with `check_ping`, when an address through the machine does not answer.
  Its image is this repository's build (images/keepalived, `ghcr.io/derlocke-ng/keepalived:2.3-kiwi1`),
  with a test of a pair in two containers (images/keepalived/test-pair.sh).

## 0.116.2 — the master's door into a jail

- fail2ban: `kiwi-nginx-door` bans an address that keeps opening more connections to the master's
  door than its limit lets through (nginx's `kiwi_door` zone, 300 refusals in five minutes). The
  nodes banned by address already.

## 0.116.1 — no boot starts a part that runs by a permission

- Docker: a part with a standby (`StackSpec.leased`) gets `restart: on-failure` where it had
  `always` or `unless-stopped`. Docker restarts it when it fails, but a daemon start (a boot) does
  not start it before its permission is asked. Podman's units had no `[Install]` already.

## 0.116.0 — parts that run by a permission

- `StackSpec(leased=...)`: a machine's own parts that have a standby run only while the machine
  holds a permission for them (kiwi-server's permissions). They keep everything else (site,
  backup, units), but nothing starts them except that permission: their compose services are in
  the profile `kiwi-leased`, their quadlets have no `[Install]`, and the manifest lists them as
  `KS_STACK_LEASED` (kiwi-stack 0.9.29 starts and stops them with `kiwi-stack lease`).
  `bundle.leased_parts` says which containers each such part has.

## 0.115.0 — renders four times faster

- Compiled templates and expressions are kept by their text (one environment for every render):
  a render compiled the same few hundred templates again and again, 5600 compiles and 70% of the
  time of kiwi-server's `list` on a network of six machines.
- YAML is read through libyaml where PyYAML has it (`util.yaml_load`), ten times faster.
- kiwi-server's `list` on that network: 4.0 s before, 0.9 to 1.4 s now.

## 0.114.0 — certbot as its tag says

- **Fixed: certbot's image stayed the copy pulled the first time.** The certificate script runs it
  with `run`, which pulls only a missing image, so `latest` did not follow new releases as the
  setting's help says. The script pulls it first now; a registry that does not answer keeps the
  copy on the machine.

## 0.113.0 — a switch in seconds: the standby's proxy and the names that move

- A standby's bundle holds `<prefix>-nginx/nginx-ready.conf`, the proxy with the sites of the
  parts it keeps ready; `kiwi-stack ready start` puts it in place, so their names answer there
  at once.
- `StackSpec(moving=…)`: the dns part serves the names of parts kept ready anywhere in the
  network from `<prefix>-pihole/moving/kiwi.hosts` (a watched hosts directory) instead of its
  settings, so kiwi-server's switch can point them at the standby in seconds.

## 0.112.0 — the copy at another place over SFTP; parts kept ready for another machine

- **backup-server.offsite_url** takes `sftp://[USER@]HOST[:PORT]/FOLDER` too (a Hetzner Storage
  Box, a friend's server): rclone's sftp with no commands run there; the place's host key is
  taken at the first copy and kept (`offsite-known_hosts`), another key later stops the copy. A
  Nextcloud address (`/remote.php/dav/…`) gets rclone's nextcloud kind.
- **Parts kept ready** (`StackSpec.ready`, `resolver.stack_spec(ready=…)`): a standby renders a
  part of another machine with that machine's settings and secrets. Its services are in the
  compose profile `kiwi-ready` (quadlets without `[Install]`), listed as `KS_STACK_READY`, their
  images pulled; no site, unit, port, backup or address change for the machine's own
  containers. A part that needs a module the standby lacks is refused.

## 0.111.0 — a copy of the backup store at another place

- **backup-server.offsite_url**: every night (`offsite_time`) rclone brings a copy of the store
  up to date in a WebDAV folder, encrypted once more before it leaves (rclone crypt, names
  included) with a key from the fleet's seed (`offsite_key`). New packs first, then the rest with
  what was pruned, so a run cut off half way leaves every earlier snapshot whole. The store is
  only read. `offsite_bwlimit`, `offsite_ca` (a server's own CA). `kiwi/backup-offsite.sh list`
  and `restore NAME DIR` on the store's machine.

## 0.110.0 — Pi-hole serves the time and never sets the clock

- **dns.ntp** (default on): Pi-hole answers time questions on port 123, published and opened
  where Pi-hole has its own address, and handed out with DHCP (option 42) where it is the DHCP
  server. Off: it answers none.
- Pi-hole no longer sets the machine's clock (`ntp.sync`, every hour from pool.ntp.org, with the
  SYS_TIME capability): the machine's own time service does. Two setters of one clock is one
  too many. SYS_TIME is gone from its capabilities.
- The manifest passes a machine's own time servers (`KS_STACK_NTP`, from the role setting
  `ntp_servers` that kiwi-server fills in) to kiwi-stack.

## 0.109.1 — what the fallback resolvers do, said right

- The help of `dns.fallback_dns` said they were reached directly, past the tunnel. On a node
  they are (by the resolver in front of Pi-hole, 0.109.0). On the master everything leaves
  through its exit, the fallbacks too, so they help only when the VPN client's resolver
  fails, not while the exit is down. Found by cutting a master's exit for 40 seconds.

## 0.109.0 — a node's Pi-hole goes on while the master is away

- **Fixed: while the master was away, a node's Pi-hole gave the names of the Internet no
  answer.** Its strict order moved on to the fallback only when a client asked a second time.
  A small resolver in front of it (CoreDNS, `{prefix}-dns-up`, in Pi-hole's network) asks the
  master's Pi-hole while it answers and the fallbacks while it does not, over TLS by default
  (`dns.fallback_tls_name: cloudflare-dns.com`; empty: plain text). A master is unchanged.
- The VPN client sets gluetun's `DNS_UPSTREAM_RESOLVERS` (its old name `DOT_PROVIDERS` only
  drew a warning).

## 0.108.0 — a network without a master lets its home in

- **Fixed: on a machine off the VPN (`vpn: false`, a network without a master) the pages that
  are only for "us" refused the home network.** The home network stands in for the mesh there,
  but only the old default mesh was replaced: a network with a mesh of its own in mind (every
  new one) let that future mesh in instead, and the control page answered 403 at home. Found
  by the starter drill.
- The help of `vpn-client.dot_providers` says what each resolver does: Cloudflare passes
  nothing about the asker on, Google passes the asker's subnet (the exit's), quad9 filters.

## 0.107.0 — resolvers that answer every name

- **The default resolvers no longer leave names out.** Quad9 does not answer names it holds
  to be malicious, so a site was blocked that no blocklist of the network named. The VPN
  client's DNS over TLS now goes to Cloudflare (`vpn-client.dot_providers`, was quad9), and
  the resolvers reached directly are Cloudflare's too: Pi-hole's fallback while the master is
  unreachable (`dns.fallback_dns`, now 1.1.1.1;1.0.0.1), the containers' second resolver and
  the package cache's. gluetun's own list of malicious names was off already
  (`BLOCK_MALICIOUS=off`). What is blocked is what the blocklist says. A fleet that set
  `dot_providers` or `fallback_dns` itself keeps what it set.

## 0.106.0 — a relay that takes notes dated back; a certificate asked for again soon

- **Fixed: the relay refused every note not dated this very second.** `keep_days: 0` (the
  default, "no limit") was handed to strfry as "nothing older than now": a note dated five
  seconds back got "created_at too early", so a phone with a slow clock could not post and
  sealed messages, which are dated back on purpose, never arrived. No limit is now a span
  longer than any clock runs. Found by posting to a public relay from outside.
- A public name that gets no certificate is asked for again ten minutes later, three times,
  then at the daily run. A node asks at its own apply, before its master hands the name on:
  until now the next try was a day away, and a site that had moved stayed dead that long.
- The control node takes the machines' reports (`/api/report`) from any address: the report
  is signed, and the control node's own machine comes from inside its stack, which the page's
  address rule did not admit (403).

## 0.105.0 — a restore leaves SELinux labels alone

- **Fixed: a copy made on a machine with SELinux could not be restored on one without it, and
  the other way round.** restic tried to set the labels (uCore to Debian: "operation not
  permitted") or to remove them (Debian to uCore: "permission denied") and called the whole
  restore failed. A restore now neither sets nor removes `security.selinux`; what is restored
  takes the label of the folder it lands in. Found by moving a part between a uCore and a
  Debian machine.
- "backup: one is running already" says what it means: a backup or a restore is running on
  this machine, try again when it is done.

## 0.104.0 — a module that moved is restored from the other machine's copies

- `kiwi-stack restore --from MACHINE [--at TIME] MODULE...`: the backup script restores a
  module from the copies another machine made of it, for a module that moved here. That
  machine's way into its backups (its repository password, its sign-in at the servers, its
  servers) is read from standard input, kept in RAM for the run and removed; kiwi-server
  sends it. Afterwards the module is backed up here, among this machine's own.

## 0.103.0 — a part says how it is named

- Every module with a page under a name of its own says which setting holds that name and
  what its own word is (`named_by: { setting, word, url }` in module.yaml; `Module.named_by`):
  paste is `paste_domain` and "paste", Vaultwarden `vault_domain` (a URL) and "vault", Nextcloud
  `nc_hostname` and "cloud". With it kiwi-server can name a part by service (`cloud.<domain>`)
  and keep its name when the part moves to another machine. Nothing renders differently.

## 0.102.0 — which module a container is of

- A rendered bundle says which module each container is of (`bundle.service_modules`,
  "km-pihole" -> "dns"), so that whoever shows a container can name it under its part.

## 0.101.1 — an empty argument stays one

- **Fixed:** an empty word in a container's command vanished from its quadlet (`Exec=`), so the
  next word took its place. The accounts' sign-up page stopped at every start with "argument
  --id-onion: expected one argument" once its hidden service was gone. Empty words are written
  as `""` now, and the sign-up page gets `--id-onion=…` as one word anyway.
- Two imports nothing used are gone.

## 0.101.0 — a service at one address only

- Every module that publishes ports has the setting `listen` (Advanced, "Only at this address"):
  its published ports answer at that one address of the machine and no other, a VLAN's
  (kiwi-server's `network.vlans`), the LAN's or 127.0.0.1. `8080:80` becomes
  `<listen>:8080:80`; a port that names its address already stays. A service on the host's own
  network has no ports of its own to bind: that is an error, not a silent no.

## 0.100.0 — nginx on Alpine

- reverse-proxy's default image is `docker.io/library/nginx:1-alpine`: the same official nginx
  (SSL, HTTP/2, real IP, the same user 101) in 64 MB instead of 167 MB. A master in RAM keeps its
  images in memory, where crumble had 94 % of /var full; every machine gains the room. The
  container runs `/bin/sh` only (acme.sh runs on the host). `image: docker.io/library/nginx:1`
  keeps the Debian one.

## 0.99.0 — a partner's name with a certificate its CA signed

- reverse-proxy: the generated file setting `alias_fullchain` (kiwi-server 2.226.0 `federate`):
  a certificate a linked network's CA signed for this machine's names as that network calls it
  (`federation.alias`, translated at the link), for the machine's own key. With it, the alias
  names leave the site's server for one of their own with that certificate and the same rules
  and locations, so the partner's devices trust them without importing anything. Without it,
  as before: the alias names in the site's server, on the machine's own certificate.

## 0.98.0 — tagged interfaces (VLANs)

- The stack setting `vlans` (generated by kiwi-server 2.223.0 from a machine's `network.vlans`,
  docs/design/lans.md step 2): "ID ADDRESS [CARD]" per VLAN, handed to kiwi-stack 0.9.18 as
  `KS_STACK_VLANS`, which makes the tagged interfaces and keeps them at boot.

## 0.97.0 — the gateway keeps the groups of the home network

- The gateway module's `lan_groups` (generated by kiwi-server 2.218.0): what each group of the
  home network may reach in the mesh through the gateway (`SUBNET all`, `SUBNET to ADDRESS
  PORTS`, `SUBNET drop`), in the chain `KIWI_GW_LAN`, checked before the gateway's accept for the
  mesh; a client in no group reaches the mesh as before. Proven with kiwi-server's
  `tests/drills/lan-netns.py`.

## 0.96.0 — the groups of the home network

- The stack setting `lan_rules` (generated by kiwi-server 2.217.0 from the fleet's `lan.groups`,
  docs/design/lans.md there): per group of the home network what it may open on this machine,
  handed to kiwi-stack 0.9.17 as `KS_STACK_LAN_RULES`, which keeps them in nftables.

## 0.95.0 — a partner network translated at the link

- **A linked network with this network's own mesh or domain** (kiwi-server 2.216.0,
  federation.yaml `seen_as`): the VPN server maps the /16 it is seen as here 1:1 onto its real
  mesh (iptables `NETMAP`), marks those connections and sends them over `wg-fed` from a table of
  their own, so this network's own mesh stays on `wg0`; what the partner opens here is marked
  too and answered back over the link. The master's own packets leave the link from an address
  the partner does not have itself, and the partner's answers from this master's own address
  are taken in (`accept_local` on `wg-fed`). Proven on a kernel with kiwi-server's
  `tests/drills/translate-netns.py`: two masters of one mesh over real WireGuard, a client
  reaching its own 10.9.0.5 and the partner's at 10.209.0.5, a port not shared refused, the
  partner's names through the link's DNS.
- **The link's DNS** (`<prefix>-fed-dns`, `fed-dns.py`, Python's standard library only, no
  capabilities, read-only): Pi-hole sends the partner's alias domain there; it asks the
  partner's DNS for the real name and answers under the alias, with the partner's addresses
  moved into the alias mesh. Its port answers only inside the VPN server's namespace.
- A shared node answers the name a partner with this network's own domain gives it
  (`server_name cloud.papaya.home cloud.papaya.kiwi.home`).

## 0.94.0 — a password kept in the secret store

- A secret setting that nothing can generate (a VPN provider's private key, a router's password)
  and that the machine's file leaves empty is taken from the secret store's pins
  (`hostname/module/key`), when the renderer's secrets offer them (kiwi-server 2.214.0,
  `kiwi-server secrets keep`). The fleet file then holds no password at all; a value written
  there still counts first.

## 0.93.0 — the public pages apart from the control part

- With `public_status_hostname` or `website_hostname`, the control module runs a second container,
  `<prefix>-control-public` (`kiwi-server serve-public`, kiwi-server 2.211.0): the website, the
  status page for the Internet and the public registry come from there. It has no fleet and no
  key, its root is read-only, and what it shows comes from a folder the control part writes after
  each look (`KIWI_PUBLIC_DIR`), mounted read-only. The public names go to it, no longer to the
  control part, which holds the network.

## 0.92.0 — the website's files from a CDN

- The control module's `website_cdn_hostname` (cdn.example.org): a name a content delivery network
  fetches the website's files from; only `/assets/` answers there. kiwi-server points the pages'
  images at it.

## 0.91.0 — a group and the linked networks

- A VPN group that may reach everything reaches what the linked networks open too; a group with
  a narrower reach only when its list names the linked network (`reach: [nodes, kiwi2]`).
  Before, guests and pentest reached what a partner opened, as the master forwarded everything
  not inside its own mesh.

## 0.90.1 — a linked network's names on a node's LAN

- A node's Pi-hole asks the master for the linked networks' domains (`dns.partner_domains`,
  filled in by kiwi-server), with a wildcard past Pi-hole 6's own `local=/internal/`. A computer
  at home that asks papaya got NXDOMAIN for damson.internal; one on the VPN got its address.

## 0.90.0 — a website for strangers

- The control module's `website_hostname`, `website_repo` and `website_commit`: the network's
  website at a public name and its `www.`, its pages from a repository pinned to a commit
  (kiwi-server renders them; docs/design/website.md there). Both names go to the control part.

## 0.89.2 — a partner's names under .internal

- A master forwards every name under a linked network's domain to its DNS with a wildcard too
  (`server=/*.internal/…`): Pi-hole 6 keeps `.internal` and `.home.arpa` to itself, and its own
  line won over the forward. kiwi2's names, and what it opens to kiwi, did not resolve on kiwi's
  side (found 18 Nov 2026; the federation drill only asked the other way).

## 0.89.1 — a linked network names its master

- A master with linked networks answers `_kiwi-master.<domain>` with its own name: the partner's
  picture names the master its traffic goes through.

## 0.89.0 — a linked network says what it opens

- A master's DNS answers each linked network what this one opens to it: a TXT record
  `<the partner's mesh>._kiwi-share.<domain>` with the names from `share` (`-` for nothing).
  The partner's master asks for it over the link, and its picture draws those machines.
- `kiwi/federation-ask` on a master: the linked networks to ask the same, for kiwi-server's
  status.

## 0.88.2 — the accounts page in a machine's logins

- A machine with accounts lists `Accounts (Kanidm)` among its logins, and says why there is no
  admin password: kiwi-server takes Kanidm's admin over for each change and keeps none. Accounts
  and admins are made under Accounts on the control page or in the app.

## 0.88.1 — a machine with no site of its own answers at the mesh too

- The VPN client lets 80 and 443 in from the mesh also when the machine's only site is its
  own page (`reverse-proxy.machine_page`): a minimal node at another site (kumquat, the
  offsite drill, 18 Nov 2026) answered SSH over the mesh but not its page or registry.

## 0.88.0 — the network's registry, for the apps

- **`control`** 1.2.0: the status page's names also answer `/api/registry` and
  `/.well-known/kiwi`: the same as the page, as data for an app (kiwi-app). At the public name
  only what is open to the Internet. `/api/ca` there too: the network's CA, for an app to trust
  the `.home` names' certificates.
- **`reverse-proxy`** 1.3.0: `https://<the machine's name>/.well-known/kiwi`, and the same at the
  machine's address on the LAN, lead to that registry (`machine_registry`, kiwi-server fills it):
  an app finds the network from a name typed in, or by asking the addresses of the LAN.

## 0.87.0 — a machine's own name leads to its page

- **`reverse-proxy`** 1.2.0: `https://<the machine's name>` (papaya.home) answers when kiwi-server
  names the machine's page on the network's status page (`machine_page`): it sends the visitor
  there. Without it the name still answers nothing.

## 0.86.1 — the admins' claims reach the clients made before

- **`accounts`** 1.2.1: the setup asked for the admins' claims before the script had defined
  how ("admins_claims: command not found"), so the setup failed on a machine whose Kanidm had
  clients already (quince, 18 Nov 2026). The test's stand-in Kanidm has such a client now.

## 0.86.0 — the network's admins

- **`accounts`** 1.2.0: a group `admins`. Each service that signs people in with the accounts
  is told who is in it, in its own words (claims `kiwi_roles` and `immich_role`); the clients made
  before get them at the next apply. `accounts.sh member admins NAME on|off`.
- **`git`** 1.1.0: Forgejo makes the group's members admins at their sign-in, and takes it back
  from those who left it (its admin group).
- **`cloud`** 2.1.0: Nextcloud puts them in its group `admin`; only that group follows the
  accounts, every other group stays Nextcloud's own.
- **`immich`** 1.2.0: Immich makes them admins at their sign-in (its role claim). Leaving the
  group does not take it back there: Immich only changes a role a sign-in names.

## 0.85.1 — Kanidm's pages really take the network's name

- **`accounts`** 1.1.1: the name and logo were asked of `idm_admin`, whose rights end at the
  accounts, and Kanidm kept "Kanidm id.quince.home". Its `admin` is taken over for those two,
  as `idm_admin` is for the rest (a new password each time, never kept).

## 0.85.0 — the account pages look like the network's

- **`accounts`** 1.1.0: Kanidm's own pages (signing in, setting a password) say the network's
  name and show the kiwi, set on every apply that changes them; they said "Kanidm id.quince.home".
  The sign-up page says Kiwi when `brand` is empty, not the fleet's domain ("home").
- **`control`** 1.1.1: `brand_name` is for the pages for the Internet; the pages on the VPN say
  Kiwi (kiwi-server 2.188.0, where status.<host> is one page).

## 0.84.1 — a hub on a node calls through the master's turn

- **`hub`** 1.2.1: `ice` empty means a turn module on this host, else the master's: kiwi-server
  (2.187.0) names it to a hub on a node, with its login.

## 0.84.0 — a hub's calls get through (a turn module, coturn)

- **`turn`** (master only: it relays traffic and keeps no data): coturn 4.18 on the master's public
  address, for the voice and video calls in a hub's chat where two networks allow no direct path
  (two phones on mobile data, a strict firewall). It passes the browsers' encrypted media on and
  cannot hear them. 3478 UDP/TCP plus `relay_ports` (49160-49200) opened; never relays into the
  machine's own networks (private ranges, the mesh, the stack's network). One login, its password
  from the seed. From the pull request of 10 November (0.24.0 then), brought onto today's modules.
- **`hub`** names a turn server on the same host to its pages by itself (`HUB_ICE`, its login in
  the env file); one elsewhere with `ice`, `ice_username`, `ice_credential`.

## 0.83.1 — a sleeping game server is not a failed one

- Zandronum ends with an error code of its own when it is stopped: its unit stayed failed while
  it slept, and the machine showed a failed service (medlar, 18 Nov 2026). The sleeper clears
  that after putting a server to sleep.

## 0.83.0 — each site says how it can be opened beyond the VPN

- `Module.sites()` (and `sites` in `as_dict`): each web site of a module with the first part of
  its default name, the setting that takes a public name for it, whether it works over Tor, and
  whether it is an admin page. Read from the module's nginx blocks; `pages: {key: {public: …}}`
  names the setting where it is another one (Jabber's `xmpp_domain`, the public status page).
  kiwi-server builds its "Open to" choice from it.

## 0.82.0 — a module names its pages and its sign-in

- `pages:` in a module.yaml: its sites as the start and status pages show them, by the first
  part of the name (`grow: {label: Grow lights, about: …}`), so a module from a source is named
  like a built-in one.
- `accounts:`: its sign-in with the network's accounts (OpenID Connect): `site` (its address, a
  template), `callbacks`, `pkce`, `group`; the settings `accounts_client`, `accounts_issuer` and
  `accounts_secret` take the client. kiwi-server connects any module that says so.

## 0.81.0 — the master routes, your data lives on the nodes

- `nostr-relay` and `hub` run on a node too (a master still can): a hub's data stays at home,
  and its public names come in through the master like any node's service.
  `examples/hub.yaml` is a node now.
- The module table says it first: the master only moves traffic by default; services that keep
  data run on nodes. `xmpp`, `tang`, `nostr-relay` and `hub` were listed as master only.
- Links to kiwi-server's pages on kiwi-network.eu that exist.

## 0.80.0 — modules from elsewhere

- **Module sources**: `ModuleSet` and `discover()` take more folders besides the built-in
  modules (`extra=[(name, folder)]`); `kiwi-modules render` and `modules` take
  `--source NAME=FOLDER`. A source's module never takes a built-in module's name, nor another
  source's; each module knows its source (`source`, also in `as_dict`).

## 0.79.1 — the onion self-check outlives an address that does not answer

- The self-check (0.76.0) ran under `set -e`, and `curl` fails when nothing answers: the first
  address that did not answer ended the check quietly, the very case it is for. It never started
  Tor anew and (0.79.0) wrote nothing down. Seen on papaya, 17 Nov 2026: a new hidden service
  its own Tor did not find yet. Now a failed ask is written down and the check goes on; a test
  runs the check itself against an address that does not answer.

## 0.79.0 — hidden services on the status page; each Jabber sign-up page says its own name

- **onion**: the self-check writes what it found to `kn-onion/var/kiwi-check` (service, address,
  the answer through Tor, when), for kiwi-server's status pages. Its first look is two minutes
  after a start, then every ten minutes as before.
- **xmpp**: with `separate: true` both sign-up pages were headed with the public name (xmpp.example.org),
  the internal one too, whose addresses end in jabber.<hostname>. Each page now names its own
  service (needs kiwi-server 2.179.0 for the page to read it).

## 0.78.0 — the game page's parts

- **control** (1.1.0): `play_page` serves a game page at `play.<hostname>` (VPN only unless it is
  a public name): whatever is asked for there goes to the control part's `/play/…`. `play_group`
  (default `games`) is the group of the network's accounts whose members get in; `play_extra`
  lists more containers than the game servers (`machine/container`). No admin page.
- **accounts**: `accounts.sh oauth … --group GROUP` lets only the group's members sign in at a
  service (the group is made when missing); `accounts.sh member GROUP NAME on|off` and
  `members GROUP`.

## 0.77.0 — game servers that sleep while nobody plays

- **`sleep: N` for a game server** (games module 1.1.0): after N minutes (5 or more) in which no
  player sent it anything, the server stops and frees the machine's memory; the first player who
  tries to join wakes it, and gets in a minute or two later. `kn-games-sleep.service` counts the
  packets for each server's ports in the mangle table (only connections that came from outside,
  so the server's own talk to a master server list does not keep it awake), every five seconds.
- A sleeping server has a file in `/run/kiwi-stack/sleeping/`: kiwi-stack 0.9.12 and kiwi-server
  count it as asleep, not as down. One stopped by hand has none and stays stopped.

## 0.76.1 — the onion help names `round`

- The onion module's help says what `round` in `services` does: a new address, and the old one
  stops working.
- A test of the git module no longer needs `cmp`, which the control image does not have.

## 0.76.0 — hidden services that stop being found start anew

- **The onion module checks its own addresses**: every ten minutes each hidden service open to
  anyone is asked through Tor itself (a SOCKS socket in its own folder, which no other container
  reaches); three rounds in a row with one that answers nothing, and Tor starts anew. On
  17 November 2026 two of medlar's three hidden services had answered nothing for hours while
  Tor ran on; a start anew brought them back.

## 0.75.1 — the small Tang image answers kiwi-server's questions

- The Tang image (15-kiwi6) has `curl` and `tang-show-keys` again: kiwi-server asks a ring for
  its key and its advertisement with them when it binds a machine (15-kiwi5 lacked both).

## 0.75.0 — a ring on the master, for the first machine at home

- **The tang module runs on a master too**: there the ring lives in the VPN server's namespace,
  and the VPN server publishes it (`vpn-server.local_rings`, filled in by kiwi-server) behind the
  gate the unlock relay already has: only the addresses enrolled machines last connected from
  get through. The first machine at home opens with it (`away`) after a power cut, and a box
  carried off elsewhere gets no answer.
- **The Tang image is built from Tang's source on Alpine** (15-kiwi5): 9 MB instead of about
  150, so it fits on a master that runs in memory. Same keys, same start.

## 0.74.0 — a ring's keys survive a power cut

- **The Tang image (15-kiwi4) makes a ring's keys beside, flushes them to the disk, then puts
  them in place**; a key file left empty by a power cut is put aside and never served. Before,
  a cut right after a ring's first start could leave it answering with nothing a machine can
  use. Tried in a container: new keys, the same keys after a restart, empty ones replaced.

## 0.73.0 — a container others live in always starts again

- **Before a container whose network namespace others share starts (the master's VPN server,
  a node's VPN client), whatever is still left in that namespace is removed**: a container
  started there by hand once kept the master's VPN server from being replaced, and its unit
  failed to start over and over (kiwi2, 17 Nov 2026). The stack's own containers come back
  with it as before.

## 0.72.0 — the switch to a standby does not flap

- **A return to the master that fails doubles the wait for the next one** (10, 20, 40 … minutes,
  up to eight hours; as new after an hour on the master): its machine answering is not yet its
  VPN answering. A test runs the switch through that story.

## 0.71.0 — a node follows its master to a standby

- **vpn-client: `standby_endpoints` and `standby_ping`** (kiwi-server fills them in for a node
  whose master has a standby): `kn-master-switch.service` moves the node's tunnel to the next
  address after three minutes without an answer from the master, and back to the master once
  its machine has answered for ten minutes. Without them nothing changes.

## 0.70.0 — Tor wakes at every start

- **tor:** `DormantCanceledByStartup 1`. Tor goes to sleep after a day without a client and stayed
  asleep across restarts until a client asked; its directory grew old meanwhile (found on the
  spare master crumble: no connection for 20 hours, "Dormant 1" in its state).

## 0.69.0 — the sign-up pins Kanidm's certificate; a provider's OpenVPN exit without a master

- **accounts:** the sign-up page talks to Kanidm with Kanidm's own certificate as the only one it
  trusts (`--kanidm-cert`, kiwi-server 2.160.0); before, it checked none.
- **vpn: false** allows a provider's OpenVPN file (`vpn_provider: custom`, `vpn_type: openvpn`) as
  a machine's exit; custom WireGuard stays the mesh's.
- **dns:** `upstream_dns` says what a network without a master asks (the fallback resolvers,
  unencrypted from the home line) and that you may set your own.

## 0.68.0 — the rest of the review of 15–16 November; a provider's OpenVPN file

- **`vpn: false` no longer drops the VPN client that the downloader, the gateway or BTCPay send
  their traffic through** (it would have left at home): it says to add a commercial VPN's
  `vpn-client`, or to leave the module out (`dependencies.exit`).
- **A commercial VPN as the exit of a machine off the VPN** opens none of the mesh's ways in on
  that tunnel (DNAT, the modules' inbound rules, mesh SSH).
- **Paperless:** a document without an owner was everyone's to change and delete. The admin owns
  what comes from the consume folder and from mail now (a workflow), and any left without.
- **Client secrets off command lines:** Immich's goes in on psql's input; Nextcloud's reaches the
  container in its environment.
- **games:** a second Bedrock server (another `port`) listens on that port inside too; it told
  clients the first server's port.
- **accounts:** `ldap` says what it does: Kanidm answers LDAP, nothing uses it yet; Jabber keeps
  its own accounts.
- **vpn-client: `openvpn_config`**, a provider's .ovpn with its certificates inside (Riseup and
  other OpenVPN-only providers), with `vpn_provider: custom` and `vpn_type: openvpn`.

## 0.67.0 — admin areas inside a site are for the admins only

- A site's location can be an admin area (`admin: true` in `extra_locations`): the VPN groups
  without the admin pages are refused there, whatever else of the site they reach. kiwi-server
  hands the ranges over as `reverse-proxy.access.admin`, on nodes and masters.
- ejabberd's `/admin` and Vaultwarden's `/admin` are such areas. Vaultwarden's answers the VPN
  only now, also when the vault has a public name.

## 0.66.0 — Jabber: one page for new accounts; its admin panel from the VPN only

- **One page, `/join`, whatever way is on.** Invite codes, requests and the open way (now with a
  picture test on that page, kiwi-server 2.158.0) are on the same page. ejabberd's own
  `/register` page is gone and sends people to `/join`.
- **By default only with an invite code or an accepted request** (`invites`, `requests` on,
  `registration` off), as the network's accounts. Open sign-up is a choice, in the apps too.
- **ejabberd's admin panel (`/admin`) answers the VPN only.** It showed its password prompt to the
  internet and over Tor.
- New settings: `file_days` (files people send are deleted after 30 days; 0 keeps them),
  `room_creators` (everyone or admins), `admins` (more admin accounts).
- The dates of the games catalog and two changelog lines: 16 November, not the 17th.

## 0.65.1 — the pages believe a forwarded address from their proxy only

- control and accounts (sign-up): `KIWI_PROXY` names the reverse proxy in front. kiwi-server 2.157.0
  believes X-Real-IP from it only, so nobody else picks the address that a limit per address counts.

## 0.65.0 — fixes from the review of 15–16 November

- **No account taken over by name.** Forgejo linked a sign-in to an existing user of the same name
  (`ACCOUNT_LINKING=auto`); it asks for that account's password now (`login`). Nextcloud's
  user_oidc joined a sign-in to a local user of the same name (soft auto-provisioning); that is off.
- **Tor never leaves on a home line unless chosen.** Stack setting `at_home` for a master at home
  (the first questions set it): there, and on a node without a VPN client, `tor` and `onion` get no
  network unless a VPN exit exists or `without_vpn` is chosen. A node's `tor` uses its VPN client.
- **fail2ban, corrected:** jails for Immich and Paperless (their wrong logins, from their logs;
  checked against real log lines); one ban list per jail behind the master, so one jail letting an
  address out does not lift another's ban, and recidive's week holds; a banned visitor's connection
  is closed (444), no 403 for another jail to count; private addresses are ignored only on machines
  at home, not on masters; the list's reload has no start limit; the bulk paths and page files have
  a limit of their own (ten times as high) instead of none.
- **A master that hands a node's names on keeps its own sites the mesh's.** With no public names of
  its own, its admin pages (wg-easy, Pi-hole) answered on 443 from the Internet.

## 0.64.0 — Tor without a VPN, when the owner chooses it

- onion: `without_vpn` (default off). Off, Tor runs only through a VPN, as before. On, a machine
  without a VPN client runs its hidden services through its own connection (its provider can see
  Tor traffic) instead of none at all. A machine with a VPN client still uses it.
- Fixed: a machine with the onion part and no VPN client did not render at all
  ("network_mode 'none' is not translated"); its Tor now gets no network, as meant.

## 0.63.0 — a commercial VPN as the exit of a machine off the mesh

- `vpn: false` (a network without a master) allows a VPN client when it is a commercial VPN's
  (`vpn_provider` mullvad, protonvpn, …), named in `modules:`: Tor, downloads and anything else that
  shares its network leave there, never on the home line. Nothing routes the home network into it,
  and the mesh's own VPN client (`custom`) is still refused there.

## 0.62.0 — fail2ban as others ship it: nobody banned for using a service

Compared with fail2ban's own defaults, Debian, YunoHost, mailcow, linuxserver's SWAG, Nextcloud's,
Vaultwarden's and Forgejo's guides. On the test network every wrong ban came from two of ours.
- No `nginx-bad-request` jail: a 400 never reaches an app, and real clients make them (a websocket's
  close frame, an empty connection a browser opens ahead). None of the others turn it on.
- sshd: `mode = normal` (failed logins), not aggressive (every connection closed before a login,
  six for one key scan). Logins are by key only.
- Private addresses are never banned (`ignore_home`, default on): who is inside a home is one of
  its people. mailcow, SWAG and YunoHost do the same.
- Bans start at 10 minutes and grow for an address that comes back (`bantime.increment`, up to
  `bantime_max`, 1 week). Was: 1 hour, fixed.
- recidive (out for a week on every port) after 5 bans in a day, fail2ban's own number; was 3.
- kiwi-nginx-refused leaves the apps' own doors to their jails (Nextcloud's WebDAV and OCS, `/api/`):
  a sync client keeps a stale password for a while. Forgejo's jail takes 10 tries (its guide).
- The rate limit leaves out what sync clients and photo apps fetch in bulk (WebDAV, previews, Immich
  thumbnails); its jail bans only after five minutes of refusals (600), not one (120).
- nginx's list of banned addresses starts empty with fail2ban, which puts back the bans it keeps:
  a jail taken away leaves nobody locked out.

## 0.61.3 — Nextcloud's push channel through the proxy

- cloud: the site passes websockets on (`websocket: true`). notify-push (`/push/ws`, the desktop and
  phone apps' channel) answered 400 every two minutes without the Upgrade header; the app's close
  frame then reached nginx as a bad request, and fail2ban banned the Nextcloud user. Seen on the
  test network on 16 November.

## 0.61.2 — a temporary file per writer

- `write_text` and `write_bytes` write through a temporary name of their own per process and
  thread: two writers of one file no longer share one `.tmp` (kiwi-server 2.152.1 found it).

## 0.61.1 — the home network stands in for the mesh

- `vpn: false`: the home subnet takes the mesh subnet's place too (unless `mesh_subnet` is set), so
  what is only for the network itself (the control page, fail2ban's own addresses) lets the home in.

## 0.61.0 — a machine off the VPN

- Stack setting `vpn` (default yes). `vpn: false` is for a network without a master (yet): the
  VPN client is left out of the presets and of what parts require, and the machine's fixed address
  at home stands in for its mesh address, so its sites and names answer on the home network. Named
  outright in `modules:`, the VPN client is refused; a machine without a fixed address is asked
  for one. The gateway and the downloader still need the VPN client.
- `ModuleSet.resolve(names, node_type, without=())` and `StackSpec(without=…)` carry it.

## 0.60.4 — every game of the catalog started

- games: the catalog's note says which games were started from it and listened: all ten, on
  16 November 2026. Steam games download the game at their first start; a failed download ends the
  container, which starts again by itself.

## 0.60.3 — Minecraft Bedrock as it runs now

- games: Bedrock (1.26.50 and later, NetherNet) shakes hands on TCP 19132 and plays on the UDP port
  it is told (`SERVER_UDP_PORTS`), not on UDP 19132 alone; both are handed on now. It no longer gets
  UID/GID: with them it could not write its own folder; it takes the folder's owner. Terraria,
  Factorio and Bedrock were started from the catalog and listen (kiwi-server's
  tests/drills/game-images.py).

## 0.60.2 — connecting a service works (really)

- accounts: `accounts.sh oauth` named its loop over the callbacks `url`, which is also Kanidm's own
  address in the script: every Kanidm call after the first callback went elsewhere and the script
  stopped. The test now checks that every call goes to Kanidm itself.

## 0.60.1 — connecting a service works again

- accounts: `accounts.sh oauth` (0.60.0) read its words one place off: Kanidm was asked to make the
  client with the wrong origin and refused, without a word. A refusal is said now, and a test runs the script against a
  stand-in for podman and checks the Kanidm commands it gives.

## 0.60.0 — Immich signs people in with the network's accounts

- **immich**: with `accounts_client`, `accounts_issuer` and `accounts_secret` (kiwi-server sets them:
  `kiwi-server accounts connect HOST immich`), `kn-immich-accounts.service` puts the sign-in into
  Immich's own settings in its database, keeping whatever else the admin set there; Immich's admin
  page stays editable (a config file would lock all of it). "Sign in with accounts" makes a person's
  Immich user at the first sign-in; the phone app is sent back through Immich's own redirect page.
  Immich trusts the fleet's CA (`NODE_EXTRA_CA_CERTS`).
- accounts: `accounts.sh oauth` takes several callbacks and `--pkce` for a service that sends a PKCE
  challenge (Immich); the others stay as they were.

## 0.59.1 — people from the network's accounts can use Paperless

- paperless: a person's first sign-in with the network's accounts made a Paperless user who could do
  nothing ("Error loading settings"). New users land in the group `accounts` now, which
  `kn-paperless-accounts.service` makes: documents, tags, saved views, notes, mail rules; not the
  workflows (they act on every document) and not the system's settings.

## 0.59.0 — Vaultwarden signs people in with the network's accounts

- **vault**: with `accounts_client`, `accounts_issuer` and `accounts_secret` (kiwi-server sets them:
  `kiwi-server accounts connect HOST vault`), Vaultwarden offers "Use single sign-on" with the
  network's accounts; it trusts the fleet's CA through a small start script. The person still keeps a
  master password: it unlocks the vault, the network never sees it. New setting `sso_only` (off).

## 0.58.1 — cookies hold over Tor

- reverse-proxy: at a hidden service, a cookie the service makes for its usual name is given the hidden
  address instead (`proxy_cookie_domain`). Kanidm's password page over Tor failed with 403: the
  browser had dropped its session cookie.

## 0.58.0 — Paperless signs people in with the network's accounts

- **paperless**: with `accounts_client`, `accounts_issuer` and `accounts_secret` (kiwi-server sets them:
  `kiwi-server accounts connect HOST paperless`), Paperless offers "Sign in with accounts" through
  allauth's OpenID Connect, makes the person's Paperless user on first sign-in and trusts the fleet's CA
  for the accounts server.

## 0.57.0 — signing up over Tor

- accounts: told its hidden service's address (`onion`, kiwi-server fills it in), the sign-up page gives
  someone who came over Tor links that stay on Tor: the password link, and the way to sign in.

## 0.56.1 — Nextcloud's sign-in starts on SELinux hosts

- cloud: the sign-in unit reads its secret in its script, not as systemd's EnvironmentFile, which
  SELinux keeps systemd from reading under the home folder (uCore).

## 0.56.0 — Nextcloud signs people in with the network's accounts

- **cloud**: with `accounts_client`, `accounts_issuer` and `accounts_secret` (kiwi-server sets them:
  `kiwi-server accounts <fleet> connect <host> cloud`), a host unit installs Nextcloud's OpenID
  Connect app and adds the accounts as "Log in with accounts"; a person's first sign-in makes
  their Nextcloud user. The admin and people made in Nextcloud keep their own passwords. The
  client's secret is in the unit's environment file, not on a command line.

## 0.55.2 — Jabber's sign-up page has the server's name

- xmpp: the sign-up page is called after the Jabber server (its public name, else its VPN
  name), not after the fleet's domain.

## 0.55.1 — a command word with spaces

- quadlet: each word of a container's command is quoted the way systemd reads it. A word with
  spaces or quotes (the JSON that tells Jabber's sign-up page where its servers are) fell apart
  and the container did not start.

## 0.55.0 — Jabber's sign-up page, chosen per network

- **xmpp**: besides the captcha (`registration`), a page at `https://<name>/join` takes invite codes
  (`invites`: the person chooses name and password, the address is made at once) and requests
  (`requests`: accepted on the control page, the person gets a password shown once with their
  request code). Any mix of the three, or none. The rules on the page: `terms`.
- ejabberd answers its HTTP API on port 5281 to the stack network only, and allows it two commands:
  make an account, and ask whether one exists.

## 0.54.1 — a sentence with a colon

- control: `about` (and the other words on the pages) may hold ": ": they are quoted now. A sentence
  like "Services for friends: chat, files" made the compose file invalid.

## 0.54.0 — start pages

- **control**: the status name (`status.<hostname>`) opens the network's start page now: every
  service people use, what it is for, its address and Tor address, whether it works. The status
  page is at `/status`. The public name opens a front page for strangers: the services open to the
  Internet, how to get an account, and `/status`.
- New settings: `brand_name`, `brand_accent`, `about`, `contact`: the network's name, colour, a few
  words and how to reach its people, on those pages.

## 0.53.1 — the module list in the docs

- `accounts` and `authenticator` in the docs' module table.

## 0.53.0 — Forgejo signs people in with the network's accounts

- **git**: with `accounts_client`, `accounts_issuer` and `accounts_secret` (kiwi-server sets them,
  `kiwi-server accounts <fleet> connect <host> git`), Forgejo shows "Sign in with accounts"; a
  person's first sign-in makes their Forgejo user. Forgejo trusts the fleet's CA for it.
- **accounts**: `accounts.sh oauth` registers a service that signs people in (OpenID Connect,
  without PKCE for a client with a secret, as Forgejo is); every account gets an address nobody
  reads (`name@<accounts' name>`), as Forgejo wants one and the network sends no mail.

## 0.52.0 — accounts, and one name per service

- **New module `accounts`**: Kanidm keeps the network's people, passwords and passkeys, at
  `id.<hostname>` or a public name. People get an account with an invite code or by asking
  (kiwi-server's sign-up page at `/join`, in its own container), and set their password with a
  link: no email. `kiwi/accounts.sh` makes accounts and links for kiwi-server. A password alone
  will do unless `second_factor` is on; Jabber can check passwords over LDAP (`ldap`), with the
  same password as the pages. 59 MB at rest.
- **A service with a public name keeps its VPN name**, which sends the browser on to the public
  name (301): Forgejo, Nextcloud, Vaultwarden, Immich, Paperless, OpenCloud, PrivateBin, BTCPay,
  Firefox Sync and the accounts. Both names are in the network's DNS and the machine's certificate.

## 0.51.0 — every WireGuard VPN provider as the exit

- **The VPN client takes every provider gluetun knows with WireGuard**: Mullvad, ProtonVPN,
  NordVPN, Surfshark, AirVPN, Windscribe, IVPN, FastestVPN, and any other provider's WireGuard
  config through `custom` (`wireguard_public_key`, `wireguard_endpoint_ip`, `vpn_endpoint_port`).
- ProtonVPN and NordVPN were refused: they give out no tunnel address, and one was demanded.
  Each provider is now checked for what it needs (AirVPN and Windscribe a preshared key:
  `wireguard_preshared_key`).
- `server_regions` and `server_hostnames` choose the exit's servers too.

## 0.50.0 — fail2ban done the way the apps document it

- **Wrong logins, per app**: a module says what a wrong login looks like in its log
  (module.yaml `fail2ban:`), and fail2ban bans who keeps on: Forgejo, Vaultwarden and Nextcloud
  to start with; Jabber has its own. A small host unit copies just those lines out of the
  app's log.
- **Never for loading a page**: a page's own files (scripts, styles, pictures, fonts) no longer
  count against the rate limit, and the rate limit's jail bans a flood only (120 refusals in a
  minute, not 10). The jail for refused requests is looser (40) and leaves WebDAV's PROPFIND out.
- **Bans that work behind the master**: a node's visitors come through the master, so a firewall
  rule on the node never matched them. There a ban is now a line in nginx's list of banned
  addresses, which nginx reads again when it changes.
- **The network's own addresses on nodes too**: the master tells its nodes, on port 80 to the
  mesh only, where the network's machines come from; their fail2ban never bans those either.
- **A node whose sites strangers reach gets fail2ban by itself.**
- fail2ban no longer stops on a new machine because its own log did not exist yet.
- Forgejo takes the visitor's address from nginx (`REVERSE_PROXY_TRUSTED_PROXIES`).
- A master's port 80 answered the mesh by its internet interface, so the answers never came
  back; they stay in the tunnel now.

## 0.49.1 — a master never bans its own network

- **fail2ban on a master leaves the network's own addresses alone**: every minute it reads
  where the machines' VPN tunnels come from (a home's public address) and tells every jail to
  ignore those addresses and let them out. Before, someone at home who loaded a public page
  too often locked the whole home out of the public names.

## 0.49.0 — plain names, fewer settings in view

- **The modules are called what they do**: *Files (Nextcloud)*, *Ad blocker (Pi-hole)*,
  *VPN connection*, *Web addresses (nginx)*, *Downloads*, *Home gateway*… instead of
  *Nextcloud*, *DNS (Pi-hole)*, *VPN client (gluetun)*, *Reverse proxy (nginx)*. The app,
  the control page and `kiwi-server modules` show these names.
- **Technical settings moved to Advanced** (25 of them): container images, ports that
  rarely move, sharing another container's network, certificate files, user ids. The app and
  the control page fold Advanced away.

## 0.48.1 — Jabber's accounts stay with their name

- When one Jabber service became two (`separate: true`), the public one started with no
  accounts: the accounts of the public name stayed in the first service's data. Each name
  now has a folder of its own (`hosts/<name>`), made once from the old layout's folder that
  holds that name's accounts. Switching between one service and two keeps every account.
- The public instance is stopped too while a backup saves Jabber's data.
- Tried on a test node: two services to one and back, the accounts with their names
  throughout; logins from the Internet and the VPN after.

## 0.48.0 — a game server open to the Internet, through the master

- **`games: servers: <name>: public: true`**: players outside the VPN join at the master's
  address, and the master hands the game's ports on to the machine, TCP and UDP, as they
  are. Nothing is opened at home.
  - A module's `expose: ports:` takes `25565/tcp` and `10666/udp` beside `5222:15222/proxy`;
    the master's proxy forwards UDP too, and its WireGuard server publishes the ports and
    answers by the real interface.
  - A node's ports are handed on whether or not it has a public web site.
- The notes on the sites usable over Tor say what was tried since (logins through Tor).
- Tried on a test node behind the master: Minecraft answers the server list's question at
  the master's address (TCP), Zandronum the launcher's (UDP).

## 0.47.1 — the master's door counts connections; a password with a dash

- What a master hands on to a node passes its limits on the node, which cannot keep an
  address out. The master's door (443 and the handed-on ports) now lets one address hold
  four times `rate_limit` connections at once (80 by default).
- Jabber's admin password may start with a dash: it was read as an option of `su`, and
  the account was not made.
- The pastebin's help says that a public name works on a node too.

## 0.47.0 — hidden services reworked, an authenticator, a public status page

- **Hidden services**
  - A redirect at a hidden service named the proxy's inner port (`http://….onion:8043/login`),
    which Tor does not carry: BTCPay's login was unreachable that way. Fixed.
  - A site with a `proxy_redirect` of its own (Nextcloud) made nginx refuse the whole
    config as a hidden service: every site of the machine was down. The site's own one
    is left out there.
  - **Sites usable over Tor are marked** (`onion: true` in a module's nginx block): Git,
    BTCPay, Jabber, the pastebin, the hub, the relay, Nextcloud, Immich, Paperless, the status
    page. Each
    was opened through Tor; the mark says what was tried. kiwi-server offers only those.
  - **Paperless** as a hidden service: it is told its `.onion` address (setting `onion`,
    filled in by kiwi-server), so a login sent from there is taken instead of refused.
  - **https at the address**: the onion module's `tls: true` hands port 443 over too, and
    the proxy answers it with one certificate for the machine's addresses
    (`reverse-proxy.onion_fullchain`, `onion_privkey`, from kiwi-server: the fleet CA's, or
    one of its own when the CA is limited to the fleet's names).
- **A new module, `authenticator`**: 2FAuth 9.0.1 at `auth.<hostname>`, the six-digit
  codes of two-factor logins in a page of one's own. For the VPN only (a public name is
  refused); its key comes from the fleet's seed; its database is in the backup.
- **A public status page**: the control module's `public_status_hostname` adds a site that
  asks the control part for `/status/public` only: the services open to the Internet.
- Tried on test machines: seventeen hidden services through Tor (pages, files, login
  forms, what a browser app is told about its address); https at four of them; the
  authenticator's pages over the VPN.

## 0.46.2 — a name that keeps its mesh address at home

- A module's site can say `mesh_only:` (in its nginx block): its service answers at the
  machine's mesh address only. On a LAN such a name is then not answered with the
  machine's address at home (`lan_addresses`), in Pi-hole's records and in the hosts
  file. `Renderer.mesh_only_names(spec)` lists them; a spec takes them as `mesh_only`.
- Jabber on a node marks its names so: its ports (5222, 5223) are in the VPN client's
  network, and a device at home was sent to the machine's home address, where they are
  closed.

## 0.46.1 — a node without a mesh address yet is told what it needs again

- 0.46.0 made every node with a reverse proxy and no mesh address yet (not enrolled) stop
  with "modules/reverse-proxy firewall: ${VPN_IP} is not set" instead of the sentence that
  says what to do. The new rules name the address the way the templates do.

## 0.46.0 — a node's service open to the Internet, through the master

- **`reverse-proxy: { public: true }` on a node.** A site whose name is outside the fleet's
  domain is then open to the Internet without opening anything at home: the master hands
  the name on to the node through the VPN, still encrypted, and the node holds the Let's
  Encrypt certificate (the master forwards Let's Encrypt's question too). Each connection
  comes with the visitor's address in front (PROXY protocol), so the node's rate limits
  count the real visitor. On the VPN the name is the node's own.
  - The master's own sites move behind that door (its proxy's `stream` block on 443) and
    still see who asks. A master that hands nothing on is as it was.
  - Generated settings: `reverse-proxy.exposed` (master: names and ports) and
    `reverse-proxy.via` (node: the master's mesh address). `Renderer.exposure(spec)` lists
    a node's public names and ports for kiwi-server.
  - A module names ports to hand on with `expose: ports:` ("5222:15222/proxy").
- **`xmpp` runs on a node** (and still on a master): in the network of the machine's door
  to the VPN. With a public name the master hands Jabber's ports 5222, 5223 and 5269 on.
  A hidden service on the node works as on a master. A new certificate is in use within a
  minute during the first hour.
- The master's Jabber and handed-on ports answer the Internet by the real interface when
  the master leaves through a VPN exit.
- Tried with a node behind a master: certificate fetched, logins from the Internet, the
  VPN and Tor, the page for new accounts with its captcha on all three.

## 0.45.0 — Firefox Sync

- **A new module, `firefox-sync`**: Mozilla's own sync server (syncstorage-rs) with a
  PostgreSQL database, wired as Mozilla's stand-alone set-up wires them, at
  `ffsync.<hostname>`. Bookmarks, tabs, passwords and history of your Firefox browsers
  are then kept on this machine, encrypted by the browser. In Firefox: `about:config`,
  `identity.sync.tokenserver.uri` = `https://ffsync.<hostname>/1.0/sync/1.5`, before
  signing in to sync.
  - The login still goes through a Mozilla account: the server asks Mozilla who someone
    is. Running Mozilla's accounts server too is not part of this.
  - Mozilla's image is for x86-64 only.
- Run by hand on a test machine with the module's settings: the server says that it and
  its database are fine, and its token door answers 401 without a login. Not tried: a
  browser syncing (it needs a Mozilla account).

## 0.44.0 — a pastebin, rate limits, and fail2ban that acts on them

- **A new module, `paste`**: PrivateBin, a page to put a text or a file on and pass its
  link along; it is encrypted in the browser. `paste.<hostname>` for the mesh; on a
  master a public name (`paste_domain`); for strangers elsewhere a hidden service
  (`onion: { services: { paste: {} } }`). Settings: title, how long a paste is kept,
  its largest size, files on or off. Its pastes are a volume, in the backup.
- **reverse-proxy: rate limits for sites strangers reach.** One address may send
  `rate_limit` (20) requests a second to a public site, four times that at once; more
  gets 429. A hidden service's visitors look like one address, so there the limit is the
  site's, three times as high. Sites of the VPN are not limited. Clients that send or
  read too slowly are let go.
- **fail2ban: three more jails.** `nginx-limit-req` bans who keeps hitting the rate
  limit, `kiwi-nginx-refused` who is refused twenty times (wrong passwords, closed
  pages), on a master with public sites; `recidive` puts who was banned three times in
  a day out for a week, on every machine.
- Tried on a test master: 500 fast requests from another server to a public site got
  some answers, some 429, and then a ban; the site did not answer that address until
  the ban was lifted. PrivateBin by hand with the module's settings: a paste was stored
  and read back.

## 0.43.0 — Jabber with a registration page, a captcha, and three doors

- **xmpp is ejabberd now** (it was Prosody for two releases): what was asked for is built
  into it. A server set up with 0.41 or 0.42 starts empty: its accounts were Prosody's.
  - **Accounts**: people make their own, in a Jabber app or on the page
    `https://<name>/register`, each after a captcha; one new account per address in ten
    minutes; an address that keeps typing wrong passwords is shut out for an hour.
    `registration: false` leaves it to the admin.
  - **One service, three doors.** The VPN: `jabber.<hostname>` (was `chat.`). The
    Internet: `xmpp_domain`, a public name; it then comes after the @, and apps on the VPN
    can still connect to the VPN's name. Tor: with the onion module and
    `onion: { services: { jabber: {} } }`, the page and Jabber's port 5222 answer at the
    hidden address, and people who cannot check a certificate can have accounts
    `@<address>.onion`.
  - **Or two apart**: `separate: true` with a public name keeps the VPN's service as it is
    and runs a second one for the public name, in a container of its own. Their accounts
    are apart and they do not exchange messages.
  - The image is the project's own, `ghcr.io/derlocke-ng/ejabberd`: ejabberd's plus
    ImageMagick and fonts, without which its captcha cannot draw and the server does not
    start.
- reverse-proxy: at a hidden service, what a page links to under its usual name leads
  back to the hidden address (captcha pictures, absolute links).
- onion: a hidden service of Jabber carries port 5222 beside the page.
- For modules: a template is told which output it makes (`output`), so one template can
  make several files.
- Tried on the test master: the admin logs in over the VPN, the page shows a captcha
  picture and refuses a wrong answer, the app's registration form carries a captcha, and
  through Tor the page opens and a Jabber server answers on 5222. Not tried: a public
  name (it needs a plain DNS record), two apart on a machine, a client app.

## 0.42.0 — BTCPay Server

- **A new module, `btcpay`**, for a node: BTCPay Server with its own Bitcoin node,
  NBXplorer and PostgreSQL, wired as the project's own set-up wires them and pinned to
  its versions. At `pay.<hostname>` behind the reverse proxy; with the `onion` module
  (`onion: { services: { pay: {} } }`) a hidden service for strangers.
  - The four containers share the VPN client's network: the Bitcoin node reaches the
    Bitcoin network through the VPN, never through the machine's own line, and listens
    for nobody. Database and node answer on 127.0.0.1 only.
  - The admin's account is made at the first start with the password of the settings,
    before the page is reachable: BTCPay gives the first account to whoever makes it.
  - `network`: mainnet, testnet, signet or regtest. `prune_mb` (5000) is how much of
    the chain is kept; the first sync of mainnet takes days.
  - The backup holds the database, BTCPay's and NBXplorer's folders: stores, invoices,
    wallet keys. Not the chain.
- Run by hand on a test machine in regtest, wired as the module does: the admin was
  made, a store, a wallet and an invoice came from the API with the admin's login, a
  payment from the test node settled the invoice, a point-of-sale page opened without
  a login. Not tried: mainnet (the sync), the hidden service, Lightning (not part of it).

## 0.41.1 — Jabber answers on the VPN

- xmpp: the server shares the WireGuard server's network, as the master's reverse proxy
  does. In 0.41.0 it stood beside it, and a device on the VPN was refused at the
  master's address (found by the first login through a fleet). For a public name the
  WireGuard server's container publishes 5222 and 5269.

## 0.41.0 — Jabber

- **A new module, `xmpp`**, for a master: Prosody, a Jabber (XMPP) server. Chats, group
  rooms (`rooms.<name>`), files, and message history that a new device shows.
  - By default at `chat.<hostname>`, a mesh name: for people on the VPN, with the fleet
    CA's certificate, no other server reached.
  - With `xmpp_domain: chat.example.org` (a public name that points at the master): open
    to the Internet on 5222 and 5269, Let's Encrypt's certificate from the reverse
    proxy, and people on other servers can be written to.
  - The admin's account is made at the first start with the password of the settings.
    Nobody else can register: the admin invites people from a Jabber app, and each
    makes an account with a password of their own.
  - A renewed certificate is loaded within the hour.
- Run by hand on a test machine with the module's files: it starts, its own check
  passes, the admin logs in with the right password and not with a wrong one. Not
  tried: a public name (it needs one in DNS), a client app, rooms and files.

## 0.40.0 — game servers

- **A new module, `games`**: game servers for the people on a network. `servers` lists
  them by name, each with its game:

  ```yaml
  games:
    eula: true                      # Minecraft's licence
    servers:
      survival: { game: minecraft, memory: 4G, name: Our world }
      doom: { game: zandronum }
      lab: { game: abiotic-factor, port: 7800, password: "..." }
  ```

  Every server is one container with one folder (`kn-games/<server>`, backed up; what
  a game downloads goes to `kn-games-files/<server>`, which is not). Its ports open on
  the machine's address at home and, for the VPN, at its mesh address. `port` moves a
  server whose usual port is taken; its other ports move with it.
- The catalog knows Minecraft (Java and Bedrock), Enshrouded, Abiotic Factor, Zandronum,
  Valheim, Factorio, Satisfactory, Palworld and Terraria, each with the image, the ports
  and the settings its image documents. `catalog` takes more. Run and seen working on a
  test machine: Minecraft (a status query answered) and Zandronum (with Freedoom, which
  is put into the server's folder by hand). The others are not tried here.
- For modules: a `firewall` rule and a `bind_mounts` path with `each` may come out as
  several; `x is match(pattern)` in `validate`.

## 0.39.0 — Nextcloud survives a power cut, and a status page

- **cloud: the database's settings come back after a power cut.** Nextcloud's database
  image rewrites `postgresql.conf` at every start without syncing it. A power cut in
  the seconds after leaves the file empty; the database then listens on 127.0.0.1
  only, Nextcloud waits for it for ever, and every container says it is healthy. Seen
  on a test machine after power-cut drills. The database container now starts through
  `kiwi-start.sh`, which puts the image's own sample back when the file has lost its
  settings, and then runs the image's start script as before.
- **control: `status.<hostname>`**, a site of the control part that is no admin page:
  whatever is asked for there, the control part is asked for `/status` and nothing
  else. For kiwi-server's status page, which needs no login. `status_page: false`
  switches it off, `status_hostname` names it.
- A module's `urls:` entry that renders empty is left out.

## 0.38.0 — admin pages, and every app

- A module's site can be an admin page (`admin: true` in its `nginx:` block): the
  control page, Portainer, Pi-hole, the WireGuard page, the backup server and the cache
  are. `Renderer.admin_names` lists them for a machine; kiwi-server refuses them to VPN
  groups and linked networks that were not given the admin pages.
- vpn-server: `reach: [apps]` gives a group the web pages of every node and nothing else
  of them: no SSH, no other port. A new default group `family` has it.
- The `admin` switch of a group now reads: the admin pages of the master and of every
  node.

## 0.37.0 — git hosting

- New module `git`: Forgejo for a node, at `git.<hostname>` behind the reverse proxy,
  with SQLite and no second container. Its admin (`admin_user`, `admin_password`) exists
  after the first start without a person; a password changed in the settings reaches
  Forgejo at the next start. Sign-up is off and a sign-in is needed to see anything
  (`registration`, `private`); no calls to Gravatar or a CDN.
- Git over SSH on a port of its own (`ssh_port`, 2223; `0` switches it off and leaves
  HTTPS). A VPN group reaches it with `<node>:2223` in `kiwi-server access`.
- The image is `codeberg.org/forgejo/forgejo:15-rootless`: the long-term release, run as
  the stack's user.
- A firewall rule of a module that comes out empty is left out (a port that is switched
  off).

## 0.36.1 — the proxy starts with a hidden service

- reverse-proxy: with a hidden service, nginx did not start
  (`could not build server_names_hash`): a `.onion` name is 62 characters, more than its
  table of names takes by default. The table is made bigger when a machine has hidden
  services. Found on the first real machine.

## 0.36.0 — hidden services

- New module `onion`: sites of a machine as Tor hidden services, for people who are not
  on the VPN. `services` names them (`git: {}` for anyone with the address,
  `cloud: { clients: [anna] }` for named keys only); kiwi-server fills in the keys and
  addresses, which derive from the fleet's seed.
- Tor shares the VPN client's network: what it sends goes through the mesh and leaves at
  the master, through its VPN exit or from its own address. It never leaves through a
  home connection. Without a VPN client on a node it gets no network at all.
- reverse-proxy: `onion`, site name -> address. Each such site gets one more server on
  port 8043, which is not published. The service hears its usual name and https, so it
  does not send a stranger to a name only the VPN knows; the allow lists and shut-out
  rules for the mesh do not apply there.

## 0.35.1 — the control page stays shut for who was not given it

- reverse-proxy: a site with allow and deny lines of its own (the control page: the mesh,
  `allow_from`) ignored the lines that shut out a federation partner or a limited VPN
  group. nginx takes such lines from one level only. A partner or a group that was given
  another service of the same node could open the control page's login. The shut-out
  lines are now repeated where the site has its own, before them. Found by kiwi-server's
  access drill, with real VPN clients.

## 0.35.0 — a VPN group reaches one service or one port of a node

- vpn-server: a group's `reach` takes what a federation partner's `share` takes. Beside
  `all`, `nodes`, a node's name and an address: `cloud.papaya` (that service's web
  address only) and `papaya:22` (that port only). A name that is not in the fleet is
  left out and said in the script, not handed to iptables.
- reverse-proxy: `access`, filled in by kiwi-server. A group that reaches a node for
  some services only is refused at the node's other names: all of a node's services
  share one address and port, so the master's firewall alone cannot tell them apart.

## 0.34.0 — a network leaves to the internet through its partner, over the link

- vpn-server: two keys in a federation partner's entry. `exit: true` makes that partner
  this network's way to the internet: what the clients send there goes over the
  federation link (`wg-fed`) and comes out at the partner's master. `internet: true` on
  the other side lets the partner out, to the internet only, never to a private
  address. The partner sees the entry master, not its clients. With the link down the
  clients have no internet: they do not fall back to the master's own connection.
- This is multi-hop between two networks without the entry master being a client of the
  exit master's VPN server: no VPN client container, no second tunnel, no login there.

## 0.33.2 — an empty blocklist database is made anew

- dns: a first start without names can leave Pi-hole a database file with nothing in
  it, and its own fetch cannot build on that (seen on an Odroid). The hourly look
  removes an empty file before it fetches.

## 0.33.1 — the ad blocker blocks

- dns: Pi-hole fetches its blocklist when its container starts, before it can resolve a
  name itself. On every machine whose own lookups go through that Pi-hole the fetch
  failed and the list stayed empty: three test machines answered names for two weeks
  and blocked nothing. A timer now looks at the list soon after every start and once an
  hour, and fetches an empty one again (`kn-pihole-blocklist.timer`).

## 0.33.0 — a module says how to log in to it

- `logins:` in `module.yaml`: what a person types to get into a module's service. Each
  entry has a `label`, and as needed a `site` or an `address`, a `path`, a `user` (a
  literal or Jinja over the settings), the `password` (the key of the secret setting
  that holds it), a `note` and a `when`. Published with the schema, so kiwi-server can
  list every login of a machine. docs/development.md.
- Declared for cloud, opencloud, paperless, portainer, dns (Pi-hole), downloader
  (Transmission, JDownloader), sftp, vault, vpn-server (wg-easy), immich and control.
- An nginx server of a module may carry a `site:` name, for a module with several.

## 0.32.3 — the gateway keeps its clients inside the VPN, whatever happens to its rules

- gateway: a kill switch. What a LAN client sends is never forwarded back out of the
  card it came in on. Before, when the routing rule (table 128) was lost, the gateway
  became a plain router and its clients' traffic left by the home's own connection.
  Seen on an Odroid: systemd-networkd drops rules it did not make when it sets the
  card up anew.
- gateway: `kn-gateway.service` now stays running and looks at the rule, the routes
  and the kill switch twice a minute, and puts back what is gone. A v1 gateway needed
  its services restarted by hand for this.

## 0.32.2 — a file behind a link is written where the link points

- `util.write_bytes` (and `write_text`) follow a link: a control node's fleet file is a
  link into memory, and writing it used to put a plain copy on the disk beside it.
- control: `ram_mb` is 2048 by default (was 256), so install media made on the page fit
  in memory until they are fetched. It is a limit, not a reservation.

## 0.32.1 — a docs/ folder, and a short README

- `docs/`: install, the commands, the machine file, modules and presets, the bundle,
  development. kiwi-network.eu shows these pages from the next release on.
- The README is the short front page now. Its section on hubs said a node hosts a hub
  through a `hub` preset; there is no such preset, and the `hub` and `nostr-relay`
  modules run on a master.

## 0.32.0 — Nextcloud's database password can be changed where it lives

- `rotate:` takes a list of steps, run in order, and `name:` for a container with a name of
  its own (`in:` stays the name after the prefix).
- cloud: `database_password` has two steps: Nextcloud's `config.php` through occ (skipped
  when it already holds the new value), then the roles `oc_nextcloud` and `nextcloud` in
  its Postgres.

## 0.31.1 — the backup server password follows a new seed

- backup: `server_password` is `rotate: restart`. The machine reads it from its restic
  environment at every backup, and its backup servers keep only a hash that derives from
  the same value: both sides follow a new seed at their next apply. Between the two
  applies that machine's backups to that server are refused.

## 0.31.0 — a generated secret can say how it is changed where it lives

- `rotate: { in: <container>, run: <command with $NEW> }` on a generated secret: the
  command runs in that container of the module and sets the new value there, before the
  containers restart with it. kiwi-server `rotate seed` uses it.
- First: the database passwords of Immich and Paperless (`ALTER USER` in their Postgres).

## 0.30.1 — the bundle names the seed it follows

- The bundle's manifest carries `KS_SEED_FROM` (the id of the seed this one replaced) when
  the secrets provider knows one: kiwi-stack 0.8.0 takes a changed seed from that one only.

## 0.30.0 — which generated secrets may change with a restart

- A generated secret can say `rotate: restart`: its containers read it at every start and
  keep it nowhere else, so kiwi-server can replace it when the fleet's seed is replaced
  (kiwi-server `rotate seed`). Marked, after reading what each image does with it: cloud
  (redis_password, onlyoffice_secret, imaginary_secret, whiteboard_secret,
  talk_internal_secret), dns (pihole_password), paperless (secret_key), sftp
  (sftp_password), downloader (transmission_password), vpn-server (wg_password).
- Not marked, so kept as they are: database and admin passwords, the backup passwords,
  Talk's TURN and signaling secrets (Nextcloud adds them once and keeps them), the
  federation secret.

## 0.29.1 — the control node keeps its secrets in RAM

- control: the opened store, job logs and renders live in a tmpfs (`ram_mb`); the disk holds
  the fleet file and the encrypted store only. It waits for the first `control push` instead
  of restarting in a loop.

## 0.29.0 — the control node, SSH over the mesh

- New module `control`: kiwi-server with web pages at `control.<hostname>`, open to the mesh
  only (`allow_from` adds one more network). Its data directory is the fleet directory, and it
  is in the node's backup.
- vpn-client `mesh_ssh` (on by default, nodes only): port 22 of a node's mesh address goes to
  the machine's sshd (`ssh_port` follows `admin.ssh_port`), so the control node and admin
  devices reach every node from anywhere in the VPN.

## 0.28.1 — our own images for arm64 too

- The tang and strfry images are built for linux/amd64 and linux/arm64 (tang 15-kiwi3,
  strfry 1.1.3-kiwi2): a Tang ring or a relay on an Odroid or another arm64 board. Every other
  image the modules use already comes for both.

## 0.28.0 — a cache for the LAN

- New module `cache` for a node: a pull-through mirror per registry (docker.io, ghcr.io,
  quay.io, lscr.io) at `cache.<hostname>/<registry>` behind the reverse proxy, and a caching
  proxy for Debian's package servers on port 3142 (only those; packages are signed).
- Stack settings `registry_mirrors` and `apt_proxy`: what a machine asks first. kiwi-server
  fills them in for the nodes on the cache's LAN.

## 0.27.1 — fail2ban for public sites

- On a master with public sites nginx writes its logs to files as well (kept a day, the journal
  keeps its copy), and fail2ban reads them: nginx-bad-request, nginx-http-auth and
  kiwi-nginx-probe (requests for wp-login.php, .env, cgi-bin and the like, three strikes), banned
  in FORWARD, where the host's port forwarding passes those packets.

## 0.27.0 — fail2ban

- New module `fail2ban` (in the master preset): linuxserver's fail2ban on the host's network,
  an sshd jail (5 failures in 10 minutes, a ban of an hour, all settings) over sshd's log,
  which the host unit `kn-sshd-log` copies out of the journal (the image cannot read it), and
  a rate limit of 20 new SSH connections a minute per address. The mesh is never banned.
- Its port follows `admin.ssh_port` unless set: the jail and the limit watch where sshd
  listens.

## 0.26.3 — a node is back sooner after its master restarts

- vpn-client `keepalive`: 10 seconds for a node joining the fleet's master (was 25), 25 for a
  provider. A restarted master learns where a node is only from the node's next packet: with
  users on the mesh, lychee's services were gone for 30 s after sorbet's WireGuard server
  restarted (tests/drills/users.py in kiwi-server).

## 0.26.2 — a master's own names inside its containers

- On a master the containers found the master's own names at the reverse proxy's own address,
  where nothing listens: the proxy lives in the WireGuard server's namespace. They point at
  that container now (found by kiwi-server check on sorbet).

## 0.26.1 — federation, tried

- A partner's connections into the mesh come from an address of this mesh (`as`, per
  partner): a node routes only its own mesh back through its VPN client, and the answers to a
  partner's own addresses left by the LAN.
- On a master with an exit, the link's packets carry WireGuard's own fwmark into the table
  that leaves by the real interface: through the exit, the partner learnt the exit's address
  and the link went one way.

## 0.26.0 — federation

- vpn-server `federation`: a WireGuard link (`wg-fed`, UDP `federation_port`, 51822) to each
  partner network's master. Their mesh is routed through it; they reach only what is shared
  (`share`: a node, `node:port`, or `service.node` on 443) from the addresses in `from`, and
  this master's DNS. The link's key derives from `federation_secret` (generated from the seed).
- dns: a master forwards each partner's domain to the partner's DNS over the link.
- reverse-proxy `federation` (generated): per name, which partner addresses may open it; the
  partner networks are shut out of every name not shared with them.

## 0.25.2 — multi-hop keeps the master's address

- A master whose VPN client holds another network's config (multi-hop, `vpn_provider:
  custom`) no longer takes that config's address as its own: its Pi-hole answered its own
  names with the other network's address, so its clients could not reach it by name.

## 0.25.1 — the night's backup runs

- The nightly run (its time and the hour after) backs up unless one ran within the hour; a
  backup by hand in the evening skipped the whole night before. Starts at other times (an
  apply, a boot) still wait 20 hours after the last backup.

## 0.25.0 — backups the app can read

- `kiwi-stack snapshots --json`: a line per backup server with restic's JSON.
- backup-server: `keep_daily`, `keep_weekly`, `keep_monthly`, what `kiwi-server prune` keeps.

## 0.24.2 — every setting says what it is for

- Help for the 94 settings that had none, which the app shows beside each field; a test keeps
  every new setting from coming without one.

## 0.24.1 — the automatic restore finishes

- A restore brings the stack up with its target (or `docker compose up`) instead of
  `kiwi-stack start`, which restarts the host units too: the automatic restore runs in
  kn-backup.service, killed itself half way and began again until the start limit stopped it.
- kn-backup.service has no start limit: every apply restarts it, and the limit of 0.24.0
  counted those and kept the night's run from starting. Its retries back off instead, from
  an hour to at most eight.

## 0.24.0 — two copies, and a rebuilt machine brings itself back

- `backup.servers`: a machine backs up to each server in the list, a full copy of its own on
  each, one after the other; a server that fails costs only its copy. `backup.server` stays
  for one. A restore takes the freshest copy, from whichever server has it.
- `backup.restore: auto` (the default): a machine that finds itself in the backups but has
  made none of them (a rebuild) restores every module by itself at its first run, then backs
  up as before. `hold` keeps the old behaviour of waiting for a person.
- `backup-server` keeps no copy of itself: two nodes back each other up.
- A commercial VPN exit (Mullvad through gluetun) that stays unhealthy for five minutes is
  started anew, and with it another server: gluetun restarts a failing tunnel to the same
  server, so a bad server kept a master's exit down for good. Under podman only.
- The settings schema has `required_unless: KEY`.

## 0.23.0 — a restore from before

- `kiwi-stack restore --at TIME MODULE...` puts back the newest snapshot of each module made at
  or before TIME, for a mistake found later than the last backup. Every snapshot is found
  before anything stops, so a time with nothing to restore changes nothing.
- `kiwi-stack snapshots MODULE...` lists only those modules' snapshots.

## 0.22.0 — what shares a network comes back with it

- A container in another's network (Pi-hole, Tor and nginx in the VPN server's or client's)
  is bound to it and wanted by it. With Requires it stayed stopped when the VPN came back after
  a stop, and after a crash it ran on in the old, dead namespace, cut off and looking healthy.
  The master's public sites were down until someone ran `kiwi-stack start`.

## 0.21.0 — a rebuilt machine does not back up its empty self

- A machine that has made no backup but finds snapshots of itself on the server holds its
  backups until `kiwi-stack restore` or `kiwi-stack backup --new`. A rebuilt master backed up its
  fresh, empty state during its first apply, so `restore` put that back instead of the data, and
  the next prune would have kept only it of that day. The timer skips while it is held.

## 0.20.0 — a full disk costs one module

- A repository that could not take a frozen database ends the run. A full disk still answers,
  so each module after it would have sat frozen in its turn, every night.
- Asking whether the repository exists no longer takes a lock. With a stale exclusive lock it
  failed, restic was asked to create the repository, and the run died on "config file already
  exists" before it reached the line that removes such locks.
- A database is frozen for at most 10 minutes (it was 30), and a failed run tries again three
  times, not five.
- A file that goes away while a backup reads it no longer fails the whole run. restic stored
  the rest, and says so with its exit code 3.

## 0.19.0 — a dying backup lets go

- `kn-backup.service` thaws what a run left frozen, after every run. A run killed outright
  thawed nothing, and left a database paused and looking like it was running.
- A database is frozen for at most 30 minutes. A backup server that hung rather than refused
  kept one frozen for as long as it hung, 40 minutes in the test and with no end in sight.
- With the backup server gone a run stops there, instead of freezing each module in its turn.
- A run removes the locks of dead restic processes first: one left by an interrupted prune
  would have stopped every backup after it.
- A run that failed tries again an hour later, up to six times: a backup server rebooting at
  three in the morning no longer costs the night.
- The certificate job names the ACME account to use. certbot refuses to choose when it finds
  several, which a restored machine can have, so no certificate would ever have been renewed
  there. A failed renewal no longer blames the name's DNS record.

## 0.18.0 — the certificates come back too

- The backup holds a public site's Let's Encrypt certificates and ACME account, so a
  rebuilt machine does not have to ask again, which is limited to a few a week.

## 0.17.0 — a restore that cannot saw off its own branch

- `kiwi-stack restore vpn-server` says why it will not: stopping WireGuard on a master
  takes away the mesh the restore comes over. kiwi-server keeps that state itself.
- A restore starts the whole stack again afterwards: a container in another's network
  namespace stops with it, and nothing else brought it back.

## 0.16.0 — the relay

- `vpn-server.unlock_relay` lets a machine that cannot reach its Tang ring at boot ask
  the master's public port instead. The packet goes on into the mesh in netfilter, with
  no process on the master that could learn anything. A gate lets through only the
  addresses enrolled machines last connected from, rate limited, so a box carried off
  elsewhere is dropped first; it is rebuilt from `wg show` every 30 seconds.
- The `tang` module's rings are reachable at the node's mesh address too.

## 0.15.0 — Tang

- The module `tang` serves rings: one Tang server each, with keys of its own, on a port
  of the host. kiwi-server's `unlock:` block binds a machine's disk to them. The rings'
  keys are in the backup, since the machines bound to them need them.
- `ghcr.io/derlocke-ng/tang:15-kiwi2`: a stopped ring is a clean exit, not a failed unit.
- A bind mount with `each:` and `host:` makes one directory per key of a map, and one
  `open_ports` entry can come out as several ports.

## 0.14.0 — backups of a machine's data

- The module `backup` keeps a machine's data with restic, encrypted, on a node running
  the new module `backup-server`: every night, and with `kiwi-stack backup`.
  `kiwi-stack restore MODULE...` puts the newest back, and only those modules stop.
  Passwords come from the seed, one set per machine.
- A module says what it wants kept in a `backup:` block: `frozen` (containers held still
  while their files are read, for databases) and `paths`, `volumes`, `exclude` (read with
  everything running). Vaultwarden, Portainer, Nextcloud, Immich, Paperless, OpenCloud,
  the WireGuard server, the relay, Tor and an sftp folder of its own have one.
- The server gives every machine its own repository and lets it add but not delete, so a
  machine that is taken over cannot destroy its own backups.
- A map setting can hold password hashes of what other machines derive for themselves
  (`generate_each`, `generate_hash_of`).

## 0.13.0 — folders the apps share

- Nextcloud can show folders every user sees and other apps on the host can use:
  `cloud.shared_folders` and, for what another app produces, `cloud.read_only_folders`.
  `kn-cloud-folders.service` hands the shared ones to Nextcloud's user, sets up the
  external storage after every start of the stack, and looks through the read-only ones
  every 15 minutes, so that sync clients get what another app added.
- Immich can read such a folder: `immich.external_dirs`, mounted read-only for an
  External Library.
- Paperless can run as another user (`paperless.user_id`, 33 to share a consume folder
  with Nextcloud) and name its files (`paperless.filename_format`).
- A map setting can check its values (`pattern`) and keys (`key_pattern`); a bind mount
  can stand for every value of a setting (`each`).

## 0.12.1 — Paperless takes a login

- Paperless's login page answered 403. The reverse proxy's `Referrer-Policy: no-referrer`
  makes a browser send `Origin: null` with a form, and Django's CSRF check refuses that.
  A site can now set `referrer_policy`; Paperless uses `same-origin`, every other site
  keeps `no-referrer`.

## 0.12.0 — OpenCloud, Immich and Paperless-ngx to try out

- **`opencloud`**, **`immich`** and **`paperless`**: new modules for a node, each at its
  own name behind the reverse proxy, with generated secrets and a setting for where the
  data lives. `immich.machine_learning` and `paperless.office_documents` turn their
  extra containers off. None is in a preset: add them to `modules:`.
- **Nextcloud installs end-to-end encryption by default** (`cloud.startup_apps`). It takes
  effect on a new install; encrypted folders are chosen per folder in the desktop and
  phone clients.
- The podman runtime translates a compose `entrypoint` of one word.

## 0.11.1 — the golden bundle again

- Tests only: the golden `stack.sh` carried a real version number and `meta.txt` lacked a
  directory, so kiwi-server's check that it carries this release failed. Nothing rendered
  changes.

## 0.11.0 — a calendar's way to Nextcloud

- **`hub.caldav`**: the hub forwards `/remote.php/dav/` to a Nextcloud, so its calendar
  needs no CORS. That path answers the mesh only, on a public hub too: it is the login
  of a private Nextcloud.
- **`cloud.cors_origins`**: hubs on other addresses (Armory on GitHub Pages) may use
  CalDAV from the browser. nginx answers only real CORS preflights itself; a DAV
  client's own `OPTIONS` still reaches Nextcloud, because DAVx5 and others read the
  `DAV:` header from it.
- A master's containers and host can reach the mesh: the masquerade was there, but the
  rule keeping mesh clients off the container network dropped the answers too.
- **Nextcloud sees who its clients are.** It recorded every client as `127.0.0.1`, so
  brute-force protection counted nothing and its logs named nobody. AIO's Caddy replaces
  `X-Forwarded-For` from a proxy outside private address space, which the stack network
  is, so Nextcloud now reads `X-Real-IP`. And the gateway's masquerade no longer hides LAN
  clients of published ports behind the bridge address.
- `pattern` on a list setting now checks every item.

## 0.10.0 — local traffic stays local

- A node's Pi-hole and hosts file answer with the LAN address of nodes on its own
  LAN (`lan_addresses`, mesh address to LAN address). A client at home opening
  `cloud.<node>.home` went through the tunnel to the master and back; now it goes
  across the switch. Mesh clients still ask the master's Pi-hole and get mesh addresses.

## 0.9.1 — a gateway that works, a health check without a shell

- **The `gateway` module works for LAN clients.** Two of its rules were invalid and
  refused at every start, so LAN clients were not masqueraded into the VPN client and
  the rule keeping them off the container network was missing. On a firewalld host
  forwarded LAN traffic was refused as well. A policy now lets it through, and the
  stack's network is trusted permanently, so the reload that needs cannot cut
  containers off from each other. Found with the first real LAN client.
- A LAN client's connection to the gateway node's own mesh address goes straight to
  its reverse proxy: that address lives inside the VPN client and only takes
  connections from the tunnel.
- An exec-style health check (`[CMD, ...]`) now runs directly. It was flattened into
  a string, which podman runs through `/bin/sh`; Collabora's image has no shell, so
  it reported unhealthy forever while working fine.

## 0.9.0 — a public relay knows its members

- **`nostr-relay` authenticates connections (NIP-42).** A key list cannot carry a
  hub: boards, groups and gift wraps are not signed by the person's own key. A
  connection that has proven a member's key may post everything it sends.
- **`members: approved | registered`**: the keys on the list an admin signs (kind
  30000, `d` members), or anyone with an account on this hub. `approved` is the
  default. `write_pubkeys` are the admins and always write; a ban list (`d`
  banned) beats membership.
- From anyone: a gift wrap to a member, and a sign-up (kind 30790) with
  `register_pow` bits of proof of work and at most `register_per_hour` per
  address. Refusals start with `auth-required:`, `restricted:`, `pow:` or
  `rate-limited:`, so a client can act on them.
- **Our own strfry image**, `ghcr.io/derlocke-ng/strfry:1.1.3-kiwi1` (`images/strfry`):
  release 1.1.3 with a patch of a few lines and Python for the write policy. Stock
  strfry tells the policy who a connection is only for a protected event by that
  same key, and sends a challenge only for one, so a member's boards and groups
  could not be accepted. With the patch a connection is challenged when it first
  writes, as NIP-42 clients expect, and the policy sees the key for every event.
- `hub` passes the relay's `register_pow` on as `HUB_REGISTER_POW`.

## 0.8.0 — a public relay is not an open one

- **`nostr-relay` now limits who may post.** Anyone may read; the mesh may post;
  from the internet only the keys in `write_pubkeys` may. `open_writes` is the
  old behaviour, by name.
- **The relay reads the client's address from `X-Real-IP`**, not
  `X-Forwarded-For`. nginx appends to the second, which a client can pre-fill,
  so a stranger could have claimed a mesh address.

## 0.7.1 — from a test certificate to a real one

- Turning `acme_staging` off now gets a real certificate at once. certbot keeps
  a certificate that is not due for renewal, test service or not, so `acme.sh`
  drops one that came from the test service first.

## 0.7.0 — a public hub, and nothing else public with it

- **`reverse-proxy.public`**, for a master: publishes 80 and 443 from the
  WireGuard server's namespace. A site whose name is outside the fleet's domain
  (`hub_domain`, `relay_domain`) is public; **every other site, the admin pages
  among them, answers the mesh only**, enforced in nginx per site. Without
  `public` nothing changes.
- **Let's Encrypt for the public names**: a host timer asks for a certificate
  when one is missing or within 30 days of expiring, over HTTP-01, and has nginx
  reload when one changed. nginx starts on the fleet's certificate until then.
  `acme_email` is optional; `acme_staging` uses the test service, and leaves
  HSTS off so a test certificate cannot stick in a browser.
- A public site's replies to the internet leave by the real interface on a
  double-hop master; its replies to the mesh stay on `wg0`.

## 0.6.0 — hubs live on masters

- **`hub` and `nostr-relay` are for masters now.** A hub may be public, and a
  master is the machine made to face the internet; a node publishes its
  services on its LAN. The node role's `hub` preset is gone: a master lists
  them in its `modules:`. `examples/hub.yaml` shows one.
- Run on a test master: a device on the mesh gets the hub's page and config, the
  relay's NIP-11 document and a websocket, with the fleet CA verifying.

## 0.5.0 — service passwords no longer have to be written down

- **`wg_password`, `pihole_password`, `transmission_password`, `sftp_password`,
  the cloud's and Portainer's `admin_password` are generated when left empty**,
  from the fleet's seed like the cloud's database secrets, the same at every
  render. A value that is set is used as before.
- Portainer left empty used to wait on its first-run page; it now starts with a
  generated password.
- Removing a value from a running machine's settings changes that password.
  Nextcloud's and Portainer's are only read at their first start, so on a
  machine already set up the password stays what it was.

## 0.4.3 — two things a boot got wrong

- **`vpn-client`** sets `net.ipv4.ip_forward=1` itself. A new network
  namespace copies the host's value when it is made, and at boot on podman the
  VPN client's is made before the host's forwarding is on. After every reboot
  nothing could leave through the client, so a master's mesh clients had no
  internet until the stack was restarted (kiwi-server problem 61).
- **`vpn-server`**: where Tor shares the WireGuard server's namespace, the
  namespace gets `net.ipv4.ip_nonlocal_bind=1`. Tor binds the mesh address,
  which exists only once `start.sh` has brought `wg0` up, so its first start
  could fail with `Address not available` at a boot or a re-apply (kiwi-server
  problem 59).

## 0.4.2 — the package says the release

- `lib/kiwimodules/__init__.py` still said 0.3.0 in the 0.4.0 and 0.4.1
  releases, whose `kiwi.manifest` said otherwise, so the package reported the
  old number. Both say 0.4.2 now; there is no other change from 0.4.1.
- A test compares the manifest, the package and the changelog's top entry.
- The release workflow's check that a new tag's version agrees everywhere
  now reads `lib/*/__init__.py` and `VERSION` too; it only knew
  `src/*/__init__.py` and `__version__`, so it passed both releases above.

## 0.4.1 — account-only mounts and a space's relays

- **`hub`**: `account_mounts` (the mounts that ask for an account, a
  username and password for the key, not a key alone; anyone else is told
  why, registers or signs in, and comes back; no age is asked),
  `require_account` (every mount), and `space_relays` (`<space id>=<relays>`
  per line: a space's own relays, the network its mount reads and writes).
  They become `HUB_ACCOUNT_MOUNTS`, `HUB_REQUIRE_ACCOUNT` and
  `HUB_SPACE_RELAYS` for kiwi-framework 0.19's container.

## 0.4.0 — a hub and its relay

- **`nostr-relay`**: strfry behind the reverse proxy at `relay.<hostname>`,
  the relay a hub built on kiwi-framework keeps its events on. A mesh name
  (the fleet's DNS resolves it, the fleet CA signs it), so the relay is
  reachable through the VPN alone; a public relay is a public name in
  `relay_domain`, the host's 443 published and a certificate for the name
  under reverse-proxy. NIP-11 info and the limits are settings; the
  database lives in `<prefix>-nostr-relay/db`.
- **`hub`**: a distribution built with kiwi-framework's `container/Dockerfile`
  (Armory's image `ghcr.io/derlocke-ng/armory` by default, a fork's own
  otherwise) behind the proxy at `hub.<hostname>`. Its `HUB_*` environment
  comes from the module's settings and the container writes it to
  `hub.local.json`, which the page reads before it connects: `relays` (empty:
  this host's nostr-relay), `relays_locked`, `require_hub`, `public_relays`
  and `public_mounts` for a semi-public hub. The render refuses a hub with
  no relay to name, and public mounts without public relays.
- **The node profile's `hub` preset**: vpn-client, reverse-proxy,
  nostr-relay, hub — a private hub as it comes. `examples/hub.yaml` is a
  semi-public one (Armory's chat on public relays).

## 0.3.0 — the stack network and the tunnels get an MTU each

- **`bridge_mtu` and `wg_mtu`** replace the one stack setting `mtu`
  (kiwi-server problem 40). `bridge_mtu` (1500) is the stack's bridge,
  `wg_mtu` (1376) gluetun's `WIREGUARD_MTU`, wg-easy's `WG_MTU` and the
  server's own `wg0`. One 1412 for all three split every full-size tunnel
  packet in two on the bridge, which carries the encrypted packet, 60 bytes
  bigger over IPv4 (80 over IPv6): TLS stalls and stuttering streams through
  the VPN on the v1 fleet. The template context has `bridge_mtu` and
  `wg_mtu` instead of `mtu`.
- **WireGuard's padding counts**: a packet is padded to a multiple of 16 as
  far as the *sending* peer's MTU allows, so a peer with a bigger MTU (the
  commercial exit) grows a 1352-byte packet to 1360 — on the v1 master that
  made 1420-byte packets on a 1412 bridge, about 40 000 split per 50 MB.
  StackSpec refuses a `wg_mtu` whose padded packets plus 80 bytes do not fit
  `bridge_mtu` (at most 1408 under 1500), or below 1280. The default 1376 is
  a multiple of 16 and never grows: 1436 bytes over IPv4 fits a 1452-byte
  DS-Lite path, 1456 over IPv6 a 1460 one (1380 grew to 1392, exactly 1452).
- **The old `mtu`**: a machine that still sets it gets it as `wg_mtu`, the
  bridge at 1500, and a warning; `mtu` and `wg_mtu` together are an error,
  and so is the usual 1412, which no longer fits once padded (1424 + 80).
- **The MSS is set, not clamped to the path**: the vpn-server's `start.sh`
  and the vpn-client's post-rules (`mss_clamp`) set every forwarded SYN to
  `wg_mtu - 40` with `--set-mss`, which never raises a smaller one.
  `--clamp-mss-to-pmtu` reads only the interface a SYN leaves by: on the v1
  master the way back (wg0, 1352) was wider than the exit (1344), clients got
  MSS 1312, and every connection's first full-size upload segment bounced.
- **vpn-server**: `start.sh` sets `wg0` to `wg_mtu` before the MSS rule;
  wg-quick sized it from the bridge (1332 under a 1412 bridge) while the
  clients were told another MTU.
- **vpn-client**: `mss_clamp` defaults to true on a node with the gateway
  module, below the profile's and the machine's own setting: LAN clients
  routed through it advertise MSS 1460, more than the tunnel carries.
- tests/golden/sh3: the MTU lines.

## 0.2.3 — the gateway's masquerade leaves the mesh alone

- **gateway**: the `-o bridge MASQUERADE` for LAN clients excludes the stack
  network and the mesh; with bridged traffic tracked by the host (kiwi-stack
  0.2.2) it had caught the containers' and the mesh clients' traffic too, and
  nginx logged every mesh client as the host (kiwi-server 2.7.1, problem 57).

## 0.2.2 — Portainer reachable from the mesh

- **portainer**: `needs_vpn_dnat: true` — a node whose only web service is
  Portainer behind the reverse proxy had no mesh DNAT at all (kiwi-server
  2.7.1, problem 58, found with the first device).

## 0.2.1 — a group's clients get their answers

- **vpn-server**: inside the WireGuard server the whole mesh is routed into
  `wg0`; before, only the server's own /24 was, and wg-easy adds no route for
  the peers it creates — a device in the `devices` group received nothing
  back (kiwi-server 2.7.1, problem 56, found with the first device).

## 0.2.0 — what the first hardware round found

The modules and the renderer as kiwi-server 2.7.0 has them. Every fix below
was found on 30 October 2026 on the first master and the first gateway+cloud
node that ran a rendered stack, and changes what every preset renders
(tests/golden/sh3 updated with it):

- **NAT out of the VPN client, at last**: an inline `{% if %}` at the end of
  a comment line in `post-rules.txt.j2` had swallowed the newline before the
  masquerade rule, which was part of the comment in every rendered stack;
  gluetun's own traffic worked, nothing forwarded through it came back.
- **Containers without a fixed address draw from an `IPRange`** (the third
  quarter of the stack network, `ip_range` in the compose file) instead of
  taking the fixed ones; a fixed address inside the range is refused.
- **The master's WireGuard server comes up on an nf_tables host**: its
  `start.sh` uses `iptables-nft` where the image has it, `WG_POST_DOWN` is a
  no-op.
- **The gateway module's LAN-to-containers DROP** spares the replies to what
  the containers started and the LAN's connections to published ports
  (`--ctstate NEW ! --ctstatus DNAT`).
- **Pi-hole serves the fleet's records only**: no `AddHost=` into its
  container, `no-hosts` for its dnsmasq (podman copies the host's hosts
  file, where the node's own names are 127.0.0.1).

## 0.1.0 — the renderer carved out of kiwi-server

The modules, the profiles and the `kiwimodules` package as kiwi-server 2.6.0
has them, with `kiwi-modules render machine.yaml -o DIR` for one machine
without a fleet. A rendered sh3 matches kiwi-server's golden bundle byte for
byte (tests/test_render.py). Nothing here has run on hardware yet.
