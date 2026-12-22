# The bundle

A *bundle* is the directory that `kiwi-modules render` writes. It holds every
file the machine needs to run its stack. kiwi-stack installs it with
`sudo kiwi-stack apply DIR`. You only need this page when you want to look
inside a bundle or when you work on kiwi-modules or kiwi-stack.

```
sh3.bundle/
  stack.sh                 the list of everything in the bundle
  docker-compose.yml       the stack as a compose file
  quadlets/                one unit file per container, for podman
  host-units/              systemd units a module wants on the host
  kiwi/env/<service>.env   the secrets of each container
  kiwi/ca/kiwiCA.crt       the network's CA certificate, when one is given
  <prefix>-<module>/       the configuration files of each module
```

| Part | What it is |
|---|---|
| `stack.sh` | A bash file that only sets variables whose names start with `KS_`. kiwi-stack reads it and nothing else to learn what the bundle holds: the modules, the unit files, the images, the ports, the directories, the kernel settings and the addresses to print after the start. `KS_STACK_APPS` says which containers, files and host units are each app's. |
| `docker-compose.yml` | The whole stack. On docker, kiwi-stack uses it as it is. On podman, the unit files in `quadlets/` are made from it. |
| `quadlets/` | A *quadlet* is a unit file from which podman and systemd start one container. There is one per container, one for the network, and `kiwi-stack.target`, which starts them together. |
| `host-units/` | Units that run on the host and not in a container, for example the routing of the `gateway` module. |
| `kiwi/env/` | The passwords and keys, one file per container. The unit files name them as their environment file, so no secret stands in a unit file that every user can read. |
| `<prefix>-<module>/` | The module's own files, for example `nginx.conf` or `wg0.conf`. The prefix is `kn` on a node and `km` on a master. |

The mode of every file is listed in `stack.sh` (`KS_STACK_FILES`). The files
with secrets have the mode `0600`, so only root reads them on the machine.

`stack.sh` is the agreement between kiwi-modules and kiwi-stack. kiwi-stack
does not know any module. It installs what `stack.sh` names.

## Parts kept ready for another machine

A machine can keep a part of another machine ready: kiwi-server's `keep_ready`
names the standby. Its bundle then also holds that part, made with the
settings and secrets of the machine that runs it. Its services are in the
compose profile `kiwi-ready`, which no `up` starts, and their quadlets have no
`[Install]` section. `stack.sh` lists them in `KS_STACK_READY`; the part gets
no site in the proxy, no port, no host unit and no backup there, and the
addresses of the machine's own containers stay as they were. kiwi-stack pulls
their images with the others and starts them only with `kiwi-stack ready start`.

Two more files make a switch fast:

- `<prefix>-nginx/nginx-ready.conf` is the proxy's configuration as it is once
  the parts kept ready run there. `kiwi-stack ready start` writes it over
  `nginx.conf` and reloads the proxy, so the parts answer to their names at
  once; the apply that follows writes the proxy's own configuration again.
- On a machine with the `dns` part, the names of parts kept ready anywhere in
  the network (`StackSpec.moving`) are not among Pi-hole's own records but in
  `<prefix>-pihole/moving/kiwi.hosts`, a hosts file Pi-hole reads from a
  directory it watches. kiwi-server's switch rewrites that file on every
  machine that answers for names, so the name points at the new machine in
  seconds without restarting Pi-hole.
