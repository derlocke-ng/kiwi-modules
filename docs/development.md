# Development

This page is for people who change kiwi-modules: the renderer in
`lib/kiwimodules`, a module in `modules/` or a profile in `profiles/`.

## Layout

| Path | What it holds |
|---|---|
| `lib/kiwimodules/` | The Python package: the renderer, the settings resolver, the quadlet writer, the command line. |
| `modules/<name>/` | One module: `module.yaml`, its compose fragment and its templates. |
| `profiles/<name>/role.yaml` | One profile: its module list or presets, and defaults for the modules. |
| `examples/` | Machine files that CI renders. |
| `tests/` | The unit tests and the golden bundle. |

The format of `module.yaml` and `role.yaml` is described with kiwi-server:
[Modules](https://kiwi-network.eu/docs/server/modules/).

## Run the tests

```bash
python3 tests/run-parallel.py              # every test, one process per core
python3 -m unittest discover -s tests -v   # one after the other, each test named
```

The tests need PyYAML and Jinja2. They render every preset, compare one
machine with a stored result, and check that a generated secret has the value
it always had.

`tests/golden/sh3` is that stored result, called the *golden bundle*. It is
the same machine that kiwi-server renders in its own tests, and both must
match it byte for byte. When a change to a module is meant to change the
rendered files, the golden bundle has to be updated in both repositories.

## What CI checks

For every pull request and every change of `main`, on Ubuntu:

1. `shellcheck` on `bin/kiwi-modules` and `install.sh`,
2. that every Python file compiles,
3. the unit tests,
4. an install into a temporary prefix and a render of `examples/sh3.yaml`,
   `examples/master.yaml` and `examples/hub.yaml`.

A newer push to a pull request ends the run of the one before it.

## Release

The version is the `VERSION` line in `kiwi.manifest` and `VERSION` in
`lib/kiwimodules/__init__.py`. They must be the same, and `CHANGELOG.md` gets
an entry.

When a change with a new version reaches the `main` branch, a workflow makes
the tag `vX.Y.Z` and the release. Nothing is tagged by hand.

## How kiwi-server takes a release

kiwi-server carries a copy of this repository's `lib/kiwimodules`, `modules/`
and `profiles/`. Its script `tools/vendor.sh` copies a release in by tag, and
its file `VENDORED` names the tag. A change here reaches a fleet when
kiwi-server has taken the release and has been released itself.

## Secrets that follow a new seed

A generated secret can say how it takes a new value when a fleet replaces its
seed. kiwi-server's command `rotate seed` uses it.

| In `module.yaml` | Meaning |
|---|---|
| `rotate: restart` | The containers read the secret at every start and keep it nowhere else. New files and a restart are enough. |
| `rotate: { in: <container>, run: <command> }` | The secret lives in a database or an account. The command runs in that container of the module before the restart, with the new value in `$NEW` and the one before in `$OLD`, and sets it there. `name:` in place of `in:` names a container whose name does not start with the prefix. |
| a list of such mappings | The steps run in order. All of them must work. |
| nothing | The secret keeps its value when the seed is replaced. |

A command must work whatever the value is at that moment, and it must be safe
to run twice. It ends with 0 only when `$NEW` works in the app: kiwi-server then
forgets the value from before. The admin password of an app is changed only while
the account still has `$OLD`. When neither value signs in (another password,
name or address, or password logins off) the command changes nothing, says so
and ends with 77. kiwi-server then runs it with the older values it knows, and
after the last one it names the app and does not try again until the next new
seed. Any other code is tried again. A command passes both values on through the environment or its input, not
as arguments of a program.
`tests/apps/rotate-passwords.sh` runs the commands in the apps' own images.

The backup module runs the same commands on the machine. `kiwi/backup/secrets`
(mode `0600`, never in a backup) has the value in force of each such setting and
the ones it had before, which kiwi-server derives from the network's older seeds.
An app's backup carries only a keyed sum of the value its data has
(`kiwi/backup/holds/<module>/secrets`): enough to see whether it is the one in
force, and nothing that signs in. Where it is not, `backup.sh` sets the one in
force, with each of the earlier ones as `$OLD`: after a restore, and at every start
of the stack. So a command also runs in an app that was just restored: it ends with
another code than 0 or 77 until the app can take the value. `$OLD` is a value
nothing has when there is none from before. `tests/apps/restore-old-backup.sh`
tries it with Paperless.
A machine file without a `seed` has nothing to key the sums with, so none of this is
written, and a restored app keeps the passwords of its backup.

`kiwi/backup/not-set` names what is left, a line `MODULE KEY waits` or
`MODULE KEY unknown`. *waits*: the app did not take it yet, and the next start or
backup tries again. *unknown*: every command ended with 77, so a person gave the app
another one. A person sets the one in force in the app, or leaves it.

Between the start of a restored app and the moment its secrets are set, the app
takes the passwords of its backup: seconds as a rule, up to 15 minutes for an app
that starts slowly, and until the next start or backup for one that `not-set` names.

## Images a script runs

A module whose own scripts start a container (the backup part's restic, the reverse proxy's certbot) names those
images in `helper_images:`, a list of templates in its `module.yaml`. They count as the stack's images: kiwi-stack
pulls them at the apply and its prune keeps them. An entry that renders empty is left out, so an image is named only
where its script is there:

```yaml
helper_images: ["{{ acme_image if public_names else '' }}"]
```

## Logins

A module that has something a person signs in to says so in `module.yaml`.
kiwi-server lists these logins with `kiwi-server logins`, on the control page
and in the desktop app. Nobody then has to look for a user name or a password
in the settings.

```yaml
logins:
  - label: Downloads (JDownloader)
    site: jd
    user: "{{ jd_web_user or transmission_user }}"
    password: [jd_web_password, transmission_password]
    when: jdownloader
```

| Key | Meaning |
|---|---|
| `label` | What it is, in plain words. This key is required. |
| `site` | Which of the module's sites the login belongs to. It is the `site:` name that one of the module's `nginx` servers gives itself. Without it, the login belongs to the module's first site. |
| `path` | Appended to the site, for example `/admin`. |
| `address` | A whole address in place of `site` and `path`, for a service that the reverse proxy does not serve, for example `sftp://{{ hostname }}:{{ sftp_port }}`. |
| `user` | The user name. Leave it out when the service asks for a password only. |
| `password` | The key of the `secret` setting that holds the password. A list of keys means the first of these settings that is set. Leave it out when the network keeps no password, and say in `note` how a person gets in. |
| `note` | One plain sentence for the person who reads the list. |
| `when` | The name of a setting, of a `derived` value, or `has_<module>`. The login is listed only while that value is set. |
| `kind` | Whose the login is: `own` (every person has their own), `shared` (the admins') or `program` (a device or a script uses it). Without it, a login with a `password` is shared and one without is each person's own. |
| `used_by` | The device or program, with `kind: program`, for example `"{{ used_by }}"`. |
| `sso` | The name of a setting or of a `derived` value. While that value is set, people sign in here with the network's accounts, and a shared login is listed as `emergency`. |

`user`, `address`, `note` and `used_by` are Jinja templates over the module's settings,
like the module's other templates. The address of a site is
`https://<site><path>`. A machine without the `reverse-proxy` module serves no
sites, so a login that belongs to a site has no address there.

A login is checked when the modules are read. An unknown key, a `password`
that is not a secret setting of the module, a `site` that no nginx server of
the module has, and a `when` or `sso` that names nothing are errors.

`Renderer.logins(spec)` in `lib/kiwimodules/modules.py` gives the logins of one
machine with its own values filled in: module, label, address, user name,
password, note and whose it is. The passwords are in that list, so it is for the person who
asked and never for a log.
