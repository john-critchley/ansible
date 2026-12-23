# uucp

Taylor UUCP 1.07 over stunnel-terminated TLS.

Builds from upstream source, installs the config, wires uucico into systemd
socket activation, and adds the UUCP sections to the host's existing
`stunnel.conf`.

## Design

uucico never speaks to the network. It binds loopback only; stunnel terminates
TLS, verifies the peer certificate against the shared CA, and forwards to it.
The UUCP password is a second factor inside an already authenticated tunnel,
not the security boundary.

    peer ──TLS──> :10540 stunnel ──plain──> 127.0.0.1:540 uucico (socket-activated)

    uucico ──plain──> 127.0.0.1:541x stunnel ──TLS──> peer:10540

Taylor UUCP has no bind-address option, so a `uucico -e -p` listener would bind
`0.0.0.0` and expose a cleartext password-auth service. `systemd`
`ListenStream=127.0.0.1:540` with `Accept=yes` binds loopback exactly, and
`uucico -l` with no `-p` reads the accepted connection from stdin. That is the
classic inetd mode, so the FreeBSD equivalent is an ordinary inetd line.

## Ports

Uniform on every host, so a number means the same thing anywhere.

| Port | Bind | Purpose |
|------|------|---------|
| 540 | loopback | raw uucico, socket-activated |
| 10540 | public | stunnel TLS listener |
| 5410 / 5411 / 5412 | loopback | outbound tunnel to pomelo / gravlax / kelp |

UUCP port names follow the destination: `to-gravlax` is service 5411 everywhere.

## Authentication

Per-direction logins, no shared secret. A caller authenticates as `U<its own
nodename>`. Outbound credentials go in `/etc/uucp/call`, inbound in
`/etc/uucp/passwd`, both 0600 uucp:uucp. `sys` uses `call-login *` /
`call-password *` so no secret lands in a world-readable file.

Passwords come from `secrets.yml` as `uucp_pw_<caller>_to_<callee>`, one per
link direction.

## Usage

    ansible-playbook uucp.yml -e @secrets.yml
    ansible-playbook uucp.yml -e @secrets.yml -e target=kelp
    ansible-playbook uucp.yml -e @secrets.yml --tags firewall

The firewall play mutates AWS security groups, so it is tagged `never` and runs
only when asked for explicitly.

Topology lives in `uucp_topology.yml`: who links to whom, who can be called,
which region, and the client certificate overrides for hosts whose stunnel
globals are a server identity.

## Adding a host

1. Add it to `uucp_topology.yml` and to the `peers` list of each host it links to.
2. Give it a loopback port in `uucp_peer_ports` (role defaults).
3. Generate `uucp_pw_<a>_to_<b>` for each direction into `secrets.yml`.
4. Run the playbook, then `--tags firewall` if it is on EC2.

It needs stunnel already configured with the shared CA; the role asserts this
rather than inventing its own TLS.

## Notes

- **Check mode does not work for a first install.** `get_url` reports changed
  without downloading, so the unarchive that follows has nothing to unpack.
  Check mode is fine once the binaries are present.
- **`/var/spool/uucppublic` must be 1777.** Taylor UUCP checks the
  destination's accessibility as the *requesting* user, not as uucp, so 0700
  fails every inbound transfer with "not permitted to receive" even though uucp
  can write there. This is the single most likely thing to break if someone
  tightens permissions later.
- **The lock directory is compiled in** (`/usr/spool/uucp`, from `policy.h`) and
  cannot be set from the config file. Changing it means rebuilding everywhere.
- **gcc 14 needs the CFLAGS in `uucp_cflags`.** This is C89 from 2003; Debian 13
  will not build it otherwise.
- **`configure` predates autoconf 2.50**, so CFLAGS must be passed in the
  environment. As an argument it is read as a host type.
- **stunnel connects by FQDN.** Short names are only in pomelo's `/etc/hosts`;
  gravlax and kelp cannot resolve each other without it.

## Mail layer

See `roles/uucp_mail/README.md` and notes `uucp/mail`. The combined entry point
is `uucp_mail_provision.yml`. New nodes default to non-callable; explicitly set
`callable: true` only for a node intended to accept TLS connections.
