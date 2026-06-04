# Initial Server Setup & Hardening (Ubuntu 24.04 / 26.04 LTS)

Taking a freshly provisioned Ubuntu VPS from "root with a password" to a hardened
baseline suitable for deploying applications. Every step lists the **command**, the
**why**, and the **tradeoffs** so you can adapt it instead of copy-pasting blindly.

> Target: Ubuntu Server **24.04 LTS (Noble)** or **26.04 LTS (Resolute Raccoon)**.
> The workflow is identical on both. Two modern-Ubuntu behaviors that can trip up
> older tutorials are flagged inline: **socket-activated SSH** and **journald-first
> logging** (rsyslog still ships by default and writes the classic `/var/log/*.log`
> files, but some minimized cloud images drop it — see §11).

---

## 0. Mental model before you touch anything

Two failure modes dominate this entire process. Internalize them first.

**Lockout ordering.** Every hardening step that touches *access* (firewall, SSH
config) can lock you out of a remote machine permanently if applied in the wrong
order or without verification. The rule: **add and verify the new path before you
remove the old one.** Concretely — get key-based login working and *tested in a
second terminal* before you disable passwords; allow SSH through the firewall
*before* you enable the firewall.

**Keep a session open.** Whenever you change SSH or firewall config, keep your
current SSH session open and test the change from a **new** terminal. If the new
session fails, you still have the old one to revert. Closing your only session
right after `systemctl restart ssh` is how people brick boxes.

Most cloud consoles also provide a web/serial recovery console (DigitalOcean
"Droplet Console", AWS EC2 Serial Console, Hetzner/Linode LISH). Know where yours
is *before* you need it — it's the escape hatch when SSH is gone.

---

## 1. First login

If your provider injected an SSH key at provision time, you may already be on keys
as root — skip to step 2. Otherwise you'll have a root password (often emailed).

```bash
ssh root@SERVER_IP
```

Working as root for the *initial* setup is fine; the goal is to stop using it for
*routine* administration by the end (step 4–5).

---

## 2. System updates

Refresh the package index and upgrade everything before installing anything else,
so you're hardening on top of patched packages rather than stale ones.

```bash
apt update          # refresh the list of available packages + versions
apt upgrade -y      # install newer versions of installed packages
apt full-upgrade -y # also handle upgrades that add/remove deps (kernel, etc.)
apt autoremove -y   # drop orphaned dependencies
```

- **How:** `apt update` syncs metadata from the repos in `/etc/apt/sources.list*`;
  `upgrade` then installs newer versions. `full-upgrade` is allowed to remove
  packages to satisfy dependencies (relevant for kernel/meta-package transitions).
- **Reboot if the kernel changed.** `[ -f /var/run/reboot-required ]` (or just
  `cat /var/run/reboot-required`) tells you. Running kernel ≠ installed kernel
  until you reboot, so security fixes in the kernel aren't live until then.

```bash
cat /var/run/reboot-required 2>/dev/null && reboot
```

---

## 3. Non-root user with sudo

Why not just use root? Three reasons. (1) **Accountability** — `sudo` actions are
logged with the invoking user; root actions are anonymous. (2) **Blast radius** —
a normal shell can't silently destroy the system on a typo; `sudo` forces an
intentional escalation per command. (3) **Attack surface** — disabling root SSH
login (step 5) removes the single most-guessed username on the internet.

```bash
adduser deploy                 # creates user + home dir, prompts for a password
usermod -aG sudo deploy        # add to the 'sudo' group -> grants sudo rights
```

- `adduser` (Debian/Ubuntu wrapper) is friendlier than the low-level `useradd`:
  it creates the home directory, sets up the shell, and prompts interactively.
- The `sudo` **group** is the Ubuntu mechanism that maps to a rule in
  `/etc/sudoers` (`%sudo ALL=(ALL:ALL) ALL`). Group membership = sudo capability.
- **Set a real password even if you'll use keys.** `sudo` reauthentication uses
  it, and a locked-password user can't `sudo` normally.

Verify:

```bash
groups deploy                  # should include 'sudo'
su - deploy -c 'sudo whoami'   # should print 'root' after entering deploy's pw
```

---

## 4. SSH key pair (key-based authentication)

### Why keys beat passwords
A password is a low-entropy secret transmitted (in hashed challenge form) and
guessable by brute force — which is exactly what the internet's bots do all day.
An SSH key pair is **asymmetric**: the **private key** never leaves your laptop;
the server only ever sees the **public key**. Authentication proves you hold the
private key without transmitting it. Brute-forcing a modern key is computationally
infeasible, which is what makes step 5 (disabling passwords) safe.

### Generate the pair — on your LOCAL machine, not the server

```bash
ssh-keygen -t ed25519 -C "deploy@my-vps"
# Accept the default path (~/.ssh/id_ed25519) or name it per-server.
# ALWAYS set a passphrase -> encrypts the private key at rest.
```

- **`ed25519` over RSA.** Ed25519 is a modern elliptic-curve scheme: shorter keys,
  faster, and no need to reason about RSA key sizes. Use `-t rsa -b 4096` only if
  you must talk to ancient systems that don't support Ed25519.
- **Passphrase tradeoff.** A passphrase means a stolen laptop ≠ a stolen server.
  The cost (retyping it) is eliminated by `ssh-agent`, which caches the decrypted
  key for your session:

```bash
eval "$(ssh-agent -s)" && ssh-add ~/.ssh/id_ed25519
```

### Install the public key on the server

Easiest, from your local machine:

```bash
ssh-copy-id deploy@SERVER_IP     # appends your PUBLIC key to the server
```

Manual equivalent (understand what `ssh-copy-id` actually does):

```bash
# On the server, as 'deploy':
mkdir -p ~/.ssh && chmod 700 ~/.ssh
nano ~/.ssh/authorized_keys      # paste the CONTENTS of ~/.ssh/id_ed25519.PUB
chmod 600 ~/.ssh/authorized_keys
```

- **Permissions are load-bearing.** `sshd` refuses keys if `~/.ssh` is group/other
  writable or `authorized_keys` is too permissive (defense against another local
  user planting a key). `700` on the dir, `600` on the file.
- **Public vs private:** you copy the `.pub` file. If you ever paste a private key
  onto a server, regenerate the pair — it's compromised.

### CRITICAL verification — do this before step 5

From a **new** terminal, confirm key login works *without* a password:

```bash
ssh deploy@SERVER_IP            # should drop you in with no password prompt
                               # (only the key passphrase, handled locally)
```

If this fails, fix it now. Do **not** proceed to disable passwords until it works.

---

## 5. Harden the SSH daemon

### The modern-Ubuntu trap: config drop-ins
Ubuntu's `/etc/ssh/sshd_config` starts with `Include /etc/ssh/sshd_config.d/*.conf`,
and cloud images frequently ship a `50-cloud-init.conf` in that directory that
**re-enables `PasswordAuthentication`**. A later `Include`d file wins over the main
file for a given directive. Editing the main file and "fixing" password auth there
can be silently overridden. **Put your hardening in a drop-in with a high number**
so it loads last:

```bash
sudo nano /etc/ssh/sshd_config.d/99-hardening.conf
```

```conf
# /etc/ssh/sshd_config.d/99-hardening.conf
PasswordAuthentication no       # the whole point: kill brute-forceable logins
KbdInteractiveAuthentication no # close the keyboard-interactive side door
PubkeyAuthentication yes        # keys only
PermitRootLogin no              # no direct root SSH; escalate via sudo instead
PermitEmptyPasswords no
MaxAuthTries 3                  # cheap way to cut brute-force log noise
```

- **`PermitRootLogin no`** removes the universally-targeted `root` account from
  the attack surface. Alternative `prohibit-password` allows root *with keys only*
  — slightly more convenient for automation, slightly larger surface. `no` is the
  stricter default; prefer it unless tooling forces otherwise.
- Leave `Port 22` as-is for this project. On **changing the SSH port:** it is
  *security through obscurity*. It does cut automated-scanner log noise
  meaningfully, but provides ~zero protection against a targeted attacker who runs
  one `nmap`. It also breaks tooling that assumes 22 and (see below) needs a
  *socket* edit on modern Ubuntu, not just a `Port` line. Net: optional noise
  reduction, not a security control. Don't mistake it for one.

### Validate, then reload

```bash
sudo sshd -t                    # syntax-check the config; fix errors BEFORE reload
sudo systemctl reload ssh       # reload (graceful) rather than restart where possible
```

> **Socket-activation gotcha (24.04+).** On these releases SSH is started via
> `ssh.socket`, and the **listening port is owned by the socket unit, not
> `sshd_config`.** Your auth-hardening drop-in above works fine through a normal
> reload. But if you *also* want to change the port, editing `Port` does nothing
> until you edit the socket: `sudo systemctl edit ssh.socket` and set
> `[Socket] ListenStream=` (clear, then re-add your port), then
> `sudo systemctl daemon-reload && sudo systemctl restart ssh.socket`.

Service/alias names on modern Ubuntu: the unit is `ssh.service` (with `sshd`
as an alias). Use `ssh`, not `sshd`, in `systemctl` commands.

### Verify again, in a new terminal
```bash
ssh deploy@SERVER_IP            # still works via key
ssh root@SERVER_IP              # should now be REFUSED
```

---

## 6. Firewall — UFW

UFW ("Uncomplicated Firewall") is a thin, sane front-end over `iptables`/`nftables`.
Default-deny inbound + allow only what you need is the principle: a service you
forgot to firewall can't be reached if nothing's allowed by default.

**Order matters — allow SSH before enabling, or you lock yourself out.**

```bash
sudo ufw default deny incoming   # baseline: drop unsolicited inbound
sudo ufw default allow outgoing  # let the server reach the internet (updates, etc.)
sudo ufw allow OpenSSH           # app profile = port 22/tcp (or 'sudo ufw allow 22/tcp')
sudo ufw enable                  # turns it on; warns it may disrupt SSH — you're safe
                                 # because you allowed SSH first
sudo ufw status verbose          # confirm rules
```

- **Why `default deny incoming`:** inbound is where attacks arrive; outbound from a
  trusted server is generally allowed (tighten later if you're doing egress
  filtering for exfiltration defense — a more advanced posture).
- **Adding services later** (the skill the project wants you to have):

```bash
sudo ufw allow 80/tcp            # HTTP
sudo ufw allow 443/tcp           # HTTPS
sudo ufw allow from 203.0.113.4 to any port 5432 proto tcp   # Postgres, one IP only
sudo ufw delete allow 80/tcp     # remove a rule
sudo ufw status numbered         # list with indexes; 'ufw delete N' by number
```

- **Tradeoff vs. cloud security groups.** Your provider's security group / network
  firewall (AWS SG, DO Cloud Firewall, Hetzner Firewall) sits *in front* of the
  host and is arguably more robust (a compromised host can't disable it). UFW is
  host-local defense-in-depth. Use both; they're complementary, not redundant.

---

## 7. Fail2Ban

Fail2Ban watches logs for repeated auth failures and temporarily bans the source
IP via firewall rules.

```bash
sudo apt install fail2ban -y
sudo nano /etc/fail2ban/jail.local        # NEVER edit jail.conf; it's overwritten on upgrade
```

```ini
[sshd]
enabled  = true
backend  = systemd     # Robust default: reads auth events from the journal, so the
                       # jail works whether or not rsyslog/auth.log is present on
                       # your image. (The default 'auto' usually picks systemd too,
                       # but being explicit removes the ambiguity.)
maxretry = 3           # failures before a ban
findtime = 10m         # ...within this window
bantime  = 1h          # ban duration (consider 'bantime.increment = true' for escalation)
```

```bash
sudo systemctl enable --now fail2ban
sudo fail2ban-client status sshd          # shows currently-banned IPs and totals
```

**Honest assessment — read this, don't skip it.** Once you've disabled password
auth (step 5), Fail2Ban's protective value *for SSH specifically* drops sharply:
there's no password to brute-force, so attempts fail at the key stage and there's
nothing meaningful to "protect" beyond cutting log volume. Its real ongoing value
is (a) reducing journal/log noise from constant scanners, and (b) protecting *other*
services you add later (web app login endpoints, mail, etc.) where credential
brute-force is still viable. The project asks for it as a foundational skill —
install it, but understand it's defense-in-depth here, not the primary control.
Your key-only SSH config is doing the heavy lifting.

---

## 8. Automatic security updates — unattended-upgrades

Unpatched, internet-facing software is the most common real-world compromise vector.
Automating *security* patches closes the window between disclosure and your manual
intervention.

```bash
sudo apt install unattended-upgrades -y
sudo dpkg-reconfigure -plow unattended-upgrades   # enables it; writes 20auto-upgrades
```

Tune what gets installed and reboot behavior:

```bash
sudo nano /etc/apt/apt.conf.d/50unattended-upgrades
```

Key knobs:
```conf
// Keep the default Allowed-Origins so ONLY security updates auto-install.
Unattended-Upgrade::Automatic-Reboot "true";          // reboot if a patch needs it...
Unattended-Upgrade::Automatic-Reboot-Time "04:00";    // ...at a quiet hour
Unattended-Upgrade::Remove-Unused-Dependencies "true";
```

Verify the schedule and dry-run:
```bash
cat /etc/apt/apt.conf.d/20auto-upgrades                # should show Update + Upgrade = "1"
sudo unattended-upgrade --dry-run --debug              # see what it WOULD do
```

- **The real tradeoff: unattended reboots vs. uptime.** `Automatic-Reboot "true"`
  means a kernel/glibc patch can reboot your box at 04:00 unannounced. For a single
  app server that's usually correct (a brief restart beats running a vulnerable
  kernel). For stateful services without graceful-restart handling, or anything
  where surprise downtime is unacceptable, set it `"false"` and reboot in a
  controlled maintenance window — but then *commit to actually doing it*, because a
  pending-reboot box is running old code. The dangerous middle ground is
  `"false"` + never rebooting.
- **Scope:** by default only the **security** pocket auto-installs. Don't widen it
  to all updates on a server unless you have staging/canaries — feature updates
  carry regression risk that security patches (narrow, backported) largely don't.

---

## 9. Timezone and hostname

```bash
# Timezone — affects log timestamps, cron, scheduled jobs. UTC is the common
# server choice (no DST ambiguity, correlates cleanly across regions); local
# time is fine for a single-region personal box.
timedatectl list-timezones | grep -i berlin
sudo timedatectl set-timezone Europe/Berlin     # or 'Etc/UTC'
timedatectl                                      # verify; also shows NTP sync status

# Hostname — identity in logs, prompts, and monitoring. Make it meaningful.
sudo hostnamectl set-hostname web-prod-01
```

Map the hostname to loopback so local resolution and `sudo` don't complain:

```bash
sudo nano /etc/hosts
# Ensure a line like:
# 127.0.1.1   web-prod-01
```

- **Why a meaningful hostname:** when you're staring at aggregated logs or a
  monitoring dashboard across N servers, `web-prod-01` vs `ubuntu-s-1vcpu` is the
  difference between instant orientation and confusion. Cheap to set, pays off
  every incident.
- **Time sync** is handled by `systemd-timesynced` (NTP) out of the box; confirm
  `System clock synchronized: yes` in `timedatectl`. Skewed clocks break TLS,
  logs, and token validation.

---

## 10. Service management — systemctl

`systemd` is the init system and service manager. `systemctl` is how you inspect
and control units (services, sockets, timers). The four verbs you'll use constantly:

```bash
systemctl status ssh            # current state, recent log lines, PID, memory
sudo systemctl start  nginx     # start now (this boot only)
sudo systemctl stop   nginx     # stop now
sudo systemctl restart nginx    # stop + start (full reload of the process)
sudo systemctl reload nginx     # re-read config WITHOUT dropping connections (if supported)
sudo systemctl enable  nginx    # start automatically at boot (creates symlink in wants/)
sudo systemctl disable nginx    # don't start at boot
sudo systemctl enable --now nginx   # enable + start in one shot
```

- **`enable` vs `start` is the classic confusion.** `start` affects the *current*
  runtime only; reboot and it's gone. `enable` affects *boot behavior* only; it
  doesn't start the service now. You almost always want both — hence `--now`.
- **`reload` vs `restart`:** `reload` re-reads config in place (zero downtime, e.g.
  nginx, sshd); `restart` kills and respawns (drops connections). Reach for
  `reload` first if the service supports it.

Useful inspection:
```bash
systemctl list-units --type=service --state=running   # what's actually running
systemctl list-unit-files --state=enabled             # what starts at boot
systemctl is-active ssh && systemctl is-enabled ssh    # quick scriptable checks
systemctl --failed                                     # anything that crashed
```

---

## 11. Log inspection — journalctl and /var/log

### journalctl (the systemd journal)
Modern Ubuntu funnels most service and system logs into the binary `systemd`
journal, queried with `journalctl`.

```bash
journalctl -xe                     # recent logs + explanations, jump to end
journalctl -u ssh                  # only the ssh unit's logs
journalctl -u ssh --since "1 hour ago"
journalctl -f                      # live tail (like tail -f for the whole system)
journalctl -p err -b               # only errors, this boot ('-b' = current boot)
journalctl --since "2026-06-01" --until "2026-06-02"
journalctl -k                      # kernel ring buffer (like dmesg)
```

- **Why a binary journal:** structured, indexed, queryable by unit/priority/time/
  boot, and rotation is built in. The tradeoff is you can't `grep` the raw file —
  you go through `journalctl` (which is more powerful anyway). Check disk usage with
  `journalctl --disk-usage`; cap it in `/etc/systemd/journald.conf`
  (`SystemMaxUse=`) if needed.

### /var/log — the file-based logs that still matter
Not everything is in the journal. Know where to look:

```bash
ls /var/log/
```

| Path | What's in it |
|---|---|
| `/var/log/dpkg.log` | package install/remove history |
| `/var/log/apt/history.log`, `term.log` | apt transactions + full output |
| `/var/log/unattended-upgrades/` | what auto-updates installed (audit trail) |
| `/var/log/fail2ban.log` | bans/unbans, jail activity |
| `/var/log/ufw.log` | firewall hits — **only if** `sudo ufw logging on` |
| `/var/log/kern.log` | kernel messages (when present) |
| `/var/log/auth.log` | SSH/sudo/PAM auth events. **Present by default** on standard Ubuntu Server (rsyslog ships and is the default logger since 20.04). Exception: some *minimized cloud images* ship without rsyslog — there, auth events live only in the journal (`journalctl -u ssh` or `journalctl _COMM=sshd`). Check with `systemctl is-active rsyslog`. |

> If `systemctl is-active rsyslog` returns `active` (the default on standard
> server images), `/var/log/auth.log` and friends exist. If you're on a minimized
> cloud image that lacks it, `sudo apt install rsyslog` restores the files — but
> querying the journal works either way and is the modern path.

---

## 12. Verification checklist

Run these top to bottom. Each line should match the expected result.

```bash
# --- User & sudo ---
groups deploy | grep -qw sudo && echo "OK: deploy has sudo"

# --- SSH hardening (run sshd -T to see the EFFECTIVE merged config) ---
sudo sshd -T | grep -E '^(passwordauthentication|permitrootlogin|pubkeyauthentication)'
#   expect: passwordauthentication no
#           permitrootlogin no
#           pubkeyauthentication yes
ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no deploy@SERVER_IP
#   expect: "Permission denied" — proves passwords are truly off
ssh root@SERVER_IP
#   expect: refused — proves root login is off

# --- Firewall ---
sudo ufw status verbose
#   expect: Status: active; default deny (incoming); 22/OpenSSH ALLOW

# --- Fail2Ban ---
systemctl is-active fail2ban          # expect: active
sudo fail2ban-client status sshd      # expect: jail present, backend systemd

# --- Automatic updates ---
cat /etc/apt/apt.conf.d/20auto-upgrades
#   expect: APT::Periodic::Update-Package-Lists "1"; ... Unattended-Upgrade "1";
systemctl is-enabled unattended-upgrades   # expect: enabled

# --- Host config ---
timedatectl    # expect: correct Time zone + "System clock synchronized: yes"
hostnamectl    # expect: your meaningful hostname

# --- Patch level ---
apt list --upgradable 2>/dev/null      # expect: empty (or only non-security)
cat /var/run/reboot-required 2>/dev/null   # expect: nothing -> no pending reboot
```

If every line matches, the baseline is in place: non-root admin, key-only SSH with
root disabled, default-deny firewall, brute-force throttling, automatic security
patching, correct time/identity, and you can read the logs to prove it.

---

## What this baseline does NOT cover (know the gaps)

This is a *foundation*, not a complete production posture. Deliberately out of scope
here, and worth adding as the box takes on a real role:

- **Application-layer hardening** — TLS, reverse proxy config, secrets management,
  least-privilege service accounts for whatever you deploy.
- **Egress filtering / outbound firewall** — relevant for exfiltration defense once
  the box handles sensitive data.
- **Auditing & intrusion detection** — `auditd`, file-integrity monitoring (AIDE),
  centralized log shipping (so a compromised host can't erase its own logs).
- **SSH 2FA** — hardware-backed keys (FIDO2: `ssh-keygen -t ed25519-sk`) or TOTP,
  if the threat model warrants it.
- **Kernel/sysctl hardening, AppArmor profiles, automatic kernel livepatching**
  (Ubuntu Pro Livepatch avoids reboot windows entirely — relevant to the step-8
  reboot tradeoff).
- **Backups.** Hardening protects against compromise; it does nothing against
  deletion, ransomware, or provider failure. Untested backups don't count.

Treat the checklist as the price of admission, then layer the above based on what
the server actually does and what it's actually exposed to.
