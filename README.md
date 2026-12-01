# TNAC+ v1.2.2

**English** · [Tiếng Việt](README.vi.md)

[MIT License](LICENSE) · [Responsible use and disclaimer](DISCLAIMER.md)

TNAC+ gives network engineers a web console to manage device access, review administrator sessions and search operational Syslog. Operators can send alerts to Slack or Mattermost.

**[Security validation](SECURITY-VALIDATION.md)** · [CI results by commit](https://github.com/Inoji00/TACACS/actions/workflows/ci.yml) · [Reproduce tests and image scans](TESTING.md)

> [!IMPORTANT]
> **Cisco switch integration verified.** TNAC+ has been tested on a Cisco Catalyst 2960X in the lab for TACACS+ sign-in, EXEC authorization, session and command accounting, and receipt of operational Syslog. Compatibility depends on the switch model, OS, firmware and configuration.
>
> **Need help integrating another vendor?** If you cannot get it working, email **[lehoangtuansang@gmail.com](mailto:lehoangtuansang@gmail.com)** with the vendor, model, OS/firmware, desired feature and a redacted error or log sample. These reports help resolve integration issues, broaden tested coverage and improve TNAC+ for everyone.

## Fresh installation on Ubuntu

Clone the default branch below for the current installer.

Use an amd64 Ubuntu VM with Python 3.12 or later and venv, Docker Engine, Buildx, Compose v2, and a management IPv4 address. The VM needs Internet access to fetch base images and dependencies.

```bash
git clone https://github.com/Inoji00/TACACS.git 'TNAC+'
cd 'TNAC+'
sudo bash install.sh
sudo bash tnac status
```

When prompted, enter the CIDR containing the VM's IPv4 address. Open the HTTPS URL shown by the installer. Run `sudo bash tnac credentials` in a private terminal to retrieve the initial credentials, then change the password after signing in.

## Deployment architecture

Three endpoints on the management IP serve different clients. Web Admin reads Syslog through a read-only volume mount.

```mermaid
flowchart LR
    Browser -->|HTTPS 8443| Proxy -->|Unix socket| Admin["Web Admin"]
    Device -->|TACACS+ TCP 49| AAA
    Device -->|Syslog UDP 514| Collector
    AAA --> PG[(PostgreSQL)]
    Admin --> PG
    Collector --> Logs[(Syslog volume)]
    Admin -->|read only| Logs
```

## Verify the installation

Check container health with `sudo bash tnac status`, then sign in to Web Admin. Use a test account to open a new SSH session to a registered device and check its authentication result in AAA logs. Enable command accounting on the device to see individual commands. For Syslog, send an event and search for its source IP in **Device Syslog**.

```mermaid
flowchart TD
    S["Device AAA requests"] --> A["Authentication: check credentials"]
    S --> E["EXEC authorization: resolve group mapping"]
    S --> C["Command authorization: evaluate active policy"]
    S --> R["Accounting: record session or command"]
```

Device configuration determines which requests are sent. EXEC access through a group mapping can operate independently of command authorization.

## Guides

- [Installation and HTTPS verification](INSTALL.md)
- [Operations CLI and troubleshooting](OPERATIONS.md)
- [Security controls, CVE patch status, and test coverage](SECURITY.md)
- [Upgrade an existing v1.0 appliance](UPGRADE.md)
- [Release history](CHANGELOG.md)
- [Connect a Cisco switch to TNAC+ (English / Tiếng Việt)](CISCO-AAA.md)
- [Device Syslog deployment and rollback](DEVICE-SYSLOG.md)
