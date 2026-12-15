# Aurora VPN security policy

**English** · [Русский](docs/security.ru.md)

## Reporting a vulnerability

Please keep vulnerability details out of public issues, pull requests and
discussions. Sign in to GitHub and open the [Security tab](https://github.com/JustRin/aurora-vpn/security).
If **Report a vulnerability** is available, use it to submit a private report.
Otherwise, open an issue asking for a private contact channel. Leave out all
technical details and attachments until you have a private channel.

Please include the following in your **private report**.

- Aurora version or commit, operating system and version, and active network core.
- Relevant settings, including TUN or system proxy mode, routing rules and LAN access.
- What access someone needs to trigger the problem, steps to reproduce it with
  test data, what you expected and what actually happened.
- Who is affected and what data, traffic or privileges are at risk.

For a suspected traffic or DNS leak, identify the application, the rule you
expected to match and how you checked which route the traffic took. Use only
devices and networks you have permission to test.

## What to report

Examples include exposure of credentials, unauthorized control of the network
core, unsafe processing of subscriptions or QR codes, privilege escalation
through a helper or installer, and traffic bypassing the configured VPN rules.
If a bundled dependency is involved, include its version if known and describe
how the issue affects Aurora.

Use [Issues](https://github.com/JustRin/aurora-vpn/issues) for ordinary bugs
such as a display error or a connection failure with no security impact.
Remove sensitive data before posting.

## Using Aurora VPN securely

### Shared computers and multi-tenant environments

On desktop, Aurora's HTTP/SOCKS proxy accepts connections without a password.
With LAN access off, it listens on `127.0.0.1`. Other processes on the same
host, including those running under another account, may still use the proxy.

TUN can also change system routes for other users. Separate OS accounts help
protect files, but they can share the same network stack. If users must be
isolated from one another, run Aurora in a separate virtual machine per user
with its own network stack. Keep the proxy inside that VM.

### LAN access

**Leave LAN access off on public or shared networks.** Enabling it binds the
proxy to all IPv4 interfaces (`0.0.0.0`) without authentication, including on
Android. Any device that can reach the port can use the proxy. If you need to
share it, restrict inbound connections to trusted devices with a firewall.

### Profiles and credentials

- Import links, QR codes and configuration files only from providers you trust.
  Prefer HTTPS subscription URLs. Automatic refresh lets the provider change
  server entries after the initial import.
- Aurora stores servers and subscriptions in local JSON files
  (`servers.json` and `subscriptions.json`) without application-level encryption.
  Restrict access to the data directory and its backups.
- Treat subscription URLs, QR codes and generated configurations as credentials.
  Check logs and screenshots for keys, passwords, tokens, server addresses and
  browsing history before sharing. If a credential was exposed, revoke or
  replace it with your provider.

### Traffic and DNS

System proxy mode covers only applications that honor the proxy settings.
In TUN mode, split tunneling and direct rules can deliberately send traffic
outside the VPN. Check the [routing and DNS rules](docs/architecture.md)
and verify the route and DNS resolver used by each sensitive application,
including after a disconnect or network change.
