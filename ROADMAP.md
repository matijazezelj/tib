# Roadmap

What is in a release is in the [changelog](CHANGELOG.md).

## Next
- [ ] VIB asks TIB about its CVEs through the [API](docs/api.md), so that both show the same facts
- [ ] Shared test data for that API in both projects, so that a change in one cannot break the other unnoticed
- [ ] VIB decides what to fix first from those facts. TIB reports what KEV and EPSS say, and does not set priorities

## Ideas
Not planned for a release yet. Anything that needs an account would be optional.

- Telegram or Slack alert when a new KEV CVE matches your environment
- MISP feed support (self-hosted threat sharing)
- AlienVault OTX integration (IOC lookups)
- GreyNoise integration: is this CVE being scanned for right now?
- Shodan CVE exposure lookup for public IPs
- Threat actor attribution (CVEs linked to known APT campaigns)
- NVD descriptions and references
- VEX (Vulnerability Exploitability eXchange) import
- Weekly report as PDF
