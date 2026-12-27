# 🛡️ SOON SIEM V4.2

Personal Security Information and Event Management
system for Arch Linux.

## Features

- Real-time intrusion detection
- Application-level network monitoring
- VPN connection monitoring
- Firewall table monitoring
- Security event correlation
- Risk scoring and anomaly detection
- SHA-256 file integrity monitoring
- GeoIP country analysis
- Authentication log monitoring
- Desktop security notifications
- Daily and weekly security reports
- Native Noctalia dashboard

## Architecture

```mermaid
flowchart TD
    A[Suricata IDS] --> E[Python Collector]
    B[OpenSnitch] --> E
    C[Mullvad VPN] --> E
    D[nftables] --> E
    E --> F[(SQLite)]
    F --> G[V4.2 Analytics Engine]
    B --> G
    G --> H[Threat Detection]
    G --> I[Risk Scoring]
    G --> J[GeoIP Analysis]
    G --> K[Noctalia Dashboard]
    G --> L[Security Reports]
```

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python |
| Interface | Luau |
| Database | SQLite |
| IDS | Suricata |
| Application Firewall | OpenSnitch |
| Firewall | nftables |
| VPN | Mullvad |
| Automation | systemd |
| OS | Arch Linux |
| Desktop | Hyprland / Noctalia |

## Security Design

- Local event processing
- Authenticated loopback API
- Offline GeoIP lookup
- No automatic network blocking
- No automatic firewall rule modifications

## Testing

```bash
python3 -I src/soon-siem.py test
python3 -I src/soon-siem-v4.py test
```

## Project Status

Experimental personal cybersecurity project.
Developed with AI-assisted programming.
Tested in a personal Arch Linux environment.
External security services require separate configuration.

## Credits

Suricata, Emerging Threats, OpenSnitch,
Mullvad and Noctalia.

IP Geolocation by [DB-IP](https://db-ip.com/)
under CC BY 4.0.
