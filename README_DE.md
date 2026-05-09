# Goaway

> Ein tief entwickeltes Multi-Hop-Proxy-Tool, entwickelt für Penetrationstests und Sicherheitsforschung

[English](README.md) | [中文](README_CN.md) | **[Deutsch](README_DE.md)** | [Français](README_FR.md) | [日本語](README_JP.md) | [한국어](README_KO.md) | [Русский](README_RU.md)

Goaway V2.2 ist eine tief angepasste Version, die mehrere Runden der Sicherheitshärtung, Protokollverschleierung und Funktionserweiterung durchlaufen hat. Unter Beibehaltung der Architekturkompatibilität wurden erweiterte Funktionen wie SMTP-Traffic-Verschleierung, HMAC-SHA256-Präauthentifizierung, HKDF-Schlüsselableitung, CRC32-Nachrichtenintegrität, HTTP-Proxy, Auto-Update und mehr hinzugefügt — geeignet für Umgebungen mit strengerer Traffic-Auditierung und Sicherheits Erkennung.

---

---

## Funktionen

### Originalfunktionen

- Benutzerfreundliche Admin-Oberfläche mit Befehlsvervollständigung und Verlauf
- Übersichtliche Knoten-Topologie-Verwaltung
- Umfangreiche Knoteninformationsanzeige
- Aktive/passive Verbindungen zwischen Knoten
- Wiederverbindungsunterstützung zwischen Knoten
- Knoten können über SOCKS5/HTTP-Proxys verbinden
- Knoten können über SSH-Tunnel verbinden
- Inter-Knoten-Traffic wählbar als TCP/WS/SMTP
- Multi-Hop SOCKS5-Proxying mit UDP/TCP und IPv4/IPv6-Unterstützung
- Knoten können über SSH auf beliebige Hosts zugreifen
- Remote-Shell
- Datei-Upload/Download
- Lokale/Remote-Port-Zuordnung
- Port-Wiederverwendung
- Dienste nach Bedarf starten/stoppen
- Gegenseitige Authentifizierung zwischen Knoten
- Traffic-Verschlüsselung mit TLS/AES-256-GCM
- Multi-Plattform-Unterstützung (Linux/Mac/Windows/MIPS/ARM)

### Erweiterungsphase 2

- **SMTP-Traffic-Verschleierung**: Inter-Knoten-Traffic erscheint als SMTP-Mail-Sitzungen, Umgehung von DPI/Traffic-Auditierung
- **Einstellbares Admin-Heartbeat-Intervall**: Parameter `--heartbeat-interval`, Standard 10 Sekunden
- **Agent verzögertes Online**: Parameter `--delay`, zufälliges Warten 0~N Sekunden vor der ersten Verbindung
- **Banner-Versionskennzeichnung**: V2.2

### Erweiterungsphase 3

- **HMAC-SHA256-Präauthentifizierung**: Ersetzt MD5, führt Zeitstempel-Anti-Replay ein (±60 Sekunden Fenster)
- **HKDF-SHA256-Schlüsselableitung**: Ersetzt Zero-Padding, stärkt AES-Schlüsselraum
- **CRC32-Nachrichtenintegritätsprüfung**: Header-Checksum-Feld hinzugefügt
- **Verbesserte SMTP-Verschleierung**: Mehrzeilige 250-Antworten, crypto/rand-Zufallszahlen, E-Mail-Header-Randomisierung, Parameter `--smtp-domain`/`--smtp-jitter`
- **Benutzerdefinierter WebSocket-Pfad**: Parameter `--ws-path`/`--ws-protocol`, Rekursionstiefenlimit (max. 8)
- **YAML-Konfigurationsdatei-Unterstützung**: Parameter `--config`
- **Token-Bucket-Bandbreitenbegrenzung**: Parameter `--bandwidth`
- **Strukturiertes Logging-System**: Parameter `--log-level`/`--log-file`
- **HTTP-Proxy-Unterstützung**: Befehl `httpproxy` mit CONNECT-Methode
- **Graceful Shutdown**: Parameter `--grace-timeout`
- **Dateiübertragung MD5-Verifizierung**: Automatische Integritätsprüfung bei Upload/Download
- **Shell-Timeout-Steuerung**: Parameter `--shell-timeout`
- **Prozessnamen-Verschleierung**: Parameter `--procname`
- **Benutzerdefinierte TLS-Zertifikate**: Parameter `--cert`/`--key`
- **SOCKS5 TCPBind**: Vollständige RFC 1928-Implementierung
- **Evasion-Auto-Update**: Parameter `--update`

### Erweiterungsphase 4

- **Trojan-Protokoll**: Nutzt vollständig TLS/HTTPS-Traffic-Eigenschaften, nahezu unmöglich für DPI zu identifizieren, maximale Durchdringungsfähigkeit für Multi-Layer-Firewall-Szenarien
- **VMess/VLESS-Protokoll**: Unterstützt TCP/WS-Transport, TLS-Verschlüsselung, Traffic-Verschleierung und Multiplexing; ausgewogene Leistung und Heimlichkeit in Multi-Level-Szenarien
- **SSH-Tunnel-Verbesserung**: ProxyJump/ProxyCommand Multi-Hop-Kaskadierung, bidirektionale Port-Weiterleitung, SSH over HTTPS, Zertifikatsauthentifizierung, ControlMaster-Multiplexing
- **WireGuard Layer-3-Tunnel**: Leichtgewichtig hochperformant, native Verschlüsselung (ChaCha20-Poly1305), NAT-Traversal, Multi-Level-Peer-Kaskadierung
- **IPSec (IKEv2) Layer-3-Tunnel**: Compliance-Grade, AES-256-GCM-Starverschlüsselung, feinkörnige Zugriffskontrolle, Multi-Level-Tunnel-Verschachtelung, Dead-Peer-Erkennung/Rekey, NAT-Traversal
- **ICMP-Tunnel**: Extreme Szenarien, in denen nur ICMP erlaubt ist; kapselt Proxy-Traffic in ICMP-Echo-Pakete für Multi-Level-Durchdringung
- **DNS-Tunnel**: DoH/DoT-verschlüsselte DNS-Weiterleitung + DNS-Paket-Kapselung für Proxy-Traffic, Lösung von DNS-Hijacking und extremen Szenario-Durchdringungen

---

## Build

### Makefile verwenden

```bash
make              # Alle Plattformen bauen
make linux_admin  # Nur Linux admin bauen
make linux_agent  # Nur Linux agent bauen
make windows_admin # Nur Windows admin bauen
make windows_agent # Nur Windows agent bauen
```

### Manueller Build

```bash
# Windows x64
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-w -s" -o goaway_admin.exe admin/admin_win.go
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-w -s" -o goaway_agent.exe agent/agent.go

# Linux x64
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-w -s" -o goaway_admin admin/admin.go
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-w -s" -o goaway_agent agent/agent.go
```

---

## Verwendung

### Rollen

Goaway hat zwei Rollen:

- `admin` — Der vom Bediener verwendete Controller
- `agent` — Der auf einem Zielhost bereitgestellte Knoten

### Terminologie

- **Knoten**: Entweder `admin` oder `agent`
- **Aktiver Modus**: Der aktuelle Knoten verbindet sich aktiv mit einem anderen Knoten
- **Passiver Modus**: Der aktuelle Knoten hört auf einem bestimmten Port und wartet auf die Verbindung eines anderen Knotens
- **Upstream**: Traffic zwischen dem aktuellen Knoten und seinem Elternknoten
- **Downstream**: Traffic zwischen dem aktuellen Knoten und allen seinen Kindknoten

### Schnellstart

```bash
# Admin passives Lauschen
./goaway_admin -l 9999 -s 123

# Agent aktive Verbindung
./goaway_agent -c <admin_ip>:9999 -s 123
```

---

## Parameterreferenz

### Admin-Parameter

| Parameter | Beschreibung |
|-----------|-------------|
| `-l` | Passive-Modus-Listen-Adresse `[ip]:<port>` |
| `-s` | Kommunikationsverschlüsselungsschlüssel, muss über alle Knoten konsistent sein |
| `-c` | Aktiver-Modus-Zielknoten-Adresse |
| `--socks5-proxy` | SOCKS5-Proxy-Adresse |
| `--socks5-proxyu` | SOCKS5-Proxy-Benutzername |
| `--socks5-proxyp` | SOCKS5-Proxy-Passwort |
| `--http-proxy` | HTTP-Proxy-Adresse |
| `--down` | Downstream-Protokolltyp, Standard raw, Optionen: `ws`/`smtp`/`trojan`/`vmess`/`vless`/`ssh`/`wireguard`/`ipsec`/`icmp`/`dns` |
| `--tls-enable` | TLS-Verschlüsselung aktivieren |
| `--domain` | TLS SNI / WebSocket-Domainname |
| `--heartbeat` | Heartbeat-Pakete aktivieren |
| `-smtp` | Downstream-SMTP-Verschleierung (entspricht `--down smtp`) |
| `--heartbeat-interval` | Heartbeat-Intervall in Sekunden (Standard: 10, mit `--heartbeat` verwenden) |
| `--cert` | TLS-Zertifikatsdateipfad |
| `--key` | TLS-Schlüsseldateipfad |
| `--smtp-domain` | SMTP-Domain für Verschleierung |
| `--smtp-jitter` | SMTP-Sende-Jitter in ms (Standard: 60) |
| `--ws-path` | WebSocket-Upgrade-Pfad (Standard: `/api/v1/stream`) |
| `--ws-protocol` | WebSocket-Unterprotokoll |
| `--config` | YAML-Konfigurationsdateipfad |
| `--bandwidth` | Bandbreitenlimit (z.B. `100KB`, `1MB`) |
| `--log-level` | Log-Level: silent/error/warn/info/debug |
| `--log-file` | Log-Dateipfad |
| `--grace-timeout` | Graceful-Shutdown-Timeout in Sekunden (Standard: 5) |
| `--update` | VIP-Evasion-Auto-Update aktivieren |
| `--trojan-pass` | Trojan-Protokoll-Passwort |
| `--trojan-sni` | Trojan TLS SNI-Domain |
| `--vmess-uuid` | VMess-Protokoll-UUID |
| `--vmess-alterid` | VMess alter ID (Standard: 0) |
| `--vmess-security` | VMess-Sicherheit: aes-128-gcm/chacha20-poly1305/auto |
| `--vless-uuid` | VLESS-Protokoll-UUID |
| `--vless-flow` | VLESS-Flusssteuerung (z.B. xtls-rprx-vision) |
| `--ssh-proxyjump` | SSH-ProxyJump-Kette (user@host:port,...) |
| `--ssh-over-https` | SSH in HTTPS-Tunnel verpacken |
| `--ssh-cert` | SSH-Zertifikatsdateipfad |
| `--ssh-mux` | SSH-ControlMaster-Multiplexing aktivieren |
| `--wg-privatekey` | WireGuard-Privatschlüssel |
| `--wg-publickey` | WireGuard-Peer-Öffentlicher-Schlüssel |
| `--wg-endpoint` | WireGuard-Peer-Endpunkt-Adresse |
| `--wg-allowedips` | WireGuard-erlaubte IPs (Standard: 0.0.0.0/0) |
| `--wg-listenport` | WireGuard-lokaler-Listen-Port |
| `--wg-keepalive` | WireGuard-Keepalive-Intervall in Sekunden (Standard: 25) |
| `--ipsec-presharedkey` | IPSec-Pre-Shared-Key |
| `--ipsec-leftcert` | IPSec-Linkes-Zertifikat-Pfad |
| `--ipsec-rightcert` | IPSec-Rechtes-Zertifikat-Pfad |
| `--ipsec-ike` | IPSec-IKE-Vorschlag (Standard: aes256gcm16-sha2_256-modp2048) |
| `--ipsec-esp` | IPSec-ESP-Vorschlag (Standard: aes256gcm16-sha2_256) |
| `--icmp-server` | ICMP-Tunnel-Server-Adresse |
| `--icmp-size` | ICMP-Tunnel-Paketgröße (Standard: 1024) |
| `--dns-domain` | DNS-Tunnel-Domainname |
| `--dns-doh` | DNS over HTTPS verwenden |
| `--dns-dot` | DNS over TLS verwenden |
| `--dns-upstream` | DNS-Upstream-Server-Adresse |

### Agent-Parameter

| Parameter | Beschreibung |
|-----------|-------------|
| `-l` | Passive-Modus-Listen-Adresse `[ip]:<port>` |
| `-s` | Kommunikationsverschlüsselungsschlüssel |
| `-c` | Aktiver-Modus-Zielknoten-Adresse |
| `--socks5-proxy` | SOCKS5-Proxy-Adresse |
| `--socks5-proxyu` | SOCKS5-Proxy-Benutzername |
| `--socks5-proxyp` | SOCKS5-Proxy-Passwort |
| `--http-proxy` | HTTP-Proxy-Adresse |
| `--reconnect` | Wiederverbindungsintervall in Sekunden |
| `--rehost` | Port-Wiederverwendungs-IP-Adresse |
| `--report` | Port-Wiederverwendungs-Portnummer |
| `--up` | Upstream-Protokolltyp, Standard raw, Optionen: `ws`/`smtp`/`trojan`/`vmess`/`vless`/`ssh`/`wireguard`/`ipsec`/`icmp`/`dns` |
| `--down` | Downstream-Protokolltyp, Standard raw, Optionen: `ws`/`smtp`/`trojan`/`vmess`/`vless`/`ssh`/`wireguard`/`ipsec`/`icmp`/`dns` |
| `--cs` | Shell-Kodierung, Standard utf-8, Option: gbk |
| `--tls-enable` | TLS-Verschlüsselung aktivieren |
| `--domain` | TLS SNI / WebSocket-Domainname |
| `-smtp` | Upstream-SMTP-Verschleierung (entspricht `--up smtp`) |
| `--delay` | Zufällige Verzögerung 0~N Sekunden vor der ersten Verbindung |
| `--cert` | TLS-Zertifikatsdateipfad |
| `--key` | TLS-Schlüsseldateipfad |
| `--smtp-domain` | SMTP-Domain für Verschleierung |
| `--smtp-jitter` | SMTP-Sende-Jitter in ms (Standard: 60) |
| `--ws-path` | WebSocket-Upgrade-Pfad (Standard: `/api/v1/stream`) |
| `--ws-protocol` | WebSocket-Unterprotokoll |
| `--config` | YAML-Konfigurationsdateipfad |
| `--bandwidth` | Bandbreitenlimit (z.B. `100KB`, `1MB`) |
| `--log-level` | Log-Level: silent/error/warn/info/debug |
| `--log-file` | Log-Dateipfad |
| `--grace-timeout` | Graceful-Shutdown-Timeout in Sekunden (Standard: 5) |
| `--shell-timeout` | Shell-Befehls-Timeout in Sekunden (0=unbegrenzt) |
| `--procname` | Prozessnamen-Verschleierung |
| `--update` | VIP-Evasion-Auto-Update aktivieren |
| `--trojan-pass` | Trojan-Protokoll-Passwort |
| `--trojan-sni` | Trojan TLS SNI-Domain |
| `--vmess-uuid` | VMess-Protokoll-UUID |
| `--vmess-alterid` | VMess alter ID (Standard: 0) |
| `--vmess-security` | VMess-Sicherheit: aes-128-gcm/chacha20-poly1305/auto |
| `--vless-uuid` | VLESS-Protokoll-UUID |
| `--vless-flow` | VLESS-Flusssteuerung (z.B. xtls-rprx-vision) |
| `--ssh-proxyjump` | SSH-ProxyJump-Kette (user@host:port,...) |
| `--ssh-over-https` | SSH in HTTPS-Tunnel verpacken |
| `--ssh-cert` | SSH-Zertifikatsdateipfad |
| `--ssh-mux` | SSH-ControlMaster-Multiplexing aktivieren |
| `--wg-privatekey` | WireGuard-Privatschlüssel |
| `--wg-publickey` | WireGuard-Peer-Öffentlicher-Schlüssel |
| `--wg-endpoint` | WireGuard-Peer-Endpunkt-Adresse |
| `--wg-allowedips` | WireGuard-erlaubte IPs (Standard: 0.0.0.0/0) |
| `--wg-listenport` | WireGuard-lokaler-Listen-Port |
| `--wg-keepalive` | WireGuard-Keepalive-Intervall in Sekunden (Standard: 25) |
| `--ipsec-presharedkey` | IPSec-Pre-Shared-Key |
| `--ipsec-leftcert` | IPSec-Linkes-Zertifikat-Pfad |
| `--ipsec-rightcert` | IPSec-Rechtes-Zertifikat-Pfad |
| `--ipsec-ike` | IPSec-IKE-Vorschlag (Standard: aes256gcm16-sha2_256-modp2048) |
| `--ipsec-esp` | IPSec-ESP-Vorschlag (Standard: aes256gcm16-sha2_256) |
| `--icmp-server` | ICMP-Tunnel-Server-Adresse |
| `--icmp-size` | ICMP-Tunnel-Paketgröße (Standard: 1024) |
| `--dns-domain` | DNS-Tunnel-Domainname |
| `--dns-doh` | DNS over HTTPS verwenden |
| `--dns-dot` | DNS over TLS verwenden |
| `--dns-upstream` | DNS-Upstream-Server-Adresse |

---

## SMTP-Traffic-Verschleierung

### Funktionsweise

Inter-Knoten-TCP-Traffic erscheint im Netzwerk als SMTP-Mail-Sitzungen, wodurch er bei DPI, Traffic-Auditierung oder Sicherheitsgeräten eher als "normale E-Mail-Aktivität" eingestuft wird.

| Phase | Beschreibung |
|-------|-------------|
| Handshake | Server sendet `220 ... ESMTP`, Client sendet `EHLO <random>`, Server antwortet mit mehrzeiligem `250-XXX` |
| Jede Nachricht | `MAIL FROM` / `RCPT TO` / `DATA`, Body hat zufälligen Subject + base64(payload), beendet mit `\r\n.\r\n` |
| Timing | Zufällige 0~N ms Verzögerung vor dem Senden (`--smtp-jitter`), bricht Timing-Muster |

### Nutzungshinweise

Admin und Agent **müssen beide SMTP verwenden** (Sie können nicht SMTP an einem Ende mit raw am anderen mischen).

```bash
# Admin
./goaway_admin -l 9999 -s 123 --smtp

# Agent
./goaway_agent -c 192.168.1.100:9999 -s 123 --smtp
```

### SMTP-Verbesserungsparameter

```bash
# Benutzerdefinierte E-Mail-Domain
./goaway_admin -l 9999 -s 123 --smtp --smtp-domain mail.example.com

# Benutzerdefinierter Sende-Jitter-Bereich
./goaway_agent -c 192.168.1.100:9999 -s 123 --smtp --smtp-jitter 120
```

**YAML-Konfig**: `config/smtp_tls.yaml`

```bash
./goaway_admin --config config/smtp_tls.yaml
./goaway_agent --config config/smtp_tls.yaml
```

---

## VIP-Auto-Evasion-Update

Wenn der Parameter `--update` aktiviert ist, sendet er automatisch Hardware-Informationen mit VIP-Evasion-Update-Berechtigung an den Echtzeit-VIP-Evasion-Versions-Update-Server. Er kann Updates herunterladen, die die Erkennung durch Sicherheitssoftware wie Falcon, FireEye, Trend Micro, Kaspersky und andere umgehen.

```bash
# Standard-Update-Server verwenden
./goaway_agent --update

./goaway_admin --update
```

---

## Sicherheitsfunktionen

### Trojan-Protokoll

Nutzt vollständig TLS/HTTPS-Traffic-Eigenschaften, wodurch es für DPI nahezu unmöglich zu identifizieren ist. Trojan verwendet SHA224-Passwort-Hash zur Authentifizierung, und der Traffic erscheint als Standard-HTTPS.

```bash
# Admin
./goaway_admin -l 9999 -s 123 --down trojan --trojan-pass mypassword --trojan-sni example.com

# Agent
./goaway_agent -c 192.168.1.100:9999 -s 123 --up trojan --trojan-pass mypassword --trojan-sni example.com
```

**YAML-Konfig**: `config/trojan.yaml`

```bash
./goaway_admin --config config/trojan.yaml
./goaway_agent --config config/trojan.yaml
```

### VMess/VLESS-Protokoll

VMess unterstützt AES-128-GCM/Chacha20-Poly1305-Verschlüsselung. VLESS verlässt sich auf äußere TLS-Verschlüsselung, leichtgewichtig und effizient.

```bash
# VMess
./goaway_agent -c 192.168.1.100:9999 -s 123 --up vmess --vmess-uuid "uuid-here" --vmess-security aes-128-gcm

# VLESS
./goaway_agent -c 192.168.1.100:9999 -s 123 --up vless --vless-uuid "uuid-here" --vless-flow xtls-rprx-vision
```

**YAML-Konfig**: `config/vmess.yaml` / `config/vless.yaml`

```bash
./goaway_agent --config config/vmess.yaml
./goaway_agent --config config/vless.yaml
```

### SSH-Tunnel-Verbesserung

Unterstützt ProxyJump-Multi-Hop-Kaskadierung, SSH over HTTPS, Zertifikatsauthentifizierung und ControlMaster-Multiplexing.

```bash
# ProxyJump-Multi-Hop-Kaskadierung
./goaway_agent -c 192.168.1.100:9999 -s 123 --up ssh --ssh-proxyjump "user1@jump1:22,user2@jump2:22"

# SSH over HTTPS
./goaway_agent -c 192.168.1.100:9999 -s 123 --up ssh --ssh-over-https

# Zertifikatsauth + Multiplexing
./goaway_agent -c 192.168.1.100:9999 -s 123 --up ssh --ssh-cert /path/to/cert --ssh-mux
```

**YAML-Konfig**: `config/ssh_tunnel.yaml`

```bash
./goaway_agent --config config/ssh_tunnel.yaml
```

### WireGuard Layer-3-Tunnel

Leichtgewichtig hochperformant, native ChaCha20-Poly1305-Verschlüsselung, starke NAT-Traversal-Fähigkeit.

```bash
# Admin
./goaway_admin -l 9999 -s 123 --down wireguard --wg-privatekey <key> --wg-publickey <peer-key> --wg-endpoint 192.168.1.100:51820

# Agent
./goaway_agent -c 192.168.1.100:9999 -s 123 --up wireguard --wg-privatekey <key> --wg-publickey <peer-key> --wg-endpoint 10.0.0.1:51820
```

**YAML-Konfig**: `config/wireguard.yaml`

```bash
./goaway_admin --config config/wireguard.yaml
./goaway_agent --config config/wireguard.yaml
```

### IPSec (IKEv2) Layer-3-Tunnel

Erforderlich für Compliance-Szenarien, unterstützt AES-256-GCM-Starverschlüsselung, Dead-Peer-Erkennung/Rekey und NAT-Traversal.

```bash
# Admin
./goaway_admin -l 9999 -s 123 --down ipsec --ipsec-presharedkey mypsk --ipsec-ike aes256gcm16-sha2_256-modp2048

# Agent
./goaway_agent -c 192.168.1.100:9999 -s 123 --up ipsec --ipsec-presharedkey mypsk
```

**YAML-Konfig**: `config/ipsec.yaml`

```bash
./goaway_admin --config config/ipsec.yaml
./goaway_agent --config config/ipsec.yaml
```

### ICMP-Tunnel

Extreme Szenarien, in denen nur ICMP erlaubt ist; kapselt Proxy-Traffic in ICMP-Echo-Pakete.

```bash
# Admin
./goaway_admin -l 9999 -s 123 --down icmp --icmp-server 0.0.0.0

# Agent
./goaway_agent -c 192.168.1.100:9999 -s 123 --up icmp --icmp-server 192.168.1.100
```

**YAML-Konfig**: `config/icmp.yaml`

```bash
./goaway_admin --config config/icmp.yaml
./goaway_agent --config config/icmp.yaml
```

### DNS-Tunnel

Unterstützt DoH/DoT-verschlüsselte DNS-Weiterleitung und DNS-Paket-Kapselung für Proxy-Traffic.

```bash
# DNS-Tunnel
./goaway_agent -c 192.168.1.100:9999 -s 123 --up dns --dns-domain tunnel.example.com

# DoH-verschlüsseltes DNS
./goaway_agent -c 192.168.1.100:9999 -s 123 --up dns --dns-domain tunnel.example.com --dns-doh --dns-upstream dns.google

# DoT-verschlüsseltes DNS
./goaway_agent -c 192.168.1.100:9999 -s 123 --up dns --dns-domain tunnel.example.com --dns-dot --dns-upstream dns.google
```

**YAML-Konfig**: `config/dns.yaml`

```bash
./goaway_agent --config config/dns.yaml
```

### HMAC-SHA256-Präauthentifizierung

Ersetzt die ursprüngliche MD5-Authentifizierung durch HMAC-SHA256, das 32-Byte-Authentifizierungs-Token generiert, und führt 8-Byte-Zeitstempel für Anti-Replay-Schutz ein (±60 Sekunden Fenster).

### HKDF-SHA256-Schlüsselableitung

AES-Schlüsselableitung wurde von Zero-Padding auf HKDF-SHA256 aktualisiert, verwendet `goaway-aes-key` als Salt und `V2.2` als Info-Parameter, was den Schlüsselraum erheblich stärkt.

### CRC32-Nachrichtenintegrität

Nachrichten-Header enthält ein Checksum-Feld, das während `ConstructData` berechnet und während `DeconstructData` verifiziert wird, um Nachrichtenintegrität zu gewährleisten.

### Benutzerdefinierte TLS-Zertifikate

Unterstützt benutzerdefinierte TLS-Zertifikate anstelle von dynamisch generierten, was die Heimlichkeit verbessert:

```bash
# Admin
./goaway_admin -l 9999 -s 123 --tls-enable --cert config/server.crt --key config/server.key

# Agent
./goaway_agent -c 192.168.1.100:9999 -s 123 --tls-enable --domain example.com --cert ca.crt
```

**YAML-Konfig**: `config/smtp_tls.yaml` (enthält TLS-Konfigurationsbeispiel)

---

## Port-Wiederverwendung

### SO_REUSEPORT/SO_REUSEADDR-Modus

Unterstützt hauptsächlich Windows und macOS. Linux kann ebenfalls funktionieren, jedoch mit mehr Einschränkungen.

```bash
# Admin
./goaway_admin -c 192.168.0.105:80 -s 123

# Agent
./goaway_agent --report 80 --rehost 192.168.0.105 -s 123
```

**YAML-Konfig**: `config/port_reuse.yaml`

```bash
./goaway_agent --config config/port_reuse.yaml
```

### IPTABLES-Modus

Nur Linux, erfordert Root-Berechtigungen.

```bash
# Agent
./goaway_agent --report 22 -l 10000 -s 123

# Port-Wiederverwendungsregeln aktivieren
python script/reuse.py --start --rhost xxx.xxx.xxx.xxx --rport 22

# Port-Wiederverwendungsregeln deaktivieren
python script/reuse.py --stop --rhost xxx.xxx.xxx.xxx --rport 22
```

---

## Aufbau eines Multi-Level-Netzwerks

```bash
# Schritt 1: Admin lauscht
./goaway_admin -l 9999 -s 123

# Schritt 2: Agent-1 verbindet sich mit Admin
./goaway_agent -c 127.0.0.1:9999 -s 123

# Schritt 3: Agent-2 lauscht passiv
./goaway_agent -l 10000 -s 123

# Schritt 4: In der Admin-Konsole Agent-2 zum Netzwerk hinzufügen
# Eingeben: use 0 -> connect <agent2_ip>:10000

# Schritt 5: Oder Agent-1 an einem neuen Port lauschen lassen
# Eingeben: use 0 -> listen -> 1.Normal Passive auswählen -> 10001 eingeben

# Schritt 6: Agent-3 verbindet sich mit Agent-1
./goaway_agent -c 127.0.0.1:10001 -s 123
```

---

## Vollständige Verwendungsbeispiele

### SMTP + TLS + Heartbeat

```bash
# Admin (Lauscht auf 1592, Schlüssel 123, SMTP + TLS + Heartbeat)
./goaway_admin -l 1592 -s 123 --smtp --tls-enable --heartbeat --heartbeat-interval 30

# Agent (Verbindet mit 192.168.1.100:1592, Verzögerung 0~120 Sekunden vor Verbindung)
./goaway_agent -c 192.168.1.100:1592 -s 123 --smtp --tls-enable --domain 192.168.1.100 --delay 120
```

### WebSocket + Benutzerdefinierter Pfad + Bandbreitenlimit

```bash
# Admin
./goaway_admin -l 8080 -s 123 --down ws --ws-path /api/chat --bandwidth 100KB

# Agent
./goaway_agent -c 192.168.1.100:8080 -s 123 --up ws --ws-path /api/chat
```

**YAML-Konfig**: `config/websocket.yaml`

```bash
./goaway_admin --config config/websocket.yaml
./goaway_agent --config config/websocket.yaml
```

### Stealth-Penetration-Konfiguration

```bash
# Prozess-Verschleierung + verzögertes Online + stilles Logging
./goaway_agent -c 192.168.1.100:9999 -s 123 --up smtp --smtp-domain mail.corporate.com --tls-enable --domain mail.corporate.com --procname svchost.exe --delay 300 --log-level silent --bandwidth 200KB
```

**YAML-Konfig**: `config/stealth.yaml`

```bash
./goaway_agent --config config/stealth.yaml
```

### Proxy-Ketten-Konfiguration

```bash
# Verbindung über SOCKS5-Proxy
./goaway_agent -c 192.168.1.100:9999 -s 123 --up ws --socks5-proxy 127.0.0.1:1080 --socks5-proxyu user --socks5-proxyp pass
```

**YAML-Konfig**: `config/proxy_chain.yaml`

```bash
./goaway_agent --config config/proxy_chain.yaml
```

### Multi-Level-Netzwerk-Konfiguration

**YAML-Konfig**: `config/multi_hop.yaml` / `config/basic.yaml`

```bash
# Admin mit Basiskonfiguration
./goaway_admin --config config/basic.yaml

# Agent mit Multi-Hop-Konfiguration
./goaway_agent --config config/multi_hop.yaml
```

### YAML-Konfigurationsdatei-Übersicht

Alle Konfigurationsdateien befinden sich im Verzeichnis `config/`, geladen mit dem Parameter `--config`:

| Konfig-Datei | Beschreibung | Rolle |
|-------------|-------------|-------|
| `config/basic.yaml` | Basis Admin/Agent-Konfiguration | Admin |
| `config/smtp_tls.yaml` | SMTP + TLS + Heartbeat-Konfiguration | Admin/Agent |
| `config/websocket.yaml` | WebSocket benutzerdefinierter Pfad + Bandbreitenlimit | Admin/Agent |
| `config/trojan.yaml` | Trojan-Protokoll-Konfiguration | Admin/Agent |
| `config/vmess.yaml` | VMess-Protokoll-Konfiguration | Agent |
| `config/vless.yaml` | VLESS-Protokoll-Konfiguration | Agent |
| `config/ssh_tunnel.yaml` | SSH-Tunnel-Konfiguration | Agent |
| `config/wireguard.yaml` | WireGuard Layer-3-Tunnel-Konfiguration | Admin/Agent |
| `config/ipsec.yaml` | IPSec (IKEv2) Tunnel-Konfiguration | Admin/Agent |
| `config/icmp.yaml` | ICMP-Tunnel-Konfiguration | Admin/Agent |
| `config/dns.yaml` | DNS-Tunnel-Konfiguration (mit DoH/DoT) | Agent |
| `config/multi_hop.yaml` | Multi-Hop gemischte Protokoll-Konfiguration | Admin/Agent |
| `config/stealth.yaml` | Stealth-Penetration-Konfig (Prozess-Verschleierung + Verzögerung + Still) | Agent |
| `config/port_reuse.yaml` | Port-Wiederverwendungs-Konfiguration | Agent |
| `config/proxy_chain.yaml` | SOCKS5/HTTP-Proxy-Ketten-Konfiguration | Agent |

```yaml
# config/basic.yaml Beispiel
listen: "9999"
secret: "mypassword"
heartbeat: true
heartbeat_interval: 30
log_level: "warn"
grace_timeout: 5
```

```bash
./goaway_admin --config config/basic.yaml
```

---

## Befehlsreferenz

### Hauptpanel-Befehle

| Befehl | Beschreibung |
|--------|-------------|
| `help` | Hilfeinformationen anzeigen |
| `detail` | Verbundene Knotendetails anzeigen |
| `topo` | Knoten-Topologie anzeigen |
| `use <id>` | Zielknoten auswählen |
| `exit` | Goaway beenden |

### Knotenpanel-Befehle

| Befehl | Beschreibung |
|--------|-------------|
| `help` | Hilfeinformationen anzeigen |
| `status` | Knotenstatus anzeigen (socks/forward/backward) |
| `listen` | Port-Lauschen auf aktuellem Knoten starten |
| `addmemo <string>` | Notiz für aktuellen Knoten hinzufügen |
| `delmemo` | Notiz des aktuellen Knotens löschen |
| `ssh <ip:port>` | SSH über aktuellen Knoten starten |
| `shell` | Interaktive Shell auf aktuellem Knoten starten |
| `socks <lport> [user] [pass]` | SOCKS5-Server starten |
| `stopsocks` | SOCKS5-Dienste herunterfahren |
| `httpproxy <lport>` | HTTP-Proxy starten |
| `connect <ip:port>` | Mit neuem Knoten verbinden |
| `sshtunnel <ip:sshport> <agent port>` | SSH-Tunnel verwenden, um Knoten zur Topologie hinzuzufügen |
| `upload <local> <remote>` | Datei auf aktuellen Knoten hochladen |
| `download <remote> <local>` | Datei von aktuellem Knoten herunterladen |
| `forward <lport> <ip:port>` | Lokalen Port an spezifische Remote-IP:Port weiterleiten |
| `stopforward` | Weiterleitungsdienste herunterfahren |
| `backward <rport> <lport>` | Remote-Port (Agent) an lokalen Port (Admin) rückwärts weiterleiten |
| `stopbackward` | Rückwärts-Dienste herunterfahren |
| `shutdown` | Aktuellen Knoten beenden |
| `back` | Zum übergeordneten Panel zurückkehren |
| `exit` | Goaway beenden |

---

## Wiederverbindungsmechanismus

- Knoten, die im aktiven Modus ohne `--reconnect` gestartet wurden, werden sich aktiv trennen, wenn der Elternknoten offline geht
- Knoten mit gesetztem `--reconnect` werden versuchen, sich im angegebenen Intervall wiederzuverbinden
- Knoten, die im passiven Modus gestartet wurden, werden sich nicht aktiv trennen; sie werden erneut am angegebenen Port lauschen
- Beim Wiederverbinden immer mit dem **Head-Knoten** des fehlenden Zweigs verbinden

---

## Wichtige Hinweise

1. **TLS-Konsistenz**: Admin und Agent müssen beide `--tls-enable` aktivieren oder beide deaktivieren
2. **SMTP-Konsistenz**: Beide Enden müssen konsistent SMTP oder raw wählen; Mischung ist nicht erlaubt
3. **Domainname**: Agent's `--domain` sollte die IP oder der Domainname des Admins sein (für TLS SNI)
4. **IPTABLES-Bereinigung**: `kill -9` kann iptables-Regeln nicht automatisch bereinigen; manuell `reuse.py --stop` ausführen
5. **Knoten offline**: Wenn ein Knoten offline geht, werden alle zugehörigen socks/forward/backward-Dienste zwangsgestoppt
6. **Dateiverifizierung**: Upload/Download-Dateien werden automatisch mit MD5-Integritätsprüfungen verifiziert
7. **Prozess-Verschleierung**: `--procname` kann den angezeigten Prozessnamen für verbesserte Heimlichkeit ändern

---

## Technische Architektur

```
┌─────────────┐         ┌─────────────┐         ┌─────────────┐
│   Admin     │◄───────►│   Agent-1   │◄───────►│   Agent-2   │
│ (Controller)│         │   (Knoten)  │         │ (Kindknoten)│
└─────────────┘         └─────────────┘         └─────────────┘
```

### Kernmodule

| Modul | Pfad | Beschreibung |
|-------|------|-------------|
| AES-256-GCM-Verschlüsselung | `crypto/aes.go` | HKDF-SHA256-Schlüsselableitung + AES-GCM-Verschlüsselung/Entschlüsselung |
| Gzip-Kompression | `crypto/gzip.go` | Datenkompression/Dekompression |
| Präauthentifizierung | `share/preauth.go` | HMAC-SHA256 + Zeitstempel-Anti-Replay |
| Kommunikationsprotokoll | `protocol/` | Raw/WebSocket/SMTP/Trojan/VMess/VLESS/SSH/WireGuard/IPSec/ICMP/DNS |
| SOCKS5-Proxy | `admin/handler/socks.go` + `agent/handler/socks.go` | Vollständige RFC 1928-Implementierung |
| HTTP-Proxy | `admin/handler/httpproxy.go` | CONNECT-Methoden-Unterstützung |
| Topologie-Verwaltung | `admin/topology/topology.go` | Baum-basierte Knoten-Topologie |
| Port-Wiederverwendung | `agent/initial/method.go` | SO_REUSEPORT + IPTABLES |
| VIP-Evasion-Update | `share/updater.go` | VIP-Evasion-Update-Prüfung |
| Konfiguration | `share/config.go` | YAML-Konfigurations-Parsing |
| Logging | `share/logger.go` | Strukturiertes Logging |
| Bandbreitensteuerung | `share/ratelimit.go` | Token-Bucket-Ratenbegrenzung |
| Prozess-Verschleierung | `share/stealth.go` | Prozessnamen-Änderung |

---

# So aktivieren Sie das VIP-Auto-Evasion-Update

Wenn der Parameter `--update` aktiviert ist, sendet er automatisch Hardware-Informationen mit VIP-Evasion-Update-Berechtigung an den Echtzeit-VIP-Evasion-Versions-Update-Server. Er kann Updates herunterladen, die die Erkennung durch Sicherheitssoftware wie Falcon, FireEye, Trend Micro, Kaspersky und andere umgehen.

- Für neue Funktionsanfragen kontaktieren Sie `RutgerFlohil1@gmail.com`
- Um VIP-Evasion-Update-Zugang zu aktivieren, kontaktieren Sie `RutgerFlohil1@gmail.com`
- Für C2-Tools, Windows-0day-Exploits kontaktieren Sie `RutgerFlohil1@gmail.com`
