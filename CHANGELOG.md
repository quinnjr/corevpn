# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- **Post-quantum only.** TLS (VPN control channel and OAuth callback) is TLS 1.3 with ML-KEM key exchange only (`X25519MLKEM768`, `SecP256r1MLKEM768`, `MLKEM1024`, `MLKEM768`) and 256-bit cipher suites only.
- New CAs, server and client certificates use ML-DSA-65. Ed25519 certificates are still accepted during migration.
- The data channel negotiates only AES-256-GCM or CHACHA20-POLY1305. `security.cipher` and client configs reject anything else.
- Generated `.ovpn` files set `tls-groups`, `tls-ciphersuites` and `data-ciphers`. Clients need OpenSSL 3.5+.
- The server now requires a client certificate that chains to its CA. Unexpired client certificates issued before this release still connect, including those whose issuer name was wrong (see Fixed). **Expired client certificates, which the server used to accept, must be reissued.**
- The connection's username comes from the verified client certificate's Common Name, not from the name the client claims.
- A client whose `IV_CIPHERS` list has no 256-bit cipher is refused instead of being pushed a cipher it never offered. A client that cannot get a VPN address (full pool) or renegotiates with a different certificate is likewise told `AUTH_FAILED` instead of being left waiting.
- Outbound HTTPS (e.g. to identity providers) uses aws-lc-rs and prefers `X25519MLKEM768`, falling back to classical groups. rustls deprecated its ring provider because ring has no post-quantum support.

### Added
- Client revocation: `corevpn-server revoke --user <name>` and the web UI's revoke endpoint (previously a no-op) record the client in the revoked-clients list (`security.revocation_list`, default `revoked-clients.json` in the data directory). Every certificate issued to that name so far is refused, and a later reissue is valid (certificates carry a revocation generation in their serial number, so this does not depend on clocks agreeing between hosts). Running servers re-read the list every few seconds and disconnect revoked sessions; TLS session resumption is disabled so a saved session cannot skip the check. `COREVPN_REVOCATION_LIST` overrides the list's location.
- A relative `security.revocation_list` is resolved against the data directory. Client names that could not be revoked exactly (empty, padded, control characters, over 64 characters) are rejected when issuing and revoking.
- The revoked-clients list keeps its owner and stays world-readable when rewritten (e.g. by root under a strict umask), and the server warns at startup if the list does not exist. A running server never lifts a revocation it has seen: if the file is lost, emptied or recreated with fewer entries, it keeps enforcing them and warns. An empty list file is treated as an empty list.
- Helm: `revocation.persistence` adds a shared volume for the revoked-clients list (the PKI Secret is read-only); the claim is kept on `helm uninstall`. The plain Kubernetes manifests offer the same as the optional `components/revocation` kustomize component (needs ReadWriteMany storage).
- The VPN server can no longer read the CA private key, which only issuing needs. `security.ca_key` (or `COREVPN_CA_KEY`) sets its location (default `ca.key` in the data directory). `setup` stages every PKI file and renames them into place only once all are written (a failure while writing leaves the old PKI whole; each staged file takes the owner of the one it replaces), keeps the replaced config's setting when it is for the same data directory (compared resolved; a relative one leading out through `..` is a place apart), refuses (before asking anything) to create a PKI in another data directory while the replaced config keeps an existing CA key apart unless `COREVPN_CA_KEY` says where the new key goes (a named key not there yet is used), and refuses to create a missing key directory (it would be root's) unless it is directly in the data directory (then made 0700 and the data directory's owner's, through a handle, never a link put in its place), refuses when the replaced config cannot be read, refuses to run while the services' environment file sets `COREVPN_CA_KEY` or `COREVPN_REVOCATION_LIST` and its own environment does not (or sets another value), rewrites the files in place when it cannot write their directory, replaces nothing while any destination is not a regular file, renames the CA key last and puts every old file back if a rename fails (keeping hard links, or copies where there are none, and refusing up front if it cannot keep one or another file is where it would go; a copy that cannot be put back is kept and named; a link at a PKI name is replaced like a file), rewrites in place only once every file opens for writing, and syncs the directories. The packages run the web UI as its own user, `corevpn-web` (group `corevpn`), keep the key under `/var/lib/corevpn-ca` (`corevpn-web`, 0700, inaccessible to the server's units), and on install or upgrade run `/usr/lib/corevpn/isolate-ca-key`: for `/etc/corevpn/config.toml` and each `corevpn-server@NAME` config (key in `/var/lib/corevpn-ca/NAME`), unless the config names a CA key outside its data directory, it moves the key from the config's data directory (only a plain file with one link, renamed from inside its real directory (a data directory another user could have swapped for a link is left alone; an admin's link, in a directory only root can change, is followed; quoted TOML keys and table names are read and rewritten like bare ones, and `..` in a named path is resolved by name) into a root-only directory and checked there, then written by `corevpn-web`, which does everything inside its own directories, so a link it planted there cannot steer root; a link, e.g. to shared storage, is left in place with a warning) and sets `ca_key`, also before any PKI exists (an instance sharing the main data directory, or naming the main key's or list's old place, follows them; a `COREVPN_CA_KEY` or `COREVPN_REVOCATION_LIST` in the config's environment file, or for the main config in the OpenRC conf.d files, is left alone unless it names a place in the data directory, which is moved like the config's and renamed in that file (one using shell syntax is left alone, with a warning; an instance's naming the main key's or list's old place follows it); an instance naming the main key or list (e.g. copied from the example) gets its own place unless it shares the main CA certificate, its list starting as a copy of the main one; a config writing its security settings as dotted keys or an inline table is skipped with a warning), warns about a key left beside one named elsewhere, and gives an instance with its own CA (certificate and key) in its own data directory, whose config names the main CA key (e.g. copied from the example), its own place; it also makes `ta.key` the `corevpn` group's and group-readable (and warns, never chowning as root, when the server cannot read it), and warns when the web UI's user cannot read a CA key or `ta.key`, or write a revocation list's directory, kept where the admin put it. The example config leaves `ca_key` and `revocation_list` unset, so a copy for another instance never names the main CA's; the packages set them in each config. The web UI logs at startup if it cannot read the CA key. The server's data directory stays 0750: the packages also keep the revocation list in `/var/lib/corevpn-revocation` (`corevpn-web`, readable by the server's group), moving an existing list there (also one named inside the data directory) and setting `revocation_list` (which `setup` keeps for the same data directory, and for another one asks for `COREVPN_REVOCATION_LIST`, also when the list does not exist yet), and upgrades restart running services, instances included, with the reloaded units or new init scripts; the OpenRC services export `COREVPN_CA_KEY` and `COREVPN_REVOCATION_LIST` from `/etc/corevpn/environment` (else their own conf.d), as the systemd units do, and `setup` and the helper refuse to act on values the services would not agree on; the OpenRC web service has its own pidfile and log directories (it still stops one started before the upgrade, which restarts it) and always runs as `corevpn-web` (`COREVPN_USER` no longer applies to it, and a warning says so). Helm and the Kubernetes manifests mount the PKI Secret in the server pod without `ca.key` (`ta.key`, `oauth.crt`, `oauth.key`, `dh.pem` and `revoked-clients.json` only if the Secret has them), mount no service account token in either pod, and no longer let the service account read the PKI Secret; issue from the CLI in the web pod. The revocation list's lock file is 0600 (0660 only in a group-writable directory), so the VPN server's group cannot hold it to block revocations. `install.sh` keeps existing OpenRC conf.d files. A PKI file root owned (e.g. written by an older `setup`) in a directory of another user's is replaced by one of that user's, so the server can read it; a root-owned CA key stays root's. `setup` notes when the CA key it writes is in the data directory, and compares a data directory not there yet resolved. Under OpenRC, `setup` and the helper end an unquoted environment value at ` #`, as the services' shell does. Docker Compose creates the PKI with a one-shot `corevpn-setup` service (`docker compose run --rm corevpn-setup`; in ghost mode, `corevpn-admin`, which also issues clients), moves the key into a `corevpn-ca` volume only the web UI mounts, and refuses to start while both volumes hold one; the image has no CA key directory of its own, so `setup` in a server container cannot leave the key in a throwaway layer. The server warns at startup if it can read the CA key (also one left in its data directory, or a replaced one an interrupted `setup` kept), and makes its own `ta.key` readable by the `corevpn` group, and no other (through its descriptor, never a symlink, and only a file it owns). The web UI and `corevpn-server client` read `ca.crt`, the CA key and the revocation list without blocking and only from regular files, so a FIFO the server planted cannot hang them. The server and the web UI read `ta.key` alike (a regular file, without blocking, at most 64 KiB). The CA key's text is wiped from memory once a client config is issued. The server refuses to start when it cannot read `ta.key` (as the web UI refuses to issue), rather than run without the tls-auth its clients use. An upgrade leaves running servers alone (restarting only the web UI) when one cannot read its `ta.key`, so the VPN stays up until it is fixed; the helper syncs a moved key to disk before removing the original (as does the Compose key move, now a copy across volumes), and `setup` moves aside old files it can neither link nor read (e.g. root-only keys, for a non-root run), putting them back if it stops. The CA key may not be named like another file the services keep in the data directory (the revocation list, OAuth or DH files) or a staged or backup copy of a PKI file. Issuing fails instead of leaving tls-auth out of a client config when `ta.key` exists but cannot be read, and takes only a parsed OpenVPN static key from it (what the server could not use either, e.g. an empty Secret value, binary data or a directory, means no tls-auth, as for the server; one the web UI cannot read is an error) (a regular file, opened without blocking), so a `ta.key` the server replaced with a link (e.g. to the CA key) cannot carry another file into client configs. `setup` shares `ta.key` with the `corevpn` group at once.

### Fixed
- The CLI client accepted any server certificate without verifying its chain or handshake signature.
- The server never requested client certificates, but recorded certificate authentication for every handshake.
- `Certificate::validate_chain` compared issuer names without verifying the signature.
- A CA loaded from disk issued certificates naming only its CN as issuer, dropping the rest of its subject.
- NCP could negotiate AES-128-GCM while the server keyed the session for AES-256-GCM.
- The CLI client always offered AES-128-GCM and ignored the cipher the server pushed, so it could key a different data cipher from the server.
- The control channel failed with "send window full" when a handshake flight exceeded 8 packets (any ML-DSA handshake). Packets beyond the window now wait for ACKs, and ACKs are sent immediately instead of being held with nothing to send them later.
- The TLS handlers fed rustls at most 4 KB per batch of records, so a large record (e.g. a 5 KB certificate) could get stuck.
- Control packets that arrived ahead of a lost or reordered one were dropped when the gap filled, corrupting the TLS stream.
- Control packets were only retransmitted when a packet from the peer arrived, so losing the last packet of a flight stalled the handshake. The server and CLI now retransmit on a timer.
- Disconnected sessions never returned their VPN address to the pool.
- The web UI panicked at startup: its routes used axum 0.7's `:id` capture syntax, which axum 0.8 rejects. `setup` wrote the CA key, server key and tls-auth key world-readable under a normal umask; they are now readable only by the data directory's owner (the service user, also when `setup` runs as root). Client configs written with `--output` stay owned by whoever wrote them, also when they replace someone else's file; an existing config in a directory the writer cannot modify is rewritten in place. Private files are written to a temporary file and renamed into place, so a symlink planted at their path is replaced instead of followed (only a path that is itself a device, FIFO or socket, or names standard output/error or an inherited descriptor such as `--output /dev/stdout`, is written through). Certificates written by `setup` are replaced the same way, and the revocation lock file is never opened through a symlink. The revoked-clients lock file is group-shared (0660, the data directory's owner) instead of world-writable, so other local users cannot hold it to block revocations. Loading a CA whose private key does not match its certificate, or whose key is neither ML-DSA nor Ed25519 (e.g. an imported ECDSA or RSA CA), is an error instead of producing certificates nothing verifies.
- The server reads all control-channel plaintext after the handshake (also during an OAuth login) and answers a PUSH_REQUEST that arrives together with others; more than 16 KB of unread plaintext is held back instead of failing the session as a TLS error. Control packets the client resends on a key replaced by a renegotiation are acknowledged with that key.
- TLS data from a client that has not yet acknowledged the server's hard reset response is buffered, not processed, so spoofed source addresses cannot make the server run (ML-DSA-signing) handshakes. The web UI keeps several CSRF tokens per session, so an open form stays valid after other pages are opened. `corevpn-server client` without `--output` refuses to overwrite an existing file (different names can share a file name). A soft reset before a session carries data (e.g. during an OAuth login) is acknowledged and ignored. At most 1024 sessions can await confirmation (the oldest makes room for a new one, so a spoofed flood cannot lock real clients out); each holds at most 16 KB of TLS data and accepts only packets within one send window, and control packets over 2 KB of payload are refused, so spoofed hard resets cannot exhaust memory. Connected sessions are re-checked against the revocation list only when it changes, by name lookup. A client whose certificate is revoked while its TLS handshake runs is refused when the handshake completes. Sessions evicted at the unconfirmed-session limit are logged as disconnections. OAuth error bodies with non-ASCII text no longer crash the request logging them. Only a hard reset that passes validation (e.g. its tls-auth HMAC) can evict an unconfirmed session, and none is evicted when the new session replaces one at the same address; the choice is O(1). With tls-auth, a hard reset replayed from another address is ignored, and one whose tls-auth time is more than an hour from the server's is refused, so replays cannot outlast that memory. The rest of an overlong control message is discarded up to its end instead of being read as a new message. rcgen is capped below 0.14.10, which requires Rust 1.88. The CLI keeps retrying the handshake through ICMP port-unreachable errors (e.g. a restarting server), on receive and send alike, until its deadline. A client's key_method is read whole: all available plaintext is read, and it is complete only with its username, password and peer_info fields (which OpenVPN always writes, empty when unused), so one split across TLS records, even between fields, is awaited; anything read after it is handled as control messages. Its text fields, options included, are decoded leniently (e.g. a Latin-1 username) instead of ending or refusing it. A warning about revocations missing from the list names at most 20 clients (and how many more). A revocation list repeating a name (e.g. hand-merged) is read as one entry at its highest generation, by the tools and the server alike, so issuing and revoking for that name stay correct. A revocation list that exists but cannot be read at startup is reported as a read error, not as missing. A silent session is evicted at max_clients only when that makes room (not while an exempted successor holds the count above the limit). The CLI always writes peer_info. A session waiting for its user's OAuth login is not removed as idle before the 10-minute setup window, its idle time restarts when the login completes, and AUTH_PENDING tells clients to wait for the rest of that window (it said 120 s), so slow logins complete. TLS data after a client's close_notify (or more than 256 KB held back) ends the session instead of being buffered without bound. `corevpn-server client` checks for an existing default output file before issuing the certificate, and never writes over one created meanwhile (also on filesystems without hard links). A refused session still processes the ACKs in a client's soft resets (acknowledging them without renegotiating), so its refusal counts as delivered. `server.max_clients` is enforced: a session beyond it is refused before its TLS handshake starts (a restarted client's new session still replaces its old one, if that one counted). At the limit, an established session silent beyond the pushed ping-restart (60 s, when its client itself gives it up; OAuth logins excepted, and never one whose admitted successor, even a refused one, would take its place) gives its place to a new one (only once that one's packet is validated and its peer confirmed; the eviction is always logged), so a client restarting from another port is not locked out until idle cleanup. A failed send of the hard reset response no longer drops the new session (the response is resent), and a failed answer to a repeated hard reset, or to a completed OAuth login, is only logged (the rest of the packets still go out). The CLI no longer writes the server's keepalive pings to its tunnel device. The server pings at the interval it pushes. The `--ghost` warning is logged once logging is set up (it was lost). The CLI treats a pushed `ping 0` or `ping-restart 0` as disabled instead of panicking. Its data plane and handshake treat a refused or unreachable datagram (ICMP port, host or network unreachable, e.g. a restarting server or a roam) as loss instead of disconnecting, logging failed sends at debug, and only packets its session accepts reset the ping-restart timer. Every web UI form escapes its CSRF token. Generated client configs include tls-auth only while the server uses it (`security.tls_auth`); before, any existing ta.key went into them, and such clients could not connect to a server without tls-auth. `GeneratedConfig::save` refuses to replace an existing file. Received TLS records are logged at debug, not info. Web UI config downloads (which issue certificates) are CSRF-checked POST forms, so a cross-site GET cannot issue one. An unconfirmed peer's retransmit of a packet already received is re-ACKed; re-ACKs of old packet IDs are bounded. Data arriving on a renegotiated key activates it for sending, so a lost ACK of our key_method no longer leaves it to be discarded by the next renegotiation. A hard reset is logged as a new connection (info) only once it passes validation (tls-auth, time, replay); before that only at debug. The server's configured data cipher is chosen whenever the client offers it (before, the client's first 256-bit cipher was). Merging and checking large revocation lists is linear. A soft reset or repeated hard reset (either direction) can no longer take the packet ID of the next control packet. A client refused because the server is full gets a fatal TLS alert, so it fails at once instead of at its hand-window. A client re-ACKs a resent hard reset response without falling back to the TLS handshake state. Generated client configs add `remote-cert-ku 80 a0 88`: ML-DSA server certificates carry keyUsage digitalSignature only, which OpenVPN 3 clients otherwise reject under `remote-cert-tls server`; a0 and 88 keep accepting server certificates issued before the migration. Config downloads of clients with non-ASCII names keep their names (RFC 6266 `filename*`). A TLS error on an established session is logged and recorded as a protocol error, not as a refused handshake. Renegotiations keep the data cipher pushed at connect time. Control messages split across TLS records are reassembled.
- The server drops tunnel packets whose source address is not the client's assigned VPN address, so a client cannot pose as another inside the tunnel. A delayed retransmit of an older renegotiation's soft reset is ignored instead of refused. A revocation list the server cannot read at startup is named in the error.
- A session whose control channel fills up (its peer stopped acknowledging) is closed instead of being left half set up until its setup deadline. A pre-release certificate whose hash-derived serial happens to resemble a revocation-generation serial is read as generation 0 (still revocable), and generations are capped well below where such hashes land.
- Dropping root privileges also drops root's supplementary groups, keeping the data directory's non-root group (e.g. a Kubernetes fsGroup on a root-owned volume) so the list stays readable. A server with OAuth enabled refuses to start if its OAuth HTTPS listener cannot be bound or its certificate loaded, instead of sending clients login URLs nothing serves. `revoke` and `client` print warnings (e.g. an unsynced revocation) to stderr. The OAuth HTTPS listener is bound and its certificate loaded before the server drops root, so a privileged port such as 443 keeps working. `corevpn-server client` prints its status to stderr, so `--output /dev/stdout` produces a clean config. A TLS error on held-back control data (also while reading key_method) refuses the session and sends the TLS alert. A FIFO at the revocation lock path is refused instead of hanging revocations.
- Running as root, the server drops privileges to the owner of the data directory (e.g. `corevpn` in the Docker image) unless COREVPN_USER/COREVPN_GROUP are set, so it can still re-read the list (owners of other configured paths, possibly unrelated users, are not used); it fell back to `nobody`, which could not, or stayed root when no `nobody` group exists. Docker Compose shares a revoked-clients volume that the web UI writes (its data volume is read-only), so revoking from the web UI works there. A provisional new session from a known address is logged at debug level (spoofable); its promotion still logs at info.
- Concurrent revocations in one process (e.g. two web UI requests) are serialized in-process as well, since on NFS the file lock is per process and could lose one of them. A repeated PUSH_REQUEST after an OAuth login is answered instead of warned about; a refused TLS handshake is logged once at warn level instead of at error and warn; `security.cipher` is matched case-insensitively when seeding sessions.
- A refused session ignores soft resets (a renegotiation discarded the refusal being delivered), and datagrams with an unknown opcode are logged at debug level like other forgeable packets.
- Key renegotiations are no longer logged as new authentications. Refused renegotiations and a full control-channel queue are logged as warnings again (they were hidden with forgeable packets at debug level). Helm NOTES explain how to revoke when the web UI is disabled.
- The web UI had no way to reach its revoke endpoint (the client list is always empty); the Clients page now has a revoke-by-name form. The CLI client handles several control messages arriving together (the OAuth URL was lost when it came with AUTH_PENDING) and times out per handshake phase even while packets keep arriving. An empty `security.revocation_list` means the default path.
- The web UI's client list now shows whether a revocation succeeded; a failed one (e.g. the list on a read-only mount) looked like success. `corevpn-server client` writes the .ovpn (which holds the private key) readable by its owner only.
- An OAuth login whose PUSH_REPLY could not be sent was lost (the pending login was discarded first); it now stays retryable until the reply is committed. Forged data packets no longer count towards a session's traffic statistics, and key_method messages over 4 KB are read whole.
- Certificates are issued valid from an hour before issuance, so a server whose clock lags the issuing host does not reject a fresh client certificate (the server now checks client certificates).
- Sessions whose TLS handshake does not finish within 60 s, or that are not carrying data 10 minutes after connecting (including an OAuth login never completed), are dropped even with no idle timeout; a malformed key_method is refused, and packets anyone can forge (wrong session, replay, bad HMAC) are logged at debug level instead of warn.
- Data-channel decryption printed part of each key and its IV to stderr for the first packets of every key.
- The data channel recorded a packet ID in its replay window before authenticating the packet, so a forged packet with a high ID made the peer's real packets look like replays.
- Key renegotiation (OpenVPN's hourly `reneg-sec` soft reset) was never acknowledged and stopped all traffic about an hour into every session. The server now runs a new TLS handshake (same client certificate name, revocation checked again) and key exchange for the new key. Traffic keeps flowing on the old key in both directions until the client has the new one, and the old key still decrypts for 60 s after the switch. A renegotiation can be retried with the next key, and one that does not finish within 60 s drops the session.
- Control packets that do not carry the session's ID are dropped before they reach the reliable layer, the TLS stream or the tls-auth replay window, so a spoofed packet cannot end a live session.
- Control-channel resends of the hard reset response get a fresh tls-auth packet ID (identical bytes were dropped as replays) and re-acknowledge the client's hard reset; a hard reset with a new session ID from a known address (a restarted client) starts a new session that replaces the live one once its TLS handshake authenticates a client certificate, so a spoofed or replayed hard reset cannot end a live session; packets far beyond the reorder window are dropped instead of filling the buffer; the send window is bounded by the oldest unacknowledged packet, as in OpenVPN. The CLI resends its hard reset while waiting for the server.
- Control-channel reliability: hard resets were retransmitted as empty P_CONTROL_V1 packets; a packet dropped for a full reorder buffer was still acknowledged; a session whose packets ran out of retransmits hung instead of being dropped.
- Control-channel ACKs that do not echo the server's session ID are ignored (forged ACKs could cancel retransmits). Until a client proves it receives the server's packets, the server sends it no TLS data and no timer retransmits, so spoofed source addresses cannot be used for reflection.
- A client refused during the TLS handshake (e.g. revoked) now receives the TLS alert instead of timing out; a client offering no 256-bit cipher gets its key-method message followed by `AUTH_FAILED`, so OpenVPN stops instead of reconnecting. The refused session is kept until the refusal is acknowledged (at most 10 s). Refused and unresponsive sessions are logged as disconnections.

## [0.1.0] - 2026-01-02

### Added

#### Core VPN Features
- Full OpenVPN protocol compatibility (UDP and TCP)
- TLS 1.3 with modern cipher suites (ChaCha20-Poly1305, AES-256-GCM)
- X25519 key exchange and Ed25519 signatures
- Certificate-based PKI with automatic CA management
- IPv4 and IPv6 dual-stack support
- Split tunneling configuration
- DNS leak protection

#### Authentication
- OAuth2/OIDC authentication (Google, Microsoft, Okta, Auth0, Keycloak)
- SAML 2.0 authentication for enterprise SSO
- Traditional username/password authentication
- Certificate-based authentication
- Multi-factor authentication support via identity providers

#### Ghost Mode (Privacy)
- Zero-logging operation mode
- Multiple logging levels: none, memory, file, database
- IP address anonymization (hashing)
- Username anonymization
- Timestamp rounding for privacy
- Secure log deletion with file shredding
- Configurable log retention policies

#### Audit Logging (Enterprise)
- AWS CloudWatch, S3, Security Hub, EventBridge integration
- Azure Monitor and Event Hub integration
- Oracle Cloud Logging and Streaming integration
- Elasticsearch integration
- Splunk HTTP Event Collector (HEC) integration
- Apache Kafka integration
- Syslog (UDP/TCP/TLS) with CEF/LEEF format support
- Generic webhook support
- OCSF (Open Cybersecurity Schema Framework) format support

#### Administration
- Web-based administration interface
- Client configuration generation (.ovpn export)
- Quick client generation with QR codes
- Real-time connection monitoring
- Server statistics dashboard
- Certificate management UI

#### Deployment
- Docker image (hardened Alpine-based)
- Docker Compose configurations (standard and ghost mode)
- Kubernetes manifests with Kustomize
- Helm chart with configurable values
- Debian/Ubuntu packages (.deb)
- RHEL/Fedora/CentOS packages (.rpm)
- Alpine Linux packages (.apk)
- Arch Linux packages (PKGBUILD)
- systemd service units
- OpenRC init scripts

#### Security
- Rust 2024 edition with strict safety guarantees
- Memory-safe cryptographic implementations
- Constant-time cryptographic comparisons
- Zeroize-on-drop for sensitive data
- Hardened container images
- Comprehensive security policy (SECURITY.md)

### Security

- All cryptographic operations use audited Rust crates
- No unsafe code in application logic
- TLS certificate validation enabled by default
- Admin password required for web interface
- Rate limiting on authentication endpoints

### Documentation

- Comprehensive README with quick start guide
- Angular-based documentation website
- SEO and AEO optimized documentation
- API reference documentation
- Deployment guides for all platforms
- Ghost mode privacy documentation

## [Unreleased]

### Planned
- Windows client support
- macOS client support
- Mobile client apps (iOS/Android)
- WireGuard protocol support
- Multi-server clustering
- Geographic load balancing
- Advanced traffic analysis protection

[0.1.0]: https://github.com/quinnjr/corevpn/releases/tag/v0.1.0
[Unreleased]: https://github.com/quinnjr/corevpn/compare/v0.1.0...HEAD
