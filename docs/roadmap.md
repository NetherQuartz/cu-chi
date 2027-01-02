# Roadmap

## Foundation (implemented)

- OIDC and group-based roles; 30-minute idle sessions renewed by foreground interaction, not background polling.
- Isolated device inventory with an administrator owner selector, administrator server inventory, encrypted SSH keys/passwords, reusable generated/imported SSH keys.
- Audit log, migrations, responsive UI, Compose and GitHub CI/GHCR images.
- Automated authentication, ownership and encryption tests.

## VPS deployment and real profiles (implemented, acceptance pending)

1. Add durable jobs and desired/applied state with retries and idempotency.
2. Implement strict SSH host-key pinning and a connection/preflight check.
3. Add a single tested OS target and pinned official AmneziaWG 3.1+ runtime.
4. Deploy tunnel, forwarding/NAT/firewall and restart behavior without replacing unrelated host rules.
5. Verify traffic using a temporary unique peer; detect DNS/MTU failures.
6. Add per-device credentials, server bindings and immutable profile revisions.
7. Export `.conf` and suitable QR codes tested in current AmneziaWG clients on iOS/Android/Windows/macOS.
8. Make reissue/withdrawal durable, auditable operations. Offline-server revocations stay pending visibly.
9. Main-server selection and voluntary user migration are implemented. A configurable overlap deadline remains future work; current reissue immediately queues old-key removal.

Implemented code includes steps 1–8; real VPS deployment, external AWG traffic and revocation passed. Official native-client acceptance remains pending. Expiry, configurable grace periods and retirement controls remain future work.

Acceptance: admin registers a VPS and deploys it; a normal user generates two distinct working device profiles; another user cannot access either; reissue/retry creates no duplicates; withdrawal really removes the server peer.

## Health, profile status and browser reminders

Detailed requirements: [health and notifications](health-notifications.md). Monitor server-side operation only; no automatic user-network probes. Display profile currency separately from runtime updates and peer reconciliation. Critical severity uses ordinary Web Push with high transport urgency, without promising native iOS Critical Alerts.

- Manifest, service worker, VAPID, browser subscription lifecycle.
- Explicit consent and an iOS Home Screen installation guide.
- Admin preview/test/send, user selection and stale-profile audiences.
- Inbox, deduplication, bounded retries and optional scheduled reminders.
- Notification opens the authenticated device list; no secrets in payloads or URLs.

## Local gateway (implemented, acceptance in progress)

- Separate Ubuntu VM confirmed available in VMM; administrator SSH deployment from the portal.
- Ordinary LAN WireGuard from Keenetic to the gateway, with a choice of AWG or a published Xray server. The LAN keys survive switches.
- Direct WAN routing for tunnel transport and management traffic; separate client-only routing tables.
- Owner selected fail-closed. Runtime packet tests cover DNS/HTTPS/MTU, failed uplink and recovery; real router DNS/IPv6/no-fallback policy needs household acceptance.
- Details and limits: [local gateway](local-gateway.md).

## Egress and protocol adapters

- WARP real external AWG forwarding, UDP DNS/TLS, large transfers, restart and failure/rollback passed on a dedicated Ubuntu 26.04 VPS; QUIC-specific and native-client UI checks remain.
- Per-server direct/WARP policy is implemented, direct by default. Both family services previously passed WARP checks. See the latest handoff for current routes. Periodic WARP verification covers both AWG and XHTTP, with per-server status and administrator-only outage and recovery alerts. Independent HTTPS checks, bounded automatic recovery, admin reconnect and exit IP history are implemented. Natural AWG recovery and a subsequent manual recovery were confirmed in production. Bounded automatic retries and per-service failure details are implemented. Multi-provider DNS, independent IP checks and pre-recovery evidence are implemented. Verify [rollout](warp-egress.md#dns-rollout) one route at a time and inspect the next natural incident and physical alerts.
- Xray/VLESS subscriptions are implemented for REALITY and XHTTP with TLS. Per-client counters currently cover AmneziaWG.

## Deliberately outside the first release

- VPS purchasing/provider APIs.
- Automatic censorship diagnosis or global server rotation.
- Custom native VPN clients or silent replacement of imported client configs.
- Kubernetes or a distributed service architecture.


Monitoring scope additions (2026-11-17): country flag and city for servers; traffic history by user (all devices), device (all servers), and device/server pair. Preserve measured history across profile rotations and migrations; expose sample age/gaps and avoid claiming that a recent handshake proves end-to-end connectivity. Detailed acceptance is in `health-notifications.md`.

## Health/push implementation checkpoint

Implemented: periodic isolated AWG DNS/HTTPS probe, debounced incidents/recovery, maintenance, role/audience-scoped inbox, automatic main-server-change reminders, manual outstanding-audience preview/send, final job-failure admin alerts, encrypted VAPID/Web Push with preferences and retries, PWA installation support, current-browser self-test and transport status. Monitoring CI passed at `90865df`. Health/push CI passed, the NAS was upgraded, server probes and desktop Chrome/Android push receipt were confirmed; Android status-bar badge acceptance is confirmed; iPhone push receipt is now confirmed by the owner. Optional scheduled reminders and arbitrary selected-user campaigns remain extensions. WARP and VLESS remain future adapters; the local gateway is now implemented with acceptance in progress.

## Gateway and protocol milestones

The owner confirmed VMM support and chose fail-closed. Implementing an administrator-managed Ubuntu VM registered/deployed by password or saved SSH key from the portal, stable LAN WireGuard identity, independent AWG profile, profile-drift display and CI packet tests. See [local gateway](local-gateway.md). Runtime/CI passed at `f72d313`; desktop/mobile interactive UI acceptance passed; real VM deployment/DNS/HTTPS passed after the cold-start fix; Keenetic household routing acceptance remains pending.


2026-11-18 field feedback: owner confirmed successful server replacement and gradual profile reissuance. Follow-up separates informational unreachable old-server cleanup from current profile failures and adds initiator context to administrator operation notifications. Does not introduce server retirement, automatic deletion or grace periods; real revocation remains required. Publication/rollout status is recorded in handoff.


2026-11-18 owner acceptance update: ordinary internet routing through the real Keenetic gateway and iPhone push receipt are confirmed. The owner did not separately enumerate VM/VPS-loss, DNS or IPv6 failure tests, so those specific assertions remain unverified. Restoration from the actual NAS backup has not been rehearsed. WARP remains an assessment/design topic; no deployment or activation is authorized by the effort/impact question alone.

2026-11-18 WARP implementation: owner authorized a per-server on/off control. Experimental direct/WARP desired/applied state, encrypted cached registration, container-only policy routing, fail-closed behavior, apply rollback and WARP-aware health checks are implemented. No spare VPS exists; Cloudflare registration and real WARP forwarding/QUIC remain acceptance gates. No production egress was changed. Isolated kernel-WG packet CI tests are separate from Cloudflare acceptance.

WARP implementation verification completed in CI 44290879338 (`6eac641`): isolated kernel-WG routing/failure/recovery tests and ordinary AWG/gateway regression suites passed; images published. Real Cloudflare registration, native-client WARP egress/QUIC and actual-VPS rollout remain pending a spare server. NAS has not yet been updated to this release.

Real WARP acceptance completed on an owner-supplied dedicated VPS (2026-11-18): published `6eac641` runtime registered with Cloudflare; external AWG traffic reported warp=on with a changed public IP and unchanged client profile. UDP DNS, HTTPS/128 KiB transfer, restart, interface-loss fail-closed/recovery and deliberate failed-enable rollback passed. No code fix or new runtime release was needed. Owner confirms NAS is not yet updated. Test deployment was removed so the VPS can be registered normally in the portal; original credentials are preserved. See warp-egress.md for exact coverage and remaining QUIC/native-client UI/real NAS-toggle limits.


Xray VLESS/Vision + REALITY with automatic target selection, per-device subscriptions and independent VPS deployment is implemented. The owner confirmed the earlier WARP rollout through the NAS portal.

Administrator server editing and retirement are implemented. The same VPS can change address or login credentials, and retired servers keep labelled history. Automatic provider-side decommissioning and timed profile overlap remain outside this feature.

Per-server AWG I1 presets, custom expressions, revisioned device update reminders and gateway reapplication are implemented. Operator-specific effectiveness and the lifetime of a public IP require field observation.

Optional [VPS ingress protection](vps-hardening.md) is implemented for dedicated Ubuntu servers. A hosted VPS passed SSH port migration, source restriction and external HTTPS checks. Boot persistence and unattended timer expiry remain to be tested on a disposable VPS. Hosting network ownership and IP reachability remain independent of the set of exposed services.

Hosted XHTTP + TLS is an optional deployment mode for a new Xray node. An administrator can test a private device link before publication. DNS remains operator-managed. The private preview passed a direct Wi-Fi test with v2rayNG on Android. Native desktop and iOS acceptance, router Xray uplink support and automatic multi-provider failover are separate work.

## Stable XHTTP names across VPS replacements (deferred)

Consider a persistent display name for each logical XHTTP connection in a device subscription. Keep the actual VPS name in inventory and history. During a replacement, switch the subscription entry only when its successor is ready. Avoid an intermediate refresh that removes the name or lists two entries with the same name. Keep device identities and server-specific credentials separate.

The Android use case is a one-time manual choice of WebView in Exclave. Version 0.17.85 [matches entries by display name within a subscription](https://github.com/ExclaveNetwork/Exclave/blob/0.17.85/app/src/main/java/io/nekohasekai/sagernet/group/RawUpdater.kt#L183-L209) and [copies the browser forwarding preference](https://github.com/ExclaveNetwork/Exclave/blob/0.17.85/app/src/main/java/io/nekohasekai/sagernet/fmt/v2ray/StandardV2RayBean.java#L610-L623). This is a source review only. The [client documentation](https://github.com/ExclaveNetwork/Exclave/wiki/Configuration#xhttp) describes the feature as experimental. A stable name cannot enable Browser Dialer on first import. No equivalent cross-platform subscription setting has been verified.

Before implementing, test an unchanged refresh, a replacement, and a rollback on a spare device. Check whether the setting survives, the correct server receives traffic and the connection recovers after a network change. Keep the ordinary subscription usable without Browser Dialer.

## Inventory, alerts and gateway acceptance

On-demand memory diagnostics are available for deployed XHTTP servers. Track normal usage, service peaks and incident evidence separately before changing resource allocations.

XHTTP monitoring now records DNS and HTTPS from the NAS independently of SSH. On the next incident, compare the affected route with another network and provider telemetry. A second automated vantage point and recurring end-to-end subscription tests remain open.

The XHTTP worker now checks an active Docker daemon before retrying an existing deployment. Monitor observations expose separate SSH, Docker and memory pressure failures. Full isolation of unrelated jobs during long remote deployments remains open.

Device cards include separate AWG and Xray activity. The inventory preserves the visible card across polling updates. Server forms promote the five most recently used countries and server cards show the local creation date and time. The traffic chart explains incomplete measurements.

The portal now separates AWG and Xray per VPS in the interface and per device in the same card. Server and device search, compact server lists, interactive local-time axes, administrator VPS incidents, immediate local removal and cross-server reissue with a stuck profile are implemented. The owner confirmed the published XHTTP subscription works. The live gateway switch to XHTTP and delivery of a real host alert passed on release `b8d00ac`. Remaining acceptance includes a household return to AWG when requested and a new backup restore drill. Keep tests that interrupt traffic off shared hosts.

## Dedicated exit servers

[Managed WireGuard exits](outbound.md) are implemented for both AWG and Xray, with optional VPS protection, route verification, admin-only incidents and manual replacement. On 2027-01-02 the NAS installed one exit and restricted its SSH access. The XHTTP data path passed the public IPv4, DNS and HTTPS probe. AWG remained on its existing direct route at the owner’s request. Router and end-user client checks, shared-exit capacity and long-term stability require field observation. No automatic fallback is enabled.
