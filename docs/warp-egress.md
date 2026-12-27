# Experimental WARP egress

Each ready AWG or deployed XHTTP server has an independent **Выход в интернет** control. Existing and new servers default to direct egress. Updating the NAS alone does not reconnect/redeploy running VPS containers. On the next explicit server/profile reconciliation the runtime can update, briefly resetting connections; profile identities remain unchanged. See [DNS rollout](#dns-rollout) for client resolver lists.

An administrator enables WARP after acknowledging Cloudflare's application terms. The VPS registers a free WARP identity using **unofficial wgcf 2.3.1**, pinned to commit `de6bba7147dc965a1b8e4de113a709750697ccea`. The CI build pins Brotli 1.2.7 and klauspost/compress 1.20.2 to fix GO-2026-6888/GO-2026-6865 in upstream dependencies, and runs govulncheck before compiling. This is not the official Cloudflare Linux daemon and has no compatibility guarantee for future registration/API changes. There is no WARP+ license or Zero Trust account integration. Real Cloudflare registration and forwarding have been verified on a dedicated Ubuntu 26.04 VPS. Use an isolated VPS for fault-injection tests; do not interrupt family traffic for those tests. Cloudflare registration is not performed in CI.

The UI distinguishes requested mode from the last successfully applied mode. AWG switching runs through the existing SSH job queue. Repeated clicks during a pending same-mode operation are rejected. A queued opposite selection supersedes the desired generation; current work completes/rolls back before the next queued application. Failed jobs retry up to three times; failed WARP changes retain administrator alerts and actor names rather than being mistaken for old-server revocation cleanup.

## Traffic and failure behavior

AWG ingress, server endpoint, keys, address allocation and client files do not change. WARP changes the public exit IP for all profiles on that VPS, including an AWG uplink used by a local Keenetic gateway. Existing TCP/UDP sessions can reset. Device profiles and router configuration need no reissue. WARP does not fix a blocked VPS ingress, guarantee access to any service or guarantee a particular exit city.

Only forwarded IPv4 from `awg0` uses `warp0` in the container network namespace. Host SSH, Docker and AWG outer routing stay direct. Client DNS follows the same tunnel. MTU is 1280 for both inner interfaces; IPv6 remains disabled as in the original runtime. If WARP becomes unavailable, traffic stops: no automatic direct fallback. An administrator can explicitly choose direct egress again, which changes the exit IP and resets affected sessions.

Apply requires actual AWG data flow, DNS, HTTPS and a Cloudflare trace reporting `warp=on` or `warp=plus`. On failure, the script tries to restore the preceding egress mode and leaves the job failed/pending retry. A failed rollback is reported distinctly; the displayed applied mode is historical, not an assertion of current reachability. Check health and choose direct output/reapply when needed. Periodic probes also require WARP trace while WARP is selected on the runtime.

Kernel WireGuard must be available on the VPS (`modprobe wireguard`). Supported provisioner OS/architecture remain Ubuntu 24.04/26.04 amd64. Registration/handshake can be blocked by a provider, Cloudflare or a network firewall. No automatic endpoint scanning or third-party installation scripts are used.

## Credentials, backup and rollback

The registration helper has no Linux capabilities, a read-only image and a root-only bind mount; it is bounded, labelled and removed on exit. wgcf account/profile cache lives under `/opt/cu-chi/<server-id>/warp-registration` on that VPS. The validated profile is encrypted in PostgreSQL with the NAS master key and server-specific associated data. Standard database/master-key backup bundles include it. Neither account token nor private key is exposed in browser APIs or job messages. Disabling retains the identity for re-enable. Cloudflare-side account deregistration is not implemented.

Migration 014 is additive. Before rolling the app back to a release without egress support, explicitly disable WARP on every enabled VPS and wait for successful application. An old app cannot manage WARP; an old runtime can silently revert to direct on its next reconciliation. Restore drills must preserve master key, database and their associated runtime version. A clean VPS reinstall must also use the normal explicit SSH host-key replacement workflow.

## Verification and outstanding acceptance

- Go tests: restricted profile parsing, ownership/admin/CSRF through existing middleware, encrypted identity reuse, per-server isolation, desired/applied failure semantics and byte-identical client downloads.
- Embedded shell tests: successful apply, failed enable/disable rollback, missing kernel module, rollback failure, generation and temporary-secret cleanup.
- CI packet acceptance: AWG → isolated ordinary-WG exit → network, large TCP transfers, public UDP DNS/TLS, actual WG byte counters, peer/interface loss, direct disable/re-enable and restart with unchanged AWG identity. The test exit is deliberately reachable directly to detect fail-open bugs. The production probe rejects this substitute's `warp=off` response.
- Real dedicated-VPS acceptance (2026-11-18, runtime from release `6eac641`): password SSH with persisted TOFU pin, clean Ubuntu 26.04 deployment, actual wgcf registration, WARP-aware health probe, and a separate external AWG client passed. Its public exit changed from the VPS address (`warp=off`) to Cloudflare (`warp=on`) with the same client profile. UDP DNS, TLS and a 128 KiB HTTPS download passed. WARP survived a container restart. Removing its interface blocked client egress while management remained available; reapply recovered. Explicit disable restored the original exit IP. Blocking WARP transport made enable fail with `warp_egress_failed` and automatically restored working direct egress. All temporary test rules, runtime, network and private test profiles were removed; Docker remains installed for ordinary portal provisioning.
- Limits: this used the published AWG userspace runtime as the external client, not each native app UI. QUIC-specific workloads are not verified. The family AWG deployment has since been enabled via the NAS, see the handoff for verification. The real test used the same Go deployment/probe adapters directly; database/queue/UI coverage remains from integration tests and browser fixtures rather than a real NAS WARP-toggle run.

## XHTTP exit

Select **Серверы → Управление сервером → Выход через WARP** on an applied XHTTP site. The server keeps the same domain, TLS certificate, XHTTP path, subscription URLs and device identities. Reconnecting clients can reuse their profiles. The change replaces the Xray backend and can interrupt open connections briefly. REALITY does not offer this selector. A legacy machine with both protocols can have only one of them using its WARP registration at a time.

The unprivileged Xray backend uses its built-in WireGuard outbound. The encrypted registration is shared with the existing provisioner. The only other outbound drops traffic. The router and userspace resolver use IPv4 DNS over WireGuard. Private destinations and IPv6 are blocked. To avoid a DNS bootstrap loop the wgcf hostname maps to its current WARP IPv4 address, retaining the registered port. Recheck that mapping if Cloudflare changes the endpoint. Host management, the public site and the outer connection to Cloudflare keep their own regular routes.

Before committing each WARP release, the temporary client connects to the real TLS site and must receive a WARP confirmation from Cloudflare plus a successful HTTPS response for a public domain. The test uses the same server exit as subscribers. Failure restores the previous container. A confirmed failed first activation can leave service on the previous direct exit, with an error visible until the next explicit selection. An ambiguous timeout or failed rollback must be investigated. After successful activation, loss of WARP stops forwarding. Returning to direct requires an explicit choice.

After deployment, the portal [checks both WARP exits](health-notifications.md#verifying-warp) approximately every two minutes. XHTTP uses the pinned local image, a temporary client limited to 128 MiB, and the host's Python 3, curl, nsenter and ss. The worker installs no software during monitoring. The NAS receives bounded status fields, the number of successful controls and the public exit addresses seen by Cloudflare and AWS. Response bodies and client credentials stay on the VPS.

The public address observed by a destination can change with Cloudflare routing. The VPS address remains visible to clients, their access providers and Cloudflare. The public domain continues to resolve to that VPS. WARP cannot repair a blocked inbound connection.

Migration 026 is additive. Disable XHTTP WARP explicitly and verify completion **before** rolling back to an older portal lacking this feature. Otherwise an old worker could render direct egress during a subscription change.

## DNS rollout

1. Update the portal and backup tag together. Migration 031 adds diagnostics and invalidates unconfirmed legacy automatic requests. New scheduled checks and recovery decisions apply immediately. Existing servers keep their configurations.
2. On the XHTTP server choose **Применить Xray заново** once. Reconnecting WARP alone reuses the old configuration. The server queries `1.1.1.1`, `1.0.0.1` and `8.8.8.8` in parallel through WireGuard. Both Cloudflare and Google can receive uncached queries. The outbound uses `ForceIPv4` to avoid a second lookup. Existing subscriptions remain valid.
3. For AWG, download the current profile again and replace the imported copy to add Google DNS. The keys stay the same. The exported resolver order is `1.1.1.1`, `8.8.8.8`, `1.0.0.1`. The client decides which servers to query. No DNS interception is installed. **Применить AWG заново** also updates the deployment self-test when the runtime image changes.
4. Choose **Применить на VM** for the gateway's current uplink to install the new in-container checks. Existing router imports keep their DNS settings. The new [gateway](local-gateway.md) accepts both AWG profile formats. Use the gateway image pinned by the new portal build if an old image override is present.

Apply one server at a time and verify the exit before moving to the next. Runtime updates may briefly interrupt sessions. Do not switch to direct during upgrade. A pre-031 worker restores the older recovery policy. Its XHTTP reconnect validator rejects the new DNS configuration until a matching server configuration is applied.

## Reconnecting WARP

On an active server, open **Серверы → Управление сервером → Переподключить WARP**. The admin view exposes the latest measured addresses and up to 20 changes. Cloudflare and AWS can see different IPs on the same connection. A missing observation means unknown. A reconnect reuses the WARP registration and may keep the same addresses. Success is based on the next tunnel probe. Switching to direct clears this route's WARP state and history.

The worker requires two [eligible measurements](health-notifications.md#verifying-warp) before an automatic attempt. A failed verification can trigger another attempt after at least 1, 3 and then 15 minutes from the preceding start. Further attempts are spaced at least an hour apart. Each retry needs fresh evidence since the previous attempt. Automatic requests older than 90 seconds require a new check. Two healthy samples clear the incident backoff. The separate cap of six automatic starts per rolling hour on each route survives recovery and worker restarts. A manual request supersedes a pending retry, requires an idle server and keeps a minimum one-minute pause between starts.

The worker checks the applied revision, deployment lock, mounted configuration and image ownership before acting. Maintenance, a queued deployment or a change of mode can cancel a pending request. A rejected SSH key or invalid configuration needs administrator attention. The server card displays the next pre-retry check and the most recent failed controls. The original outage and recovery notices remain associated with the same incident across retries.

When the protected AWG route and WireGuard peer are healthy, the worker changes the WARP socket port without rewriting the forwarding rules. With no handshake or a handshake at least three minutes old it also resets the WARP peer. Structural faults such as a missing interface, deny route or forwarding rule use the installed protected route installer. The worker verifies the resulting policy and then tests connectivity. XHTTP restarts the Xray backend which owns the WireGuard session. Caddy stays up. Existing connections may drop briefly. The worker keeps the WARP policy and client profiles intact, with no automatic fallback to direct. If recovery fails, inspect the server's probe and SSH status before retrying. Do not induce an outage on a family server.

## Diagnosing correlated check failures

In the previous release `f97a8cd` the three HTTPS controls share one DNS address. The AWG probe queries `1.1.1.1` explicitly. XHTTP uses that address for both Xray routing and WireGuard name resolution. The numeric Cloudflare trace skips DNS but uses the same address. Losing that route can therefore fail every control. That version also combines DNS, connect, TLS and HTTP failures. A positive trace and zero passing controls can occur during a DNS outage. An unavailable trace cannot establish that WARP is off. Reconnecting XHTTP interrupts established sessions because the worker restarts the Xray container.

### Isolated experiments, 2026-12-28

These were temporary Go test overlays with locally emulated destinations. No production settings changed.

- In `TestWarpCheckAWGClient`, drop DNS traffic to the primary resolver inside the fixture. The three controls fail and trace still passes. Then drop the entire address. Trace fails too. A separate HTTPS request with a pinned address and normal certificate verification succeeds through the tunnel in both cases.
- In `TestXHTTPWarpPackets` with Xray v26.11.9, give two local resolvers distinct addresses and silently drop packets to the first one on the peer. Use fresh hostnames for each measurement. Adding [Cloudflare's second resolver](https://developers.cloudflare.com/1.1.1.1/ip-addresses/) to both lists alone took about nine seconds, exceeding the eight-second probe deadline. Parallel routing DNS alone with both lists took about five seconds.
- With both lists set to `1.1.1.1` and `1.0.0.1`, `dns.enableParallelQuery=true` and `targetStrategy=ForceIPv4` on the WireGuard outbound, lookups succeeded promptly in both resolver orders. Dropping both resolvers failed a fresh hostname while an independent numeric destination remained reachable through the tunnel. Private destinations and traffic after peer loss stayed blocked. Both DNS servers share a provider. This experiment covers server-resolved domains and cannot restore a lost transport.

### Operational diagnostics after migration 031

Open **Серверы → Управление сервером → Диагностика WARP**. The protected client checks UDP DNS independently at all three addresses, verifies Cloudflare trace at both Cloudflare addresses and checks HTTPS at Google's numeric address with certificate verification. Three hostname controls exercise the resolver path. An explicit `warp=off` overrides a positive trace. No other HTTPS result can confirm WARP.

The admin view retains ten failed samples including the evidence recorded before automatic recovery. Drops and UDP errors refer to the runtime network namespace. The AWG byte counts and handshake age come from its WARP peer. Xray runs WireGuard in userspace and reports only container counters. These counters are cumulative and may reset after a restart. Missing counters remain unknown. Checks do not record user activity, keys or raw response bodies.

Repeatable packet tests cover each sole surviving resolver, loss of all DNS, independent HTTPS over AWG, real SOCKS5 UDP over XHTTP and loss of a WireGuard peer. Use only disposable test networks for simulated outages.
