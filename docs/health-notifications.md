# Health, traffic and notifications

## What the checks establish

| Signal | Measurement | Audience |
|---|---|---|
| Host observation | Pinned SSH from the NAS, host counters and service status | Administrators |
| Xray service | Ownership and running state of the managed Xray container, plus the site container for XHTTP | Administrators |
| Public XHTTP website | NAS DNS comparison and HTTPS to the configured public IPv4 with certificate verification | Administrators |
| AmneziaWG probe | Temporary peer on the VPS, tunnel, DNS and HTTPS egress | Administrators receive alerts. Affected owners can see status in the portal |
| XHTTP WARP | Technical VLESS client through the live site, Cloudflare trace, DNS and HTTPS | Administrators |
| Peer handshake | Last observed AmneziaWG handshake | Owner and administrators |

The NAS sees the management route and the VPS sees its local tunnel. Neither can establish whether a particular ISP allows incoming connections. Xray container checks cannot confirm a successful VLESS connection. A failing SSH check alone cannot establish that the VPN is down. The NAS cannot send an alert during its own internet or power outage. No browser or user-network probes run.

Deployment state, connection revision and client import are separate. A server job that adds a peer can advance the configuration generation without requiring other peers to reissue. Choosing another main AWG server recommends a profile change. It does not revoke existing keys. Downloading a profile gives no evidence that a device imported it.

## Diagnosing an XHTTP incident

The NAS tests the public page of an applied XHTTP deployment when published or used by an applied gateway. It compares all resolved A and AAAA records against the single expected IPv4 address. It requests the site at the inventory address independently of those answers. On DNS, TCP, TLS or HTTP failure it also checks `https://connectivitycheck.gstatic.com/generate_204`. This sends a standard HTTPS request from the NAS without site names, server addresses or client data in the request. The control service can see the NAS egress address. The total web check budget is eight seconds. Different page content after a site upgrade is shown separately and alone does not trigger an outage.

| What the NAS observed | Next check |
|---|---|
| HTTPS works and SSH fails | Check the SSH port, source rules, credentials and any host key warning. |
| DNS mismatch and working HTTPS at the expected IP | Verify authoritative records and cache expiry before another address edit. |
| SSH works and HTTPS fails | Check the web failure stage, certificate, service status and provider firewall. |
| SSH and TCP/443 both fail while the control succeeds | Compare the same site and address from a second network. Check provider graphs and console at the same time. This can be a host, routing or filtering problem. |
| The public site and the control both fail | Check the NAS uplink, DNS and time. One control may itself be unavailable. |

The current result comes from the latest attempt even if host counters are older. Valid counters and Xray activity continue to update during web-only failures. History retains the measured stages on failed SSH samples. Changing the XHTTP server IP starts a fresh alert count and retains history. No probe replaces an IP, changes DNS, restarts services or issues user profiles.

## Host observation and alerts

The existing worker schedules a read-only SSH observation roughly every minute after successful deployment of AWG or Xray, including unpublished test servers. It yields to deployment work. For a deployed server, host monitoring can continue when a desired configuration has yet to apply. A successful poll can also wake a pending device revocation job.

An active server is the main AWG server, a server with a desired ready AWG peer, a published Xray server with an applied version, or a server used by the last successfully deployed gateway route over either protocol. A pending or revoking peer alone does not qualify. Active servers have scheduling priority. After three failures an inactive server is polled about every ten minutes. Those checks preserve history and allow cleanup after a blocked server becomes reachable again.

- Three failed observations on an active server open one administrative `host_offline` incident. Failures cover SSH, host key, credentials, collection errors, missing or stopped containers and failed XHTTP DNS or web checks. Two consecutive healthy observations close it with `host_recovered`. Repeated or out-of-order timestamps are ignored.
- Counts restart after a gap over five minutes, a maintenance window, deployment work, or an active/inactive transition. Migration 023 resets pre-upgrade failure counts. Inactive servers have no host alerts. Retiring a server suppresses queued host pushes, including after a claim-time check. Maintenance keeps sampling and suppresses notifications.
- Only administrators see these events. The operations preference controls host pushes. A recovery push additionally requires the recovery preference and acceptance of the original incident by the push service for that same browser subscription. Delivery rechecks freshness, active use, incident state, read state, role and settings.
- Host failure observations keep the last valid counters in `monitor_state`. History records `missing` and an `issue` code. A stopped Xray container can coexist with a successful collection of CPU, memory, disk and network data. The first collection after a missed observation resets the rate baseline.

The separate AWG synthetic probe runs about every two minutes with WARP and every five minutes with direct egress on an active, reconciled, idle AWG server. It uses the pinned SSH worker, a temporary peer, the installed image and a separate namespace for DNS and HTTPS. A generation check, remote lock and synthetic public-key journal protect concurrent work and recover interrupted cleanup. A recent SSH collection failure defers this additional SSH attempt. Three repeated failures of one category open a probe incident. Two successful probes close it. A gap over 15 minutes resets the consecutive counts.

Only administrators receive failure and recovery notices for the AWG probe, including direct and WARP egress. Profile owners can still check VPN status in the portal. A later confirmed egress failure can escalate a management incident. Sleeping devices never trigger incidents. The UI offers an hour of maintenance, and the API supports up to one day.

## Verifying WARP

Look for **WARP** on the active server card. The displayed time is the last probe attempt. A sample older than 15 minutes is stale. During maintenance the card shows the maintenance deadline. A successful local check confirms the tested exit at that time. The public website and SSH observations still have their own results.

On AWG the temporary peer must use the installed WARP route. On published XHTTP nodes and those in use by a gateway, a local Xray client connects through Caddy using the technical identity. Both check Cloudflare trace for `warp=on` or `warp=plus` and run three parallel HTTPS controls through the same tunnel. Google must return an empty 204, Apple the expected success page, and AWS a public IPv4 address. A healthy exit needs a positive trace and at least two successful controls. A single slow destination leaves the route alone. A partial failure means Cloudflare confirmed WARP but fewer than two controls succeeded. An explicit `warp=off` indicates a request that reached Cloudflare without WARP.

A WARP check is normally due every two minutes. Two consecutive complete probes can trigger a [bounded reconnect](warp-egress.md#reconnecting-warp). Each must show an explicit `warp=off` or loss of connectivity to all three numerical HTTPS targets and all three DNS resolvers, with no successful hostname checks or evidence of an HTTP or TLS response. A DNS-only failure, HTTP rejection, failed trace alone or incomplete evidence cannot authorize a restart. Incident reporting still applies. The first restart-eligible failure requests confirmation after 30 seconds. A gap over five minutes breaks the automatic recovery streak. SSH errors, probe setup failures and skipped checks break the automatic streak. The worker requests a new probe ten seconds after a reconnect and a confirmation 30 seconds after the first good result. Pending deployments and host checks can delay these times.

The [administrator diagnostics](warp-egress.md#operational-diagnostics-after-migration-031) show each DNS and HTTPS outcome, available packet counters, the ten latest failed samples, retry timing and the hourly limit. An empty set of controls with three tests means none passed. Older measurements may lack per-service details. These probes go through the tunnel and do not test a particular carrier's route into the VPS. A change of observed IP does not identify a cause.

Three consecutive failures in the same category open one incident. Two good checks clear it. A skip, maintenance or a gap over 15 minutes resets the streak. Work in progress and recent failed SSH collection can delay checks. SSH outages have a separate host alert.

WARP alerts, reconnect errors and recovery notices on both protocols go to administrators. VPN failures follow the outages preference and technical errors follow operations. WARP recovery pushes require the recovery preference and a previously accepted alert on that subscription. Browser acceptance does not prove display.

## Reading the graphs

Resource history on server cards covers an hour or a day. The network graph uses the VPS default-route interface, including management and probe traffic. CPU is computed from counter deltas, RAM from available memory, and disk usage from the root filesystem. Host and peer samples expire after 30 days.

The statistics tab measures AmneziaWG device traffic. It supports hour, day, week and 30-day views, grouped by user, device or device/server pair. Server cells expand to a list of filter choices. Selecting one server adds the time of failed host checks to an administrator’s traffic chart, even when the traffic bucket spans several hours. The `checks` field of `GET /api/traffic` contains only transitions and the latest observation. It is omitted without an administrator role and a specific server filter.

The graph uses local browser time. Hover, touch or focus the chart and use the arrow keys to inspect values. A shaded failure starts at the first failed check observed in the period. A gap of more than three minutes creates an unknown interval from the next expected poll. The exact instant a server became unreachable cannot be reconstructed between checks. Pre-upgrade gaps without recorded failed polls also stay unknown. Partial traffic buckets indicate at least one peer baseline, missing measurement or counter reset.

Peer RX on the server is upload from the device, and peer TX is download to the device. Host interface totals include unrelated traffic. Xray per-device accounting is unavailable. A gateway represents its routed LAN. The first sample of a peer or a reset starts a baseline. Duplicate samples cannot add traffic. After a collection gap a measured delta can land in the next interval. Total bytes may be undercounted after a reset. Lifetime pair totals survive rotation, server migration, profile revocation, device deletion and detailed sample expiry. Owners see only their own rows. Administrator-entered location and server names remain available for historical data.

## Inbox and delivery

Ordinary users receive profile reminders, AWG profile updates, Xray availability notices and self-tests. Only administrators receive automated incident notices. The inbox, unread counter, read actions and push worker use the same event list. The worker checks the role both when queueing and when claiming a delivery. This also suppresses old pending alerts for ordinary users. Messages accepted by a browser push provider before the update cannot be recalled.

The inbox retains 90 days and displays the most recent 100 events. Preferences affect Web Push. Manual profile reminders preview the outstanding recipients and check them again when sending. Every explicit send has its own request ID, idempotent for 90 days. There is no daily limit. Xray publication and AWG connection changes have their own notification types.

Web Push uses an encrypted VAPID identity and user-bound encrypted browser subscriptions, up to 20 per user. Delivery uses an allowlist of Google FCM, Apple and Mozilla HTTPS endpoints with public address checks and no redirects. Messages may include the relevant friendly server name and, for administrators, actors on failed operations. Keep credentials, configuration, client endpoints and raw diagnostic output out of messages.

The durable outbox uses expiring leases, bounded exponential backoff and up to five attempts. HTTP 404 or 410 removes an expired subscription. Outage and host alert transport TTL is five minutes. Other notifications have at most an hour. Provider acceptance cannot prove display, sound or reading. A test push targets only the current browser and is limited to one per subscription per minute.

## Severity and platform limits

Use application-level `info`, `warning` and `critical` severity, with clear wording and accessible visual treatment. Critical VPN events use Web Push `Urgency: high` and an appropriate TTL; this requests prompt transport delivery, not a bypass of the device's sound or Focus settings. Apple documents these standard Web Push headers in [Sending web push notifications](https://developer.apple.com/documentation/usernotifications/sending-web-push-notifications-in-web-apps-and-browsers).

**Do not promise native iOS Critical Alerts through a website.** Those alerts use an Apple-approved entitlement and separate authorization for a native app; the standard browser Notifications API has no corresponding critical-alert option. See [Apple's Critical Alerts entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.usernotifications.critical-alerts) and the [Notifications API standard](https://notifications.spec.whatwg.org/).

On iOS/iPadOS, install the portal on the Home Screen and request notification permission only after a user gesture. Notifications respect Focus settings; provide setup guidance instead of claiming forced delivery. See [WebKit's Web Push guidance](https://webkit.org/blog/13878/web-push-for-web-apps-on-ios-and-ipados/). Android presentation and sound also depend on browser/OS notification settings; user-controlled channels can govern interruption behavior ([Android notification documentation](https://developer.android.com/develop/ui/compose/notifications)). The portal cannot guarantee an audible/head-up alert on every device.

## Regression checks

Run the HTTP integration tests with an isolated PostgreSQL database through `TEST_DATABASE_URL`. Host alert tests cover duplicate samples, stale polls, maintenance, administrator-only delivery and recovery, publication, retired servers and both applied gateway routes. Run `node tests/monitoring.cjs` with Playwright available and optionally set `CHROME` to a Chromium executable. Its synthetic fixtures cover small screens, dark mode, keyboard navigation, missing samples, long names and server-card refreshes.

Real SSH reachability, VPN client connectivity and push delivery on a physical device require separate operational checks. The browser fixtures have no external network dependencies.
