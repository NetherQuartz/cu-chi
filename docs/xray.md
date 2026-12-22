# Xray in Củ Chi

Register a dedicated Ubuntu VPS with the existing SSH form, then choose **Развернуть Xray** on its server card. Open TCP/443 at the provider. The worker installs Docker if required and runs the official Xray-core 26.11.9 image pinned by digest. A clean server can run Xray alone. Each server uses its own X25519 key pair and short ID. During initial deployment the worker tests candidate TLS destinations from the VPS for certificate validity, TLS 1.3 and ALPN h2. It saves a domain after a real VLESS/Vision + REALITY connection carries an HTTPS request. Subsequent reconciliations reuse the saved domain. Release validation runs this installer on a disposable Ubuntu CI runner.

In **Устройства**, select **Выпустить подписку** in the Xray section of a device, wait for confirmation, then select **Подписка и QR**. Import the subscription URL or its QR in a client compatible with the deployed REALITY version. Individual VLESS links are also available. Each enrolled device gets a distinct credential per server. Adding another Xray node automatically provisions existing enrolled devices. Refresh the subscription in the client to fetch its updated list. Hiding a server removes it from refreshed lists. Revoking device access immediately invalidates its subscription and queues server-side removal. An unavailable server keeps revocation pending until it confirms removal. Device deletion waits for this confirmation.

NAS migration 015 is additive. The API uses Synology roles, ownership checks and CSRF. SSH credentials and pins use the existing server inventory. The database/master-key backup covers Xray identities and device subscriptions. Subscription URLs and QR codes grant access: keep them private, including reverse-proxy access logs. The Xray container exits directly via the VPS. AWG/WARP, default-server reminders, Keenetic uplinks and AWG statistics retain their own settings. The server card shows the last application result. A deployment probe proves VPS-side forwarding; reachability from a particular ISP needs a connection from that network.

Applying an updated device list briefly restarts Xray connections on that VPS. A failed candidate is removed and the worker attempts to restore the previous runtime. The worker retries failed deployment after three minutes. To roll back the NAS binary, first revoke Xray grants you intend to remove and verify all servers have applied them. An older NAS version cannot manage deployed Xray containers.

When a new server first passes the deployment probe and is published, Củ Chi adds an informational announcement to the inbox of every existing authorized user, including people who only use AWG. Browser push uses the profile-reminder preference and opens Devices. Choose **Развернуть без публикации** to run the probe privately, then **Добавить в подписки** to release it. Retries, client changes and hiding/showing an announced server do not create another announcement. Servers already published and applied before migration 016 are treated as previously available.

## Android client compatibility

NekoBox for Android 1.4.2 removes the hybrid TLS key share required by Xray-core 26.11.9. In a same-route comparison using a single subscription entry, the NekoBox core reported `reality verification failed` while the official Xray client carried HTTPS to the VPS exit. Refreshing the subscription does not change the client handshake. The [NekoBox implementation](https://github.com/MatsuriDayo/sing-box/blob/aed32ee3066cdbc7d471e3e0415c5134088962df/common/tls/reality_client.go#L118-L130) and [REALITY server change](https://github.com/XTLS/REALITY/commit/8cdf7bf9c7f0) describe the mismatch.

A desktop test over an existing VPN does not verify the phone's ordinary path. Stop any failing system VPN before a standalone test. Check ordinary Android application traffic and the observed exit IP as well as the client's built-in latency test.

On the tested Android Wi-Fi path, the official v2rayNG 2.4.0 prerelease with core 26.11.9 retained the subscription after an in-place update from 2.3.15. With its Android VPN active, two batches of eight HTTPS requests completed and two exit-IP services in Chrome showed the expected VPS address. These results apply to the tested phone, network and release.

## XHTTP with an HTTPS site

Use a fresh dedicated Ubuntu 24.04 or 26.04 VPS and a domain you control. In DNS, give the exact hostname one A record pointing directly to the public IPv4 address of the VPS. Remove conflicting AAAA records and disable CDN proxying. Keep TCP/443 available to the public and allow the management SSH port. A certificate request will make the hostname visible in public certificate transparency logs.

1. Register the server by IPv4 with its SSH credentials. Use **Проверить SSH**.
2. Choose **Развернуть Xray → XHTTP + TLS · свой сайт**. Enter the DNS name without a URL scheme, path or port. The first deployment is always hidden.
3. The worker checks DNS before the first deployment, installs Docker as needed and runs the pinned Xray and Caddy images. Caddy answers on TCP/443, serves the bundled browser-local world clock at the site root and obtains and renews its certificate with the TLS-ALPN-01 challenge. No DNS credentials are stored. No HTTP listener on port 80 is required. The site source is `internal/deployer/site/index.html`.
4. The worker verifies the site document over TLS, then uses a temporary Xray client to send an HTTPS request through XHTTP with the same hostname and verified certificate. This test runs at the VPS. Test the public route from home and mobile networks separately.
5. In **Серверы**, select **Проверить на устройстве** and an Xray-enabled device belonging to the signed-in administrator. If necessary, first issue Xray on that device in **Устройства**. Import the private QR or individual VLESS link in a client supporting XHTTP packet-up with TLS and HTTP/2. Keep the link private. The trial does not change subscription URLs.
6. **Добавить в подписки** publishes a ready node and triggers the usual first-publication event. Existing Xray subscribers refresh their subscriptions. Clients using AmneziaWG keep their current profiles. Hiding a node removes it from refreshed subscriptions. Previously imported individual links can continue to work until access is revoked.

The external session uses VLESS over XHTTP with TLS. This mode does not request the optional VLESS Encryption extension or Vision. Caddy passes only the configured XHTTP path to Xray over h2c on a dedicated Docker bridge. The Xray backend has no host port. Site certificate storage stays on the VPS under `/opt/cu-chi/<server-id>/xhttp/data`. Never publish that directory, private links, QR codes or unredacted logs. The NAS backup does not include Caddy's certificate storage.

An existing REALITY server keeps its existing settings and links. Transport changes in place are rejected. The site hostname can be corrected after a failed first attempt and before the next retry. Once applied it is fixed. If the same SSH host changes IP, update the A record as well as the server inventory. Confirm public reachability before relying on the node. Profile updates restart the Xray backend briefly, leaving an unchanged site running. A failed trial restores the previous containers when available. DNS or ACME failure does not count as a successful deployment.

[Transport reference](https://xtls.github.io/en/config/transports/xhttp.html) · [Caddy ACME](https://caddyserver.com/docs/caddyfile/directives/tls) · [TLS-ALPN-01 challenge](https://letsencrypt.org/docs/challenge-types/#tls-alpn-01)

The [Keenetic gateway](local-gateway.md) can use one published server with its own credential. It does not import an ordinary user subscription.

## Memory on XHTTP hosts

For optional per-node Cloudflare exit, verification and downgrade precautions see [WARP egress](warp-egress.md#xhttp-exit). The XHTTP subscription and the existing memory ceilings stay the same.

The two long-running containers share a 1 GiB budget on a dedicated family VPS. Docker caps Caddy at 384 MiB and Xray at 640 MiB. Their Go runtimes get softer targets of 256 and 448 MiB respectively. The gap allows for allocations outside the Go heap and transient growth. These are initial operating limits for a small deployment. They do not guarantee that an overloaded process will stay up. Docker can restart a killed container, dropping its connections. Neither container uses swap. The host swap configuration, AWG, gateways and REALITY are unchanged.

The first successful XHTTP apply after the upgrade replaces both containers once. To schedule it deliberately use **Серверы → Управление сервером → Применить Xray заново** during a quiet period. Certificate storage, device credentials and links survive. The site stays up on subsequent profile updates unless its content, image or budget changes. An unsuccessful probe restores the previous containers.

Use **Диагностика памяти** to verify both hard limits, current and peak container memory and the previous boot's OOM events. A recognized kernel task table gives process RSS for Xray, Caddy and other processes at the time of the kill. Shared pages may appear more than once. Container memory includes more than process RSS. Look at peak and restart behavior under representative load before resizing a VPS. The journal and task table are optional.

## Device activity

For nodes deployed before activity tracking, use **Применить Xray заново** once in the server settings. This can briefly interrupt the connection. Credentials, subscription URLs and the selected transport stay the same. New deployments include tracking automatically.

The first successful sample establishes a baseline. Subsequent checks run about once a minute and update the device's last activity when traffic increases. A restart, counter reset or gap longer than three minutes requires a new baseline. A short session before that baseline can go unrecorded. Refreshing a subscription alone does not count as traffic.
