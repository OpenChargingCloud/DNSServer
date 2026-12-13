import { api, type DSOChange, type ForwardChange, type NameServerSettings, type NameServerStatus, type RateLimitChange, type TLSChange } from '../api/client';
import { auth } from '../auth';
import { toURL } from '@node/basePath';
import type { Page } from '@node/router';
import { mayButNot, reloadButton, shell } from '@node/shell';
import { errorMessage, field, formatSince, formatTimestamp, isChecked, numberField, whileSaving } from '@node/ui';
import { anyFormTypedSinceDrawn, unsaved } from '@node/unsaved';
import { html, nothing, render, type TemplateResult } from '@node/view';

/**
 * The name server: whether it answers, where - UDP, TCP, DoT, DoH and SSH -
 * whether unheld names are forwarded upstream (split-horizon DNS), how many
 * records of which type it answers with, and how much it answered since the
 * start.
 */
export const nameServerPage: Page = {

    title: 'Name server',

    render({ root }) {

        const content = shell(root, {
            active:    '/dnsServer',
            title:     'Name server',
            subtitle:  'where it answers DNS, and how much it answered.',
            actions:   reloadButton(() => load())
        });

        render(content, html`<div class="loading">Loading ...</div>`);

        const mayChange = auth.can('nameserver', 'edit');

        let cancelled = false;
        let currentStatus:   NameServerStatus   | null = null;
        let currentSettings: NameServerSettings | null = null;


        function draw(): void {

            if (currentStatus === null || currentSettings === null)
                return;

            const status   = currentStatus;
            const settings = currentSettings;

            render(content, html`

                ${mayChange ? nothing : html`
                    <div class="notice">
                        ${mayButNot('look at the name server', 'change it')}
                    </div>
                `}

                <div class="cards stacked">
                    ${listenersCard(status, settings)}
                    ${encryptedDNSCard(status, settings)}
                    ${dsoCard(status, settings)}
                    ${forwardingCard(status, settings)}
                    ${rateLimitCard(status, settings)}
                    ${recordsCard(status, settings)}
                    ${answeredCard(status)}
                </div>

            `);

        }


        function listenersCard(Status: NameServerStatus, Settings: NameServerSettings): TemplateResult {

            const dot = Status.dot;
            const doh = Status.doh;
            const fwd = Status.forward;

            return html`
                <section class="card" id="listeners">

                    <h2><i class="fa-solid fa-globe"></i> DNS</h2>

                    <p class="dns-state">
                        ${Status.serving
                              ? html`<span class="chip ok" id="serving">answering</span>`
                              : html`<span class="chip warn" id="serving">not answering</span>
                                     <span class="muted">See the <a href="${toURL('/logs')}">log</a>.</span>`}
                    </p>

                    <div class="kv-list">
                        <div class="kv"><span class="k">Address</span>    <span class="v" id="listen">${listenWords(Status)}</span></div>
                        <div class="kv"><span class="k">UDP</span>        <span class="v" id="udp">${endpointWords(Status.udp, Settings.udp, Status, 'udp')}</span></div>
                        <div class="kv"><span class="k">TCP</span>        <span class="v" id="tcp">${endpointWords(Status.tcp, Settings.tcp, Status, 'tcp')}</span></div>
                        <div class="kv"><span class="k">TLS (DoT)</span>  <span class="v" id="over-dot">${dot?.served
                                                                                                              ? `tls://${formatSocket(dot.socket ?? `${Status.listen}:${dot.port}`)}${dot.certificate.shows ? ` (${dot.certificate.shows})` : ''}`
                                                                                                              : dot?.enabled
                                                                                                                    ? `switched on (port ${dot.port}), waiting for certificate: ${dot.certificate.problem ?? 'none'}`
                                                                                                                    : 'switched off'}</span></div>
                        <div class="kv"><span class="k">HTTPS (DoH)</span> <span class="v" id="over-doh">${doh?.served
                                                                                                               ? `https://${formatSocket(doh.socket ?? `${Status.listen}:${doh.port}`)}${doh.path} (${doh.http2 ? 'HTTP/2 + HTTP/1.1' : 'HTTP/1.1'})`
                                                                                                               : doh?.enabled
                                                                                                                     ? `switched on (port ${doh.port}${doh.path}), waiting for certificate: ${doh.certificate.problem ?? 'none'}`
                                                                                                                     : 'switched off'}</span></div>
                        <div class="kv"><span class="k">SSH</span>        <span class="v" id="over-ssh">${Status.ssh.served
                                                                                                              ? `${Status.ssh.url ?? ''}, ${Status.ssh.clients} DNS client${Status.ssh.clients === 1 ? '' : 's'}`
                                                                                                              : Status.ssh.enabled ? 'switched on, but the SSH server is off' : 'switched off'}</span></div>
                        <div class="kv"><span class="k">DSO / Push</span> <span class="v" id="over-dso">${dsoSummaryWords(Status)}</span></div>
                        <div class="kv"><span class="k">Forwarding</span> <span class="v" id="forwarding-state">${fwd?.enabled
                                                                                                                      ? `enabled${fwd.timeout !== null ? ` (timeout ${fwd.timeout} s)` : ''} - unheld names asked upstream`
                                                                                                                      : 'switched off - authoritative only'}</span></div>
                    </div>

                    ${askWith(Status)}

                    <p class="hint">
                        Where it listens for UDP and TCP is said by the "dnsServer" section of the configuration file, or by
                        <code>--dns-port</code>, <code>--listen</code>, <code>--no-udp</code> and <code>--no-tcp</code>
                        at a start. Who may ask over SSH is said on the <a href="${toURL('/dnsServer/clients')}">DNS clients</a> page.
                    </p>

                </section>
            `;

        }


        function encryptedDNSCard(Status: NameServerStatus, Settings: NameServerSettings): TemplateResult {

            const dotEnabled = Status.dot?.enabled ?? Settings.dot?.enabled ?? false;
            const dotPort    = Status.dot?.port    ?? Settings.dot?.port    ?? 853;
            const dohEnabled = Status.doh?.enabled ?? Settings.doh?.enabled ?? false;
            const dohPort    = Status.doh?.port    ?? Settings.doh?.port    ?? 443;
            const dohPath    = Status.doh?.path    ?? Settings.doh?.path    ?? '/dns-query';
            const dohHttp2   = Status.doh?.http2   ?? Settings.doh?.http2   ?? true;

            return html`
                <section class="card" id="encrypted-dns-card">

                    <h2><i class="fa-solid fa-lock"></i> Encrypted DNS (DoT &amp; DoH)</h2>

                    <form id="encrypted-dns" class="form-stack" @submit=${onSaveTLS}>

                        <label class="checkbox">
                            <input type="checkbox" name="dotEnabled" ?checked=${dotEnabled} ?disabled=${!mayChange} />
                            Answer DNS over TLS (DoT, RFC 7858)
                        </label>

                        <label>DoT port
                            <input type="number" name="dotPort" min="1" max="65535" step="1"
                                   .value=${String(dotPort)} ?disabled=${!mayChange} />
                            <span class="hint">
                                Standard port is 853. Uses a TLS server identity for listener <code>dot</code> from
                                <a href="${toURL('/configuration/server-identities')}">Server identities</a> (or PEM files configured in <code>"dot"</code>).
                            </span>
                        </label>

                        <label class="checkbox">
                            <input type="checkbox" name="dohEnabled" ?checked=${dohEnabled} ?disabled=${!mayChange} />
                            Answer DNS over HTTPS (DoH, RFC 8484)
                        </label>

                        <label>DoH port
                            <input type="number" name="dohPort" min="1" max="65535" step="1"
                                   .value=${String(dohPort)} ?disabled=${!mayChange} />
                            <span class="hint">
                                Standard port is 443 (distinct from the web interface port). Uses a TLS server identity for
                                listener <code>doh</code> from <a href="${toURL('/configuration/server-identities')}">Server identities</a>.
                            </span>
                        </label>

                        <label>DoH path
                            <input type="text" name="dohPath" autocomplete="off" spellcheck="false"
                                   placeholder="/dns-query" .value=${dohPath} ?disabled=${!mayChange} />
                            <span class="hint">URI path for RFC 8484 GET and POST queries (<code>/dns-query</code> by default).</span>
                        </label>

                        <label class="checkbox">
                            <input type="checkbox" name="dohHttp2" ?checked=${dohHttp2} ?disabled=${!mayChange} />
                            Serve HTTP/2 and HTTP/1.1 via ALPN (RFC 8484 §5.2)
                        </label>

                        <div class="form-actions">
                            <button type="submit" class="btn primary" ?disabled=${!mayChange}>Save encrypted DNS</button>
                            <span id="encrypted-dns-note"  class="form-notice" role="status"></span>
                            <span id="encrypted-dns-error" class="form-error"  role="alert"></span>
                        </div>

                    </form>

                </section>
            `;

        }


        function dsoCard(Status: NameServerStatus, Settings: NameServerSettings): TemplateResult {

            const dso       = Status.dso ?? Settings.dso;
            const enabled   = dso?.enabled                   ?? true;
            const push      = dso?.push                      ?? true;
            const overTcp   = dso?.pushOverTCP               ?? false;
            const proxy     = dso?.pushProxy                 ?? false;
            const inact     = dso?.inactivityTimeout         ?? 15;
            const keepalive = dso?.keepaliveInterval         ?? 3600;
            const maxSubs   = dso?.maxSubscriptionsPerClient ?? 100;
            const subs      = Status.dso?.subscriptions      ?? [];
            const upstreams = Status.dso?.proxyUpstreams     ?? [];

            return html`
                <section class="card" id="dso-card">

                    <h2><i class="fa-solid fa-bolt"></i> DNS Stateful Operations &amp; DNS Push (RFC 8490 / 8765)</h2>

                    <form id="dso" class="form-stack" @submit=${onSaveDSO}>

                        <label class="checkbox">
                            <input type="checkbox" name="dsoEnabled" ?checked=${enabled} ?disabled=${!mayChange} />
                            Enable DNS Stateful Operations (DSO, RFC 8490) on TCP, DoT and DNS-over-SSH
                        </label>

                        <label class="checkbox">
                            <input type="checkbox" name="dsoPush" ?checked=${push} ?disabled=${!mayChange} />
                            Serve DNS Push Notifications (RFC 8765 SUBSCRIBE/PUSH/UNSUBSCRIBE)
                        </label>

                        <label class="checkbox">
                            <input type="checkbox" name="dsoPushOverTCP" ?checked=${overTcp} ?disabled=${!mayChange} />
                            Also allow DNS Push over plain TCP (RFC 8765 §5 test/local-network override)
                        </label>

                        <label class="checkbox">
                            <input type="checkbox" name="dsoPushProxy" ?checked=${proxy} ?disabled=${!mayChange} />
                            Proxy DNS Push subscriptions for external names via the node's upstream DNS client
                        </label>

                        <label>Inactivity timeout (seconds, or <code>infinite</code>)
                            <input type="text" name="dsoInactivityTimeout" autocomplete="off" spellcheck="false"
                                   placeholder="15" .value=${String(inact)} ?disabled=${!mayChange} />
                        </label>

                        <label>Keepalive interval (seconds, at least 10, or <code>infinite</code>)
                            <input type="text" name="dsoKeepaliveInterval" autocomplete="off" spellcheck="false"
                                   placeholder="3600" .value=${String(keepalive)} ?disabled=${!mayChange} />
                        </label>

                        <label>Max subscriptions per client
                            <input type="number" name="dsoMaxSubscriptions" min="0" max="100000" step="1"
                                   .value=${String(maxSubs)} ?disabled=${!mayChange} />
                            <span class="hint"><code>0</code> leaves subscriptions per client unbounded. Saving sends a graceful Retry Delay (RFC 8490 §6.6.1) to active DSO sessions.</span>
                        </label>

                        <div class="form-actions">
                            <button type="submit" class="btn primary" ?disabled=${!mayChange}>Save DSO &amp; Push</button>
                            <span id="dso-note"  class="form-notice" role="status"></span>
                            <span id="dso-error" class="form-error"  role="alert"></span>
                        </div>

                    </form>

                    ${subs.length === 0 ? nothing : html`
                        <h3>Active DNS Push subscriptions (${subs.length})</h3>
                        <div class="table-scroll">
                            <table class="records" id="dso-subscriptions">
                                <thead>
                                    <tr><th>Client</th><th>Name</th><th>Type</th><th>Since</th></tr>
                                </thead>
                                <tbody>
                                    ${subs.map(sub => html`
                                        <tr>
                                            <td>${sub.client ?? sub.remote}</td>
                                            <td>${sub.name}</td>
                                            <td><span class="chip">${sub.type}</span></td>
                                            <td>${formatTimestamp(sub.since)} (${formatSince(sub.since)})</td>
                                        </tr>
                                    `)}
                                </tbody>
                            </table>
                        </div>
                    `}

                    ${upstreams.length === 0 ? nothing : html`
                        <h3>Upstream DNS Push proxy watches (${upstreams.length})</h3>
                        <div class="table-scroll">
                            <table class="records" id="dso-proxy-upstreams">
                                <thead>
                                    <tr><th>Name</th><th>Type</th><th>Mode</th><th>Subscribers</th></tr>
                                </thead>
                                <tbody>
                                    ${upstreams.map(up => html`
                                        <tr>
                                            <td>${up.name}</td>
                                            <td><span class="chip">${up.type}</span></td>
                                            <td>${up.mode}</td>
                                            <td>${up.subscribers}</td>
                                        </tr>
                                    `)}
                                </tbody>
                            </table>
                        </div>
                    `}

                </section>
            `;

        }


        function forwardingCard(Status: NameServerStatus, Settings: NameServerSettings): TemplateResult {

            const forwardEnabled  = Status.forward?.enabled  ?? Settings.forward?.enabled  ?? false;
            const forwardTimeout  = Status.forward?.timeout  ?? Settings.forward?.timeout  ?? null;
            const serveLinkLocal  = Status.serveLinkLocal    ?? Settings.serveLinkLocal    ?? false;

            return html`
                <section class="card" id="forwarding-card">

                    <h2><i class="fa-solid fa-share"></i> Upstream forwarding &amp; link-local</h2>

                    <form id="forwarding" class="form-stack" @submit=${onSaveForward}>

                        <label class="checkbox">
                            <input type="checkbox" name="forwardEnabled" ?checked=${forwardEnabled} ?disabled=${!mayChange} />
                            Forward names outside local zones and records to the node's upstream DNS client (split-horizon DNS)
                        </label>

                        <label>Upstream timeout
                            <input type="text" name="forwardTimeout" autocomplete="off" spellcheck="false"
                                   placeholder="default (e.g. 5s)" .value=${forwardTimeout !== null ? `${forwardTimeout}s` : ''} ?disabled=${!mayChange} />
                            <span class="hint">
                                Local zones and standalone records are answered authoritatively first; every other name is asked of the
                                <a href="${toURL('/configuration/dns')}">DNS client</a>. Leave empty for the DNS client's own timeout.
                            </span>
                        </label>

                        <label class="checkbox">
                            <input type="checkbox" name="serveLinkLocal" ?checked=${serveLinkLocal} ?disabled=${!mayChange} />
                            Answer unicast queries for <code>.local</code> and link-local reverse names from configured zones and records (RFC 6762 §22.1)
                        </label>

                        <div class="form-actions">
                            <button type="submit" class="btn primary" ?disabled=${!mayChange}>Save forwarding</button>
                            <span id="forwarding-note"  class="form-notice" role="status"></span>
                            <span id="forwarding-error" class="form-error"  role="alert"></span>
                        </div>

                    </form>

                </section>
            `;

        }


        function rateLimitCard(Status: NameServerStatus, Settings: NameServerSettings): TemplateResult {

            const rl        = Status.rateLimit ?? Settings.rateLimit;
            const enabled   = rl?.enabled            ?? false;
            const rps       = rl?.responsesPerSecond ?? 20;
            const slip      = rl?.slip               ?? 2;
            const maxTcp    = rl?.maxTCPConnections  ?? 256;

            return html`
                <section class="card" id="rate-limit-card">

                    <h2><i class="fa-solid fa-gauge-high"></i> Rate limiting &amp; stream limits</h2>

                    <form id="rate-limit" class="form-stack" @submit=${onSaveRateLimit}>

                        <label class="checkbox">
                            <input type="checkbox" name="rateLimitEnabled" ?checked=${enabled} ?disabled=${!mayChange} />
                            Enable per-prefix UDP Response Rate Limiting (RRL)
                        </label>

                        <label>UDP responses per second (per /${rl?.ipv4PrefixLength ?? 24} IPv4 or /${rl?.ipv6PrefixLength ?? 56} IPv6 prefix)
                            <input type="number" name="responsesPerSecond" min="1" max="1000000" step="1"
                                   .value=${String(rps)} ?disabled=${!mayChange} />
                        </label>

                        <label>Truncated slip ratio
                            <input type="number" name="slip" min="0" max="1000" step="1"
                                   .value=${String(slip)} ?disabled=${!mayChange} />
                            <span class="hint">
                                Every N-th throttled UDP query receives a truncated (<code>TC=1</code>) reply so legitimate resolvers
                                retry over TCP; <code>0</code> drops all excess UDP queries silently.
                            </span>
                        </label>

                        <label>Max concurrent TCP &amp; DoT connections
                            <input type="number" name="maxTCPConnections" min="0" max="65535" step="1"
                                   .value=${String(maxTcp)} ?disabled=${!mayChange} />
                            <span class="hint"><code>0</code> leaves incoming stream concurrency unbounded.</span>
                        </label>

                        <div class="form-actions">
                            <button type="submit" class="btn primary" ?disabled=${!mayChange}>Save rate limiting</button>
                            <span id="rate-limit-note"  class="form-notice" role="status"></span>
                            <span id="rate-limit-error" class="form-error"  role="alert"></span>
                        </div>

                    </form>

                </section>
            `;

        }


        function onSaveTLS(event: SubmitEvent): void {

            event.preventDefault();

            const form       = event.currentTarget as HTMLFormElement;
            const dotEnabled = isChecked(form, 'dotEnabled');
            const dotPort    = numberField(form, 'dotPort');
            const dohEnabled = isChecked(form, 'dohEnabled');
            const dohPort    = numberField(form, 'dohPort');
            const dohPath    = field(form, 'dohPath');
            const dohHttp2   = isChecked(form, 'dohHttp2');

            const change: TLSChange = {
                dot: {
                    enabled: dotEnabled,
                    ...(Number.isNaN(dotPort) ? {} : { port: dotPort })
                },
                doh: {
                    enabled: dohEnabled,
                    http2:   dohHttp2,
                    ...(Number.isNaN(dohPort) ? {} : { port: dohPort }),
                    ...(dohPath.length > 0    ? { path: dohPath } : {})
                }
            };

            void saveStatus(() => api.dnsServer.setTLS(change), '#encrypted-dns');

        }


        function onSaveForward(event: SubmitEvent): void {

            event.preventDefault();

            const form            = event.currentTarget as HTMLFormElement;
            const enabled         = isChecked(form, 'forwardEnabled');
            const timeoutText     = field(form, 'forwardTimeout');
            const serveLinkLocal  = isChecked(form, 'serveLinkLocal');

            const change: ForwardChange = {
                enabled,
                timeout: timeoutText.length > 0 ? timeoutText : null,
                serveLinkLocal
            };

            void saveStatus(() => api.dnsServer.setForward(change), '#forwarding');

        }


        function onSaveRateLimit(event: SubmitEvent): void {

            event.preventDefault();

            const form   = event.currentTarget as HTMLFormElement;
            const enabled = isChecked(form, 'rateLimitEnabled');
            const rps     = numberField(form, 'responsesPerSecond');
            const slip    = numberField(form, 'slip');
            const maxTcp  = numberField(form, 'maxTCPConnections');

            const change: RateLimitChange = {
                enabled,
                ...(Number.isNaN(rps)    ? {} : { responsesPerSecond: rps }),
                ...(Number.isNaN(slip)   ? {} : { slip }),
                ...(Number.isNaN(maxTcp) ? {} : { maxTCPConnections: maxTcp })
            };

            void saveStatus(() => api.dnsServer.setRateLimit(change), '#rate-limit');

        }


        function onSaveDSO(event: SubmitEvent): void {

            event.preventDefault();

            const form      = event.currentTarget as HTMLFormElement;
            const enabled   = isChecked(form, 'dsoEnabled');
            const push      = isChecked(form, 'dsoPush');
            const overTcp   = isChecked(form, 'dsoPushOverTCP');
            const proxy     = isChecked(form, 'dsoPushProxy');
            const inactText = field(form, 'dsoInactivityTimeout');
            const keepText  = field(form, 'dsoKeepaliveInterval');
            const maxSubs   = numberField(form, 'dsoMaxSubscriptions');

            const change: DSOChange = {
                enabled,
                push,
                pushOverTCP: overTcp,
                pushProxy:   proxy,
                ...(inactText.length > 0 ? { inactivityTimeout: inactText } : {}),
                ...(keepText.length  > 0 ? { keepaliveInterval: keepText  } : {}),
                ...(Number.isNaN(maxSubs) ? {} : { maxSubscriptionsPerClient: maxSubs })
            };

            void saveStatus(() => api.dnsServer.setDSO(change), '#dso');

        }


        async function saveStatus(Send: () => Promise<NameServerStatus>,
                                  From: '#encrypted-dns' | '#forwarding' | '#rate-limit' | '#dso'): Promise<void> {

            const note  = content.querySelector<HTMLElement>(`${From}-note`);
            const error = content.querySelector<HTMLElement>(`${From}-error`);

            for (const line of content.querySelectorAll<HTMLElement>('.form-notice, .form-error'))
                line.textContent = '';

            try
            {

                const updatedStatus   = await whileSaving(content, note, Send);
                const updatedSettings = await api.dnsServer.settings().catch(() => currentSettings);

                currentStatus = updatedStatus;
                if (updatedSettings !== null)
                    currentSettings = updatedSettings;

                draw();

                const said = content.querySelector<HTMLElement>(`${From}-note`);
                if (said !== null)
                    said.textContent = 'Saved, and in effect.';

            }
            catch (problem)
            {
                if (error !== null)
                    error.textContent = errorMessage(problem);
            }

        }


        function recordsCard(Status: NameServerStatus, Settings: NameServerSettings): TemplateResult {

            const types = Object.entries(Status.recordTypes);

            return html`
                <section class="card" id="records-summary">

                    <h2><i class="fa-solid fa-list"></i> Records</h2>

                    <p id="record-count">
                        ${Status.records === 0
                              ? 'No record yet: every name asked for is answered as not there.'
                              : `${Status.records} record${Status.records === 1 ? '' : 's'}: ${types.map(([ type, count ]) => `${count} ${type}`).join(', ')}.`}
                    </p>

                    <div class="kv-list">
                        <div class="kv"><span class="k">Default TTL</span> <span class="v" id="default-ttl">${ttlWords(Settings.defaultTTL)}</span></div>
                        <div class="kv"><span class="k">Zones</span>       <span class="v" id="zone-names">${Status.zones.length === 0
                                                                                                         ? 'none: the records are answered by their name alone'
                                                                                                         : Status.zones.join(', ')}</span></div>
                    </div>

                    <p class="hint">
                        The records are listed, added and removed on the <a href="${toURL('/dnsServer/records')}">Records</a> page,
                        the zones - with the SOA and NS records the server makes for them - on the
                        <a href="${toURL('/dnsServer/zones')}">Zones</a> page.
                    </p>

                </section>
            `;

        }


        function answeredCard(Status: NameServerStatus): TemplateResult {

            const m          = Status.metrics;
            const queryTypes = m ? Object.entries(m.byQueryType)    : [];
            const rcodes     = m ? Object.entries(m.byResponseCode) : [];

            return html`
                <section class="card" id="answered">

                    <h2><i class="fa-solid fa-chart-simple"></i> Answered &amp; metrics</h2>

                    <div class="kv-list">
                        <div class="kv"><span class="k">Requests</span>  <span class="v" id="requests">${Status.requestsReceived}</span></div>
                        <div class="kv"><span class="k">Responses</span> <span class="v" id="responses">${Status.responsesSent}</span></div>
                        ${m === undefined ? nothing : html`
                            <div class="kv"><span class="k">By transport</span>   <span class="v" id="metrics-transports">UDP ${m.byTransport.udp.requests}/${m.byTransport.udp.responses}, TCP ${m.byTransport.tcp.requests}/${m.byTransport.tcp.responses}, DoT ${m.byTransport.dot.requests}/${m.byTransport.dot.responses}, DoH ${m.byTransport.doh.requests}/${m.byTransport.doh.responses}, SSH ${m.byTransport.ssh.requests}/${m.byTransport.ssh.responses}</span></div>
                            <div class="kv"><span class="k">Query types</span>    <span class="v" id="metrics-query-types">${queryTypes.length > 0 ? queryTypes.map(([ k, v ]) => `${k}: ${v}`).join(', ') : 'none yet'}</span></div>
                            <div class="kv"><span class="k">Response codes</span> <span class="v" id="metrics-rcodes">${rcodes.length > 0 ? rcodes.map(([ k, v ]) => `${k}: ${v}`).join(', ') : 'none yet'}</span></div>
                            <div class="kv"><span class="k">Answering</span>      <span class="v" id="metrics-answering">authoritative ${m.answering.authoritative}, forwarded ${m.answering.forwarded}${m.answering.forwardFailures > 0 ? ` (${m.answering.forwardFailures} failed)` : ''}, NODATA ${m.answering.noData}, truncated ${m.answering.truncated}, transfers ${m.answering.transfers}, NOTIFY ${m.answering.notifiesReceived}</span></div>
                            <div class="kv"><span class="k">Rate limiting</span>  <span class="v" id="metrics-ratelimit">UDP dropped ${m.rateLimit.dropped}, slipped ${m.rateLimit.slipped}, TCP rejected ${m.rateLimit.tcpRejected}, active TCP/DoT streams ${m.rateLimit.activeTCPConnections}</span></div>
                            ${m.dso === undefined ? nothing : html`
                                <div class="kv"><span class="k">DSO / Push</span> <span class="v" id="metrics-dso">sessions ${m.dso.activeSessions}, active subscriptions ${m.dso.activeSubscriptions}, accepted ${m.dso.subscribesAccepted}, refused ${m.dso.subscribesRefused}, ended ${m.dso.subscriptionsEnded}, proxy watches ${m.dso.proxyUpstreams}</span></div>
                            `}
                            ${m.dnssec === undefined ? nothing : html`
                                <div class="kv"><span class="k">DNSSEC</span> <span class="v" id="metrics-dnssec">signed zones ${m.dnssec.signedZones}, DO=1 queries ${m.dnssec.doQueries}, signed responses ${m.dnssec.signedResponses}</span></div>
                            `}
                        `}
                    </div>

                    <p class="hint">Since the program started, across all active DNS transports (UDP, TCP, DoT, DoH and SSH).</p>

                </section>
            `;

        }


        async function load(): Promise<void> {

            try
            {

                const [status, settings] = await Promise.all([
                    api.dnsServer.status(),
                    api.dnsServer.settings()
                ]);

                if (!cancelled) {
                    currentStatus   = status;
                    currentSettings = settings;
                    draw();
                }

            }
            catch (problem)
            {
                if (!cancelled)
                    render(content, html`
                        <div class="error-box">The name server could not be loaded: ${errorMessage(problem)}</div>
                    `);
            }

        }

        const release = unsaved.heldBy(() => anyFormTypedSinceDrawn(content));

        void load();

        return () => { cancelled = true; release(); };

    }

};


function dsoSummaryWords(Status: NameServerStatus): string {

    const dso = Status.dso;

    if (dso === undefined)
        return 'enabled (RFC 8490 / 8765)';

    if (!dso.enabled)
        return 'switched off';

    const pushState = dso.push
                          ? `DNS Push on (${dso.pushOverTCP ? 'DoT/SSH/TCP' : 'DoT/SSH'}${dso.pushProxy ? ', proxy on' : ''})`
                          : 'DNS Push off';

    return `${pushState}, ${dso.activeSessions} session${dso.activeSessions === 1 ? '' : 's'}, ${dso.activeSubscriptions} subscription${dso.activeSubscriptions === 1 ? '' : 's'}`;

}


function listenWords(Status: NameServerStatus): string {

    if (Status.socketsInherited)
        return 'handed over by systemd (.socket)';

    if (Status.listen === 'any')
        return 'every address of both families';

    if (Status.listen === '::')
        return ':: (every IPv6 address)';

    if (Status.listen === '0.0.0.0')
        return '0.0.0.0 (every IPv4 address)';

    return Status.listen;

}


function formatSocket(Socket: string): string {

    if (Socket.startsWith('any:')) {
        const port = Socket.slice('any:'.length);
        return `0.0.0.0:${port}, [::]:${port}`;
    }

    return Socket;

}


function endpointWords(Socket:   string | null,
                       Enabled:  boolean,
                       Status:   NameServerStatus,
                       Scheme:   'udp' | 'tcp'): string {

    if (Status.socketsInherited && Status.inheritedSockets !== undefined) {

        const matching = Status.inheritedSockets.
                             filter(entry => entry.startsWith(`${Scheme}://`)).
                             map   (entry => entry.slice(`${Scheme}://`.length));

        if (matching.length > 0)
            return `${matching.join(', ')} (from systemd)`;

    }

    if (Socket === null)
        return Enabled ? 'not listening' : 'switched off';

    return formatSocket(Socket);

}


/**
 * The line dig asks this name server with, where it listens on one address -
 * and on the loopback address where it listens on a wildcard.
 */
export function askWith(Status: NameServerStatus): TemplateResult | typeof nothing {

    if (Status.udp === null && Status.tcp === null)
        return nothing;

    const rawSocket = (Status.socketsInherited && Status.inheritedSockets && Status.inheritedSockets.length > 0)
                          ? Status.inheritedSockets[0]!.replace(/^[a-z]+:\/\//, '')
                          : (Status.udp ?? Status.tcp ?? '');

    const colon    = rawSocket.lastIndexOf(':');
    const port     = colon >= 0 ? Number(rawSocket.slice(colon + 1)) : NaN;
    const rawHost  = Status.socketsInherited && colon > 0
                         ? rawSocket.slice(0, colon).replace(/^\[|\]$/g, '')
                         : Status.listen;

    const address  = rawHost === 'any' || rawHost === '0.0.0.0'
                         ? '127.0.0.1'
                         : rawHost === '::'
                               ? '::1'
                               : rawHost;

    const tcp      = Status.udp === null ? ' +tcp' : '';

    return html`<pre class="ask-with" id="ask-with">dig @${address}${port === 53 || Number.isNaN(port) ? '' : ` -p ${port}`}${tcp} www.example.org A</pre>`;

}


/** A TTL as somebody reads it: "3600 s (1 h)". */
export function ttlWords(Seconds: number): string {

    const units: [ number, string ][] = [ [ 86400, 'd' ], [ 3600, 'h' ], [ 60, 'min' ] ];

    for (const [ size, unit ] of units)
        if (Seconds >= size && Seconds % size === 0)
            return `${Seconds} s (${Seconds / size} ${unit})`;

    return `${Seconds} s`;

}
