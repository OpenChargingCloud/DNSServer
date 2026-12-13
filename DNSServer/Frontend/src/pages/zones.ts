import { api, type ConfiguredTSIGKey, type ListedZone, type NewZone, type Zone, type ZoneDNSSECChange, type ZonePrimariesChange, type ZoneSOAChange, type ZoneTransfers, type ZonesChanged } from '../api/client';
import { auth } from '../auth';
import type { Page } from '@node/router';
import { mayButNot, reloadButton, shell } from '@node/shell';
import { errorMessage, field, formatSince, formatTimestamp, numberField, whileSaving } from '@node/ui';
import { anyFormTypedSinceDrawn, unsaved } from '@node/unsaved';
import { html, nothing, render, repeat, type TemplateResult } from '@node/view';
import { toURL } from '@node/basePath';

/**
 * The zones the name server is authoritative for: each with the SOA and NS
 * records the server makes for it, and what it lacks to be found - added and
 * removed here.
 *
 * A zone is its name and every name below it. Its SOA and NS records are made
 * by the server, its serial counted on by every change of a record in it. A
 * zone removed takes its SOA and NS records with it; its records stay, and are
 * answered by their name, as every record in no zone is. The hostmaster and
 * the timers of the SOA are changed in the "zones" of the "dnsServer" section,
 * by hand.
 *
 * Its secondaries are set here as well: the addresses and prefixes it may be
 * transferred to (AXFR, IXFR), the TSIG keys a transfer may be signed with
 * instead, and the addresses told of each new serial (NOTIFY) - with the last
 * transfer of each zone, and whether each secondary answered its last NOTIFY.
 */
/** Whom a zone is transferred to, in words: its addresses and prefixes, and its TSIG keys - or nobody. */
export function transferWords(Zone: Zone): string {

    const to = [ ...Zone.transfer, ...Zone.transferKeys.map(key => `TSIG key ${key}`) ];

    return to.length > 0
               ? to.join(', ')
               : 'nobody';

}


export const zonesPage: Page = {

    title: 'Zones',

    render({ root }) {

        const content = shell(root, {
            active:    '/dnsServer/zones',
            title:     'Zones',
            subtitle:  'what the name server is authoritative for.',
            actions:   reloadButton(() => load())
        });

        render(content, html`<div class="loading">Loading ...</div>`);

        const mayChange = auth.can('nameserver', 'edit');

        let cancelled = false;
        let current: ListedZone[] | null = null;
        let tsigKeys: ConfiguredTSIGKey[] = [];

        /** The zone the form of the secondaries is of. */
        let picked:          string | null = null;
        let pickedSOA:       string | null = null;
        let pickedDNSSEC:    string | null = null;
        let pickedSecondary: string | null = null;
        let newZoneRole:     'primary' | 'secondary' = 'primary';


        function draw(): void {

            if (current === null)
                return;

            const zones          = current;
            const primaryZones   = zones.filter(zone => !isSecondaryZone(zone));
            const secondaryZones = zones.filter(zone =>  isSecondaryZone(zone));

            render(content, html`

                ${mayChange ? nothing : html`
                    <div class="notice">
                        ${mayButNot('look at the zones', 'change them')}
                    </div>
                `}

                <div class="cards stacked">
                    ${zonesCard(zones)}
                    ${primaryZones.length > 0 ? soaCard(primaryZones) : nothing}
                    ${primaryZones.length > 0 ? dnssecCard(primaryZones) : nothing}
                    ${secondaryZones.length > 0 ? primariesCard(secondaryZones) : nothing}
                    ${zones.length > 0 ? transferCard(zones) : nothing}
                    ${addCard()}
                </div>

            `);

        }


        /** Every zone, with the records it makes and what removes it. */
        function zonesCard(Zones: ListedZone[]): TemplateResult {

            return html`
                <section class="card" id="zones">

                    <h2><i class="fa-solid fa-sitemap"></i> Zones</h2>

                    ${Zones.length === 0
                          ? html`<p class="hint" id="no-zones">
                                     None yet: the records are answered by their name alone, with no SOA to say which
                                     zone a "not there" is from.
                                 </p>`
                          : repeat(Zones, zone => zone.name, zone => zoneBlock(zone))}

                    <div class="form-actions">
                        <span id="zones-note"  class="form-notice" role="status"></span>
                        <span id="zones-error" class="form-error"  role="alert"></span>
                    </div>

                </section>
            `;

        }


        function zoneBlock(Zone: ListedZone): TemplateResult {

            const secondary = isSecondaryZone(Zone);

            return html`
                <div class="zone" data-zone="${Zone.name}">

                    <h3>
                        ${Zone.name}
                        <span class="chip zone-role">${secondary ? 'secondary' : 'primary'}</span>
                        ${secondary && Zone.expired ? html`<span class="chip warn">${Zone.syncedAt ? 'expired' : 'awaiting sync'}</span>` : nothing}
                        ${secondary ? html`
                            <button type="button" class="btn small" data-refresh-zone="${Zone.name}" ?disabled=${!mayChange}
                                    @click=${() => void refreshSecondary(Zone)}>Refresh now</button>
                        ` : nothing}
                        <button type="button" class="btn small danger" data-remove-zone="${Zone.name}" ?disabled=${!mayChange}
                                @click=${() => void remove(Zone)}>Remove</button>
                    </h3>

                    <div class="kv-list">
                        <div class="kv"><span class="k">Serial</span>       <span class="v zone-serial">${secondary && !Zone.syncedAt ? 'not transferred yet' : Zone.serial}</span></div>
                        <div class="kv"><span class="k">Hostmaster</span>   <span class="v zone-hostmaster">${Zone.hostmaster}</span></div>
                        <div class="kv"><span class="k">Name servers</span> <span class="v zone-name-servers">${Zone.nameServers.join(', ')}</span></div>
                        <div class="kv"><span class="k">SOA timers</span>   <span class="v zone-timers">refresh ${Zone.refresh} s, retry ${Zone.retry} s, expire ${Zone.expire} s, negative TTL ${Zone.minimum} s</span></div>
                        ${secondary ? html`
                            <div class="kv"><span class="k">Primaries</span> <span class="v zone-primaries">${(Zone.primaries ?? []).join(', ') || 'none'}${Zone.primaryKey ? ` (TSIG key ${Zone.primaryKey})` : ''}</span></div>
                            <div class="kv"><span class="k">Transferred</span> <span class="v zone-synced-count">${Zone.transferredRecordCount ?? 0} record${(Zone.transferredRecordCount ?? 0) === 1 ? '' : 's'}${Zone.syncStatus?.fromPrimary ? ` from ${Zone.syncStatus.fromPrimary}` : ''}</span></div>
                        ` : nothing}
                        <div class="kv"><span class="k">Transferred to</span> <span class="v zone-transfer">${transferWords(Zone)}</span></div>
                        <div class="kv"><span class="k">Notifies</span>       <span class="v zone-notify">${Zone.notify.length > 0 ? Zone.notify.join(', ') : 'nobody'}</span></div>
                    </div>

                    ${Zone.syncStatus?.error ? html`<p class="form-error zone-note">${Zone.syncStatus.error}</p>` : nothing}
                    ${Zone.note !== null ? html`<p class="form-error zone-note">${Zone.note}</p>` : nothing}

                    ${Zone.dnssec?.signed ? html`
                        <p class="hint zone-dnssec" data-zone-dnssec="${Zone.name}">
                            DNSSEC signed: ${Zone.dnssec.algorithmName} (${Zone.dnssec.algorithm}), ${Zone.dnssec.denial.toUpperCase()},
                            keys ${Zone.dnssec.keys.map(k => `${k.role} ${k.keyTag}`).join(', ')}${Zone.dnssec.signaturesExpireAt ? `, expires ${formatTimestamp(Zone.dnssec.signaturesExpireAt)}` : ''}.
                        </p>
                    ` : nothing}

                    ${Zone.lastTransfer !== null ? html`
                        <p class="hint zone-last-transfer">
                            ${Zone.lastTransfer.refused === null
                                  ? `Last ${Zone.lastTransfer.kind} ${formatTimestamp(Zone.lastTransfer.at)} (${formatSince(Zone.lastTransfer.at)}) to ${Zone.lastTransfer.to}: serial ${Zone.lastTransfer.serial}, ${Zone.lastTransfer.records} record${Zone.lastTransfer.records === 1 ? '' : 's'}${(Zone.lastTransfer.messages ?? 1) > 1 ? ` in ${Zone.lastTransfer.messages} messages` : ''}.`
                                  : `Last ${Zone.lastTransfer.kind} refused ${formatTimestamp(Zone.lastTransfer.at)} (${formatSince(Zone.lastTransfer.at)}) to ${Zone.lastTransfer.to}: ${Zone.lastTransfer.refused}.`}
                        </p>
                    ` : nothing}

                    ${Zone.notified.map(notified => html`
                        <p class="hint zone-notified" data-notified="${notified.to}">
                            NOTIFY of serial ${notified.serial} to ${notified.to} ${formatTimestamp(notified.at)}:
                            ${notified.answered ? 'answered' : `not answered after ${notified.tries} tries`}.
                        </p>
                    `)}

                    <div class="table-scroll">
                        <table class="records dns-records">
                            <thead>
                                <tr><th>Name</th><th>Type</th><th>TTL</th><th>Data</th></tr>
                            </thead>
                            <tbody>
                                ${Zone.records.map(record => html`
                                    <tr data-zone-record="${record.line}">
                                        <td class="record-name">${record.name}</td>
                                        <td class="record-type"><span class="chip">${record.type}</span></td>
                                        <td class="record-ttl">${record.ttl} s</td>
                                        <td class="record-data">${record.data ?? ''}</td>
                                    </tr>
                                `)}
                            </tbody>
                        </table>
                    </div>

                </div>
            `;

        }


        /** Runtime SOA parameters and NS records of a primary zone. */
        function soaCard(PrimaryZones: ListedZone[]): TemplateResult {

            const zone = PrimaryZones.find(candidate => candidate.name === pickedSOA) ?? PrimaryZones[0]!;

            return html`
                <section class="card" id="zone-soa-card">

                    <h2><i class="fa-solid fa-sliders"></i> SOA &amp; name servers</h2>

                    <form id="zone-soa" class="form-stack" @submit=${onSaveSOA}>

                        <label>Primary zone
                            <select name="zone" ?disabled=${!mayChange}
                                    @change=${(event: Event) => { pickedSOA = (event.target as HTMLSelectElement).value; draw(); }}>
                                ${PrimaryZones.map(candidate => html`<option value="${candidate.name}" ?selected=${candidate.name === zone.name}>${candidate.name}</option>`)}
                            </select>
                        </label>

                        <label>Name servers
                            <input type="text" name="nameServers" required autocomplete="off" spellcheck="false" ?disabled=${!mayChange}
                                   placeholder="ns1.example.org ns2.example.org" .value=${zone.nameServers.join(' ')} />
                            <span class="hint">Authoritative NS records of the zone; the first is the SOA primary name server (MNAME).</span>
                        </label>

                        <label>Hostmaster
                            <input type="text" name="hostmaster" required autocomplete="off" spellcheck="false" ?disabled=${!mayChange}
                                   placeholder="hostmaster@example.org" .value=${zone.hostmaster} />
                            <span class="hint">Responsible person e-mail address without a dot before <code>@</code> (RFC 1035 §8).</span>
                        </label>

                        <label>Refresh (seconds)
                            <input type="number" name="refresh" min="1" max="2147483647" step="1" required ?disabled=${!mayChange}
                                   .value=${String(zone.refresh)} />
                        </label>

                        <label>Retry (seconds)
                            <input type="number" name="retry" min="1" max="2147483647" step="1" required ?disabled=${!mayChange}
                                   .value=${String(zone.retry)} />
                        </label>

                        <label>Expire (seconds)
                            <input type="number" name="expire" min="1" max="2147483647" step="1" required ?disabled=${!mayChange}
                                   .value=${String(zone.expire)} />
                        </label>

                        <label>Negative TTL / minimum (seconds)
                            <input type="number" name="minimum" min="0" max="2147483647" step="1" required ?disabled=${!mayChange}
                                   .value=${String(zone.minimum)} />
                        </label>

                        <div class="form-actions">
                            <button type="submit" class="btn primary" ?disabled=${!mayChange}>Save SOA parameters</button>
                            <span id="zone-soa-note"  class="form-notice" role="status"></span>
                            <span id="zone-soa-error" class="form-error"  role="alert"></span>
                        </div>

                    </form>

                </section>
            `;

        }


        function onSaveSOA(event: SubmitEvent): void {

            event.preventDefault();

            const form        = event.currentTarget as HTMLFormElement;
            const name        = field(form, 'zone');
            const nameServers = field(form, 'nameServers').split(/[\s,]+/).filter(ns => ns.length > 0);
            const hostmaster  = field(form, 'hostmaster');
            const refresh     = numberField(form, 'refresh');
            const retry       = numberField(form, 'retry');
            const expire      = numberField(form, 'expire');
            const minimum     = numberField(form, 'minimum');

            const soa: ZoneSOAChange = {
                name,
                nameServers,
                hostmaster,
                ...(Number.isNaN(refresh) ? {} : { refresh }),
                ...(Number.isNaN(retry)   ? {} : { retry }),
                ...(Number.isNaN(expire)  ? {} : { expire }),
                ...(Number.isNaN(minimum) ? {} : { minimum })
            };

            pickedSOA = name;

            void change(() => api.dnsServer.setSOA(soa), '#zone-soa');

        }


        /** Online DNSSEC signing, key management and DS records of a primary zone. */
        function dnssecCard(PrimaryZones: ListedZone[]): TemplateResult {

            const zone   = PrimaryZones.find(candidate => candidate.name === pickedDNSSEC) ?? PrimaryZones[0]!;
            const dnssec = zone.dnssec;
            const enabled      = dnssec?.enabled ?? false;
            const algorithm    = dnssec?.algorithm ?? 13;
            const denial       = dnssec?.denial ?? 'nsec3';
            const iterations   = dnssec?.nsec3Iterations ?? 0;
            const salt         = dnssec?.nsec3Salt ?? '';
            const optOut       = dnssec?.nsec3OptOut ?? false;
            const validityDays = Math.max(1, Math.round((dnssec?.signatureValidity ?? 2592000) / 86400));
            const resignDays   = Math.max(1, Math.round((dnssec?.resignBefore ?? 604800) / 86400));
            const singleKey    = dnssec?.singleKey ?? false;
            const keys         = dnssec?.keys ?? [];

            return html`
                <section class="card" id="zone-dnssec-card">

                    <h2><i class="fa-solid fa-shield-halved"></i> DNSSEC online signing</h2>

                    <form id="zone-dnssec" class="form-stack" @submit=${onSaveDNSSEC}>

                        <label>Primary zone
                            <select name="zone" ?disabled=${!mayChange}
                                    @change=${(event: Event) => { pickedDNSSEC = (event.target as HTMLSelectElement).value; draw(); }}>
                                ${PrimaryZones.map(candidate => html`<option value="${candidate.name}" ?selected=${candidate.name === zone.name}>${candidate.name}</option>`)}
                            </select>
                        </label>

                        <label class="checkbox-row">
                            <input type="checkbox" name="enabled" ?checked=${enabled} ?disabled=${!mayChange} />
                            <span>Enable online DNSSEC signing (RFC 4035 / RFC 5155)</span>
                        </label>

                        <label>Signing algorithm
                            <select name="algorithm" ?disabled=${!mayChange}>
                                <option value="13" ?selected=${algorithm === 13}>13 — ECDSAP256SHA256 (recommended)</option>
                                <option value="14" ?selected=${algorithm === 14}>14 — ECDSAP384SHA384</option>
                                <option value="15" ?selected=${algorithm === 15}>15 — ED25519</option>
                                <option value="16" ?selected=${algorithm === 16}>16 — ED448</option>
                                <option value="8"  ?selected=${algorithm === 8}>8 — RSASHA256</option>
                                <option value="10" ?selected=${algorithm === 10}>10 — RSASHA512</option>
                            </select>
                        </label>

                        <label>Authenticated denial of existence
                            <select name="denial" ?disabled=${!mayChange}>
                                <option value="nsec3" ?selected=${denial === 'nsec3'}>NSEC3 (RFC 5155, hashed chain)</option>
                                <option value="nsec"  ?selected=${denial === 'nsec'}>NSEC (RFC 4034)</option>
                            </select>
                        </label>

                        <label class="checkbox-row">
                            <input type="checkbox" name="singleKey" ?checked=${singleKey} ?disabled=${!mayChange} />
                            <span>Use a single Combined Signing Key (CSK) instead of separate KSK + ZSK</span>
                        </label>

                        <label>Signature validity (days)
                            <input type="number" name="validityDays" min="1" max="365" step="1" required ?disabled=${!mayChange}
                                   .value=${String(validityDays)} />
                        </label>

                        <label>Automatic re-sign lead time (days before expiry)
                            <input type="number" name="resignDays" min="1" max="364" step="1" required ?disabled=${!mayChange}
                                   .value=${String(resignDays)} />
                        </label>

                        <label>NSEC3 extra iterations
                            <input type="number" name="nsec3Iterations" min="0" max="100" step="1" required ?disabled=${!mayChange}
                                   .value=${String(iterations)} />
                            <span class="hint">RFC 9276 §3.1 recommends 0 extra iterations and an empty salt.</span>
                        </label>

                        <label>NSEC3 salt (hex, optional)
                            <input type="text" name="nsec3Salt" autocomplete="off" spellcheck="false" ?disabled=${!mayChange}
                                   placeholder="(empty)" .value=${salt} />
                        </label>

                        <label class="checkbox-row">
                            <input type="checkbox" name="nsec3OptOut" ?checked=${optOut} ?disabled=${!mayChange} />
                            <span>NSEC3 Opt-Out for insecure delegations (RFC 5155 §6)</span>
                        </label>

                        <div class="form-actions">
                            <button type="submit" class="btn primary" ?disabled=${!mayChange}>Save DNSSEC</button>
                            ${dnssec?.signed ? html`
                                <button type="button" class="btn" id="dnssec-resign" ?disabled=${!mayChange}
                                        @click=${() => onResignDNSSEC(zone.name)}>Re-sign now</button>
                                <button type="button" class="btn" id="dnssec-rollover-zsk" ?disabled=${!mayChange}
                                        @click=${() => onRolloverDNSSEC(zone.name, 'zsk')}>Rollover ZSK</button>
                                <button type="button" class="btn" id="dnssec-rollover-ksk" ?disabled=${!mayChange}
                                        @click=${() => onRolloverDNSSEC(zone.name, 'ksk')}>Rollover KSK</button>
                            ` : nothing}
                            <span id="zone-dnssec-note"  class="form-notice" role="status"></span>
                            <span id="zone-dnssec-error" class="form-error"  role="alert"></span>
                        </div>

                    </form>

                    ${keys.length > 0 ? html`
                        <div class="table-scroll">
                            <table class="records" id="zone-dnssec-keys">
                                <thead>
                                    <tr><th>Role</th><th>Key tag</th><th>Algorithm</th><th>DS (SHA-256) for parent zone</th></tr>
                                </thead>
                                <tbody>
                                    ${keys.map(k => html`
                                        <tr>
                                            <td><span class="chip">${k.role}</span></td>
                                            <td>${k.keyTag}</td>
                                            <td>${k.algorithmName} (${k.algorithm})</td>
                                            <td><code>${k.role === 'KSK' || k.role === 'CSK' ? k.dsSha256 : '(ZSK — signed by KSK)'}</code></td>
                                        </tr>
                                    `)}
                                </tbody>
                            </table>
                        </div>
                    ` : nothing}

                </section>
            `;

        }


        function onSaveDNSSEC(event: SubmitEvent): void {

            event.preventDefault();

            const form            = event.currentTarget as HTMLFormElement;
            const name            = field(form, 'zone');
            const enabled         = form.querySelector<HTMLInputElement>('input[name="enabled"]')?.checked ?? false;
            const algorithm       = numberField(form, 'algorithm');
            const denial          = (field(form, 'denial') === 'nsec' ? 'nsec' : 'nsec3') as 'nsec' | 'nsec3';
            const singleKey       = form.querySelector<HTMLInputElement>('input[name="singleKey"]')?.checked ?? false;
            const validityDays    = numberField(form, 'validityDays');
            const resignDays      = numberField(form, 'resignDays');
            const nsec3Iterations = numberField(form, 'nsec3Iterations');
            const nsec3Salt       = field(form, 'nsec3Salt');
            const nsec3OptOut     = form.querySelector<HTMLInputElement>('input[name="nsec3OptOut"]')?.checked ?? false;

            const payload: ZoneDNSSECChange = {
                name,
                enabled,
                ...(Number.isNaN(algorithm) ? {} : { algorithm }),
                denial,
                singleKey,
                ...(Number.isNaN(validityDays)    ? {} : { signatureValidity: validityDays * 86400 }),
                ...(Number.isNaN(resignDays)      ? {} : { resignBefore:      resignDays   * 86400 }),
                ...(Number.isNaN(nsec3Iterations) ? {} : { nsec3Iterations }),
                nsec3Salt,
                nsec3OptOut
            };

            pickedDNSSEC = name;

            void change(() => api.dnsServer.setDNSSEC(payload), '#zone-dnssec');

        }


        function onResignDNSSEC(Name: string): void {
            pickedDNSSEC = Name;
            void change(() => api.dnsServer.resignZone(Name), '#zone-dnssec');
        }


        function onRolloverDNSSEC(Name: string, Role: 'zsk' | 'ksk' | 'all'): void {
            pickedDNSSEC = Name;
            void change(() => api.dnsServer.rolloverZone(Name, Role), '#zone-dnssec');
        }


        /** Runtime primary server addresses and TSIG key of a secondary zone. */
        function primariesCard(SecondaryZones: ListedZone[]): TemplateResult {

            const zone = SecondaryZones.find(candidate => candidate.name === pickedSecondary) ?? SecondaryZones[0]!;

            return html`
                <section class="card" id="zone-primaries-card">

                    <h2><i class="fa-solid fa-cloud-arrow-down"></i> Primary servers (secondary zones)</h2>

                    <form id="zone-primaries" class="form-stack" @submit=${onSavePrimaries}>

                        <label>Secondary zone
                            <select name="zone" ?disabled=${!mayChange}
                                    @change=${(event: Event) => { pickedSecondary = (event.target as HTMLSelectElement).value; draw(); }}>
                                ${SecondaryZones.map(candidate => html`<option value="${candidate.name}" ?selected=${candidate.name === zone.name}>${candidate.name}</option>`)}
                            </select>
                        </label>

                        <label>Primary server addresses
                            <input type="text" name="primaries" required autocomplete="off" spellcheck="false" ?disabled=${!mayChange}
                                   placeholder="192.0.2.1 [2001:db8::1]:5353" .value=${(zone.primaries ?? []).join(' ')} />
                            <span class="hint">Addresses (with port where not 53) to pull AXFR from and accept NOTIFY from.</span>
                        </label>

                        <label>Primary TSIG key
                            <input type="text" name="primaryKey" autocomplete="off" spellcheck="false" ?disabled=${!mayChange}
                                   placeholder="ns2-transfer (optional)" .value=${zone.primaryKey ?? ''} />
                        </label>

                        <div class="form-actions">
                            <button type="submit" class="btn primary" ?disabled=${!mayChange}>Save primaries</button>
                            <span id="zone-primaries-note"  class="form-notice" role="status"></span>
                            <span id="zone-primaries-error" class="form-error"  role="alert"></span>
                        </div>

                    </form>

                </section>
            `;

        }


        function onSavePrimaries(event: SubmitEvent): void {

            event.preventDefault();

            const form       = event.currentTarget as HTMLFormElement;
            const name       = field(form, 'zone');
            const primaries  = field(form, 'primaries').split(/[\s,]+/).filter(p => p.length > 0);
            const primaryKey = field(form, 'primaryKey');

            const update: ZonePrimariesChange = {
                name,
                primaries,
                primaryKey: primaryKey.length > 0 ? primaryKey : null
            };

            pickedSecondary = name;

            void change(() => api.dnsServer.setPrimaries(update), '#zone-primaries');

        }


        /** The form of the secondaries of a zone: whom it is transferred to, by which keys, and whom it tells. */
        function transferCard(Zones: ListedZone[]): TemplateResult {

            const zone = Zones.find(candidate => candidate.name === picked) ?? Zones[0]!;

            return html`
                <section class="card" id="zone-transfer-card">

                    <h2><i class="fa-solid fa-right-left"></i> Secondaries</h2>

                    <form id="zone-transfer" class="form-stack" @submit=${onTransfer}>

                        <label>Zone
                            <select name="zone" ?disabled=${!mayChange}
                                    @change=${(event: Event) => { picked = (event.target as HTMLSelectElement).value; draw(); }}>
                                ${Zones.map(candidate => html`<option value="${candidate.name}" ?selected=${candidate.name === zone.name}>${candidate.name}</option>`)}
                            </select>
                        </label>

                        <label>Transferred to
                            <input type="text" name="transfer" autocomplete="off" spellcheck="false" ?disabled=${!mayChange}
                                   placeholder="192.0.2.53 2001:db8:53::/48" .value=${zone.transfer.join(' ')} />
                            <span class="hint">
                                The addresses and prefixes of its secondaries, separated by spaces or commas: they may
                                ask for the whole zone (AXFR, IXFR), over TCP. Empty, nobody may - but by a key below.
                            </span>
                        </label>

                        <label>By TSIG keys
                            <input type="text" name="transferKeys" autocomplete="off" spellcheck="false" ?disabled=${!mayChange}
                                   placeholder="ns2-transfer" .value=${zone.transferKeys.join(' ')} />
                            <span class="hint">
                                A transfer signed with one of these keys (RFC 8945) is made from whatever address. The keys
                                are written into the "tsigKeys" of the "dnsServer" section by hand, with their secrets.${tsigKeys.length > 0
                                    ? html` Configured: <span id="configured-tsig-keys">${tsigKeys.map(k => `${k.name} (${k.algorithm})`).join(', ')}</span>.`
                                    : nothing}
                            </span>
                        </label>

                        <label>Notifies
                            <input type="text" name="notify" autocomplete="off" spellcheck="false" ?disabled=${!mayChange}
                                   placeholder="192.0.2.53 [2001:db8:53::1]:5353" .value=${zone.notify.join(' ')} />
                            <span class="hint">
                                The secondaries told of each new serial (NOTIFY), so that they ask now rather than at
                                their next refresh: an address, with a port where not 53.
                            </span>
                        </label>

                        <div class="form-actions">
                            <button type="submit" class="btn primary" ?disabled=${!mayChange}>Save the secondaries</button>
                            <span id="zone-transfer-note"  class="form-notice" role="status"></span>
                            <span id="zone-transfer-error" class="form-error"  role="alert"></span>
                        </div>

                    </form>

                </section>
            `;

        }


        function onTransfer(event: SubmitEvent): void {

            event.preventDefault();

            const form   = event.currentTarget as HTMLFormElement;
            const words  = (name: string) => field(form, name).split(/[\s,]+/).filter(word => word.length > 0);

            const transfers: ZoneTransfers = {
                name:          field(form, 'zone'),
                transfer:      words('transfer'),
                transferKeys:  words('transferKeys'),
                notify:        words('notify')
            };

            picked = transfers.name;

            void change(() => api.dnsServer.setTransfer(transfers), '#zone-transfer');

        }


        /** The form of a new primary or secondary zone. */
        function addCard(): TemplateResult {

            return html`
                <section class="card" id="add-zone-card">

                    <h2><i class="fa-solid fa-plus"></i> A new zone</h2>

                    <form id="add-zone" class="form-stack" @submit=${onAdd}>

                        <label>Role
                            <select name="role" ?disabled=${!mayChange}
                                    @change=${(event: Event) => { newZoneRole = (event.target as HTMLSelectElement).value as 'primary' | 'secondary'; draw(); }}>
                                <option value="primary"   ?selected=${newZoneRole === 'primary'}>Primary (authored here)</option>
                                <option value="secondary" ?selected=${newZoneRole === 'secondary'}>Secondary (transferred from primary)</option>
                            </select>
                        </label>

                        <label>Name
                            <input type="text" name="name" required autocomplete="off" spellcheck="false"
                                    placeholder="example.org" ?disabled=${!mayChange} />
                            <span class="hint">
                                The zone is this name and every name below it. Complete, with or without its trailing dot.
                            </span>
                        </label>

                        ${newZoneRole === 'primary' ? html`
                            <label>Name servers
                                <input type="text" name="nameServers" autocomplete="off" spellcheck="false"
                                       placeholder="ns1.example.org ns2.example.org" ?disabled=${!mayChange} />
                                <span class="hint">
                                    What its NS records name, separated by spaces or commas; the first is the primary of its
                                    SOA. Empty, "ns." and the zone. A name server in the zone needs an A or AAAA record -
                                    on the <a href="${toURL('/dnsServer/records')}">Records</a> page - for a resolver to find it.
                                </span>
                            </label>
                        ` : html`
                            <label>Primary servers
                                <input type="text" name="primaries" required autocomplete="off" spellcheck="false"
                                       placeholder="192.0.2.1 192.0.2.2:5353" ?disabled=${!mayChange} />
                                <span class="hint">
                                    One or more primary server addresses (with port where not 53) to pull the zone from over TCP (AXFR)
                                    and accept incoming NOTIFY messages from.
                                </span>
                            </label>
                            <label>Primary TSIG key
                                <input type="text" name="primaryKey" autocomplete="off" spellcheck="false"
                                       placeholder="ns2-transfer (optional)" ?disabled=${!mayChange} />
                                <span class="hint">Optional TSIG key from <code>"tsigKeys"</code> used to sign SOA and AXFR queries to the primary.</span>
                            </label>
                        `}

                        <div class="form-actions">
                            <button type="submit" class="btn primary" ?disabled=${!mayChange}>Add the zone</button>
                            <span id="add-zone-note"  class="form-notice" role="status"></span>
                            <span id="add-zone-error" class="form-error"  role="alert"></span>
                        </div>

                    </form>

                </section>
            `;

        }


        function onAdd(event: SubmitEvent): void {

            event.preventDefault();

            const form = event.currentTarget as HTMLFormElement;
            const name = field(form, 'name');

            const zone: NewZone = { name };

            if (newZoneRole === 'secondary') {
                zone.primaries = field(form, 'primaries').split(/[\s,]+/).filter(p => p.length > 0);
                const key = field(form, 'primaryKey');
                if (key.length > 0)
                    zone.primaryKey = key;
            }
            else {
                const nameServers = field(form, 'nameServers').split(/[\s,]+/).filter(nameServer => nameServer.length > 0);
                if (nameServers.length > 0)
                    zone.nameServers = nameServers;
            }

            void change(() => api.dnsServer.addZone(zone), '#add-zone', form);

        }


        function refreshSecondary(Zone: ListedZone): Promise<void> {

            return change(() => api.dnsServer.refreshZone(Zone.name), '#zones');

        }


        function remove(Zone: ListedZone): Promise<void> {

            const promptText = isSecondaryZone(Zone)
                                   ? `Remove the secondary zone ${Zone.name}? Its transferred records go with it.`
                                   : `Remove the zone ${Zone.name}? Its SOA and NS records go with it; its records stay, and are answered by their name alone.`;

            if (!confirm(promptText))
                return Promise.resolve();

            return change(() => api.dnsServer.removeZone(Zone.name), '#zones');

        }


        function isSecondaryZone(Zone: ListedZone): boolean {
            return Zone.role === 'secondary' || (Zone.primaries !== undefined && Zone.primaries.length > 0);
        }


        /**
         * Send a change, and draw the zones the node has: what it made of it,
         * not what was sent. Said in the line of the form it came from, or of
         * the list.
         */
        async function change(Send:  () => Promise<ZonesChanged>,
                              From:  '#add-zone' | '#zones' | '#zone-transfer' | '#zone-soa' | '#zone-dnssec' | '#zone-primaries',
                              Form:  HTMLFormElement | null = null): Promise<void> {

            const note   = content.querySelector<HTMLElement>(`${From}-note`);
            const error  = content.querySelector<HTMLElement>(`${From}-error`);

            for (const line of content.querySelectorAll<HTMLElement>('.form-notice, .form-error:not(.zone-note)'))
                line.textContent = '';

            try
            {

                const changed = await whileSaving(content, note, Send);

                current = changed.zones;

                draw();
                Form?.reset();

                const said = content.querySelector<HTMLElement>(`${From}-note`);

                if (said !== null)
                    said.textContent = [ changed.said, changed.note ?? '', 'Saved, and in effect.' ].filter(part => part.length > 0).join(' ');

            }
            catch (problem)
            {
                if (error !== null)
                    error.textContent = errorMessage(problem);
            }

        }


        async function load(): Promise<void> {

            try
            {

                const [ loaded, settings ] = await Promise.all([
                    api.dnsServer.zones(),
                    api.dnsServer.settings().catch(() => null)
                ]);

                if (cancelled)
                    return;

                current  = loaded;
                tsigKeys = settings?.tsigKeys ?? [];

                draw();
                content.querySelector<HTMLFormElement>('#add-zone')?.reset();

            }
            catch (problem)
            {
                if (!cancelled)
                    render(content, html`
                        <div class="error-box">The zones could not be loaded: ${errorMessage(problem)}</div>
                    `);
            }

        }

        const release = unsaved.heldBy(() => anyFormTypedSinceDrawn(content));

        void load();

        return () => { cancelled = true; release(); };

    }

};
