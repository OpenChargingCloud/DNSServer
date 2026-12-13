import { api, changeableTypes, isChangeable, keyOf, numbersOf, type ChangeableType, type NewRecord, type RecordNumber, type RecordsChanged, type RemovedRecord, type ResourceRecord } from '../api/client';
import { auth } from '../auth';
import type { Page } from '@node/router';
import { mayButNot, reloadButton, shell } from '@node/shell';
import { errorMessage, field, numberField, whileSaving } from '@node/ui';
import { anyFormTypedSinceDrawn, unsaved } from '@node/unsaved';
import { html, nothing, render, repeat, type TemplateResult } from '@node/view';

/**
 * The records the name server answers with: every one of them, of every type,
 * and the A, AAAA, TXT, CNAME, MX, SRV and PTR records added and removed here.
 *
 * Every change is sent at once and is in effect at once - answered from then
 * on, and written to the configuration file - and the page draws the records
 * as the node answers with them, not as they were sent. A record of another
 * type - CAA, NAPTR - is written into the "dnsServer" section by hand, and is
 * listed here from the next start on.
 */
export const recordsPage: Page = {

    title: 'Records',

    render({ root }) {

        const content = shell(root, {
            active:    '/dnsServer/records',
            title:     'Records',
            subtitle:  'what the name server answers with.',
            actions:   reloadButton(() => load())
        });

        render(content, html`<div class="loading">Loading ...</div>`);

        const mayChange = auth.can('nameserver', 'edit');

        let cancelled = false;
        let current: ResourceRecord[] | null = null;

        /** The type the form makes a record of. */
        let picked: ChangeableType = 'A';


        function draw(): void {

            if (current === null)
                return;

            const records = current;

            render(content, html`

                ${mayChange ? nothing : html`
                    <div class="notice">
                        ${mayButNot('look at the records', 'change them')}
                    </div>
                `}

                <div class="cards stacked">
                    ${recordsCard(records)}
                    ${addCard()}
                </div>

            `);

        }


        /** Every record, each of a type that is changed here with what removes it. */
        function recordsCard(Records: ResourceRecord[]): TemplateResult {

            return html`
                <section class="card" id="records">

                    <h2><i class="fa-solid fa-list"></i> Records</h2>

                    ${Records.length === 0
                          ? html`<p class="hint" id="no-records">None yet: every name asked for is answered as not there.</p>`
                          : html`
                              <div class="table-scroll">
                                  <table class="records dns-records">
                                      <thead>
                                          <tr><th>Name</th><th>Type</th><th>TTL</th><th>Data</th><th></th></tr>
                                      </thead>
                                      <tbody>
                                          ${repeat(Records, record => record.line, record => recordRow(record))}
                                      </tbody>
                                  </table>
                              </div>
                          `}

                    <div class="form-actions">
                        <span id="records-note"  class="form-notice" role="status"></span>
                        <span id="records-error" class="form-error"  role="alert"></span>
                    </div>

                </section>
            `;

        }


        function recordRow(Record: ResourceRecord): TemplateResult {

            const type = Record.type;

            return html`
                <tr data-record="${Record.line}">
                    <td class="record-name">${Record.name}</td>
                    <td class="record-type"><span class="chip">${type}</span></td>
                    <td class="record-ttl">${Record.ttl} s</td>
                    <td class="record-data">${Record.data ?? ''}</td>
                    <td class="record-actions">
                        ${isChangeable(type) && Record.value !== null ? html`
                            <button type="button" class="btn small danger" data-remove="${Record.name} ${type} ${Record.value}" ?disabled=${!mayChange}
                                    @click=${() => void remove(type, Record)}>Remove</button>
                        ` : nothing}
                    </td>
                </tr>
            `;

        }


        /** What each numeric field of a record is called, its bounds, an example, and what to know. */
        const numbers: Record<RecordNumber, { label: string; placeholder: string; min: number; max: number; hint: string }> = {
            preference:       { label: 'Preference',       placeholder: '10',  min: 0, max: 65535, hint: 'The lowest is tried first.' },
            priority:         { label: 'Priority',         placeholder: '0',   min: 0, max: 65535, hint: 'The lowest is tried first (0 is AliasMode for SVCB/HTTPS).' },
            weight:           { label: 'Weight',           placeholder: '5',   min: 0, max: 65535, hint: 'Among those of one priority, how often each is chosen.' },
            port:             { label: 'Port',             placeholder: '443', min: 1, max: 65535, hint: 'Where the service listens on the target.' },
            flags:            { label: 'Flags',            placeholder: '0',   min: 0, max: 255,   hint: '0, or 128 for issuer-critical (RFC 8659).' },
            usage:            { label: 'Usage',            placeholder: '3',   min: 0, max: 255,   hint: '0 (PKIX-TA), 1 (PKIX-EE), 2 (DANE-TA) or 3 (DANE-EE) (RFC 6698).' },
            selector:         { label: 'Selector',         placeholder: '1',   min: 0, max: 1,     hint: '0 (full certificate) or 1 (SubjectPublicKeyInfo).' },
            matchingType:     { label: 'Matching type',    placeholder: '1',   min: 0, max: 2,     hint: '0 (exact), 1 (SHA-256, 64 hex digits) or 2 (SHA-512, 128 hex digits).' },
            algorithm:        { label: 'Algorithm',        placeholder: '4',   min: 1, max: 6,     hint: '1 (RSA), 2 (DSA), 3 (ECDSA), 4 (Ed25519) or 6 (Ed448) (RFC 4255).' },
            fingerprintType:  { label: 'Fingerprint type', placeholder: '2',   min: 1, max: 2,     hint: '1 (SHA-1, 40 hex digits) or 2 (SHA-256, 64 hex digits).' }
        };

        /** Types removed by their full presentation RDATA so sibling records at the same name and target stay untouched. */
        const multiFieldTypes: ReadonlySet<ChangeableType> = new Set<ChangeableType>([ 'MX', 'SRV', 'CAA', 'TLSA', 'SSHFP', 'SVCB', 'HTTPS' ]);

        /** What the form asks for, for each type: what the data is called, an example, and what to know. */
        const asked: Record<ChangeableType, { label: string; placeholder: string; inputmode: string; hint: string; name?: string }> = {
            A:      { label:        'IPv4 address',
                      placeholder:  '192.0.2.10',
                      inputmode:    'decimal',
                      hint:         'A name may answer with several: each is a record of its own.' },
            AAAA:   { label:        'IPv6 address',
                      placeholder:  '2001:db8::10',
                      inputmode:    'text',
                      hint:         'A name may answer with several: each is a record of its own.' },
            TXT:    { label:        'Text',
                      placeholder:  'v=spf1 -all',
                      inputmode:    'text',
                      hint:         'Taken as it is, spaces and quotes included - no quotes around it. A text longer than ' +
                                    '255 octets is answered in pieces, which a reader puts together again.' },
            CNAME:  { label:        'Alias of',
                      placeholder:  'www.example.org',
                      inputmode:    'text',
                      hint:         'The name this one is an alias of, complete. A name with a CNAME has no other record, ' +
                                    'and one CNAME only.' },
            MX:     { label:        'Mail exchange',
                      placeholder:  'mail.example.org',
                      inputmode:    'text',
                      hint:         'The host that takes the mail of the name: a name with an A or AAAA record, not an address.',
                      name:         'example.org' },
            SRV:    { label:        'Target',
                      placeholder:  'csms.example.org',
                      inputmode:    'text',
                      hint:         'The host the service is on: a name with an A or AAAA record.',
                      name:         '_ocpp._tcp.example.org' },
            PTR:    { label:        'Points to',
                      placeholder:  'www.example.org',
                      inputmode:    'text',
                      hint:         'The name the address - or the name - points to, complete.',
                      name:         '192.0.2.10' },
            CAA:    { label:        'Value',
                      placeholder:  'letsencrypt.org',
                      inputmode:    'text',
                      hint:         'The CA domain (for issue / issuewild), ";" to forbid issuance, or reporting URL (for iodef), without surrounding quotes.',
                      name:         'example.org' },
            TLSA:   { label:        'Certificate data (hex)',
                      placeholder:  '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
                      inputmode:    'text',
                      hint:         'Hexadecimal digest or DER bytes matching the selector and matching type (RFC 6698).',
                      name:         '_443._tcp.example.org' },
            SSHFP:  { label:        'Fingerprint (hex)',
                      placeholder:  '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
                      inputmode:    'text',
                      hint:         'Hexadecimal SHA-1 (40 digits) or SHA-256 (64 digits) SSH host key fingerprint (RFC 4255).',
                      name:         'host.example.org' },
            SVCB:   { label:        'Target',
                      placeholder:  'dns.example.org',
                      inputmode:    'text',
                      hint:         '"." for the owner name itself (ServiceMode), or the target host name (RFC 9460).',
                      name:         '_dns.resolver.arpa' },
            HTTPS:  { label:        'Target',
                      placeholder:  '.',
                      inputmode:    'text',
                      hint:         '"." for the owner name itself in ServiceMode, or another host name in AliasMode / ServiceMode (RFC 9460).',
                      name:         'example.org' }
        };


        /** The form of a new record: its type, a name, what it answers with, and a TTL where not the default. */
        function addCard(): TemplateResult {

            const ask = asked[picked];

            return html`
                <section class="card" id="add-record-card">

                    <h2><i class="fa-solid fa-plus"></i> A new record</h2>

                    <form id="add-record" class="form-stack" @submit=${onAdd}>

                        <label>Type
                            <select name="type" id="add-record-type" ?disabled=${!mayChange}
                                    @change=${(event: Event) => pick((event.target as HTMLSelectElement).value)}>
                                ${changeableTypes.map(type => html`<option value="${type}" ?selected=${type === picked}>${type}</option>`)}
                            </select>
                        </label>

                        <label>Name
                            <input type="text" name="name" required autocomplete="off" spellcheck="false"
                                   placeholder="${ask.name ?? 'www.example.org'}" ?disabled=${!mayChange} />
                            <span class="hint" id="add-record-name-hint">${picked === 'PTR'
                                ? 'Complete, with or without its trailing dot - or an IPv4 or IPv6 address, for the name it is looked up by: 192.0.2.10 is 10.2.0.192.in-addr.arpa.'
                                : picked === 'SRV' || picked === 'TLSA'
                                      ? 'The name of the service or port, complete: _service._protocol (or _443._tcp) and the domain.'
                                      : 'Complete, with or without its trailing dot.'}</span>
                        </label>

                        ${repeat(numbersOf(picked), number => number, number => html`
                            <label>${numbers[number].label}
                                <input type="number" name="${number}" required min="${numbers[number].min}" max="${numbers[number].max}" step="1"
                                       placeholder="${numbers[number].placeholder}" ?disabled=${!mayChange} />
                                <span class="hint">${numbers[number].hint}</span>
                            </label>
                        `)}

                        ${picked === 'CAA' ? html`
                            <label>Tag
                                <input type="text" name="tag" required autocomplete="off" spellcheck="false"
                                       placeholder="issue" ?disabled=${!mayChange} />
                                <span class="hint">ASCII property tag: issue, issuewild or iodef (RFC 8659 §4.1.1).</span>
                            </label>
                        ` : nothing}

                        <label><span id="add-record-data-label">${ask.label}</span>
                            <input type="text" name="data" required autocomplete="off" spellcheck="false"
                                   inputmode="${ask.inputmode}" placeholder="${ask.placeholder}" ?disabled=${!mayChange} />
                            <span class="hint" id="add-record-data-hint">${ask.hint}</span>
                        </label>

                        ${picked === 'SVCB' || picked === 'HTTPS' ? html`
                            <label>Service parameters (SvcParams)
                                <input type="text" name="params" autocomplete="off" spellcheck="false"
                                       placeholder='alpn="h2,h3" port=8443' ?disabled=${!mayChange} />
                                <span class="hint">
                                    Optional RFC 9460 SvcParams for ServiceMode (priority &gt; 0), e.g.
                                    <code>alpn="h2,h3"</code>, <code>no-default-alpn</code>, <code>port=8443</code>,
                                    <code>ipv4hint=192.0.2.10</code>, <code>ipv6hint=2001:db8::10</code>.
                                </span>
                            </label>
                        ` : nothing}

                        <label>TTL
                            <input type="text" name="ttl" autocomplete="off" spellcheck="false"
                                   placeholder="1h" ?disabled=${!mayChange} />
                            <span class="hint">
                                How long a resolver may keep the answer: seconds, or with s, m, h or d after them. Empty, the
                                default TTL of the "dnsServer" section. The records of one name and type share their TTL, so a
                                TTL given here is the others' as well.
                            </span>
                        </label>

                        <div class="form-actions">
                            <button type="submit" class="btn primary" ?disabled=${!mayChange}>Add the record</button>
                            <span id="add-record-note"  class="form-notice" role="status"></span>
                            <span id="add-record-error" class="form-error"  role="alert"></span>
                        </div>

                    </form>

                </section>
            `;

        }


        /** Another type picked: the form asks for what that type answers with - what was typed stays. */
        function pick(Type: string): void {

            if (!isChangeable(Type) || Type === picked)
                return;

            picked = Type;
            draw();

        }


        function onAdd(event: SubmitEvent): void {

            event.preventDefault();

            const form    = event.currentTarget as HTMLFormElement;
            const type    = picked;
            const name    = field(form, 'name');
            // A text is answered with as it is; every other value is trimmed.
            const data    = field(form, 'data', type !== 'TXT');
            const ttl     = field(form, 'ttl');

            const record: NewRecord = { name, [keyOf(type)]: data };

            for (const number of numbersOf(type))
                record[number] = numberField(form, number);

            if (type === 'CAA')
                record.tag = field(form, 'tag');

            if (type === 'SVCB' || type === 'HTTPS') {
                const params = field(form, 'params');
                if (params.length > 0)
                    record.params = params;
            }

            if (ttl.length > 0)
                record.ttl = ttl;

            void change(() => api.dnsServer.add(type, record), '#add-record', form);

        }


        function remove(Type: ChangeableType, Record: ResourceRecord): Promise<void> {

            if (!confirm(`Remove ${Record.name} ${Type} ${Record.data ?? ''}? It is no longer answered with from then on.`))
                return Promise.resolve();

            const body: RemovedRecord = {
                name:          Record.name,
                [keyOf(Type)]: Record.value ?? ''
            };

            if (multiFieldTypes.has(Type) && Record.data !== null)
                body.data = Record.data;

            return change(() => api.dnsServer.remove(Type, body), '#records');

        }


        /**
         * Send a change, and draw the records the node answers with: what it
         * made of it, not what was sent. Said in the line of the form it came
         * from, or of the list.
         */
        async function change(Send:  () => Promise<RecordsChanged>,
                              From:  '#add-record' | '#records',
                              Form:  HTMLFormElement | null = null): Promise<void> {

            const note   = content.querySelector<HTMLElement>(`${From}-note`);
            const error  = content.querySelector<HTMLElement>(`${From}-error`);

            for (const line of content.querySelectorAll<HTMLElement>('.form-notice, .form-error'))
                line.textContent = '';

            try
            {

                const changed = await whileSaving(content, note, Send);

                current = changed.records;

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

                const loaded = await api.dnsServer.records();

                if (cancelled)
                    return;

                current = loaded;

                // Loaded anew - Reload - is what the node has, the form too.
                draw();
                content.querySelector<HTMLFormElement>('#add-record')?.reset();

            }
            catch (problem)
            {
                if (!cancelled)
                    render(content, html`
                        <div class="error-box">The records could not be loaded: ${errorMessage(problem)}</div>
                    `);
            }

        }

        const release = unsaved.heldBy(() => anyFormTypedSinceDrawn(content));

        void load();

        return () => { cancelled = true; release(); };

    }

};
