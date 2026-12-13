/**
 * The zones page drawn, in a document of happy-dom, against a stand-in DNS
 * server that keeps what it is sent: a zone added with the name servers typed
 * - or without, for "ns." and the zone - listed with the SOA and NS records it
 * makes and what it lacks to be found, removed after asking, what the server
 * refused said beside the form, its secondaries set - the form filled with the
 * zone picked - its last transfer and NOTIFY shown, and for whoever may only
 * look, nothing that changes anything.
 */

import { asked, change, field, open, refused, said, submit, type, until, type Asked } from '../../test/dnsServer.ts';

import { strict as assert }  from 'node:assert';
import { describe, it }      from 'node:test';

const { zonesPage } = await import('./zones.ts');


interface Kept {
    name:           string;
    role?:          'primary' | 'secondary';
    nameServers:    string[];
    hostmaster?:    string;
    serial?:        number;
    refresh?:       number;
    retry?:         number;
    expire?:        number;
    minimum?:       number;
    primaries?:     string[];
    primaryKey?:    string | null;
    syncedAt?:      string | null;
    expired?:       boolean;
    transferredRecordCount?: number;
    syncStatus?:    unknown;
    transfer?:      string[];
    transferKeys?:  string[];
    notify?:        string[];
    lastTransfer?:  unknown;
    notified?:      unknown[];
    dnssec?:        Record<string, unknown>;
}

let zones: Kept[] = [];
let tsigKeys: { name: string; algorithm: string }[] = [];

function full(Name: string): string {
    return Name.endsWith('.') ? Name : `${Name}.`;
}

function asZone(Zone: Kept): Record<string, unknown> {

    const role       = Zone.role ?? (Zone.primaries && Zone.primaries.length > 0 ? 'secondary' : 'primary');
    const hostmaster = Zone.hostmaster ?? `hostmaster@${Zone.name.slice(0, -1)}`;
    const serial     = Zone.serial     ?? 2026112500;
    const refresh    = Zone.refresh    ?? 86400;
    const retry      = Zone.retry      ?? 7200;
    const expire     = Zone.expire     ?? 1209600;
    const minimum    = Zone.minimum    ?? 3600;
    const soa        = `${Zone.nameServers[0]} ${hostmaster.replace('@', '.')}. ${serial} ${refresh} ${retry} ${expire} ${minimum}`;

    return {
        name:         Zone.name,
        role,
        nameServers:  Zone.nameServers,
        hostmaster,
        serial,
        refresh,
        retry,
        expire,
        minimum,
        primaries:               Zone.primaries              ?? [],
        primaryKey:              Zone.primaryKey             ?? null,
        syncedAt:                Zone.syncedAt               ?? (role === 'secondary' ? null : undefined),
        expired:                 Zone.expired                ?? (role === 'secondary' && !Zone.syncedAt),
        transferredRecordCount:  Zone.transferredRecordCount ?? 0,
        syncStatus:              Zone.syncStatus             ?? null,
        records:      role === 'secondary' && !Zone.syncedAt
                          ? []
                          : [ { name: Zone.name, type: 'SOA', class: 'IN', ttl: 3600, data: soa, value: null, line: `${Zone.name} 3600 IN SOA ${soa}` },
                              ...Zone.nameServers.map(nameServer => ({ name: Zone.name, type: 'NS', class: 'IN', ttl: 3600, data: nameServer, value: null, line: `${Zone.name} 3600 IN NS ${nameServer}` })) ],
        note:         role === 'primary' && Zone.nameServers[0]!.endsWith(Zone.name) ? `${Zone.nameServers[0]} has no address yet.` : null,
        transfer:      Zone.transfer     ?? [],
        transferKeys:  Zone.transferKeys ?? [],
        notify:        Zone.notify       ?? [],
        lastTransfer:  Zone.lastTransfer ?? null,
        notified:      Zone.notified     ?? [],
        dnssec:        Zone.dnssec       ?? {
                           enabled: false, algorithm: 13, algorithmName: 'ECDSAP256SHA256',
                           denial: 'nsec3', nsec3Iterations: 0, nsec3Salt: '', nsec3OptOut: false,
                           signatureValidity: 2592000, resignBefore: 604800, singleKey: false,
                           signed: false, signedAt: null, signaturesExpireAt: null, keys: []
                       }
    };

}

function dnsServer({ method, path, body }: Asked): unknown {

    if (method === 'GET' && path === '/dnsServer/settings')
        return { listen: 'any', port: 53, udp: true, tcp: true, defaultTTL: 3600, records: [], zones: [], ssh: { enabled: false, clients: [] }, tsigKeys };

    if (method === 'PUT' && path === '/dnsServer/zones/transfer') {

        const sent = body as { name: string; transfer?: string[]; transferKeys?: string[]; notify?: string[] };

        if (sent.transfer?.some(entry => !/^[\d.:/a-f[\]]+$/.test(entry)))
            return refused(400, `'${sent.transfer.find(entry => !/^[\d.:/a-f[\]]+$/.test(entry))}' is no address or prefix to transfer a zone to.`);

        zones = zones.map(zone => zone.name === sent.name ? { ...zone, transfer: sent.transfer, transferKeys: sent.transferKeys, notify: sent.notify } : zone);

        return { said: `The zone ${sent.name} is transferred to ${sent.transfer?.join(', ')}.`, note: null, zones: zones.map(asZone) };

    }

    if (method === 'PUT' && path === '/dnsServer/zones/soa') {

        const sent = body as { name: string; nameServers?: string[]; hostmaster?: string; refresh?: number; retry?: number; expire?: number; minimum?: number };

        zones = zones.map(zone => zone.name === sent.name
                                      ? {
                                            ...zone,
                                            nameServers: (sent.nameServers ?? zone.nameServers).map(full),
                                            hostmaster:  sent.hostmaster  ?? zone.hostmaster,
                                            refresh:     sent.refresh     ?? zone.refresh,
                                            retry:       sent.retry       ?? zone.retry,
                                            expire:      sent.expire      ?? zone.expire,
                                            minimum:     sent.minimum     ?? zone.minimum,
                                            serial:      (zone.serial ?? 2026112500) + 1
                                        }
                                      : zone);

        return { said: `Updated SOA parameters of ${sent.name}.`, note: null, zones: zones.map(asZone) };

    }

    if (method === 'PUT' && path === '/dnsServer/zones/primaries') {

        const sent = body as { name: string; primaries: string[]; primaryKey?: string | null };

        zones = zones.map(zone => zone.name === sent.name
                                      ? { ...zone, primaries: sent.primaries, primaryKey: sent.primaryKey ?? null }
                                      : zone);

        return { said: `Updated primaries of ${sent.name}.`, note: null, zones: zones.map(asZone) };

    }

    if (method === 'POST' && path === '/dnsServer/zones/refresh') {

        const sent = body as { name: string };

        zones = zones.map(zone => zone.name === sent.name
                                      ? { ...zone, syncedAt: '2026-11-26T10:00:00Z', expired: false, serial: 2026112605, transferredRecordCount: 4, syncStatus: { fromPrimary: zone.primaries?.[0] ?? '192.0.2.1:53', error: null } }
                                      : zone);

        return { said: `Transferred ${sent.name} (serial 2026112605).`, note: null, zones: zones.map(asZone) };

    }

    if (method === 'PUT' && path === '/dnsServer/zones/dnssec') {

        const sent = body as { name: string; enabled: boolean; algorithm?: number; denial?: 'nsec' | 'nsec3'; singleKey?: boolean; signatureValidity?: number; resignBefore?: number };
        const alg  = sent.algorithm ?? 13;
        const name = sent.name;

        zones = zones.map(zone => zone.name === name
                                      ? {
                                            ...zone,
                                            serial: (zone.serial ?? 2026112500) + 1,
                                            dnssec: {
                                                enabled: sent.enabled, algorithm: alg, algorithmName: alg === 15 ? 'ED25519' : 'ECDSAP256SHA256',
                                                denial: sent.denial ?? 'nsec3', nsec3Iterations: 0, nsec3Salt: '', nsec3OptOut: false,
                                                signatureValidity: sent.signatureValidity ?? 2592000, resignBefore: sent.resignBefore ?? 604800,
                                                singleKey: sent.singleKey ?? false,
                                                signed: sent.enabled, signedAt: sent.enabled ? '2026-12-13T12:00:00Z' : null,
                                                signaturesExpireAt: sent.enabled ? '2027-01-12T12:00:00Z' : null,
                                                keys: sent.enabled ? [
                                                    { role: 'KSK', keyTag: 12345, algorithm: alg, algorithmName: alg === 15 ? 'ED25519' : 'ECDSAP256SHA256', flags: 257, createdAt: '2026-12-13T12:00:00Z', dnskey: `${name} 3600 IN DNSKEY 257 3 ${alg} AAA`, dsSha256: `${name} 3600 IN DS 12345 ${alg} 2 DEADBEEF`, dsSha384: `${name} 3600 IN DS 12345 ${alg} 4 CAFEBABE` },
                                                    { role: 'ZSK', keyTag: 54321, algorithm: alg, algorithmName: alg === 15 ? 'ED25519' : 'ECDSAP256SHA256', flags: 256, createdAt: '2026-12-13T12:00:00Z', dnskey: `${name} 3600 IN DNSKEY 256 3 ${alg} BBB`, dsSha256: `${name} 3600 IN DS 54321 ${alg} 2 0000`, dsSha384: `${name} 3600 IN DS 54321 ${alg} 4 0000` }
                                                ] : []
                                            }
                                        }
                                      : zone);

        return { said: `Online DNSSEC signing ${sent.enabled ? 'enabled' : 'disabled'} on ${name}.`, note: null, zones: zones.map(asZone) };

    }

    if (method === 'POST' && path === '/dnsServer/zones/dnssec/resign') {
        const sent = body as { name: string };
        return { said: `Re-signed DNSSEC zone ${sent.name}.`, note: null, zones: zones.map(asZone) };
    }

    if (method === 'POST' && path === '/dnsServer/zones/dnssec/rollover') {
        const sent = body as { name: string; role: string };
        return { said: `Rolled over ${sent.role.toUpperCase()} DNSSEC key(s) on ${sent.name}.`, note: null, zones: zones.map(asZone) };
    }

    if (path !== '/dnsServer/zones')
        return undefined;

    if (method === 'GET')
        return zones.map(asZone);

    const sent = body as { name: string; nameServers?: string[]; primaries?: string[]; primaryKey?: string };
    const name = full(sent.name);

    if (method === 'ADD') {

        if (zones.some(zone => zone.name === name))
            return refused(400, `The name server is authoritative for ${name} already.`);

        if (sent.primaries && sent.primaries.length > 0) {
            zones = [ ...zones, { name, role: 'secondary', nameServers: [ `ns.${name}` ], primaries: sent.primaries, primaryKey: sent.primaryKey ?? null, syncedAt: null, expired: true } ];
            return { said: `The name server is secondary for ${name} from now on.`, note: null, zones: zones.map(asZone) };
        }

        zones = [ ...zones, { name, nameServers: (sent.nameServers ?? [ `ns.${name}` ]).map(full) } ];

        return { said: `The name server is authoritative for ${name} from now on.`, note: null, zones: zones.map(asZone) };

    }

    if (method === 'REMOVE') {

        zones = zones.filter(zone => zone.name !== name);

        return { said: `The name server is no longer authoritative for ${name}.`, note: null, zones: zones.map(asZone) };

    }

    return undefined;

}

/** What was sent to change the zones: ADD and REMOVE, each with its path and body. */
function sent(): { method: string; path: string; body: unknown }[] {
    return asked.filter(one => one.method !== 'GET').map(one => ({ method: one.method, path: one.path, body: one.body }));
}

const mayEdit = [ 'nameserver:read', 'nameserver:edit' ];


describe('the zones', () => {

    it('adds a zone without name servers - for "ns." and the zone - and lists what it makes', async () => {

        zones = [];

        const root = await open(zonesPage, '/dnsServer/zones', mayEdit,
                                dnsServer, root => root.querySelector('#no-zones') !== null);

        type(field(root, '#add-zone', 'name'), 'example.org');
        submit(root, '#add-zone');

        await until(() => root.querySelector('[data-zone="example.org."]') !== null, 'the zone was not drawn');

        assert.deepEqual(sent(), [ { method: 'ADD', path: '/dnsServer/zones', body: { name: 'example.org' } } ]);
        assert.match(root.querySelector('#add-zone-note')!.textContent!, /authoritative for example\.org\. from now on\. Saved, and in effect\./);
        assert.equal(field(root, '#add-zone', 'name').value, '', 'the form kept what was sent');

        const zone = root.querySelector('[data-zone="example.org."]')!;

        assert.equal(zone.querySelector('.zone-serial')!.textContent,        '2026112500');
        assert.equal(zone.querySelector('.zone-name-servers')!.textContent,  'ns.example.org.');
        assert.equal(zone.querySelectorAll('tr[data-zone-record]').length,   2, 'its SOA and one NS record');
        assert.match(zone.querySelector('.zone-note')!.textContent!,         /ns\.example\.org\. has no address yet/);

    });

    it('sends the name servers as they were typed, separated by spaces or commas', async () => {

        zones = [];

        const root = await open(zonesPage, '/dnsServer/zones', mayEdit,
                                dnsServer, root => root.querySelector('#add-zone') !== null);

        type(field(root, '#add-zone', 'name'),        'example.org.');
        type(field(root, '#add-zone', 'nameServers'), ' ns1.example.net, ns2.example.net  ');
        submit(root, '#add-zone');

        await until(() => root.querySelector('[data-zone="example.org."]') !== null, 'the zone was not drawn');

        assert.deepEqual(sent()[0]!.body, { name: 'example.org.', nameServers: [ 'ns1.example.net', 'ns2.example.net' ] });
        assert.equal(root.querySelectorAll('[data-zone="example.org."] tr[data-zone-record]').length, 3, 'its SOA and two NS records');
        assert.equal(root.querySelector('.zone-note'), null, 'name servers outside the zone are no one\'s to check');

    });

    it('says what the server refused, and keeps what was typed', async () => {

        zones = [ { name: 'example.org.', nameServers: [ 'ns.example.org.' ] } ];

        const root = await open(zonesPage, '/dnsServer/zones', mayEdit,
                                dnsServer, root => root.querySelector('[data-zone]') !== null);

        type(field(root, '#add-zone', 'name'), 'example.org');
        submit(root, '#add-zone');

        await until(() => root.querySelector('#add-zone-error')!.textContent !== '', 'the refusal was not said');

        assert.match(root.querySelector('#add-zone-error')!.textContent!, /already/);
        assert.equal(field(root, '#add-zone', 'name').value, 'example.org');

    });

    it('removes a zone after asking, and leaves the others', async () => {

        zones = [ { name: 'example.org.', nameServers: [ 'ns.example.org.' ] },
                  { name: 'example.net.', nameServers: [ 'ns.example.org.' ] } ];

        const root = await open(zonesPage, '/dnsServer/zones', mayEdit,
                                dnsServer, root => root.querySelectorAll('[data-zone]').length === 2);

        root.querySelector<HTMLButtonElement>('button[data-remove-zone="example.org."]')!.click();

        await until(() => root.querySelectorAll('[data-zone]').length === 1, 'the zone was not removed');

        assert.ok(said.some(text => /Remove the zone example\.org\.\?/.test(text)), 'nobody was asked before it went');
        assert.deepEqual(sent(), [ { method: 'REMOVE', path: '/dnsServer/zones', body: { name: 'example.org.' } } ]);
        assert.match(root.querySelector('#zones-note')!.textContent!, /no longer authoritative for example\.org\./);
        assert.notEqual(root.querySelector('[data-zone="example.net."]'), null);

    });

    it('sets the secondaries of the zone picked - the form filled with what it has - as whole lists', async () => {

        zones = [ { name: 'example.org.', nameServers: [ 'ns.example.org.' ], transfer: [ '192.0.2.53' ] },
                  { name: 'example.net.', nameServers: [ 'ns.example.org.' ], transfer: [ '198.51.100.53' ], notify: [ '198.51.100.53' ] } ];

        const root = await open(zonesPage, '/dnsServer/zones', mayEdit,
                                dnsServer, root => root.querySelector('#zone-transfer') !== null);

        assert.equal(field(root, '#zone-transfer', 'transfer').value, '192.0.2.53', 'the first zone is not the one filled in');

        change(field<HTMLSelectElement>(root, '#zone-transfer', 'zone'), 'example.net.');

        await until(() => field(root, '#zone-transfer', 'notify').value === '198.51.100.53', 'the form was not filled with the zone picked');

        assert.equal(field(root, '#zone-transfer', 'transfer').value, '198.51.100.53');

        type(field(root, '#zone-transfer', 'transfer'),     '198.51.100.53, 2001:db8:53::/48');
        type(field(root, '#zone-transfer', 'transferKeys'), 'ns2-transfer');
        type(field(root, '#zone-transfer', 'notify'),       '');
        submit(root, '#zone-transfer');

        await until(() => /Saved, and in effect/.test(root.querySelector('#zone-transfer-note')!.textContent!), 'the secondaries were not saved');

        assert.deepEqual(sent(), [ { method: 'PUT', path: '/dnsServer/zones/transfer',
                                     body: { name: 'example.net.', transfer: [ '198.51.100.53', '2001:db8:53::/48' ], transferKeys: [ 'ns2-transfer' ], notify: [] } } ]);

        assert.equal(root.querySelector('[data-zone="example.net."] .zone-transfer')!.textContent, '198.51.100.53, 2001:db8:53::/48, TSIG key ns2-transfer');
        assert.equal(root.querySelector('[data-zone="example.net."] .zone-notify')!.textContent,   'nobody');
        assert.equal(field<HTMLSelectElement>(root, '#zone-transfer', 'zone').value, 'example.net.', 'the zone picked was not kept');

    });

    it('says what the server refused of the secondaries', async () => {

        zones = [ { name: 'example.org.', nameServers: [ 'ns.example.org.' ] } ];

        const root = await open(zonesPage, '/dnsServer/zones', mayEdit,
                                dnsServer, root => root.querySelector('#zone-transfer') !== null);

        type(field(root, '#zone-transfer', 'transfer'), 'secondary.example.org');
        submit(root, '#zone-transfer');

        await until(() => root.querySelector('#zone-transfer-error')!.textContent !== '', 'the refusal was not said');

        assert.match(root.querySelector('#zone-transfer-error')!.textContent!, /no address or prefix/);

    });

    it('shows the last transfer of a zone, and whether its secondaries answered its NOTIFY', async () => {

        zones = [ { name: 'example.org.', nameServers: [ 'ns.example.org.' ], transfer: [ '192.0.2.53' ], notify: [ '192.0.2.53', '192.0.2.54' ],
                    lastTransfer: { at: '2026-11-26T09:00:00Z', to: '192.0.2.53', kind: 'AXFR', serial: 2026112601, records: 8, messages: 3, refused: null },
                    notified: [ { at: '2026-11-26T08:59:00Z', to: '192.0.2.53', serial: 2026112601, answered: true,  tries: 1 },
                                { at: '2026-11-26T08:59:00Z', to: '192.0.2.54', serial: 2026112601, answered: false, tries: 4 } ] },
                  { name: 'example.net.', nameServers: [ 'ns.example.net.' ],
                    lastTransfer: { at: '2026-11-26T09:01:00Z', to: '203.0.113.9', kind: 'AXFR', serial: 2026112600, records: 0, refused: 'the zone is transferred to nobody' } } ];

        const root = await open(zonesPage, '/dnsServer/zones', [ 'nameserver:read' ],
                                dnsServer, root => root.querySelectorAll('[data-zone]').length === 2);

        const org = root.querySelector('[data-zone="example.org."]')!;
        const net = root.querySelector('[data-zone="example.net."]')!;

        assert.match(org.querySelector('.zone-last-transfer')!.textContent!.replace(/\s+/g, ' '), /Last AXFR .* to 192\.0\.2\.53: serial 2026112601, 8 records in 3 messages\./);
        assert.match(org.querySelector('[data-notified="192.0.2.53"]')!.textContent!.replace(/\s+/g, ' '), /: answered\./);
        assert.match(org.querySelector('[data-notified="192.0.2.54"]')!.textContent!.replace(/\s+/g, ' '), /not answered after 4 tries/);
        assert.match(net.querySelector('.zone-last-transfer')!.textContent!.replace(/\s+/g, ' '), /Last AXFR refused .* to 203\.0\.113\.9: the zone is transferred to nobody\./);
        assert.equal(net.querySelector('.zone-transfer')!.textContent, 'nobody');

    });

    it('lists configured TSIG keys from settings beside the secondaries form', async () => {

        zones    = [ { name: 'example.org.', nameServers: [ 'ns.example.org.' ] } ];
        tsigKeys = [ { name: 'ns2-transfer.', algorithm: 'hmac-sha256' } ];

        const root = await open(zonesPage, '/dnsServer/zones', mayEdit,
                                dnsServer, root => root.querySelector('#zone-transfer') !== null);

        assert.equal(root.querySelector('#configured-tsig-keys')!.textContent, 'ns2-transfer. (hmac-sha256)');

        tsigKeys = [];

    });

    it('edits primary SOA parameters and NS records at runtime and bumps serial', async () => {

        zones = [ { name: 'example.org.', nameServers: [ 'ns1.example.org.' ] } ];

        const root = await open(zonesPage, '/dnsServer/zones', mayEdit,
                                dnsServer, root => root.querySelector('#zone-soa') !== null);

        type(field(root, '#zone-soa', 'nameServers'), 'ns1.example.net ns2.example.net');
        type(field(root, '#zone-soa', 'hostmaster'),  'dnsadmin@example.org');
        type(field(root, '#zone-soa', 'refresh'),     '3600');
        type(field(root, '#zone-soa', 'retry'),       '900');
        type(field(root, '#zone-soa', 'expire'),      '604800');
        type(field(root, '#zone-soa', 'minimum'),     '300');
        submit(root, '#zone-soa');

        await until(() => /Saved, and in effect/.test(root.querySelector('#zone-soa-note')!.textContent!), 'SOA not saved');

        assert.deepEqual(sent(), [ {
            method: 'PUT',
            path:   '/dnsServer/zones/soa',
            body:   {
                name:        'example.org.',
                nameServers: [ 'ns1.example.net', 'ns2.example.net' ],
                hostmaster:  'dnsadmin@example.org',
                refresh:     3600,
                retry:       900,
                expire:      604800,
                minimum:     300
            }
        } ]);

        const zone = root.querySelector('[data-zone="example.org."]')!;
        assert.equal(zone.querySelector('.zone-serial')!.textContent,       '2026112501');
        assert.equal(zone.querySelector('.zone-hostmaster')!.textContent,   'dnsadmin@example.org');
        assert.equal(zone.querySelector('.zone-name-servers')!.textContent, 'ns1.example.net., ns2.example.net.');
        assert.match(zone.querySelector('.zone-timers')!.textContent!,      /refresh 3600 s, retry 900 s, expire 604800 s, negative TTL 300 s/);

    });

    it('adds a secondary zone, updates its primary servers and triggers an on-demand refresh', async () => {

        zones = [];

        const root = await open(zonesPage, '/dnsServer/zones', mayEdit,
                                dnsServer, root => root.querySelector('#add-zone') !== null);

        change(field<HTMLSelectElement>(root, '#add-zone', 'role'), 'secondary');

        await until(() => root.querySelector('#add-zone input[name="primaries"]') !== null, 'secondary fields not drawn');

        type(field(root, '#add-zone', 'name'),       'sec.example.org');
        type(field(root, '#add-zone', 'primaries'),  '192.0.2.1:5353, 192.0.2.2:5353');
        type(field(root, '#add-zone', 'primaryKey'), 'ns2-transfer');
        submit(root, '#add-zone');

        await until(() => root.querySelector('[data-zone="sec.example.org."]') !== null, 'secondary zone not drawn');

        const secBefore = root.querySelector('[data-zone="sec.example.org."]')!;
        assert.equal(secBefore.querySelector('.zone-role')!.textContent,   'secondary');
        assert.equal(secBefore.querySelector('.zone-serial')!.textContent, 'not transferred yet');
        assert.match(secBefore.querySelector('.zone-primaries')!.textContent!, /192\.0\.2\.1:5353, 192\.0\.2\.2:5353 \(TSIG key ns2-transfer\)/);

        type(field(root, '#zone-primaries', 'primaries'),  '198.51.100.10:5353');
        type(field(root, '#zone-primaries', 'primaryKey'), '');
        submit(root, '#zone-primaries');

        await until(() => /Saved, and in effect/.test(root.querySelector('#zone-primaries-note')!.textContent!), 'primaries not updated');

        root.querySelector<HTMLButtonElement>('button[data-refresh-zone="sec.example.org."]')!.click();

        await until(() => root.querySelector('[data-zone="sec.example.org."] .zone-serial')!.textContent === '2026112605', 'secondary not refreshed');

        assert.match(root.querySelector('[data-zone="sec.example.org."] .zone-synced-count')!.textContent!, /4 records from 198\.51\.100\.10:5353/);
        assert.deepEqual(sent().map(s => `${s.method} ${s.path}`), [
            'ADD /dnsServer/zones',
            'PUT /dnsServer/zones/primaries',
            'POST /dnsServer/zones/refresh'
        ]);

    });

    it('enables DNSSEC online signing, shows DS records, and triggers re-sign and rollover', async () => {

        zones = [ { name: 'example.org.', nameServers: [ 'ns1.example.org.' ] } ];

        const root = await open(zonesPage, '/dnsServer/zones', mayEdit,
                                dnsServer, root => root.querySelector('#zone-dnssec') !== null);

        root.querySelector<HTMLInputElement>('#zone-dnssec input[name="enabled"]')!.checked = true;
        change(field<HTMLSelectElement>(root, '#zone-dnssec', 'algorithm'), '15');
        submit(root, '#zone-dnssec');

        await until(() => root.querySelector('#zone-dnssec-keys') !== null, 'DNSSEC keys table not drawn');

        assert.match(root.querySelector('#zone-dnssec-keys')!.textContent!.replace(/\s+/g, ' '), /KSK 12345 ED25519 \(15\).*DS 12345 15 2 DEADBEEF/);
        assert.match(root.querySelector('[data-zone-dnssec="example.org."]')!.textContent!, /DNSSEC signed: ED25519 \(15\), NSEC3/);

        root.querySelector<HTMLButtonElement>('#dnssec-resign')!.click();
        await until(() => /Re-signed DNSSEC zone/.test(root.querySelector('#zone-dnssec-note')!.textContent!), 'resign note not shown');

        root.querySelector<HTMLButtonElement>('#dnssec-rollover-zsk')!.click();
        await until(() => /Rolled over ZSK/.test(root.querySelector('#zone-dnssec-note')!.textContent!), 'rollover note not shown');

        assert.deepEqual(sent().map(s => `${s.method} ${s.path}`), [
            'PUT /dnsServer/zones/dnssec',
            'POST /dnsServer/zones/dnssec/resign',
            'POST /dnsServer/zones/dnssec/rollover'
        ]);

    });

    it('changes nothing for whoever may only look, and says why', async () => {

        zones = [ { name: 'example.org.', nameServers: [ 'ns.example.org.' ] } ];

        const root = await open(zonesPage, '/dnsServer/zones', [ 'nameserver:read' ],
                                dnsServer, root => root.querySelector('[data-zone]') !== null);

        assert.match(root.querySelector('.notice')!.textContent!, /may look at the zones but not change them/);

        for (const control of root.querySelectorAll<HTMLButtonElement>('button[data-remove-zone], #add-zone button[type="submit"], #zone-transfer button[type="submit"], #zone-transfer input'))
            assert.equal(control.disabled, true, `${control.outerHTML} can be used`);

    });

});
