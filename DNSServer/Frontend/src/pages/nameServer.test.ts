/**
 * The name server page drawn, in a document of happy-dom, against a stand-in
 * DNS server: where it answers, the line to ask it with, its records by type
 * and how much it answered - and that it says so where it does not answer.
 */

import { asked, field, open, submit, type, until, type Asked } from '../../test/dnsServer.ts';

import { strict as assert }  from 'node:assert';
import { describe, it }      from 'node:test';

const { nameServerPage, ttlWords } = await import('./nameServer.ts');


let status: Record<string, unknown> = {};

const settings = { listen: '127.0.0.1', port: 5353, udp: true, tcp: true, defaultTTL: 3600, records: [], zones: [], ssh: { enabled: true, clients: [] } };

function dnsServer({ method, path, body }: Asked): unknown {

    if (method === 'GET' && path === '/dnsServer')
        return status;

    if (method === 'GET' && path === '/dnsServer/settings')
        return settings;

    if (method === 'PUT' && path === '/dnsServer/forward') {
        const sent = body as { enabled: boolean; timeout: string | null; serveLinkLocal: boolean };
        status = { ...status, serveLinkLocal: sent.serveLinkLocal, forward: { enabled: sent.enabled, timeout: sent.timeout ? 5 : null } };
        return status;
    }

    if (method === 'PUT' && path === '/dnsServer/tls') {
        const sent = body as { dot?: { enabled: boolean; port?: number }; doh?: { enabled: boolean; port?: number; path?: string; http2?: boolean } };
        status = {
            ...status,
            dot: { enabled: Boolean(sent.dot?.enabled), served: Boolean(sent.dot?.enabled), port: sent.dot?.port ?? 853, socket: `127.0.0.1:${sent.dot?.port ?? 853}`,
                   certificate: { certificate: 'store', fullchain: null, privateKey: null, label: 'dot', shows: 'CN=dns.example.org', thumbprint: 'AA', notAfter: null, problem: null } },
            doh: { enabled: Boolean(sent.doh?.enabled), served: Boolean(sent.doh?.enabled), port: sent.doh?.port ?? 443, path: sent.doh?.path ?? '/dns-query', http2: sent.doh?.http2 ?? true,
                   http1Port: null, socket: `127.0.0.1:${sent.doh?.port ?? 443}`, http1Socket: null,
                   certificate: { certificate: 'store', fullchain: null, privateKey: null, label: 'doh', shows: 'CN=dns.example.org', thumbprint: 'AA', notAfter: null, problem: null } }
        };
        return status;
    }

    if (method === 'PUT' && path === '/dnsServer/rateLimit') {
        const sent = body as { enabled?: boolean; responsesPerSecond?: number; slip?: number; maxTCPConnections?: number };
        status = {
            ...status,
            rateLimit: {
                enabled:            Boolean(sent.enabled),
                responsesPerSecond: sent.responsesPerSecond ?? 20,
                windowSeconds:      5,
                slip:               sent.slip ?? 2,
                ipv4PrefixLength:   24,
                ipv6PrefixLength:   56,
                maxTCPConnections:  sent.maxTCPConnections ?? 256
            }
        };
        return status;
    }

    if (method === 'PUT' && path === '/dnsServer/dso') {
        const sent = body as { enabled?: boolean; push?: boolean; pushOverTCP?: boolean; pushProxy?: boolean; inactivityTimeout?: string | number; keepaliveInterval?: string | number; maxSubscriptionsPerClient?: number };
        status = {
            ...status,
            dso: {
                enabled:                   Boolean(sent.enabled),
                inactivityTimeout:         sent.inactivityTimeout === 'infinite' ? 'infinite' : Number(sent.inactivityTimeout ?? 15),
                keepaliveInterval:         sent.keepaliveInterval === 'infinite' ? 'infinite' : Number(sent.keepaliveInterval ?? 3600),
                push:                      Boolean(sent.push),
                pushOverTCP:               Boolean(sent.pushOverTCP),
                pushProxy:                 Boolean(sent.pushProxy),
                maxSubscriptionsPerClient: sent.maxSubscriptionsPerClient ?? 100,
                maxQueuedChanges:          10000,
                activeSessions:            0,
                activeSubscriptions:       0,
                subscriptions:             [],
                proxyUpstreams:            []
            }
        };
        return status;
    }

    return undefined;

}


describe('the name server', () => {

    it('says where it answers, how to ask it, its records and zones and how much it answered', async () => {

        status = { serving: true, listen: '127.0.0.1', udp: '127.0.0.1:5353', tcp: '127.0.0.1:5353',
                   records: 3, recordTypes: { A: 2, AAAA: 1 }, zones: [ 'example.org.', 'lab.example.org.' ],
                   requestsReceived: 12, responsesSent: 11,
                   ssh: { enabled: true, served: true, subsystem: 'dns@open.charging.cloud', url: 'ssh://127.0.0.1:22362', hostKey: 'SHA256:host', clients: 2 } };

        const root = await open(nameServerPage, '/dnsServer', [ 'nameserver:read' ],
                                dnsServer, root => root.querySelector('#listeners') !== null);

        assert.match(root.querySelector('#serving')!.textContent!,      /answering/);
        assert.equal(root.querySelector('#udp')!.textContent,           '127.0.0.1:5353');
        assert.equal(root.querySelector('#ask-with')!.textContent,      'dig @127.0.0.1 -p 5353 www.example.org A');
        assert.match(root.querySelector('#record-count')!.textContent!, /3 records: 2 A, 1 AAAA\./);
        assert.equal(root.querySelector('#default-ttl')!.textContent,   '3600 s (1 h)');
        assert.equal(root.querySelector('#zone-names')!.textContent,    'example.org., lab.example.org.');
        assert.equal(root.querySelector('#over-ssh')!.textContent,      'ssh://127.0.0.1:22362, 2 DNS clients');
        assert.equal(root.querySelector('#requests')!.textContent,      '12');
        assert.equal(root.querySelector('#responses')!.textContent,     '11');

    });

    it('says so where it does not answer', async () => {

        status = { serving: false, listen: 'any', udp: null, tcp: null,
                   records: 0, recordTypes: {}, zones: [], requestsReceived: 0, responsesSent: 0,
                   ssh: { enabled: true, served: false, subsystem: 'dns@open.charging.cloud', url: null, hostKey: null, clients: 0 } };

        const root = await open(nameServerPage, '/dnsServer', [ 'nameserver:read' ],
                                dnsServer, root => root.querySelector('#listeners') !== null);

        await until(() => /not answering/.test(root.querySelector('#serving')!.textContent!), 'it was not said');

        assert.equal(root.querySelector('#ask-with'), null, 'a line to ask a server that does not listen');
        assert.equal(root.querySelector('#udp')!.textContent, 'not listening');
        assert.match(root.querySelector('#record-count')!.textContent!, /No record yet/);
        assert.match(root.querySelector('#zone-names')!.textContent!,   /^none/);
        assert.equal(root.querySelector('#over-ssh')!.textContent,      'switched on, but the SSH server is off');

    });

    it('formats dual-stack and systemd sockets, and saves DoT, DoH and upstream forwarding', async () => {

        status = { serving: true, listen: 'any', socketsInherited: true, inheritedSockets: [ 'udp://0.0.0.0:5353', 'tcp://0.0.0.0:5353' ],
                   udp: '0.0.0.0:5353', tcp: '0.0.0.0:5353',
                   records: 1, recordTypes: { A: 1 }, zones: [], requestsReceived: 2, responsesSent: 2,
                   ssh: { enabled: false, served: false, subsystem: 'dns@open.charging.cloud', url: null, hostKey: null, clients: 0 } };

        const root = await open(nameServerPage, '/dnsServer', [ 'nameserver:read', 'nameserver:edit' ],
                                dnsServer, root => root.querySelector('#listeners') !== null);

        assert.equal(root.querySelector('#listen')!.textContent,   'handed over by systemd (.socket)');
        assert.equal(root.querySelector('#udp')!.textContent,      '0.0.0.0:5353 (from systemd)');
        assert.equal(root.querySelector('#ask-with')!.textContent, 'dig @127.0.0.1 -p 5353 www.example.org A');

        field<HTMLInputElement>(root, '#forwarding', 'forwardEnabled').checked = true;
        field<HTMLInputElement>(root, '#forwarding', 'serveLinkLocal').checked = true;
        type(field(root, '#forwarding', 'forwardTimeout'), '5s');
        submit(root, '#forwarding');

        await until(() => /Saved, and in effect/.test(root.querySelector('#forwarding-note')!.textContent!), 'forwarding not saved');

        assert.match(root.querySelector('#forwarding-state')!.textContent!, /enabled \(timeout 5 s\)/);

        field<HTMLInputElement>(root, '#encrypted-dns', 'dotEnabled').checked = true;
        type(field(root, '#encrypted-dns', 'dotPort'), '8853');
        field<HTMLInputElement>(root, '#encrypted-dns', 'dohEnabled').checked = true;
        type(field(root, '#encrypted-dns', 'dohPort'), '8443');
        type(field(root, '#encrypted-dns', 'dohPath'), '/dns-query');
        submit(root, '#encrypted-dns');

        await until(() => /Saved, and in effect/.test(root.querySelector('#encrypted-dns-note')!.textContent!), 'encrypted DNS not saved');

        assert.match(root.querySelector('#over-dot')!.textContent!, /tls:\/\/127\.0\.0\.1:8853/);
        assert.match(root.querySelector('#over-doh')!.textContent!, /https:\/\/127\.0\.0\.1:8443\/dns-query/);

        field<HTMLInputElement>(root, '#rate-limit', 'rateLimitEnabled').checked = true;
        type(field(root, '#rate-limit', 'responsesPerSecond'), '25');
        type(field(root, '#rate-limit', 'slip'),               '3');
        type(field(root, '#rate-limit', 'maxTCPConnections'),  '128');
        submit(root, '#rate-limit');

        await until(() => /Saved, and in effect/.test(root.querySelector('#rate-limit-note')!.textContent!), 'rate limit not saved');

        const puts = asked.filter(a => a.method === 'PUT').map(a => ({ path: a.path, body: a.body }));
        assert.equal(puts.length, 3);
        assert.deepEqual(puts[2], {
            path: '/dnsServer/rateLimit',
            body: { enabled: true, responsesPerSecond: 25, slip: 3, maxTCPConnections: 128 }
        });

        field<HTMLInputElement>(root, '#dso', 'dsoEnabled').checked     = true;
        field<HTMLInputElement>(root, '#dso', 'dsoPush').checked        = true;
        field<HTMLInputElement>(root, '#dso', 'dsoPushOverTCP').checked = true;
        field<HTMLInputElement>(root, '#dso', 'dsoPushProxy').checked   = true;
        type(field(root, '#dso', 'dsoInactivityTimeout'), '30');
        type(field(root, '#dso', 'dsoKeepaliveInterval'), '600');
        type(field(root, '#dso', 'dsoMaxSubscriptions'),  '50');
        submit(root, '#dso');

        await until(() => /Saved, and in effect/.test(root.querySelector('#dso-note')!.textContent!), 'DSO not saved');

        assert.match(root.querySelector('#over-dso')!.textContent!, /DNS Push on \(DoT\/SSH\/TCP, proxy on\)/);
        assert.deepEqual(asked.filter(a => a.method === 'PUT' && a.path === '/dnsServer/dso')[0]!.body, {
            enabled: true,
            push: true,
            pushOverTCP: true,
            pushProxy: true,
            inactivityTimeout: '30',
            keepaliveInterval: '600',
            maxSubscriptionsPerClient: 50
        });

    });

    it('renders detailed per-transport, query-type, rcode, answering, rate-limit and DSO metrics', async () => {

        status = {
            serving: true, listen: '127.0.0.1', udp: '127.0.0.1:5353', tcp: '127.0.0.1:5353',
            records: 2, recordTypes: { A: 2 }, zones: [ 'example.org.' ],
            requestsReceived: 18, responsesSent: 15,
            ssh: { enabled: false, served: false, subsystem: 'dns@open.charging.cloud', url: null, hostKey: null, clients: 0 },
            dso: {
                enabled: true, inactivityTimeout: 15, keepaliveInterval: 3600,
                push: true, pushOverTCP: false, pushProxy: true, maxSubscriptionsPerClient: 100, maxQueuedChanges: 10000,
                activeSessions: 2, activeSubscriptions: 1,
                subscriptions:  [ { client: 'cs001', remote: '127.0.0.1:54321', name: 'www.example.org.', type: 'A', class: 'IN', since: '2026-12-13T09:00:00Z' } ],
                proxyUpstreams: [ { name: 'partner.example.net.', type: 'A', subscribers: 1, mode: 'Polling', nameServer: null, lastChange: null } ]
            },
            metrics: {
                byTransport: {
                    udp: { requests: 10, responses: 7 },
                    tcp: { requests: 4,  responses: 4 },
                    dot: { requests: 2,  responses: 2 },
                    doh: { requests: 1,  responses: 1 },
                    ssh: { requests: 1,  responses: 1 }
                },
                byQueryType:    { A: 14, AXFR: 1, SOA: 3 },
                byResponseCode: { NOERROR: 13, NXDOMAIN: 2 },
                answering:      { authoritative: 12, forwarded: 2, forwardFailures: 1, noData: 1, truncated: 2, transfers: 1, notifiesReceived: 3 },
                rateLimit:      { dropped: 3, slipped: 2, tcpRejected: 1, activeTCPConnections: 2 },
                dso:            { activeSessions: 2, activeSubscriptions: 1, subscribesAccepted: 5, subscribesRefused: 1, subscriptionsEnded: 4, proxyUpstreams: 1 },
                dnssec:         { signedZones: 2, doQueries: 9, signedResponses: 7 }
            }
        };

        const root = await open(nameServerPage, '/dnsServer', [ 'nameserver:read' ],
                                dnsServer, root => root.querySelector('#metrics-transports') !== null);

        assert.match(root.querySelector('#metrics-transports')!.textContent!,  /UDP 10\/7, TCP 4\/4, DoT 2\/2, DoH 1\/1, SSH 1\/1/);
        assert.equal(root.querySelector('#metrics-query-types')!.textContent,  'A: 14, AXFR: 1, SOA: 3');
        assert.equal(root.querySelector('#metrics-rcodes')!.textContent,       'NOERROR: 13, NXDOMAIN: 2');
        assert.match(root.querySelector('#metrics-answering')!.textContent!,   /authoritative 12, forwarded 2 \(1 failed\), NODATA 1, truncated 2, transfers 1, NOTIFY 3/);
        assert.match(root.querySelector('#metrics-ratelimit')!.textContent!,   /UDP dropped 3, slipped 2, TCP rejected 1, active TCP\/DoT streams 2/);
        assert.match(root.querySelector('#metrics-dso')!.textContent!,         /sessions 2, active subscriptions 1, accepted 5, refused 1, ended 4, proxy watches 1/);
        assert.match(root.querySelector('#metrics-dnssec')!.textContent!,      /signed zones 2, DO=1 queries 9, signed responses 7/);
        assert.match(root.querySelector('#dso-subscriptions')!.textContent!.replace(/\s+/g, ' '),   /cs001 www\.example\.org\. A/);
        assert.match(root.querySelector('#dso-proxy-upstreams')!.textContent!.replace(/\s+/g, ' '), /partner\.example\.net\. A Polling 1/);

    });

    it('says a TTL in the unit it is a whole number of', () => {

        assert.equal(ttlWords(86400), '86400 s (1 d)');
        assert.equal(ttlWords(600),   '600 s (10 min)');
        assert.equal(ttlWords(90),    '90 s');

    });

});
