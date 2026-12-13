import { nodeAPI,
         request,
         type Certificate        as NodeCertificate,
         type CertificateImport  as NodeCertificateImport,
         type CertificateStore   as NodeCertificateStore,
         type NodeConfiguration,
         type NodeMe,
         type NodeResource,
         type NodeStatus,
         type Operation }  from '@node/api/client';


// What every node answers - the log, name resolution, the time, the store,
// who is signed in - and how it is asked are WWCP_Node's, and every page here
// reads them from this module. What follows is what a DNS server says of its
// own: its resource, its configuration's own section, the kinds its store
// keeps - and the name server itself, below "/dnsServer".
export * from '@node/api/client';


/**
 * What a role may be allowed to touch on this DNS server: what every node
 * has, the name server - read, how it stands, its records, zones and DNS
 * clients; edited, the same - and "dnsquery", run: asking over SSH.
 */
export type Resource = NodeResource | 'nameserver' | 'dnsquery';

/** What somebody signed in to this DNS server may do: an operation on a resource, written "nameserver:edit". */
export type Permission = `${Resource}:${Operation}`;

/** Who is signed in to the web interface. */
export type Me = NodeMe<Resource>;

/** How the node is doing right now: what every node says. */
export type Status = NodeStatus;

/**
 * What the DNS server is made of: every node's sections, and its own. Only
 * the shape the Configuration page relies on is named; the fields of each
 * section are drawn from whatever the server sends.
 */
export interface Configuration extends NodeConfiguration {
    dnsServer:  Record<string, unknown>;
}

/** What a certificate in the node's own store is for: the four kinds of TLS, plus TLS server identities for DoT, DoH and Web. */
export type CertificateKind = 'tlsRoot' | 'clientRoot' | 'tlsServer' | 'tlsIdentity' | 'tlsServerIdentity';

/** One certificate in the node's own store. */
export type Certificate = NodeCertificate<CertificateKind>;

/** What an import into the node's own store sends. */
export type CertificateImport = NodeCertificateImport<CertificateKind>;

/** The node's own store, grouped the way it is shown. */
export type CertificateStore = NodeCertificateStore<CertificateKind>;


/** Certificate status reported for an encrypted DNS listener (DoT or DoH). */
export interface EncryptedCertificateStatus {
    certificate:  'store' | 'files';
    fullchain:    string | null;
    privateKey:   string | null;
    label:        string | null;
    shows:        string | null;
    thumbprint:   string | null;
    notAfter:     string | null;
    problem:      string | null;
}

/** UDP Response Rate Limiting (RRL) and TCP/DoT stream connection limits. */
export interface RateLimitSettings {
    enabled:             boolean;
    responsesPerSecond:  number;
    windowSeconds:       number;
    slip:                number;
    ipv4PrefixLength:    number;
    ipv6PrefixLength:    number;
    maxTCPConnections:   number;
}

/** DNS Stateful Operations (RFC 8490) and DNS Push Notifications (RFC 8765) settings. */
export interface DSOSettings {
    enabled:                    boolean;
    inactivityTimeout:          number | 'infinite';
    keepaliveInterval:          number | 'infinite';
    push:                       boolean;
    pushOverTCP:                boolean;
    pushProxy:                  boolean;
    maxSubscriptionsPerClient:  number;
    maxQueuedChanges:           number;
}

/** One active DNS Push subscription reported by GET /dnsServer. */
export interface DSOSubscription {
    client:  string | null;
    remote:  string;
    name:    string;
    type:    string;
    class:   string;
    since:   string;
}

/** One upstream name/type currently watched by the DNS Push proxy. */
export interface DSOProxyUpstream {
    name:         string;
    type:         string;
    subscribers:  number;
    mode:         string;
    nameServer:   string | null;
    lastChange:   string | null;
}

/** Live DSO & DNS Push status reported by GET /dnsServer. */
export interface DSOStatus extends DSOSettings {
    activeSessions:       number;
    activeSubscriptions:  number;
    subscriptions:        DSOSubscription[];
    proxyUpstreams:       DSOProxyUpstream[];
}

/** Transport request/response counter pair. */
export interface TransportCounts {
    requests:   number;
    responses:  number;
}

/** Detailed DNS server metrics since startup. */
export interface DNSMetrics {
    byTransport: {
        udp:  TransportCounts;
        tcp:  TransportCounts;
        dot:  TransportCounts;
        doh:  TransportCounts;
        ssh:  TransportCounts;
    };
    byQueryType:     Record<string, number>;
    byResponseCode:  Record<string, number>;
    answering: {
        authoritative:     number;
        forwarded:         number;
        forwardFailures:   number;
        noData:            number;
        truncated:         number;
        transfers:         number;
        notifiesReceived:  number;
    };
    rateLimit: {
        dropped:               number;
        slipped:               number;
        tcpRejected:           number;
        activeTCPConnections:  number;
    };
    dso?: {
        activeSessions:        number;
        activeSubscriptions:   number;
        subscribesAccepted:    number;
        subscribesRefused:     number;
        subscriptionsEnded:    number;
        proxyUpstreams:        number;
    };
    dnssec?: {
        signedZones:           number;
        doQueries:             number;
        signedResponses:       number;
    };
}

/** How the name server stands: GET /dnsServer. */
export interface NameServerStatus {
    /** Whether DNS is answered now. */
    serving:            boolean;
    /** "any", or the one address DNS listens on. */
    listen:             string;
    /** Whether UDP/TCP sockets were handed over by systemd. */
    socketsInherited?:  boolean;
    /** The systemd sockets handed over, such as "udp://0.0.0.0:53". */
    inheritedSockets?:  string[];
    /** Where DNS over UDP listens now - "127.0.0.1:53" - or null while it does not. */
    udp:                string | null;
    /** Where DNS over TCP listens now, or null while it does not. */
    tcp:                string | null;
    /** Whether unicast queries for .local names are answered from the server's zones and records. */
    serveLinkLocal?:    boolean;
    /** Upstream DNS forwarding (split-horizon DNS). */
    forward?:           { enabled: boolean; timeout: number | null };
    /** DNS over TLS (DoT, RFC 7858). */
    dot?:               { enabled: boolean; served: boolean; port: number; socket: string | null; certificate: EncryptedCertificateStatus };
    /** DNS over HTTPS (DoH, RFC 8484). */
    doh?:               { enabled: boolean; served: boolean; port: number; path: string; http2: boolean; http1Port: number | null; socket: string | null; http1Socket: string | null; certificate: EncryptedCertificateStatus };
    /** How many records it answers with. */
    records:            number;
    /** How many of them of each type: { "A": 2 }. */
    recordTypes:        Record<string, number>;
    /** The zones it is authoritative for: [ "example.org." ]. */
    zones:              string[];
    requestsReceived:   number;
    responsesSent:      number;
    rateLimit?:         RateLimitSettings;
    dso?:               DSOStatus;
    metrics?:           DNSMetrics;
    /** DNS over SSH: whether it is switched on and served, where, and how many DNS clients there are. */
    ssh:                { enabled: boolean; served: boolean; subsystem: string; url: string | null; hostKey: string | null; clients: number };
}

/** One configured TSIG key (name and algorithm only; secrets never leave the configuration file). */
export interface ConfiguredTSIGKey {
    name:       string;
    algorithm:  string;
}

/** The "dnsServer" section as it is in effect - the switches of this start included. */
export interface NameServerSettings {
    listen:           string;
    port:             number;
    udp:              boolean;
    tcp:              boolean;
    /** The TTL of a record made without one, in seconds. */
    defaultTTL:       number;
    serveLinkLocal?:  boolean;
    forward?:         { enabled: boolean; timeout?: number };
    dot?:             { enabled: boolean; port: number; certificate: string | { fullchain: string; privateKey?: string | null } };
    doh?:             { enabled: boolean; port: number; path: string; http2: boolean; http1Port?: number; certificate: string | { fullchain: string; privateKey?: string | null } };
    rateLimit?:       RateLimitSettings;
    dso?:             DSOSettings;
    /** The records, as zone-file lines. */
    records:          string[];
    /** The zones it is authoritative for. */
    zones:            Zone[];
    /** Whether DNS is answered over SSH, and to which machines besides the accounts. */
    ssh:              { enabled: boolean; clients: DNSClientEntry[] };
    /** The TSIG keys configured for zone transfers, without their secrets. */
    tsigKeys?:        ConfiguredTSIGKey[];
}

/** One record the name server answers with. */
export interface ResourceRecord {
    /** Complete, with its trailing dot: "www.example.org.". */
    name:   string;
    /** "A", "AAAA", "MX", ... */
    type:   string;
    class:  string;
    /** In seconds. */
    ttl:    number;
    /** What it answers with, as a zone file writes it: "192.0.2.10", "\"v=spf1 -all\"". */
    data:   string | null;
    /**
     * What it is removed by - the address, the text unquoted, the name it is an
     * alias of, the mail exchange of an MX record, the target of an SRV or PTR
     * record; null for every other type.
     */
    value:  string | null;
    /** The whole record as a zone-file line. */
    line:   string;
}

/** The types of record that are added and removed here; every other type is written into the "dnsServer" section by hand. */
export const changeableTypes = [ 'A', 'AAAA', 'TXT', 'CNAME', 'MX', 'SRV', 'PTR', 'CAA', 'TLSA', 'SSHFP', 'SVCB', 'HTTPS' ] as const;

export type ChangeableType = typeof changeableTypes[number];

/** Whether records of the given type are added and removed here. */
export function isChangeable(Type: string): Type is ChangeableType {
    return (changeableTypes as readonly string[]).includes(Type);
}

export type RecordValueKey = 'address' | 'text' | 'target' | 'exchange' | 'value' | 'certificateData' | 'fingerprint';

/**
 * The key of the main distinguishing value of a record of the given type.
 */
export function keyOf(Type: ChangeableType): RecordValueKey {
    switch (Type) {
        case 'TXT':    return 'text';
        case 'MX':     return 'exchange';
        case 'CAA':    return 'value';
        case 'TLSA':   return 'certificateData';
        case 'SSHFP':  return 'fingerprint';
        case 'CNAME':
        case 'SRV':
        case 'PTR':
        case 'SVCB':
        case 'HTTPS':  return 'target';
        default:       return 'address';
    }
}

/** The numeric fields a record of the type carries before its main value, as a zone file writes them. */
export type RecordNumber = 'preference' | 'priority' | 'weight' | 'port' | 'flags' | 'usage' | 'selector' | 'matchingType' | 'algorithm' | 'fingerprintType';

/** The numeric fields of each type, in zone-file order. */
export function numbersOf(Type: ChangeableType): RecordNumber[] {
    switch (Type) {
        case 'MX':     return [ 'preference' ];
        case 'SRV':    return [ 'priority', 'weight', 'port' ];
        case 'CAA':    return [ 'flags' ];
        case 'TLSA':   return [ 'usage', 'selector', 'matchingType' ];
        case 'SSHFP':  return [ 'algorithm', 'fingerprintType' ];
        case 'SVCB':
        case 'HTTPS':  return [ 'priority' ];
        default:       return [];
    }
}

/** A new record: ADD /dnsServer/records/{type}. */
export interface NewRecord {
    /** Complete; for a PTR record an IPv4 or IPv6 address as well. */
    name:              string;
    address?:          string;
    text?:             string;
    target?:           string;
    exchange?:         string;
    value?:            string;
    certificateData?:  string;
    fingerprint?:      string;
    tag?:              string;
    params?:           string;
    preference?:       number;
    priority?:         number;
    weight?:           number;
    port?:             number;
    flags?:            number;
    usage?:            number;
    selector?:         number;
    matchingType?:     number;
    algorithm?:        number;
    fingerprintType?:  number;
    /** Seconds, or with s, m, h or d after it - "1h"; left out for the "defaultTTL". */
    ttl?:              string;
}

/** Records taken away: REMOVE /dnsServer/records/{type}. */
export interface RemovedRecord {
    name:              string;
    /** Full presentation RDATA of one exact row, so other records of the same owner and target stay untouched. */
    data?:             string;
    address?:          string;
    text?:             string;
    target?:           string;
    exchange?:         string;
    value?:            string;
    certificateData?:  string;
    fingerprint?:      string;
}

/** What a change of the records answers: what it said, and the records as they are now. */
export interface RecordsChanged {
    said:     string;
    /** What else changed with it - the TTL of the other records of the name and type. */
    note:     string | null;
    records:  ResourceRecord[];
}


/**
 * A zone the name server is authoritative for: a name and everything below
 * it, with the SOA and NS records the server makes for it.
 */
export interface Zone {
    /** Complete, with its trailing dot: "example.org.". */
    name:         string;
    /** What its NS records name; the first is the primary of its SOA. */
    nameServers:  string[];
    /** Who is responsible for it, as its SOA says: "hostmaster@example.org". */
    hostmaster:   string;
    /** YYYYMMDDnn, counted on by every change of a record in it. */
    serial:       number;
    /** The timers of its SOA, in seconds. */
    refresh:      number;
    retry:        number;
    expire:       number;
    /** The negative TTL: how long a resolver keeps a "not there". */
    minimum:      number;
    /** The addresses and prefixes it may be transferred to (AXFR, IXFR): "192.0.2.53", "2001:db8::/32". */
    transfer:      string[];
    /** The TSIG keys a request to transfer it may be signed with instead. */
    transferKeys:  string[];
    /** The secondaries told of each new serial (NOTIFY): "192.0.2.53", "[2001:db8::53]:5353". */
    notify:        string[];
    /** For a secondary zone: the primary server endpoints it is pulled from. */
    primaries?:    string[];
    /** Optional TSIG key name used to authenticate against the primary servers. */
    primaryKey?:   string | null;
    /** ISO-8601 timestamp of the last successful sync with a primary. */
    syncedAt?:     string | null;
}

/** Live synchronization status of a secondary zone. */
export interface SecondarySyncStatus {
    state:              string;
    lastCheckedAt:      string | null;
    lastTransferredAt:  string | null;
    fromPrimary:        string | null;
    serial:             number | null;
    records:            number;
    messages:           number;
    error:              string | null;
}

/** The last transfer of a zone, or the last refused. */
export interface ZoneTransfer {
    at:         string;
    /** Who asked: its address, and its TSIG key where it signed with one. */
    to:         string;
    kind:       'AXFR' | 'IXFR';
    serial:     number;
    /** How many records it carried; 1 where the secondary was up to date. */
    records:    number;
    /** How many DNS stream messages carried the transfer (2+ for multi-message AXFR). */
    messages?:  number;
    /** Why it was not transferred - or null where it was. */
    refused:    string | null;
}

/** The last NOTIFY of a zone to one secondary. */
export interface ZoneNotify {
    at:        string;
    to:        string;
    serial:    number;
    answered:  boolean;
    tries:     number;
}

/** Public metadata of one active DNSSEC signing key (private keys never leave disk). */
export interface DNSSECKeySummary {
    role:           string;
    keyTag:         number;
    algorithm:      number;
    algorithmName:  string;
    flags:          number;
    createdAt:      string;
    dnskey:         string;
    dsSha256:       string;
    dsSha384:       string;
}

/** Per-zone DNSSEC online signing status and policy. */
export interface ZoneDNSSECState {
    enabled:             boolean;
    algorithm:           number;
    algorithmName:       string;
    denial:              'nsec' | 'nsec3';
    nsec3Iterations:     number;
    nsec3Salt:           string;
    nsec3OptOut:         boolean;
    signatureValidity:   number;
    resignBefore:        number;
    singleKey:           boolean;
    signed:              boolean;
    signedAt:            string | null;
    signaturesExpireAt:  string | null;
    keys:                DNSSECKeySummary[];
}

/** A zone as GET /dnsServer/zones lists it: with the SOA and NS records it makes, and what it lacks to be found. */
export interface ListedZone extends Zone {
    role?:                   'primary' | 'secondary';
    expired?:                boolean;
    transferredRecordCount?: number | null;
    syncStatus?:             SecondarySyncStatus | null;
    dnssec?:                 ZoneDNSSECState;
    records:                 ResourceRecord[];
    /** Which of its name servers are in it and have no address yet - or null. */
    note:                    string | null;
    lastTransfer:            ZoneTransfer | null;
    notified:                ZoneNotify[];
}

/** Runtime DNSSEC signing policy change for a primary zone: PUT /dnsServer/zones/dnssec. */
export interface ZoneDNSSECChange {
    name:                string;
    enabled?:            boolean;
    algorithm?:          number | string;
    denial?:             'nsec' | 'nsec3';
    nsec3Iterations?:    number;
    nsec3Salt?:          string;
    nsec3OptOut?:        boolean;
    signatureValidity?:  number | string;
    resignBefore?:       number | string;
    singleKey?:          boolean;
}

/** Whom a zone is transferred to: PUT /dnsServer/zones/transfer - each list the whole of it, each left out as it is. */
export interface ZoneTransfers {
    name:           string;
    transfer?:      string[];
    transferKeys?:  string[];
    notify?:        string[];
}

/** Runtime SOA & NS parameter change for a primary zone: PUT /dnsServer/zones/soa. */
export interface ZoneSOAChange {
    name:          string;
    nameServers?:  string[];
    hostmaster?:   string;
    refresh?:      number | string;
    retry?:        number | string;
    expire?:       number | string;
    minimum?:      number | string;
}

/** Runtime primary server change for a secondary zone: PUT /dnsServer/zones/primaries. */
export interface ZonePrimariesChange {
    name:         string;
    primaries?:   string[];
    primaryKey?:  string | null;
}

/** A new primary or secondary zone: ADD /dnsServer/zones. */
export interface NewZone {
    name:          string;
    nameServers?:  string[];
    primaries?:    string[];
    primaryKey?:   string;
}

/** What a change of the zones answers: what it said, and the zones as they are now. */
export interface ZonesChanged {
    said:   string;
    /** What the zone lacks to be found, if anything. */
    note:   string | null;
    zones:  ListedZone[];
}


/** What one login - a DNS client, or an account that may run "dnsquery" - asked over SSH since the program started. */
export interface SSHActivity {
    queries:       number;
    /** When it asked last, or null. */
    lastAt:        string | null;
    /** Where it asked from last: "192.0.2.7:51234". */
    lastFrom:      string | null;
    /** What it asked last: "www.example.org. A". */
    lastQuestion:  string | null;
}

/** An account of the node that asked over SSH under its own name. */
export interface SSHAccount {
    name:      string;
    activity:  SSHActivity;
}

/** One key of a DNS client: the authorized_keys line it was given as, and what it is. */
export interface DNSClientKey {
    line:          string;
    algorithm?:    string;
    /** "SHA256:...", as ssh-keygen -l says it. */
    fingerprint?:  string;
    comment?:      string | null;
    /** Until when it may sign in, where its line says so. */
    notAfter?:     string | null;
    options?:      string[];
    /** Whether it is the key of an SSH CA, whose user certificates let the client in. */
    certAuthority?:  boolean;
    /** The names a certificate of the CA has to be made out to - null for the client's own name. */
    principals?:     string[] | null;
}

/** One machine that may ask over SSH, under its name, with one of its keys. */
export interface DNSClient {
    name:      string;
    enabled:   boolean;
    keys:      DNSClientKey[];
    activity:  SSHActivity;
}

/** DNS over SSH and the DNS clients: GET and PUT /dnsServer/ssh. */
export interface DNSOverSSH {
    enabled:    boolean;
    /** Whether it is served now: switched on, and the node's SSH server runs. */
    served:     boolean;
    subsystem:  string;
    url:        string | null;
    /** The host key a client holds the server to. */
    hostKey:    string | null;
    clients:    DNSClient[];
    /** The accounts of the node that asked over SSH. */
    accounts:   SSHAccount[];
}

/** One DNS client as it is sent: its keys as authorized_keys lines. */
export interface DNSClientEntry {
    name:     string;
    keys:     string[];
    enabled:  boolean;
}

/** What a change of DNS over SSH sends: what it changes, and nothing else. */
export interface SSHChange {
    enabled?:  boolean;
    clients?:  DNSClientEntry[];
}


/** What a change of upstream forwarding and link-local serving sends: PUT /dnsServer/forward. */
export interface ForwardChange {
    enabled?:         boolean;
    timeout?:         string | number | null;
    serveLinkLocal?:  boolean;
}

/** What a change of DoT and DoH sends: PUT /dnsServer/tls. */
export interface TLSChange {
    dot?: {
        enabled?:      boolean;
        port?:         number;
        certificate?:  string | { fullchain: string; privateKey?: string | null };
    };
    doh?: {
        enabled?:      boolean;
        port?:         number;
        path?:         string;
        http2?:        boolean;
        http1Port?:    number | null;
        certificate?:  string | { fullchain: string; privateKey?: string | null };
    };
}


/** What a change of UDP RRL and TCP stream concurrency sends: PUT /dnsServer/rateLimit. */
export type RateLimitChange = Partial<RateLimitSettings>;

/** What a change of DSO & DNS Push sends: PUT /dnsServer/dso. */
export interface DSOChange {
    enabled?:                    boolean;
    inactivityTimeout?:          number | string;
    keepaliveInterval?:          number | string;
    push?:                       boolean;
    pushOverTCP?:                boolean;
    pushProxy?:                  boolean;
    maxSubscriptionsPerClient?:  number;
    maxQueuedChanges?:           number;
}


/** How the DNS server is asked: the routes every node has, typed with the server's own of them, and the name server. */
export const api = {

    ...nodeAPI<{ me: Me; status: Status; configuration: Configuration; kind: CertificateKind; store: CertificateStore }>(),

    dnsServer: {
        status:        ()                             => request<NameServerStatus>   ('GET',    '/dnsServer'),
        settings:      ()                             => request<NameServerSettings> ('GET',    '/dnsServer/settings'),
        setForward:    (change: ForwardChange)        => request<NameServerStatus>   ('PUT',    '/dnsServer/forward', change),
        setTLS:        (change: TLSChange)            => request<NameServerStatus>   ('PUT',    '/dnsServer/tls', change),
        setRateLimit:  (change: RateLimitChange)      => request<NameServerStatus>   ('PUT',    '/dnsServer/rateLimit', change),
        setDSO:        (change: DSOChange)            => request<NameServerStatus>   ('PUT',    '/dnsServer/dso', change),
        records:       ()                             => request<ResourceRecord[]>   ('GET',    '/dnsServer/records'),
        add:           (type: ChangeableType, record: NewRecord)      => request<RecordsChanged>  ('ADD',    `/dnsServer/records/${type.toLowerCase()}`, record),
        remove:        (type: ChangeableType, record: RemovedRecord)  => request<RecordsChanged>  ('REMOVE', `/dnsServer/records/${type.toLowerCase()}`, record),
        zones:         ()                             => request<ListedZone[]>       ('GET',    '/dnsServer/zones'),
        addZone:       (zone: NewZone)                => request<ZonesChanged>       ('ADD',    '/dnsServer/zones', zone),
        removeZone:    (name: string)                 => request<ZonesChanged>       ('REMOVE', '/dnsServer/zones', { name }),
        setTransfer:   (transfers: ZoneTransfers)     => request<ZonesChanged>       ('PUT',    '/dnsServer/zones/transfer', transfers),
        setSOA:        (soa: ZoneSOAChange)           => request<ZonesChanged>       ('PUT',    '/dnsServer/zones/soa', soa),
        setPrimaries:  (change: ZonePrimariesChange)  => request<ZonesChanged>       ('PUT',    '/dnsServer/zones/primaries', change),
        refreshZone:   (name: string, force = false)  => request<ZonesChanged>       ('POST',   '/dnsServer/zones/refresh', { name, force }),
        setDNSSEC:     (change: ZoneDNSSECChange)     => request<ZonesChanged>       ('PUT',    '/dnsServer/zones/dnssec', change),
        resignZone:    (name: string)                 => request<ZonesChanged>       ('POST',   '/dnsServer/zones/dnssec/resign', { name }),
        rolloverZone:  (name: string, role: 'zsk' | 'ksk' | 'all' = 'zsk') => request<ZonesChanged> ('POST', '/dnsServer/zones/dnssec/rollover', { name, role }),
        ssh:           ()                             => request<DNSOverSSH>         ('GET',    '/dnsServer/ssh'),
        setSSH:        (change: SSHChange)            => request<DNSOverSSH>         ('PUT',    '/dnsServer/ssh', change)
    }

};
