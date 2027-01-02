/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of DNSServer <https://github.com/OpenChargingCloud/DNSServer>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#region Usings

using System.Globalization;
using System.Diagnostics.CodeAnalysis;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.WWCP.Node.Configuration;

#endregion

namespace cloud.charging.open.DNSServer
{

    /// <summary>
    /// A machine that may ask the name server over SSH: its login name and the
    /// authorized_keys lines it signs in with.
    /// </summary>
    /// <param name="Name">The login name it signs in with.</param>
    /// <param name="Keys">Its keys, each as an authorized_keys line - options such as from="10.0.0.0/8" in front of it hold as OpenSSH holds them, and with cert-authority it is the key of an SSH CA.</param>
    /// <param name="Enabled">Whether it is let in at all.</param>
    public sealed record DNSClientEntry(String                 Name,
                                        IReadOnlyList<String>  Keys,
                                        Boolean                Enabled = true)
    {

        public JObject ToJSON()

            => new (
                   new JProperty("name",     Name),
                   new JProperty("keys",     new JArray(Keys)),
                   new JProperty("enabled",  Enabled)
               );

    }


    /// <summary>
    /// Upstream DNS forwarding (split-horizon DNS, RFC 8499 §6): names in the
    /// server's own zones and records are answered authoritatively, and every
    /// other name is asked of the node's own upstream DNS client.
    /// </summary>
    /// <param name="Enabled">Whether names outside the server's zones and records are forwarded upstream.</param>
    /// <param name="Timeout">How long the upstream resolver may take, or null for the DNS client's own timeout.</param>
    public sealed record DNSForwardSettings(Boolean    Enabled  = false,
                                            TimeSpan?  Timeout  = null)
    {

        public static DNSForwardSettings Default { get; } = new ();

        public JObject ToJSON()
        {

            var json = new JObject(
                           new JProperty("enabled", Enabled)
                       );

            if (Timeout is TimeSpan timeout)
                json.Add(new JProperty("timeout", (Int64) timeout.TotalSeconds));

            return json;

        }

    }


    /// <summary>
    /// DNS over TLS (DoT, RFC 7858): DNS framed as over TCP, inside TLS on
    /// port 853 by default.
    /// </summary>
    /// <param name="Enabled">Whether DNS is answered over TLS.</param>
    /// <param name="Port">The TCP port DoT listens on (853 by default).</param>
    /// <param name="Certificate">Where the TLS server certificate comes from: "store" (a TLS server identity of the node's certificate store) or PEM files { "fullchain", "privateKey"? }.</param>
    public sealed record DNSDoTSettings(Boolean               Enabled      = false,
                                        IPPort?               Port         = null,
                                        WebCertificateSource? Certificate  = null)
    {

        public static readonly IPPort DefaultPort = IPPort.DNS_TLS;

        public static DNSDoTSettings Default { get; } = new ();

        public IPPort                EffectivePort        => Port        ?? DefaultPort;
        public WebCertificateSource  EffectiveCertificate => Certificate ?? WebCertificateSource.Store;

        public JObject ToJSON()

            => new (
                   new JProperty("enabled",      Enabled),
                   new JProperty("port",         EffectivePort.ToUInt16()),
                   new JProperty("certificate",  EffectiveCertificate.ToJSON())
               );

    }


    /// <summary>
    /// DNS over HTTPS (DoH, RFC 8484): DNS over HTTP/2 (with HTTP/1.1 via ALPN)
    /// or HTTP/1.1, on port 443 and "/dns-query" by default.
    /// </summary>
    /// <param name="Enabled">Whether DNS is answered over HTTPS.</param>
    /// <param name="Port">The TCP port DoH listens on (443 by default).</param>
    /// <param name="Path">The URI path DoH answers on ("/dns-query" by default).</param>
    /// <param name="HTTP2">Whether the main DoH listener speaks HTTP/2 (advertising both h2 and http/1.1 via ALPN); false for an HTTP/1.1-only listener.</param>
    /// <param name="HTTP1Port">An optional separate TCP port for an additional HTTP/1.1-only DoH listener beside the HTTP/2 one.</param>
    /// <param name="Certificate">Where the TLS server certificate comes from: "store" (a TLS server identity of the node's certificate store) or PEM files { "fullchain", "privateKey"? }.</param>
    public sealed record DNSDoHSettings(Boolean               Enabled      = false,
                                        IPPort?               Port         = null,
                                        HTTPPath?             Path         = null,
                                        Boolean               HTTP2        = true,
                                        IPPort?               HTTP1Port    = null,
                                        WebCertificateSource? Certificate  = null)
    {

        public static readonly IPPort   DefaultPort = IPPort.HTTPS;
        public static readonly HTTPPath DefaultPath = DNSOverHTTPSServer.DefaultDNSQueryPath;

        public static DNSDoHSettings Default { get; } = new ();

        public IPPort                EffectivePort        => Port        ?? DefaultPort;
        public HTTPPath              EffectivePath        => Path        ?? DefaultPath;
        public WebCertificateSource  EffectiveCertificate => Certificate ?? WebCertificateSource.Store;

        public JObject ToJSON()
        {

            var json = new JObject(
                           new JProperty("enabled",      Enabled),
                           new JProperty("port",         EffectivePort.ToUInt16()),
                           new JProperty("path",         EffectivePath.ToString()),
                           new JProperty("http2",        HTTP2),
                           new JProperty("certificate",  EffectiveCertificate.ToJSON())
                       );

            if (HTTP1Port is IPPort http1Port)
                json.Add(new JProperty("http1Port", http1Port.ToUInt16()));

            return json;

        }

    }


    /// <summary>
    /// UDP Response Rate Limiting (RRL) and incoming TCP/DoT stream connection
    /// limits.
    /// </summary>
    /// <param name="Enabled">Whether per-prefix UDP Response Rate Limiting is active.</param>
    /// <param name="ResponsesPerSecond">Allowed UDP responses per second per client IPv4/IPv6 prefix.</param>
    /// <param name="WindowSeconds">Length of the RRL accounting window in seconds (1..60).</param>
    /// <param name="Slip">Every N-th rate-limited UDP query receives a truncated (TC=1) slip response so legitimate clients retry over TCP; 0 drops every excess UDP query silently.</param>
    /// <param name="IPv4PrefixLength">IPv4 client prefix mask length for RRL bucketing (0..32, default 24).</param>
    /// <param name="IPv6PrefixLength">IPv6 client prefix mask length for RRL bucketing (0..128, default 56).</param>
    /// <param name="MaxTCPConnections">Maximum concurrent incoming TCP and DoT stream connections; 0 for unlimited (default 256).</param>
    public sealed record DNSRateLimitSettings(Boolean  Enabled             = false,
                                              Int32    ResponsesPerSecond  = 20,
                                              Int32    WindowSeconds       = 1,
                                              Int32    Slip                = 2,
                                              Int32    IPv4PrefixLength    = 24,
                                              Int32    IPv6PrefixLength    = 56,
                                              Int32    MaxTCPConnections   = 256)
    {

        public static DNSRateLimitSettings Default { get; } = new ();

        public JObject ToJSON()

            => new (
                   new JProperty("enabled",             Enabled),
                   new JProperty("responsesPerSecond",  ResponsesPerSecond),
                   new JProperty("windowSeconds",       WindowSeconds),
                   new JProperty("slip",                Slip),
                   new JProperty("ipv4PrefixLength",    IPv4PrefixLength),
                   new JProperty("ipv6PrefixLength",    IPv6PrefixLength),
                   new JProperty("maxTCPConnections",   MaxTCPConnections)
               );

    }


    /// <summary>
    /// DNS Stateful Operations (DSO, RFC 8490) and DNS Push Notifications
    /// (RFC 8765) settings.
    /// </summary>
    /// <param name="Enabled">Whether clients may establish DSO sessions (Opcode 6) over TCP, DoT and DNS-over-SSH.</param>
    /// <param name="InactivityTimeout">Granted DSO inactivity timeout (RFC 8490 §6.4); null uses 15 seconds, <see cref="Timeout.InfiniteTimeSpan"/> disables it.</param>
    /// <param name="KeepaliveInterval">Granted DSO keepalive interval (RFC 8490 §6.5, at least 10 seconds); null uses 1 hour, <see cref="Timeout.InfiniteTimeSpan"/> disables it.</param>
    /// <param name="Push">Whether RFC 8765 DNS Push Notifications (SUBSCRIBE/PUSH/UNSUBSCRIBE) are served on established DSO sessions.</param>
    /// <param name="PushOverTCP">Whether DNS Push is also permitted over unencrypted TCP (RFC 8765 §5 requires TLS/SSH by default; useful for local test networks).</param>
    /// <param name="PushProxy">Whether names outside local zones and records are watched upstream via a shared <see cref="DNSPushProxy"/>.</param>
    /// <param name="MaxSubscriptionsPerClient">Maximum simultaneous push subscriptions per client identity (or per session); 0 or null for unlimited.</param>
    /// <param name="MaxQueuedChanges">Maximum queued record changes per session before a stalled subscriber is aborted.</param>
    public sealed record DNSDSOSettings(Boolean    Enabled                    = true,
                                        TimeSpan?  InactivityTimeout          = null,
                                        TimeSpan?  KeepaliveInterval          = null,
                                        Boolean    Push                       = true,
                                        Boolean    PushOverTCP                = false,
                                        Boolean    PushProxy                  = false,
                                        Int32?     MaxSubscriptionsPerClient  = 100,
                                        Int32      MaxQueuedChanges           = 10_000)
    {

        public static readonly TimeSpan  DefaultInactivityTimeout  = TimeSpan.FromSeconds(15);
        public static readonly TimeSpan  DefaultKeepaliveInterval  = TimeSpan.FromHours(1);

        public static DNSDSOSettings Default { get; } = new ();

        public TimeSpan  EffectiveInactivityTimeout
            => InactivityTimeout ?? DefaultInactivityTimeout;

        public TimeSpan  EffectiveKeepaliveInterval
            => KeepaliveInterval ?? DefaultKeepaliveInterval;

        public Int32?    EffectiveMaxSubscriptionsPerClient
            => MaxSubscriptionsPerClient is > 0 ? MaxSubscriptionsPerClient : null;

        private static Object TimeoutJSON(TimeSpan Value)
            => Value == Timeout.InfiniteTimeSpan
                   ? "infinite"
                   : (Int64) Value.TotalSeconds;

        public JObject ToJSON()

            => new (
                   new JProperty("enabled",                    Enabled),
                   new JProperty("inactivityTimeout",          TimeoutJSON(EffectiveInactivityTimeout)),
                   new JProperty("keepaliveInterval",          TimeoutJSON(EffectiveKeepaliveInterval)),
                   new JProperty("push",                       Push),
                   new JProperty("pushOverTCP",                PushOverTCP),
                   new JProperty("pushProxy",                  PushProxy),
                   new JProperty("maxSubscriptionsPerClient",  EffectiveMaxSubscriptionsPerClient ?? 0),
                   new JProperty("maxQueuedChanges",           MaxQueuedChanges)
               );

    }


    /// <summary>
    /// What the "dnsServer" section of the configuration file says: where the
    /// name server listens, over which transports, whether names outside its
    /// zones are forwarded upstream, and the resource records it answers with.
    /// </summary>
    /// <remarks>
    /// <code>
    /// "dnsServer": {
    ///     "listen":          "any",
    ///     "port":            53,
    ///     "udp":             true,
    ///     "tcp":             true,
    ///     "defaultTTL":      3600,
    ///     "serveLinkLocal":  false,
    ///     "forward":         { "enabled": false },
    ///     "dot":             { "enabled": false, "port": 853, "certificate": "store" },
    ///     "doh":             { "enabled": false, "port": 443, "path": "/dns-query", "http2": true, "certificate": "store" },
    ///     "records":         [ "www.example.org. 3600 IN A 192.0.2.10" ],
    ///     "zones":           [ { "name": "example.org." } ],
    ///     "ssh":             { "enabled": true,
    ///                          "clients": [ { "name": "cs001", "keys": [ "ssh-ed25519 AAAA... cs001" ] } ] },
    ///     "tsigKeys":        [ { "name": "ns2-transfer.", "algorithm": "hmac-sha256", "secret": "base64..." } ]
    /// }
    /// </code>
    /// Every key may be left out, and then reads as its default. The records
    /// are zone-file lines (RFC 1035 §5.1), each with its name complete: that
    /// is the one form every kind of record has, so that a record the command
    /// line cannot make yet can still be written into the file by hand. The
    /// zones are those the name server is authoritative for, with the SOA and
    /// NS records it makes for them (see <see cref="Zone"/>). "ssh" says
    /// whether DNS is answered over SSH as well, as the subsystem
    /// "dns@open.charging.cloud" of the node's SSH server, and which machines
    /// besides the accounts may ask there. "dot" and "doh" serve DNS over TLS
    /// (RFC 7858) and DNS over HTTPS (RFC 8484), using a TLS server identity of
    /// the node's certificate store or PEM files. "forward" asks the node's own
    /// upstream DNS client for every name outside the server's zones and
    /// records (split-horizon DNS). "tsigKeys" are the keys requests may be
    /// signed with (RFC 8945) and are written by hand: their secrets are in
    /// this file and nowhere else, never in an answer of the JSON API.
    /// </remarks>
    public sealed record DNSServerSettings
    {

        #region Data

        /// <summary>
        /// The section of the configuration file.
        /// </summary>
        public const            String    SectionName       = "dnsServer";

        /// <summary>
        /// The port DNS listens on, UDP and TCP, unless another is given.
        /// </summary>
        public static readonly  IPPort    DefaultDNSPort    = IPPort.DNS;

        /// <summary>
        /// The TTL of a record made without one.
        /// </summary>
        public static readonly  TimeSpan  DefaultTimeToLive = TimeSpan.FromHours(1);

        /// <summary>
        /// The keys the "dnsServer" section may carry.
        /// </summary>
        private static readonly String[]  KnownKeys = [
            "listen", "port", "udp", "tcp", "defaultTTL", "serveLinkLocal",
            "forward", "dot", "doh", "rateLimit", "dso", "dnssecKeysDirectory",
            "records", "zones", "ssh", "tsigKeys"
        ];

        #endregion

        #region Properties

        /// <summary>
        /// The address DNS listens on: every address of both families by default.
        /// </summary>
        public IPAddress                      Listen          { get; init; } = IPvXAddress.Any;

        /// <summary>
        /// The port DNS listens on, UDP and TCP.
        /// </summary>
        public IPPort                         Port            { get; init; } = DefaultDNSPort;

        /// <summary>
        /// Whether DNS is answered over UDP.
        /// </summary>
        public Boolean                        UDP             { get; init; } = true;

        /// <summary>
        /// Whether DNS is answered over TCP.
        /// </summary>
        public Boolean                        TCP             { get; init; } = true;

        /// <summary>
        /// The TTL of a record made without one.
        /// </summary>
        public TimeSpan                       DefaultTTL      { get; init; } = DefaultTimeToLive;

        /// <summary>
        /// Whether unicast queries for link-local names (".local." and
        /// link-local reverse domains, RFC 6762 §22.1) are answered from the
        /// server's records and zones rather than with NXDOMAIN.
        /// </summary>
        public Boolean                        ServeLinkLocal  { get; init; } = false;

        /// <summary>
        /// Upstream DNS forwarding for names outside the server's zones and records.
        /// </summary>
        public DNSForwardSettings             Forward         { get; init; } = DNSForwardSettings.Default;

        /// <summary>
        /// DNS over TLS (RFC 7858).
        /// </summary>
        public DNSDoTSettings                 DoT             { get; init; } = DNSDoTSettings.Default;

        /// <summary>
        /// DNS over HTTPS (RFC 8484).
        /// </summary>
        public DNSDoHSettings                 DoH             { get; init; } = DNSDoHSettings.Default;

        /// <summary>
        /// UDP Response Rate Limiting (RRL) and TCP/DoT concurrency limits.
        /// </summary>
        public DNSRateLimitSettings           RateLimit       { get; init; } = DNSRateLimitSettings.Default;

        /// <summary>
        /// DNS Stateful Operations (RFC 8490) and DNS Push Notifications (RFC 8765).
        /// </summary>
        public DNSDSOSettings                 DSO             { get; init; } = DNSDSOSettings.Default;

        /// <summary>
        /// Optional directory where DNSSEC private keys are kept; null uses "dnssec"
        /// beside the configuration file.
        /// </summary>
        public String?                        DNSSECKeysDirectory { get; init; }

        /// <summary>
        /// The resource records answered with, as zone-file lines.
        /// </summary>
        public IReadOnlyList<String>          Records         { get; init; } = [];

        /// <summary>
        /// The zones the name server is authoritative for.
        /// </summary>
        public IReadOnlyList<Zone>            Zones           { get; init; } = [];

        /// <summary>
        /// Whether DNS is answered over SSH as well, as the subsystem
        /// "dns@open.charging.cloud" of the node's SSH server.
        /// </summary>
        public Boolean                        SSHEnabled      { get; init; } = true;

        /// <summary>
        /// The machines that may ask over SSH.
        /// </summary>
        public IReadOnlyList<DNSClientEntry>  SSHClients      { get; init; } = [];

        /// <summary>
        /// The TSIG keys requests may be signed with (RFC 8945).
        /// </summary>
        public IReadOnlyList<TSIGKey>         TSIGKeys        { get; init; } = [];

        /// <summary>
        /// The algorithms of a TSIG key, by the names the section writes them
        /// with: those of RFC 8945 §6 that Hermod signs with.
        /// </summary>
        public static readonly IReadOnlyDictionary<String, DomainName> TSIGAlgorithmNames = new Dictionary<String, DomainName>(StringComparer.OrdinalIgnoreCase) {
            [ "hmac-sha256" ]  = TSIGAlgorithms.HMACSHA256,
            [ "hmac-sha384" ]  = TSIGAlgorithms.HMACSHA384,
            [ "hmac-sha512" ]  = TSIGAlgorithms.HMACSHA512,
            [ "hmac-sha224" ]  = TSIGAlgorithms.HMACSHA224,
            [ "hmac-sha1"   ]  = TSIGAlgorithms.HMACSHA1
        };

        /// <summary>
        /// The minimum secret length in octets of each TSIG algorithm: RFC 8945
        /// §6.2.1 requires at least half the hash output size, and at least 16 octets.
        /// </summary>
        public static Int32 MinimumTSIGSecretLength(DomainName Algorithm)

            => Algorithm.FullName.TrimEnd('.').ToLowerInvariant() switch {
                   "hmac-sha512"  => 32,
                   "hmac-sha384"  => 24,
                   _              => 16
               };

        #endregion


        #region (static) TryParse(JSON, out Settings, out Error)

        /// <summary>
        /// Read the "dnsServer" section; a missing section is every default.
        /// </summary>
        public static Boolean TryParse(JToken?                                      JSON,
                                       [NotNullWhen(true)]  out DNSServerSettings?  Settings,
                                       [NotNullWhen(false)] out String?             Error)
        {

            Settings  = null;
            Error     = null;

            var settings = new DNSServerSettings();

            if (JSON is null || JSON.Type == JTokenType.Null)
            {
                Settings = settings;
                return true;
            }

            if (JSON is not JObject json)
            {
                Error = $"The \"{SectionName}\" section is no JSON object.";
                return false;
            }

            if (!OnlyThese(json, $"The \"{SectionName}\" section", KnownKeys, out Error))
                return false;

            #region listen

            if (json["listen"] is JToken listenToken && listenToken.Type != JTokenType.Null)
            {

                if (listenToken.Type != JTokenType.String ||
                    !TryParseListen(listenToken.Value<String>(), out var listen))
                {
                    Error = $"\"listen\" of the \"{SectionName}\" section is no address to listen on: '{listenToken}'. " +
                             "An IPv4 or IPv6 address (\"0.0.0.0\" for IPv4, \"::\" for IPv6), or \"any\" for both families.";
                    return false;
                }

                settings = settings with { Listen = listen };

            }

            #endregion

            #region port

            if (json["port"] is JToken portToken && portToken.Type != JTokenType.Null)
            {

                if (portToken.Type != JTokenType.Integer ||
                    portToken.Value<Int64>() is < 1 or > UInt16.MaxValue)
                {
                    Error = $"\"port\" of the \"{SectionName}\" section is no port number: '{portToken}'.";
                    return false;
                }

                settings = settings with { Port = IPPort.Parse(portToken.Value<UInt16>()) };

            }

            #endregion

            #region udp / tcp / serveLinkLocal

            foreach (var (key, set) in new (String, Func<DNSServerSettings, Boolean, DNSServerSettings>)[] {
                                           ("udp",             (s, value) => s with { UDP            = value }),
                                           ("tcp",             (s, value) => s with { TCP            = value }),
                                           ("serveLinkLocal",  (s, value) => s with { ServeLinkLocal = value })
                                       })
            {

                if (json[key] is not JToken token || token.Type == JTokenType.Null)
                    continue;

                if (token.Type != JTokenType.Boolean)
                {
                    Error = $"\"{key}\" of the \"{SectionName}\" section is neither true nor false: '{token}'.";
                    return false;
                }

                settings = set(settings, token.Value<Boolean>());

            }

            #endregion

            #region defaultTTL

            if (json["defaultTTL"] is JToken ttlToken && ttlToken.Type != JTokenType.Null)
            {

                if (ttlToken.Type != JTokenType.Integer ||
                    ttlToken.Value<Int64>() is < 0 or > Int32.MaxValue)
                {
                    Error = $"\"defaultTTL\" of the \"{SectionName}\" section is no number of seconds: '{ttlToken}'.";
                    return false;
                }

                settings = settings with { DefaultTTL = TimeSpan.FromSeconds(ttlToken.Value<Int64>()) };

            }

            #endregion

            #region forward

            if (json["forward"] is JToken forwardToken && forwardToken.Type != JTokenType.Null)
            {

                if (!TryParseForward(forwardToken, out var forward, out Error))
                    return false;

                settings = settings with { Forward = forward };

            }

            #endregion

            #region dot

            if (json["dot"] is JToken dotToken && dotToken.Type != JTokenType.Null)
            {

                if (!TryParseDoT(dotToken, out var dot, out Error))
                    return false;

                settings = settings with { DoT = dot };

            }

            #endregion

            #region doh

            if (json["doh"] is JToken dohToken && dohToken.Type != JTokenType.Null)
            {

                if (!TryParseDoH(dohToken, out var doh, out Error))
                    return false;

                settings = settings with { DoH = doh };

            }

            #endregion

            #region rateLimit

            if (json["rateLimit"] is JToken rateLimitToken && rateLimitToken.Type != JTokenType.Null)
            {

                if (!TryParseRateLimit(rateLimitToken, out var rateLimit, out Error))
                    return false;

                settings = settings with { RateLimit = rateLimit };

            }

            #endregion

            #region dso

            if (json["dso"] is JToken dsoToken && dsoToken.Type != JTokenType.Null)
            {

                if (!TryParseDSO(dsoToken, out var dso, out Error))
                    return false;

                settings = settings with { DSO = dso };

            }

            #endregion

            #region dnssecKeysDirectory

            if (json["dnssecKeysDirectory"] is JToken dnssecDirToken && dnssecDirToken.Type != JTokenType.Null)
            {
                if (dnssecDirToken.Type != JTokenType.String || String.IsNullOrWhiteSpace(dnssecDirToken.Value<String>()))
                {
                    Error = $"\"dnssecKeysDirectory\" of the \"{SectionName}\" section must be a non-empty directory path.";
                    return false;
                }
                settings = settings with { DNSSECKeysDirectory = dnssecDirToken.Value<String>()!.Trim() };
            }

            #endregion

            #region records

            if (json["records"] is JToken recordsToken && recordsToken.Type != JTokenType.Null)
            {

                if (recordsToken is not JArray recordsArray ||
                    recordsArray.Any(record => record.Type != JTokenType.String))
                {
                    Error = $"\"records\" of the \"{SectionName}\" section is no list of zone-file lines.";
                    return false;
                }

                settings = settings with { Records = [ .. recordsArray.Select(record => record.Value<String>()!) ] };

            }

            #endregion

            #region zones

            if (json["zones"] is JToken zonesToken && zonesToken.Type != JTokenType.Null)
            {

                if (zonesToken is not JArray zonesArray)
                {
                    Error = $"\"zones\" of the \"{SectionName}\" section is no list of zones.";
                    return false;
                }

                var zones = new List<Zone>();
                var now   = DateTimeOffset.UtcNow;

                foreach (var zoneToken in zonesArray)
                {

                    if (!Zone.TryParse(zoneToken, now, out var zone, out var zoneError))
                    {
                        Error = $"\"zones\" of the \"{SectionName}\" section: {zoneError}";
                        return false;
                    }

                    zones.Add(zone);

                }

                settings = settings with { Zones = zones };

            }

            #endregion

            #region ssh

            if (json["ssh"] is JToken sshToken && sshToken.Type != JTokenType.Null)
            {

                if (sshToken is not JObject ssh)
                {
                    Error = $"\"ssh\" of the \"{SectionName}\" section is no JSON object.";
                    return false;
                }

                if (!OnlyThese(ssh, $"\"ssh\" of the \"{SectionName}\" section", [ "enabled", "clients" ], out Error))
                    return false;

                if (ssh["enabled"] is JToken enabledToken && enabledToken.Type is not (JTokenType.Null or JTokenType.Boolean))
                {
                    Error = $"\"ssh\".\"enabled\" of the \"{SectionName}\" section is neither true nor false: '{enabledToken}'.";
                    return false;
                }

                var enabled  = ssh.Value<Boolean?>("enabled") ?? true;
                var clients  = new List<DNSClientEntry>();

                if (ssh["clients"] is JToken clientsToken && clientsToken.Type != JTokenType.Null)
                {

                    if (clientsToken is not JArray clientsArray)
                    {
                        Error = $"\"ssh\".\"clients\" of the \"{SectionName}\" section is a list of {{ \"name\", \"keys\" }}.";
                        return false;
                    }

                    foreach (var clientToken in clientsArray)
                    {

                        if (!TryParseClient(clientToken, out var client, out Error))
                            return false;

                        if (clients.Any(known => String.Equals(known.Name, client.Name, StringComparison.OrdinalIgnoreCase)))
                        {
                            Error = $"The DNS client '{client.Name}' is listed twice in \"ssh\".\"clients\" of the \"{SectionName}\" section.";
                            return false;
                        }

                        clients.Add(client);

                    }

                }

                settings = settings with {
                               SSHEnabled  = enabled,
                               SSHClients  = clients
                           };

            }

            #endregion

            #region tsigKeys

            if (json["tsigKeys"] is JToken keysToken && keysToken.Type != JTokenType.Null)
            {

                if (keysToken is not JArray keysArray)
                {
                    Error = $"\"tsigKeys\" of the \"{SectionName}\" section is a list of {{ \"name\", \"algorithm\", \"secret\" }}.";
                    return false;
                }

                var keys = new List<TSIGKey>();

                foreach (var keyToken in keysArray)
                {

                    if (!TryParseTSIGKey(keyToken, out var key, out Error))
                        return false;

                    if (keys.Any(known => ResourceRecords.Normalized(known.Name.FullName) == ResourceRecords.Normalized(key.Name.FullName)))
                    {
                        Error = $"The TSIG key {key.Name.FullName} is listed twice in \"tsigKeys\" of the \"{SectionName}\" section.";
                        return false;
                    }

                    keys.Add(key);

                }

                settings = settings with { TSIGKeys = keys };

            }

            // A zone transferred by a key there is not would be transferred by
            // nobody that way, and say nothing of why.
            foreach (var zone in settings.Zones)
            {

                foreach (var transferKey in zone.TransferKeys)
                    if (!settings.TSIGKeys.Any(key => ResourceRecords.Normalized(key.Name.FullName) == ResourceRecords.Normalized(transferKey.FullName)))
                    {
                        Error = $"The zone {zone.Name.FullName} is transferred by the TSIG key {transferKey.FullName}, which is not among the \"tsigKeys\" of the \"{SectionName}\" section.";
                        return false;
                    }

                if (zone.PrimaryKey is DomainName primaryKey &&
                    !settings.TSIGKeys.Any(key => ResourceRecords.Normalized(key.Name.FullName) == ResourceRecords.Normalized(primaryKey.FullName)))
                {
                    Error = $"The secondary zone {zone.Name.FullName} uses the primary TSIG key {primaryKey.FullName}, which is not among the \"tsigKeys\" of the \"{SectionName}\" section.";
                    return false;
                }

            }

            #endregion

            if (!settings.UDP && !settings.TCP && !settings.DoT.Enabled && !settings.DoH.Enabled)
            {
                Error = $"The \"{SectionName}\" section switches off both UDP and TCP (with neither DoT nor DoH enabled): DNS would be answered nowhere.";
                return false;
            }

            Settings = settings;
            return true;

        }

        #endregion

        #region (static) TryParseForward(JSON, out Forward, out Error)

        public static Boolean TryParseForward(JToken?                                       JSON,
                                              [NotNullWhen(true)]  out DNSForwardSettings?  Forward,
                                              [NotNullWhen(false)] out String?              Error)
        {

            Forward = null;
            Error   = null;

            if (JSON is JValue { Type: JTokenType.Boolean } boolean)
            {
                Forward = new DNSForwardSettings(boolean.Value<Boolean>());
                return true;
            }

            if (JSON is not JObject json)
            {
                Error = $"\"forward\" of the \"{SectionName}\" section is no JSON object {{ \"enabled\", \"timeout\"? }} or boolean.";
                return false;
            }

            if (!OnlyThese(json, $"\"forward\" of the \"{SectionName}\" section", [ "enabled", "timeout" ], out Error))
                return false;

            var enabled = false;

            if (json["enabled"] is JToken enabledToken && enabledToken.Type != JTokenType.Null)
            {

                if (enabledToken.Type != JTokenType.Boolean)
                {
                    Error = $"\"forward\".\"enabled\" of the \"{SectionName}\" section is neither true nor false: '{enabledToken}'.";
                    return false;
                }

                enabled = enabledToken.Value<Boolean>();

            }

            TimeSpan? timeout = null;

            if (json["timeout"] is JToken timeoutToken && timeoutToken.Type != JTokenType.Null)
            {

                if (timeoutToken.Type != JTokenType.Integer ||
                    timeoutToken.Value<Int64>() is < 1 or > 120)
                {
                    Error = $"\"forward\".\"timeout\" of the \"{SectionName}\" section is no number of seconds from 1 to 120: '{timeoutToken}'.";
                    return false;
                }

                timeout = TimeSpan.FromSeconds(timeoutToken.Value<Int64>());

            }

            Forward = new DNSForwardSettings(enabled, timeout);
            return true;

        }

        public static Boolean TryParseRateLimit(JToken?                                         JSON,
                                                [NotNullWhen(true)]  out DNSRateLimitSettings?  RateLimit,
                                                [NotNullWhen(false)] out String?                Error)
        {

            RateLimit = null;
            Error     = null;

            var where = $"\"rateLimit\" of the \"{SectionName}\" section";

            if (JSON is JValue { Type: JTokenType.Boolean } boolean)
            {
                RateLimit = new DNSRateLimitSettings(Enabled: boolean.Value<Boolean>());
                return true;
            }

            if (JSON is not JObject json)
            {
                Error = $"{where} is no JSON object.";
                return false;
            }

            if (!OnlyThese(json, where, [ "enabled", "responsesPerSecond", "windowSeconds", "slip", "ipv4PrefixLength", "ipv6PrefixLength", "maxTCPConnections" ], out Error))
                return false;

            var current = DNSRateLimitSettings.Default;

            if (json["enabled"] is JToken enabledToken && enabledToken.Type != JTokenType.Null)
            {
                if (enabledToken.Type != JTokenType.Boolean)
                {
                    Error = $"\"rateLimit\".\"enabled\" of the \"{SectionName}\" section is neither true nor false: '{enabledToken}'.";
                    return false;
                }
                current = current with { Enabled = enabledToken.Value<Boolean>() };
            }

            if (json["responsesPerSecond"] is JToken rpsToken && rpsToken.Type != JTokenType.Null)
            {
                if (rpsToken.Type != JTokenType.Integer || rpsToken.Value<Int64>() is < 1 or > 1000000)
                {
                    Error = $"\"rateLimit\".\"responsesPerSecond\" of the \"{SectionName}\" section is no number from 1 to 1000000: '{rpsToken}'.";
                    return false;
                }
                current = current with { ResponsesPerSecond = rpsToken.Value<Int32>() };
            }

            if (json["windowSeconds"] is JToken windowToken && windowToken.Type != JTokenType.Null)
            {
                if (windowToken.Type != JTokenType.Integer || windowToken.Value<Int64>() is < 1 or > 60)
                {
                    Error = $"\"rateLimit\".\"windowSeconds\" of the \"{SectionName}\" section is no number of seconds from 1 to 60: '{windowToken}'.";
                    return false;
                }
                current = current with { WindowSeconds = windowToken.Value<Int32>() };
            }

            if (json["slip"] is JToken slipToken && slipToken.Type != JTokenType.Null)
            {
                if (slipToken.Type != JTokenType.Integer || slipToken.Value<Int64>() is < 0 or > 1000)
                {
                    Error = $"\"rateLimit\".\"slip\" of the \"{SectionName}\" section is no number from 0 to 1000: '{slipToken}'.";
                    return false;
                }
                current = current with { Slip = slipToken.Value<Int32>() };
            }

            if (json["ipv4PrefixLength"] is JToken v4Token && v4Token.Type != JTokenType.Null)
            {
                if (v4Token.Type != JTokenType.Integer || v4Token.Value<Int64>() is < 0 or > 32)
                {
                    Error = $"\"rateLimit\".\"ipv4PrefixLength\" of the \"{SectionName}\" section is no prefix length from 0 to 32: '{v4Token}'.";
                    return false;
                }
                current = current with { IPv4PrefixLength = v4Token.Value<Int32>() };
            }

            if (json["ipv6PrefixLength"] is JToken v6Token && v6Token.Type != JTokenType.Null)
            {
                if (v6Token.Type != JTokenType.Integer || v6Token.Value<Int64>() is < 0 or > 128)
                {
                    Error = $"\"rateLimit\".\"ipv6PrefixLength\" of the \"{SectionName}\" section is no prefix length from 0 to 128: '{v6Token}'.";
                    return false;
                }
                current = current with { IPv6PrefixLength = v6Token.Value<Int32>() };
            }

            if (json["maxTCPConnections"] is JToken tcpToken && tcpToken.Type != JTokenType.Null)
            {
                if (tcpToken.Type != JTokenType.Integer || tcpToken.Value<Int64>() is < 0 or > 65535)
                {
                    Error = $"\"rateLimit\".\"maxTCPConnections\" of the \"{SectionName}\" section is no number from 0 to 65535: '{tcpToken}'.";
                    return false;
                }
                current = current with { MaxTCPConnections = tcpToken.Value<Int32>() };
            }

            RateLimit = current;
            return true;

        }

        public static Boolean TryParseDSO(JToken?                                   JSON,
                                          [NotNullWhen(true)]  out DNSDSOSettings?  DSO,
                                          [NotNullWhen(false)] out String?          Error)
        {

            DSO   = null;
            Error = null;

            var where = $"\"dso\" of the \"{SectionName}\" section";

            if (JSON is JValue { Type: JTokenType.Boolean } boolean)
            {
                DSO = DNSDSOSettings.Default with { Enabled = boolean.Value<Boolean>() };
                return true;
            }

            if (JSON is not JObject json)
            {
                Error = $"{where} is no JSON object.";
                return false;
            }

            if (!OnlyThese(json, where, [ "enabled", "inactivityTimeout", "keepaliveInterval", "push", "pushOverTCP", "pushProxy", "maxSubscriptionsPerClient", "maxQueuedChanges" ], out Error))
                return false;

            var current = DNSDSOSettings.Default;

            if (json["enabled"] is JToken enabledToken && enabledToken.Type != JTokenType.Null)
            {
                if (enabledToken.Type != JTokenType.Boolean)
                {
                    Error = $"\"dso\".\"enabled\" of the \"{SectionName}\" section is neither true nor false: '{enabledToken}'.";
                    return false;
                }
                current = current with { Enabled = enabledToken.Value<Boolean>() };
            }

            if (json["inactivityTimeout"] is JToken inactivityToken && inactivityToken.Type != JTokenType.Null)
            {
                if (!TryParseDSOTimeout(inactivityToken, AllowZero: true, MinimumSeconds: 0, out var inactivity))
                {
                    Error = $"\"dso\".\"inactivityTimeout\" of the \"{SectionName}\" section is no non-negative duration (e.g. 15, \"15s\", or \"infinite\"): '{inactivityToken}'.";
                    return false;
                }
                current = current with { InactivityTimeout = inactivity };
            }

            if (json["keepaliveInterval"] is JToken keepaliveToken && keepaliveToken.Type != JTokenType.Null)
            {
                if (!TryParseDSOTimeout(keepaliveToken, AllowZero: false, MinimumSeconds: 10, out var keepalive))
                {
                    Error = $"\"dso\".\"keepaliveInterval\" of the \"{SectionName}\" section must be at least 10 seconds (RFC 8490 §6.5.2) or \"infinite\": '{keepaliveToken}'.";
                    return false;
                }
                current = current with { KeepaliveInterval = keepalive };
            }

            if (json["push"] is JToken pushToken && pushToken.Type != JTokenType.Null)
            {
                if (pushToken.Type != JTokenType.Boolean)
                {
                    Error = $"\"dso\".\"push\" of the \"{SectionName}\" section is neither true nor false: '{pushToken}'.";
                    return false;
                }
                current = current with { Push = pushToken.Value<Boolean>() };
            }

            if (json["pushOverTCP"] is JToken pushTcpToken && pushTcpToken.Type != JTokenType.Null)
            {
                if (pushTcpToken.Type != JTokenType.Boolean)
                {
                    Error = $"\"dso\".\"pushOverTCP\" of the \"{SectionName}\" section is neither true nor false: '{pushTcpToken}'.";
                    return false;
                }
                current = current with { PushOverTCP = pushTcpToken.Value<Boolean>() };
            }

            if (json["pushProxy"] is JToken pushProxyToken && pushProxyToken.Type != JTokenType.Null)
            {
                if (pushProxyToken.Type != JTokenType.Boolean)
                {
                    Error = $"\"dso\".\"pushProxy\" of the \"{SectionName}\" section is neither true nor false: '{pushProxyToken}'.";
                    return false;
                }
                current = current with { PushProxy = pushProxyToken.Value<Boolean>() };
            }

            if (json["maxSubscriptionsPerClient"] is JToken maxSubsToken)
            {
                if (maxSubsToken.Type == JTokenType.Null)
                    current = current with { MaxSubscriptionsPerClient = null };
                else if (maxSubsToken.Type != JTokenType.Integer || maxSubsToken.Value<Int64>() is < 0 or > 100_000)
                {
                    Error = $"\"dso\".\"maxSubscriptionsPerClient\" of the \"{SectionName}\" section is no number from 0 to 100000: '{maxSubsToken}'.";
                    return false;
                }
                else
                {
                    var val = maxSubsToken.Value<Int32>();
                    current = current with { MaxSubscriptionsPerClient = val == 0 ? null : val };
                }
            }

            if (json["maxQueuedChanges"] is JToken maxQueueToken && maxQueueToken.Type != JTokenType.Null)
            {
                if (maxQueueToken.Type != JTokenType.Integer || maxQueueToken.Value<Int64>() is < 1 or > 1_000_000)
                {
                    Error = $"\"dso\".\"maxQueuedChanges\" of the \"{SectionName}\" section is no number from 1 to 1000000: '{maxQueueToken}'.";
                    return false;
                }
                current = current with { MaxQueuedChanges = maxQueueToken.Value<Int32>() };
            }

            DSO = current;
            return true;

        }

        private static Boolean TryParseDSOTimeout(JToken        Token,
                                                  Boolean       AllowZero,
                                                  Int64         MinimumSeconds,
                                                  out TimeSpan  Result)
        {

            Result = TimeSpan.Zero;

            if (Token.Type == JTokenType.String)
            {

                var text = Token.Value<String>()!.Trim();

                if (text.Equals("infinite", StringComparison.OrdinalIgnoreCase) ||
                    text.Equals("none",     StringComparison.OrdinalIgnoreCase))
                {
                    Result = Timeout.InfiniteTimeSpan;
                    return true;
                }

                if (!TryParseTTL(text, out var parsed))
                    return false;

                var secs = (Int64) parsed.TotalSeconds;

                if (secs < MinimumSeconds || (!AllowZero && secs == 0) || secs > 86_400)
                    return false;

                Result = parsed;
                return true;

            }

            if (Token.Type == JTokenType.Integer)
            {

                var secs = Token.Value<Int64>();

                if (secs < MinimumSeconds || (!AllowZero && secs == 0) || secs > 86_400)
                    return false;

                Result = TimeSpan.FromSeconds(secs);
                return true;

            }

            return false;

        }

        #endregion

        #region (static) TryParseDoT(JSON, out DoT, out Error) / TryParseDoH(JSON, out DoH, out Error)

        public static Boolean TryParseDoT(JToken?                                   JSON,
                                          [NotNullWhen(true)]  out DNSDoTSettings?  DoT,
                                          [NotNullWhen(false)] out String?          Error)
        {

            DoT   = null;
            Error = null;

            var where = $"\"dot\" of the \"{SectionName}\" section";

            if (JSON is not JObject json)
            {
                Error = $"{where} is no JSON object.";
                return false;
            }

            if (!OnlyThese(json, where, [ "enabled", "port", "certificate" ], out Error))
                return false;

            var enabled = false;

            if (json["enabled"] is JToken enabledToken && enabledToken.Type != JTokenType.Null)
            {

                if (enabledToken.Type != JTokenType.Boolean)
                {
                    Error = $"\"dot\".\"enabled\" of the \"{SectionName}\" section is neither true nor false: '{enabledToken}'.";
                    return false;
                }

                enabled = enabledToken.Value<Boolean>();

            }

            IPPort? port = null;

            if (json["port"] is JToken portToken && portToken.Type != JTokenType.Null)
            {

                if (portToken.Type != JTokenType.Integer ||
                    portToken.Value<Int64>() is < 1 or > UInt16.MaxValue)
                {
                    Error = $"\"dot\".\"port\" of the \"{SectionName}\" section is no port number: '{portToken}'.";
                    return false;
                }

                port = IPPort.Parse(portToken.Value<UInt16>());

            }

            if (!TryParseCertificateSource(json["certificate"], "\"dot\".\"certificate\"", out var certificate, out Error))
                return false;

            DoT = new DNSDoTSettings(enabled, port, certificate);
            return true;

        }

        public static Boolean TryParseDoH(JToken?                                   JSON,
                                          [NotNullWhen(true)]  out DNSDoHSettings?  DoH,
                                          [NotNullWhen(false)] out String?          Error)
        {

            DoH   = null;
            Error = null;

            var where = $"\"doh\" of the \"{SectionName}\" section";

            if (JSON is not JObject json)
            {
                Error = $"{where} is no JSON object.";
                return false;
            }

            if (!OnlyThese(json, where, [ "enabled", "port", "path", "http2", "http1Port", "certificate" ], out Error))
                return false;

            var enabled = false;

            if (json["enabled"] is JToken enabledToken && enabledToken.Type != JTokenType.Null)
            {

                if (enabledToken.Type != JTokenType.Boolean)
                {
                    Error = $"\"doh\".\"enabled\" of the \"{SectionName}\" section is neither true nor false: '{enabledToken}'.";
                    return false;
                }

                enabled = enabledToken.Value<Boolean>();

            }

            IPPort? port = null;

            if (json["port"] is JToken portToken && portToken.Type != JTokenType.Null)
            {

                if (portToken.Type != JTokenType.Integer ||
                    portToken.Value<Int64>() is < 1 or > UInt16.MaxValue)
                {
                    Error = $"\"doh\".\"port\" of the \"{SectionName}\" section is no port number: '{portToken}'.";
                    return false;
                }

                port = IPPort.Parse(portToken.Value<UInt16>());

            }

            var http2 = true;

            if (json["http2"] is JToken http2Token && http2Token.Type != JTokenType.Null)
            {

                if (http2Token.Type != JTokenType.Boolean)
                {
                    Error = $"\"doh\".\"http2\" of the \"{SectionName}\" section is neither true nor false: '{http2Token}'.";
                    return false;
                }

                http2 = http2Token.Value<Boolean>();

            }

            IPPort? http1Port = null;

            if (json["http1Port"] is JToken http1PortToken && http1PortToken.Type != JTokenType.Null)
            {

                if (http1PortToken.Type != JTokenType.Integer ||
                    http1PortToken.Value<Int64>() is < 1 or > UInt16.MaxValue)
                {
                    Error = $"\"doh\".\"http1Port\" of the \"{SectionName}\" section is no port number: '{http1PortToken}'.";
                    return false;
                }

                http1Port = IPPort.Parse(http1PortToken.Value<UInt16>());

            }

            HTTPPath? path = null;

            if (json["path"] is JToken pathToken && pathToken.Type != JTokenType.Null)
            {

                if (pathToken.Type != JTokenType.String ||
                    !TryParseDoHPath(pathToken.Value<String>(), out var parsedPath))
                {
                    Error = $"\"doh\".\"path\" of the \"{SectionName}\" section is no HTTP path starting with '/': '{pathToken}'.";
                    return false;
                }

                path = parsedPath;

            }

            if (!TryParseCertificateSource(json["certificate"], "\"doh\".\"certificate\"", out var certificate, out Error))
                return false;

            var candidate = new DNSDoHSettings(enabled, port, path, http2, http1Port, certificate);

            if (candidate.HTTP2 &&
                candidate.HTTP1Port is IPPort extraPort &&
                extraPort == candidate.EffectivePort &&
                extraPort != IPPort.Zero)
            {
                Error = $"\"doh\".\"http1Port\" cannot share port {extraPort} with \"doh\".\"port\" (when \"http2\" is true, the main port serves HTTP/1.1 via ALPN already).";
                return false;
            }

            DoH = candidate;
            return true;

        }

        public static Boolean TryParseDoHPath(String?                               Text,
                                              [NotNullWhen(true)] out HTTPPath?     Path)
        {

            Path = null;

            var text = Text?.Trim() ?? "";

            if (text.Length == 0 || !text.StartsWith('/') || text.Contains(' ') || text.Contains('?') || text.Contains('#'))
                return false;

            if (!HTTPPath.TryParse(text, out var parsed))
                return false;

            Path = parsed;
            return true;

        }

        public static Boolean TryParseCertificateSource(JToken?                                JSON,
                                                        String                                 Where,
                                                        out WebCertificateSource?              Certificate,
                                                        [NotNullWhen(false)] out String?       Error)
        {

            Certificate = null;
            Error       = null;

            if (JSON is null || JSON.Type == JTokenType.Null)
                return true;

            if (JSON is JValue { Type: JTokenType.String } text)
            {

                if (!String.Equals(text.Value<String>()?.Trim(), WebTLSConfiguration.StoreText, StringComparison.OrdinalIgnoreCase))
                {
                    Error = $"{Where} of the \"{SectionName}\" section is '{text.Value<String>()}', and may be \"{WebTLSConfiguration.StoreText}\" or {{ \"fullchain\": \"<file>\", \"privateKey\"?: \"<file>\" }}.";
                    return false;
                }

                Certificate = WebCertificateSource.Store;
                return true;

            }

            if (JSON is JObject files)
            {

                if (!OnlyThese(files, $"{Where} of the \"{SectionName}\" section", [ "fullchain", "privateKey" ], out Error))
                    return false;

                var fullChain = files["fullchain"]?.Type == JTokenType.String
                                    ? files.Value<String>("fullchain")!.Trim()
                                    : "";

                if (fullChain.Length == 0)
                {
                    Error = $"{Where}.\"fullchain\" of the \"{SectionName}\" section is missing: the PEM file with the certificate and its intermediates.";
                    return false;
                }

                String? privateKey = null;

                if (files["privateKey"] is JToken keyToken && keyToken.Type != JTokenType.Null)
                {

                    if (keyToken.Type != JTokenType.String || String.IsNullOrWhiteSpace(keyToken.Value<String>()))
                    {
                        Error = $"{Where}.\"privateKey\" of the \"{SectionName}\" section is no file path.";
                        return false;
                    }

                    privateKey = keyToken.Value<String>()!.Trim();

                }

                Certificate = new WebCertificateSource(fullChain, privateKey);
                return true;

            }

            Error = $"{Where} of the \"{SectionName}\" section may be \"{WebTLSConfiguration.StoreText}\" or {{ \"fullchain\": \"<file>\", \"privateKey\"?: \"<file>\" }}.";
            return false;

        }

        /// <summary>
        /// Parse a CLI certificate switch value: "store", "<fullchain.pem>", or
        /// "<fullchain.pem>,<privkey.pem>".
        /// </summary>
        public static Boolean TryParseCertificateArgument(String?                                     Text,
                                                          [NotNullWhen(true)] out WebCertificateSource? Source)
        {

            Source = null;

            var text = Text?.Trim() ?? "";

            if (text.Length == 0)
                return false;

            if (String.Equals(text, WebTLSConfiguration.StoreText, StringComparison.OrdinalIgnoreCase))
            {
                Source = WebCertificateSource.Store;
                return true;
            }

            var comma = text.IndexOf(',');

            if (comma < 0)
            {
                Source = new WebCertificateSource(text);
                return true;
            }

            var fullChain   = text[..comma].Trim();
            var privateKey  = text[(comma + 1)..].Trim();

            if (fullChain.Length == 0 || privateKey.Length == 0)
                return false;

            Source = new WebCertificateSource(fullChain, privateKey);
            return true;

        }

        #endregion

        #region (static) TryParseClient(JSON, out Client, out Error)

        /// <summary>
        /// One DNS client: { "name": "cs001", "keys": [ "ssh-ed25519 AAAA..." ], "enabled": true }.
        /// </summary>
        public static Boolean TryParseClient(JToken?                                  JSON,
                                             [NotNullWhen(true)]  out DNSClientEntry? Client,
                                             [NotNullWhen(false)] out String?         Error)
        {

            Client = null;

            if (JSON is not JObject json)
            {
                Error = $"An entry of \"ssh\".\"clients\" of the \"{SectionName}\" section is no JSON object.";
                return false;
            }

            if (!OnlyThese(json, $"An entry of \"ssh\".\"clients\" of the \"{SectionName}\" section", [ "name", "keys", "enabled" ], out Error))
                return false;

            var name = json["name"]?.Type == JTokenType.String
                           ? json.Value<String>("name")!.Trim()
                           : "";

            if (!IsClientName(name))
            {
                Error = $"'{name}' can not name a DNS client: letters, digits and . _ @ + -, not beginning with a dot, at most 128 characters.";
                return false;
            }

            var keys = new List<String>();

            if (json["keys"] is JArray keysArray)
            {
                foreach (var keyToken in keysArray)
                {

                    var line = keyToken.Type == JTokenType.String
                                   ? keyToken.Value<String>()!.Trim()
                                   : "";

                    if (!IsAuthorizedKeyLine(line, out var why))
                    {
                        Error = $"A key of the DNS client '{name}' is no authorized_keys line: {why}";
                        return false;
                    }

                    if (!keys.Contains(line))
                        keys.Add(line);

                }
            }

            else if (json["keys"] is JToken other && other.Type != JTokenType.Null)
            {
                Error = $"\"keys\" of the DNS client '{name}' is a list of authorized_keys lines.";
                return false;
            }

            if (json["enabled"] is JToken enabledToken && enabledToken.Type is not (JTokenType.Null or JTokenType.Boolean))
            {
                Error = $"\"enabled\" of the DNS client '{name}' is neither true nor false: '{enabledToken}'.";
                return false;
            }

            Client = new DNSClientEntry(
                         name,
                         keys,
                         json.Value<Boolean?>("enabled") ?? true
                     );

            Error = null;
            return true;

        }

        #endregion

        #region (static) IsClientName(Name) / IsAuthorizedKeyLine(Line, out Why)

        /// <summary>
        /// What a login name of a DNS client may be: what the node's accounts
        /// may be called.
        /// </summary>
        public static Boolean IsClientName(String Name)

            => protocols.WWCP.Node.SecureShell.AuthorizedKeysStore.IsAccountName(Name);

        /// <summary>
        /// Whether the line is one authorized_keys line Hermod can hold a key to:
        /// a client's own key, or with cert-authority the key of an SSH CA whose
        /// user certificates let the client in.
        /// </summary>
        public static Boolean IsAuthorizedKeyLine(String                            Line,
                                                  [NotNullWhen(false)] out String?  Why)
        {

            if (Line.Length == 0 || Line.Contains('\n'))
            {
                Why = "it is empty, or more than one line.";
                return false;
            }

            if (!org.GraphDefined.Vanaheimr.Hermod.SSH.AuthorizedKeysFile.TryParseLine(Line, out var entry) || entry is null)
            {
                Why = $"'{(Line.Length > 40 ? Line[..40] + "..." : Line)}' could not be read as one.";
                return false;
            }

            Why = null;
            return true;

        }

        #endregion

        #region (static) TryParseTSIGKey(JSON, out Key, out Error)

        /// <summary>
        /// One TSIG key: { "name": "ns2-transfer.", "algorithm": "hmac-sha256", "secret": "base64..." } -
        /// the algorithm hmac-sha256 where none is given, the secret as tsig-keygen and dnssec-keygen
        /// write it.
        /// </summary>
        public static Boolean TryParseTSIGKey(JToken?                                   JSON,
                                              [NotNullWhen(true)]  out TSIGKey?         Key,
                                              [NotNullWhen(false)] out String?          Error)
        {

            Key = null;

            if (JSON is not JObject json ||
                json["name"]?.Type != JTokenType.String ||
                !ResourceRecords.TryParseName(json.Value<String>("name")!, out var name, out _))
            {
                Error = $"An entry of \"tsigKeys\" of the \"{SectionName}\" section is no {{ \"name\", \"algorithm\", \"secret\" }} with a name: '{JSON?.ToString(Newtonsoft.Json.Formatting.None)}'.";
                return false;
            }

            if (!OnlyThese(json, $"The TSIG key {name.FullName} of \"tsigKeys\"", [ "name", "algorithm", "secret" ], out Error))
                return false;

            var algorithmText = json["algorithm"]?.Type == JTokenType.String
                                    ? json.Value<String>("algorithm")!.Trim().TrimEnd('.')
                                    : "hmac-sha256";

            if (!TSIGAlgorithmNames.TryGetValue(algorithmText, out var algorithm))
            {
                Error = $"The TSIG key {name.FullName} has the algorithm '{algorithmText}', which is none of {String.Join(", ", TSIGAlgorithmNames.Keys)}.";
                return false;
            }

            Byte[] secret;

            try
            {
                secret = Convert.FromBase64String(json["secret"]?.Type == JTokenType.String ? json.Value<String>("secret")!.Trim() : "");
            }
            catch (FormatException)
            {
                secret = [];
            }

            // RFC 8945 §6.2.1: a key MUST be at least half the output size of its
            // hash function (and at least 16 octets).
            var minOctets = MinimumTSIGSecretLength(algorithm);

            if (secret.Length < minOctets)
            {
                Error = $"The TSIG key {name.FullName} has no \"secret\", in Base64, of at least {minOctets} octets - 'tsig-keygen {name.FullName.TrimEnd('.')}' makes one.";
                return false;
            }

            Key   = new TSIGKey(name, secret, algorithm);
            Error = null;
            return true;

        }

        #endregion

        #region (static) TryParseListen(Text, out Address)

        /// <summary>
        /// An IPv4 or IPv6 address ("0.0.0.0" for IPv4, "::" for IPv6), or "any"
        /// for every address of both families.
        /// </summary>
        public static Boolean TryParseListen(String?         Text,
                                             out IPAddress   Address)
        {

            Address = default;

            var text = Text?.Trim() ?? "";

            if (text.Equals("any", StringComparison.OrdinalIgnoreCase))
            {
                Address = IPvXAddress.Any;
                return true;
            }

            return org.GraphDefined.Vanaheimr.Hermod.IPAddress.TryParse(text, out Address);

        }

        #endregion

        #region (static) TryParseTTL(Text, out TTL)

        /// <summary>
        /// A TTL as somebody types it: a number of seconds, or one with s, m, h
        /// or d after it - "3600", "60m", "1h", "1d".
        /// </summary>
        public static Boolean TryParseTTL(String Text, out TimeSpan TTL)
        {

            TTL = TimeSpan.Zero;

            var text = Text.Trim().ToLowerInvariant();

            if (text.Length == 0)
                return false;

            var factor = text[^1] switch {
                             's' => 1L,
                             'm' => 60L,
                             'h' => 3600L,
                             'd' => 86400L,
                             _   => 0L
                         };

            if (factor > 0)
                text = text[..^1];
            else
                factor = 1;

            if (!Int64.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var number) ||
                number > Int32.MaxValue)
                return false;

            var seconds = number * factor;

            // RFC 2181 §8: a TTL is an unsigned 31-bit number.
            if (seconds is < 0 or > Int32.MaxValue)
                return false;

            TTL = TimeSpan.FromSeconds(seconds);
            return true;

        }

        #endregion

        #region (static) TextOf(Address) / OnlyThese(JSON, Where, Allowed, out Error)

        /// <summary>
        /// The address as the section writes it: "any", or the address.
        /// </summary>
        public static String TextOf(IPAddress Address)

            => Address is IPvXAddress
                   ? "any"
                   : Address.ToDotNet().ToString();

        private static Boolean OnlyThese(JObject                           JSON,
                                         String                            Where,
                                         IReadOnlyList<String>             Allowed,
                                         [NotNullWhen(false)] out String?  Error)
        {

            Error = null;

            foreach (var property in JSON.Properties())
                if (!Allowed.Contains(property.Name, StringComparer.Ordinal))
                {
                    Error = $"{Where} has an unknown key \"{property.Name}\" (expected one of {String.Join(", ", Allowed.Select(key => $"\"{key}\""))}).";
                    return false;
                }

            return true;

        }

        #endregion

        #region ToJSON()

        /// <summary>
        /// The section as it is written.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject(
                           new JProperty("listen",          TextOf(Listen)),
                           new JProperty("port",            Port.ToUInt16()),
                           new JProperty("udp",             UDP),
                           new JProperty("tcp",             TCP),
                           new JProperty("defaultTTL",      (Int64) DefaultTTL.TotalSeconds),
                           new JProperty("serveLinkLocal",  ServeLinkLocal),
                           new JProperty("forward",         Forward.ToJSON()),
                           new JProperty("dot",             DoT.ToJSON()),
                           new JProperty("doh",             DoH.ToJSON()),
                           new JProperty("rateLimit",       RateLimit.ToJSON()),
                           new JProperty("dso",             DSO.ToJSON()),
                           new JProperty("records",         new JArray(Records)),
                           new JProperty("zones",           new JArray(Zones.Select(zone => zone.ToJSON(IncludeSyncedRecords: false)))),
                           new JProperty("ssh",             SSHToJSON()),
                           // The secrets stay in the file: what is said of a key is its name and algorithm.
                           new JProperty("tsigKeys",        new JArray(TSIGKeys.Select(key => new JObject(
                                                                new JProperty("name",       key.Name.FullName),
                                                                new JProperty("algorithm",  key.Algorithm.FullName.TrimEnd('.'))
                                                            ))))
                       );

            if (!String.IsNullOrWhiteSpace(DNSSECKeysDirectory))
                json.Add(new JProperty("dnssecKeysDirectory", DNSSECKeysDirectory));

            return json;

        }

        /// <summary>
        /// The "ssh" of the section: whether DNS is answered over SSH, and to whom.
        /// </summary>
        public JObject SSHToJSON()

            => new (
                   new JProperty("enabled",  SSHEnabled),
                   new JProperty("clients",  new JArray(SSHClients.Select(client => client.ToJSON())))
               );

        #endregion

    }

}
