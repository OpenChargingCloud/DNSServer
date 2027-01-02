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
using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace cloud.charging.open.DNSServer
{

    /// <summary>
    /// A zone the name server is authoritative for: a name, and everything
    /// below it. Its SOA and NS records are made by the server - they are not
    /// written among the records.
    /// </summary>
    /// <remarks>
    /// <code>
    /// "zones": [ {
    ///     "name":         "example.org.",
    ///     "nameServers":  [ "ns.example.org." ],
    ///     "hostmaster":   "hostmaster@example.org",
    ///     "serial":       2026112500,
    ///     "refresh":      86400,
    ///     "retry":        7200,
    ///     "expire":       1209600,
    ///     "minimum":      3600,
    ///     "transfer":     [ "192.0.2.53", "2001:db8:53::/48" ],
    ///     "transferKeys": [ "ns2-transfer." ],
    ///     "notify":       [ "192.0.2.53", "[2001:db8:53::1]:5353" ]
    /// } ]
    /// </code>
    /// <para>
    /// Only "name" is needed. The name servers are "ns." and the zone, the
    /// hostmaster is "hostmaster@" and the zone (RFC 2142 §7), and the timers
    /// are those RFC 1912 §2.2 suggests - with an hour as the negative TTL, as
    /// RFC 2308 §5 does.
    /// </para>
    /// <para>
    /// The serial is the date and a number of the day, YYYYMMDDnn (RFC 1912
    /// §2.2), counted on by every change of a record in the zone, and written
    /// with it: a resolver or a secondary sees a change by a greater serial.
    /// </para>
    /// <para>
    /// "transfer" are the addresses and prefixes the zone may be transferred
    /// to (AXFR, RFC 5936; IXFR, RFC 1995) - its secondaries - and
    /// "transferKeys" the TSIG keys of the "tsigKeys" of the section a request
    /// for it may be signed with instead (RFC 8945). Without either, the zone
    /// is transferred to nobody. "notify" are the secondaries told of each new
    /// serial (RFC 1996): an address, with a port where not 53.
    /// </para>
    /// </remarks>
    public sealed record Zone
    {

        #region Data

        /// <summary>
        /// How often a secondary asks whether the zone changed: a day.
        /// </summary>
        public static readonly TimeSpan  DefaultRefresh  = TimeSpan.FromDays(1);

        /// <summary>
        /// How soon a secondary asks again where that failed: two hours.
        /// </summary>
        public static readonly TimeSpan  DefaultRetry    = TimeSpan.FromHours(2);

        /// <summary>
        /// How long a secondary answers for the zone without reaching the
        /// primary: two weeks.
        /// </summary>
        public static readonly TimeSpan  DefaultExpire   = TimeSpan.FromDays(14);

        /// <summary>
        /// How long a resolver keeps an answer that a name or record is not
        /// there - the negative TTL of RFC 2308 §4: an hour.
        /// </summary>
        public static readonly TimeSpan  DefaultMinimum  = TimeSpan.FromHours(1);

        #endregion

        #region Properties

        /// <summary>
        /// The name of the zone, its apex: complete, with its trailing dot.
        /// </summary>
        public required DomainName                  Name           { get; init; }

        /// <summary>
        /// The name servers the zone names in its NS records; the first is the
        /// primary in its SOA.
        /// </summary>
        public required IReadOnlyList<DomainName>   NameServers    { get; init; }

        /// <summary>
        /// Who is responsible for the zone, as its SOA says.
        /// </summary>
        public required SimpleEMailAddress          Hostmaster     { get; init; }

        /// <summary>
        /// The serial of the zone, YYYYMMDDnn.
        /// </summary>
        public required UInt32                      Serial         { get; init; }

        /// <summary>
        /// How often a secondary asks whether the zone changed.
        /// </summary>
        public TimeSpan                             Refresh        { get; init; } = DefaultRefresh;

        /// <summary>
        /// How soon a secondary asks again where that failed.
        /// </summary>
        public TimeSpan                             Retry          { get; init; } = DefaultRetry;

        /// <summary>
        /// How long a secondary answers without reaching the primary.
        /// </summary>
        public TimeSpan                             Expire         { get; init; } = DefaultExpire;

        /// <summary>
        /// The negative TTL: how long a resolver keeps a "not there".
        /// </summary>
        public TimeSpan                             Minimum        { get; init; } = DefaultMinimum;

        /// <summary>
        /// The addresses and prefixes the zone may be transferred to: "192.0.2.53", "2001:db8::/32".
        /// </summary>
        public IReadOnlyList<System.Net.IPNetwork>  Transfer       { get; init; } = [];

        /// <summary>
        /// The TSIG keys a request to transfer the zone may be signed with instead.
        /// </summary>
        public IReadOnlyList<DomainName>            TransferKeys   { get; init; } = [];

        /// <summary>
        /// The secondaries told of each new serial (RFC 1996).
        /// </summary>
        public IReadOnlyList<System.Net.IPEndPoint> Notify         { get; init; } = [];

        /// <summary>
        /// For a secondary zone: the primary name server endpoints this zone is
        /// transferred from (AXFR, RFC 5936) and accepts NOTIFY from (RFC 1996).
        /// Empty for a primary zone.
        /// </summary>
        public IReadOnlyList<System.Net.IPEndPoint> Primaries      { get; init; } = [];

        /// <summary>
        /// Optional TSIG key name used to authenticate SOA/AXFR requests to
        /// <see cref="Primaries"/> and verify their responses (RFC 8945).
        /// </summary>
        public DomainName?                          PrimaryKey     { get; init; }

        /// <summary>
        /// When this secondary zone last verified or transferred its SOA from a
        /// primary; null while no initial transfer has succeeded yet.
        /// </summary>
        public DateTimeOffset?                      SyncedAt       { get; init; }

        /// <summary>
        /// For a secondary zone: the TTL of the SOA record transferred from its
        /// primary. Null uses the server's default TTL.
        /// </summary>
        public TimeSpan?                            SOATTL         { get; init; }

        /// <summary>
        /// For a secondary zone: the non-SOA records transferred from its
        /// primary (including apex NS records, zone data, delegations and glue).
        /// </summary>
        public IReadOnlyList<IDNSResourceRecord>    SyncedRecords  { get; init; } = [];

        /// <summary>
        /// Online DNSSEC signing policy for a primary zone (RFC 4035 / RFC 5155).
        /// Private keys are stored separately in <see cref="DNSSECKeyStore"/>.
        /// </summary>
        public ZoneDNSSEC                           DNSSEC         { get; init; } = ZoneDNSSEC.Disabled;

        /// <summary>
        /// Whether this zone is a secondary zone pulled from <see cref="Primaries"/>.
        /// </summary>
        public Boolean                              IsSecondary
            => Primaries.Count > 0;

        /// <summary>
        /// Whether this zone is a primary zone authored locally.
        /// </summary>
        public Boolean                              IsPrimary
            => Primaries.Count == 0;

        /// <summary>
        /// Whether this zone currently holds data to serve (always true for a
        /// primary zone; true for a secondary zone once an initial transfer has
        /// succeeded).
        /// </summary>
        public Boolean                              HasSyncedData
            => !IsSecondary || SyncedAt is not null;

        /// <summary>
        /// Whether a secondary zone lacks an initial transfer or has passed its
        /// SOA <see cref="Expire"/> window without reaching any primary (RFC 1034 §4.3.5).
        /// </summary>
        public Boolean IsExpired(DateTimeOffset Now)
            => IsSecondary && (SyncedAt is null || Now - SyncedAt.Value >= Expire);

        /// <summary>
        /// The name of the zone as two names are compared.
        /// </summary>
        public String                               Apex
            => ResourceRecords.Normalized(Name.FullName);

        #endregion


        #region (static) New(Name, NameServers, Now)

        /// <summary>
        /// A new zone: the given name servers, or "ns." and the zone where none
        /// are given, "hostmaster@" and the zone, and the first serial of the day.
        /// </summary>
        public static Zone New(DomainName                 Name,
                               IEnumerable<DomainName>?   NameServers,
                               DateTimeOffset             Now)
        {

            var nameServers = NameServers?.ToArray() ?? [];

            return new Zone {
                       Name         = Name,
                       NameServers  = nameServers.Length > 0
                                          ? nameServers
                                          : [ DomainName.ParseLenient("ns." + Name.FullName) ],
                       Hostmaster   = SimpleEMailAddress.Parse("hostmaster@" + Name.FullName.TrimEnd('.')),
                       Serial       = NextSerial(0, Now)
                   };

        }

        /// <summary>
        /// A new secondary zone transferred from <paramref name="Primaries"/>:
        /// answers SERVFAIL until its initial AXFR completes.
        /// </summary>
        public static Zone NewSecondary(DomainName                            Name,
                                        IReadOnlyList<System.Net.IPEndPoint>  Primaries,
                                        DomainName?                           PrimaryKey = null)

            => new () {
                   Name         = Name,
                   NameServers  = [ DomainName.ParseLenient("ns." + Name.FullName) ],
                   Hostmaster   = SimpleEMailAddress.Parse("hostmaster@" + Name.FullName.TrimEnd('.')),
                   Serial       = 0,
                   Primaries    = Primaries,
                   PrimaryKey   = PrimaryKey,
                   SyncedAt     = null
               };

        #endregion

        #region (static) NextSerial(Serial, Now)

        /// <summary>
        /// The serial after the given one: the first of today, YYYYMMDD00, where
        /// the given one is older - and one more otherwise, so that it never
        /// goes back, however often the zone changes in a day.
        /// </summary>
        public static UInt32 NextSerial(UInt32          Serial,
                                        DateTimeOffset  Now)
        {

            var today = (UInt32) (Now.UtcDateTime.Year  * 1000000 +
                                  Now.UtcDateTime.Month * 10000 +
                                  Now.UtcDateTime.Day   * 100);

            return Serial < today
                       ? today
                       : Serial + 1;

        }

        #endregion

        #region Contains(Name)

        /// <summary>
        /// Whether the given name - normalized - is the apex or below it.
        /// </summary>
        public Boolean Contains(String NormalizedName)

            => IsAtOrBelow(NormalizedName, Apex);

        /// <summary>
        /// Whether the one name - both normalized - is the other or below it.
        /// </summary>
        public static Boolean IsAtOrBelow(String NormalizedName,
                                          String NormalizedApex)

            => NormalizedName == NormalizedApex ||
               NormalizedName.EndsWith("." + NormalizedApex, StringComparison.Ordinal);

        #endregion

        #region MayTransferTo(Address, TSIGKeyName)

        /// <summary>
        /// Whether the zone may be transferred to a request from the given
        /// address, signed with the given TSIG key or with none.
        /// </summary>
        public Boolean MayTransferTo(System.Net.IPAddress  Address,
                                     DomainName?           TSIGKeyName)
        {

            if (TSIGKeyName is not null &&
                TransferKeys.Any(key => ResourceRecords.Normalized(key.FullName) == ResourceRecords.Normalized(TSIGKeyName.FullName)))
                return true;

            // An IPv4 client on a socket of both families is ::ffff:a.b.c.d.
            var address = Address.IsIPv4MappedToIPv6
                              ? Address.MapToIPv4()
                              : Address;

            return Transfer.Any(network => network.Contains(address));

        }

        #endregion

        #region (static) TryParseTransfer(Text, out Network) / TryParseNotify(Text, out EndPoint)

        /// <summary>
        /// An address - every one of its prefix length - or a prefix a zone may
        /// be transferred to: "192.0.2.53", "192.0.2.0/24", "2001:db8::/32".
        /// </summary>
        public static Boolean TryParseTransfer(String                       Text,
                                               out System.Net.IPNetwork    Network)
        {

            var text = Text.Trim();

            if (!text.Contains('/') &&
                System.Net.IPAddress.TryParse(text, out var address) &&
                (text.Contains(':') || text.Count(c => c == '.') == 3))
            {
                Network = new System.Net.IPNetwork(address, address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128);
                return true;
            }

            if (text.Contains('/') &&
                System.Net.IPNetwork.TryParse(text, out Network))
                return true;

            Network = default;
            return false;

        }

        /// <summary>
        /// A secondary to tell of a new serial: an address, and a port where not
        /// 53 - "192.0.2.53", "192.0.2.53:5353", "[2001:db8::53]:5353".
        /// </summary>
        public static Boolean TryParseNotify(String                                         Text,
                                             [NotNullWhen(true)] out System.Net.IPEndPoint? EndPoint)
        {

            EndPoint = null;

            var text = Text.Trim();

            // An IPv6 address without a port has colons, and is no endpoint. One
            // in brackets is given with its port: .NET would read it and drop it.
            if (!text.StartsWith('[') &&
                System.Net.IPAddress.TryParse(text, out var address) &&
                (text.Contains(':') || text.Count(c => c == '.') == 3))
            {
                EndPoint = new System.Net.IPEndPoint(address, 53);
                return true;
            }

            if (!System.Net.IPEndPoint.TryParse(text, out var endPoint) ||
                endPoint.Port == 0 ||
                !(text.StartsWith('[') || text.Count(c => c == '.') == 3))
                return false;

            EndPoint = endPoint;
            return true;

        }

        /// <summary>
        /// A secondary to tell of a new serial, as the zone writes it: its
        /// address, and its port where not 53.
        /// </summary>
        public static String TextOf(System.Net.IPEndPoint EndPoint)

            => EndPoint.Port == 53
                   ? EndPoint.Address.ToString()
                   : EndPoint.ToString();

        /// <summary>
        /// An address or prefix the zone may be transferred to, as the zone
        /// writes it: an address alone where it is one.
        /// </summary>
        public static String TextOf(System.Net.IPNetwork Network)

            => Network.PrefixLength == (Network.BaseAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128)
                   ? Network.BaseAddress.ToString()
                   : Network.ToString();

        #endregion

        #region SOA(TTL) / NS(TTL)

        /// <summary>
        /// The SOA record of the zone: its first name server as the primary.
        /// </summary>
        public SOA SOA(TimeSpan TTL)

            => new (Name,
                    DNSQueryClasses.IN,
                    SOATTL ?? TTL,
                    NameServers[0],
                    Hostmaster,
                    Serial,
                    Refresh,
                    Retry,
                    Expire,
                    Minimum);

        /// <summary>
        /// The NS records of the zone: one for every name server.
        /// </summary>
        public IReadOnlyList<NS> NS(TimeSpan TTL)

            => [ .. NameServers.Select(nameServer => new NS(Name, DNSQueryClasses.IN, TTL, nameServer)) ];

        #endregion


        #region (static) TryParse(JSON, Now, out Zone, out Error)

        /// <summary>
        /// One zone of the "zones" of the "dnsServer" section.
        /// </summary>
        public static Boolean TryParse(JToken                          JSON,
                                       DateTimeOffset                  Now,
                                       [NotNullWhen(true)]  out Zone?  Zone,
                                       [NotNullWhen(false)] out String? Error)
        {

            Zone   = null;
            Error  = null;

            if (JSON is not JObject json)
            {
                Error = $"'{JSON}' is no JSON object with a \"name\".";
                return false;
            }

            if (json["name"]?.Type != JTokenType.String ||
                !ResourceRecords.TryParseName(json["name"]!.Value<String>()!, out var name, out var problem))
            {
                Error = $"'{json["name"]}' is no name of a zone.";
                return false;
            }

            var where = $"The zone {name.FullName}";

            String[] knownKeys = [ "name", "nameServers", "hostmaster", "serial", "refresh", "retry", "expire", "minimum",
                                   "transfer", "transferKeys", "notify", "dnssec",
                                   "primaries", "primaryKey", "syncedAt", "soaTTL", "syncedRecords" ];

            foreach (var property in json.Properties())
                if (!knownKeys.Contains(property.Name, StringComparer.Ordinal))
                {
                    Error = $"{where}: unknown key \"{property.Name}\" (expected one of {String.Join(", ", knownKeys.Select(k => $"\"{k}\""))}).";
                    return false;
                }

            #region nameServers

            var nameServers = new List<DomainName>();

            if (json["nameServers"] is JToken nameServersToken && nameServersToken.Type != JTokenType.Null)
            {

                if (nameServersToken is not JArray nameServersArray)
                {
                    Error = $"{where}: \"nameServers\" is no list of names.";
                    return false;
                }

                foreach (var nameServer in nameServersArray)
                {

                    if (nameServer.Type != JTokenType.String ||
                        !ResourceRecords.TryParseName(nameServer.Value<String>()!, out var nameServerName, out problem))
                    {
                        Error = $"{where}: '{nameServer}' of its \"nameServers\" is no name.";
                        return false;
                    }

                    nameServers.Add(nameServerName);

                }

            }

            var zone = New(name, nameServers, Now);

            #endregion

            #region hostmaster

            if (json["hostmaster"] is JToken hostmasterToken && hostmasterToken.Type != JTokenType.Null)
            {

                if (hostmasterToken.Type != JTokenType.String ||
                    !TryParseHostmaster(hostmasterToken.Value<String>()!, out var hostmaster))
                {
                    Error = $"{where}: \"hostmaster\" is no e-mail address with no dot before its @: '{hostmasterToken}'.";
                    return false;
                }

                zone = zone with { Hostmaster = hostmaster };

            }

            #endregion

            #region serial

            if (json["serial"] is JToken serialToken && serialToken.Type != JTokenType.Null)
            {

                if (serialToken.Type != JTokenType.Integer ||
                    serialToken.Value<Int64>() is < 0 or > UInt32.MaxValue)
                {
                    Error = $"{where}: \"serial\" is no number from 0 to {UInt32.MaxValue}: '{serialToken}'.";
                    return false;
                }

                zone = zone with { Serial = serialToken.Value<UInt32>() };

            }

            #endregion

            #region refresh, retry, expire, minimum

            foreach (var (key, set) in new (String, Func<Zone, TimeSpan, Zone>)[] {
                                           ("refresh",  (z, value) => z with { Refresh  = value }),
                                           ("retry",    (z, value) => z with { Retry    = value }),
                                           ("expire",   (z, value) => z with { Expire   = value }),
                                           ("minimum",  (z, value) => z with { Minimum  = value })
                                       })
            {

                if (json[key] is not JToken token || token.Type == JTokenType.Null)
                    continue;

                // RFC 1035 §3.3.13: 32-bit numbers of seconds, which RFC 2181 §8
                // keeps below 2^31 as every TTL.
                if (token.Type != JTokenType.Integer ||
                    token.Value<Int64>() is < 0 or > Int32.MaxValue)
                {
                    Error = $"{where}: \"{key}\" is no number of seconds: '{token}'.";
                    return false;
                }

                zone = set(zone, TimeSpan.FromSeconds(token.Value<Int64>()));

            }

            #endregion

            #region transfer, transferKeys, notify

            if (!TryParseList(json, "transfer", where, "address or prefix it may be transferred to", text => TryParseTransfer(text, out var network) ? network : (System.Net.IPNetwork?) null, out var transfer, out Error) ||
                !TryParseList(json, "notify",   where, "address to tell of a new serial, with a port where not 53", text => TryParseNotify(text, out var endPoint) ? endPoint : null, out var notify, out Error) ||
                !TryParseList(json, "transferKeys", where, "name of a TSIG key", text => ResourceRecords.TryParseName(text, out var key, out _) ? key : null, out var transferKeys, out Error) ||
                !TryParseList(json, "primaries", where, "primary server address, with a port where not 53", text => TryParseNotify(text, out var primaryEndPoint) ? primaryEndPoint : null, out var primaries, out Error))
                return false;

            DomainName? primaryKey = null;

            if (json["primaryKey"] is JToken primaryKeyToken && primaryKeyToken.Type != JTokenType.Null)
            {

                if (primaryKeyToken.Type != JTokenType.String ||
                    !ResourceRecords.TryParseName(primaryKeyToken.Value<String>()!, out primaryKey, out _))
                {
                    Error = $"{where}: '{primaryKeyToken}' of its \"primaryKey\" is no name of a TSIG key.";
                    return false;
                }

            }

            DateTimeOffset? syncedAt = null;

            if (json["syncedAt"] is JToken syncedAtToken && syncedAtToken.Type != JTokenType.Null)
            {

                var syncedText = syncedAtToken.Type == JTokenType.Date
                                     ? syncedAtToken.Value<DateTime>().ToString("o", CultureInfo.InvariantCulture)
                                     : syncedAtToken.Type == JTokenType.String
                                           ? syncedAtToken.Value<String>()
                                           : null;

                if (syncedText is null ||
                    !DateTimeOffset.TryParse(syncedText, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsedSyncedAt))
                {
                    Error = $"{where}: \"syncedAt\" is no ISO-8601 timestamp: '{syncedAtToken}'.";
                    return false;
                }

                syncedAt = parsedSyncedAt;

            }

            TimeSpan? soaTTL = null;

            if (json["soaTTL"] is JToken soaTTLToken && soaTTLToken.Type != JTokenType.Null)
            {

                if (soaTTLToken.Type != JTokenType.Integer ||
                    soaTTLToken.Value<Int64>() is < 0 or > Int32.MaxValue)
                {
                    Error = $"{where}: \"soaTTL\" is no number of seconds: '{soaTTLToken}'.";
                    return false;
                }

                soaTTL = TimeSpan.FromSeconds(soaTTLToken.Value<Int64>());

            }

            IReadOnlyList<IDNSResourceRecord> syncedRecords = [];

            if (json["syncedRecords"] is JToken syncedRecordsToken && syncedRecordsToken.Type != JTokenType.Null)
            {

                if (syncedRecordsToken is not JArray syncedArray ||
                    syncedArray.Any(entry => entry.Type != JTokenType.String))
                {
                    Error = $"{where}: \"syncedRecords\" is no list of zone-file record lines.";
                    return false;
                }

                if (!ResourceRecords.TryParse(syncedArray.Select(entry => entry.Value<String>()!),
                                              soaTTL ?? TimeSpan.FromHours(1),
                                              out var parsedSynced,
                                              out var syncedError))
                {
                    Error = $"{where}: \"syncedRecords\": {syncedError}";
                    return false;
                }

                syncedRecords = parsedSynced;

            }

            if (primaries.Count == 0 && primaryKey is not null)
            {
                Error = $"{where}: \"primaryKey\" is only for a secondary zone with \"primaries\".";
                return false;
            }

            var dnssec = ZoneDNSSEC.Disabled;

            if (json["dnssec"] is JToken dnssecToken && dnssecToken.Type != JTokenType.Null)
            {

                if (!ZoneDNSSEC.TryParse(dnssecToken, where, out var parsedDNSSEC, out Error))
                    return false;

                if (primaries.Count > 0 && parsedDNSSEC.Enabled)
                {
                    Error = $"{where}: \"dnssec.enabled\" cannot be set on a secondary zone (signed records transferred from the primary are served as received).";
                    return false;
                }

                dnssec = parsedDNSSEC;

            }

            zone = zone with {
                       Serial         = primaries.Count > 0 && json["serial"] is null ? 0u : zone.Serial,
                       Transfer       = [ .. transfer.Select(network => network!.Value) ],
                       Notify         = [ .. notify!       ],
                       TransferKeys   = [ .. transferKeys! ],
                       Primaries      = [ .. primaries!    ],
                       PrimaryKey     = primaryKey,
                       SyncedAt       = primaries.Count > 0 ? syncedAt : null,
                       SOATTL         = primaries.Count > 0 ? soaTTL   : null,
                       SyncedRecords  = primaries.Count > 0 ? syncedRecords : [],
                       DNSSEC         = primaries.Count > 0 ? ZoneDNSSEC.Disabled : dnssec
                   };

            #endregion

            Zone = zone;
            return true;

        }

        #endregion

        #region (private static) TryParseList(JSON, Key, Where, What, Parse, out List, out Error)

        /// <summary>
        /// A list of texts of the zone, each read as what it is.
        /// </summary>
        private static Boolean TryParseList<T>(JObject                           JSON,
                                               String                            Key,
                                               String                            Where,
                                               String                            What,
                                               Func<String, T?>                  Parse,
                                               out List<T>                       List,
                                               [NotNullWhen(false)] out String?  Error)
        {

            List   = [];
            Error  = null;

            if (JSON[Key] is not JToken token || token.Type == JTokenType.Null)
                return true;

            if (token is not JArray array)
            {
                Error = $"{Where}: \"{Key}\" is no list.";
                return false;
            }

            foreach (var entry in array)
            {

                if (entry.Type != JTokenType.String || Parse(entry.Value<String>()!) is not T value)
                {
                    Error = $"{Where}: '{entry}' of its \"{Key}\" is no {What}.";
                    return false;
                }

                List.Add(value);

            }

            return true;

        }

        #endregion

        #region (static) TryParseHostmaster(Text, out Hostmaster)

        /// <summary>
        /// The e-mail address of who is responsible for a zone. Its local part
        /// has no dot: the SOA writes the @ as a dot (RFC 1035 §8), and one
        /// before it would be read back as the @.
        /// </summary>
        public static Boolean TryParseHostmaster(String                  Text,
                                                 out SimpleEMailAddress  Hostmaster)
        {

            Hostmaster = default;

            var text = Text.Trim();
            var at   = text.IndexOf('@');

            if (at <= 0 || text[..at].Contains('.') ||
                !SimpleEMailAddress.TryParse(text, out var hostmaster))
                return false;

            Hostmaster = hostmaster;
            return true;

        }

        #endregion

        #region ToJSON()

        /// <summary>
        /// The zone as the "zones" of the "dnsServer" section write it.
        /// </summary>
        public JObject ToJSON(Boolean IncludeSyncedRecords = true)
        {

            var json = new JObject(
                           new JProperty("name",          Name.FullName),
                           new JProperty("nameServers",   new JArray(NameServers.Select(nameServer => nameServer.FullName))),
                           new JProperty("hostmaster",    Hostmaster.ToString()),
                           new JProperty("serial",        Serial),
                           new JProperty("refresh",       (Int64) Refresh.TotalSeconds),
                           new JProperty("retry",         (Int64) Retry.  TotalSeconds),
                           new JProperty("expire",        (Int64) Expire. TotalSeconds),
                           new JProperty("minimum",       (Int64) Minimum.TotalSeconds),
                           new JProperty("transfer",      new JArray(Transfer.    Select(network  => TextOf(network)))),
                           new JProperty("transferKeys",  new JArray(TransferKeys.Select(key      => key.FullName))),
                           new JProperty("notify",        new JArray(Notify.      Select(endPoint => TextOf(endPoint))))
                       );

            if (!IsSecondary && DNSSEC.Enabled)
                json.Add(new JProperty("dnssec", DNSSEC.ToConfigJSON()));

            if (IsSecondary)
            {

                json.Add(new JProperty("primaries", new JArray(Primaries.Select(endPoint => TextOf(endPoint)))));

                if (PrimaryKey is not null)
                    json.Add(new JProperty("primaryKey", PrimaryKey.FullName));

                if (SyncedAt is DateTimeOffset syncedAt)
                    json.Add(new JProperty("syncedAt", syncedAt.ToString("o", CultureInfo.InvariantCulture)));

                if (SOATTL is TimeSpan ttl)
                    json.Add(new JProperty("soaTTL", (Int64) ttl.TotalSeconds));

                if (IncludeSyncedRecords && SyncedRecords.Count > 0)
                    json.Add(new JProperty("syncedRecords", new JArray(SyncedRecords.Select(record => record.ToZoneFileString()))));

            }

            return json;

        }

        #endregion

        #region (override) ToString()

        public override String ToString()

            => $"{Name.FullName} (serial {Serial.ToString(CultureInfo.InvariantCulture)})";

        #endregion

    }

}
