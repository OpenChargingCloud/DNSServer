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

using System.Text.RegularExpressions;
using System.Diagnostics.CodeAnalysis;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace cloud.charging.open.DNSServer
{

    /// <summary>
    /// The resource records a name server answers with, and the zones it is
    /// authoritative for: what Hermod's DNS server asks, and the lists they
    /// are written back to the configuration file from.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Hermod's in-memory zone holds one zone - the one its SOA starts - so
    /// every zone has one of its own here: with the SOA and NS records the
    /// zone makes, and the records at its name and below. A question goes to
    /// the zone its name is in, the one with the longest name where zones are
    /// within each other. The records in no zone are answered as before there
    /// were zones: by their name exactly.
    /// </para>
    /// <para>
    /// The zones cannot say what they hold, and the file has to be written in
    /// the order somebody added to it, so the records are kept twice: here as
    /// a list, and in the zones for the lookups. Every change goes through here,
    /// and makes the zones anew from the list.
    /// </para>
    /// <para>
    /// Written first, put into effect afterwards: a change the file cannot take
    /// is refused with nothing changed, so that what is answered is always what
    /// the next start answers too.
    /// </para>
    /// </remarks>
    public sealed class ResourceRecords : IDNSZoneStore,
                                          IDNSZoneChangeNotifier
    {

        #region Data

        private readonly Lock                                                       gate     = new();
        private readonly List<IDNSResourceRecord>                                   records  = [];
        private readonly List<Zone>                                                 zones    = [];
        private readonly Func<IReadOnlyList<String>, IReadOnlyList<Zone>, String?>? persist;
        private readonly Func<DateTimeOffset>                                       now;
        private readonly DNSSECKeyStore?                                            keyStore;

        private sealed record SignedZoneCache(String                            Fingerprint,
                                              ZoneDNSSEC                        Policy,
                                              IReadOnlyList<IDNSResourceRecord> SignedRecords,
                                              ZoneDNSSECState                   State);

        private readonly Dictionary<String, SignedZoneCache>                        signedCache = new (StringComparer.Ordinal);

        private sealed record Subscriber(DNSZoneSubscription                Subscription,
                                         Action<DNSZoneChangeSet>           OnChange,
                                         Func<IDNSResourceRecord, Boolean>  Filter);

        private          Int64                                                      revision;
        private          Dictionary<String, IDNSResourceRecord>                     servedByIdentity = new (StringComparer.Ordinal);
        private readonly List<Subscriber>                                           subscribers      = [];
        private          Boolean                                                    notifying;

        /// <summary>
        /// What a question is looked up in: every zone with its own store,
        /// the longest name first, and the store of the records in none.
        /// </summary>
        private sealed record Stores(IReadOnlyList<(Zone Zone, InMemoryDNSZone? Store)>  Zones,
                                     InMemoryDNSZone                                      Rest,
                                     IReadOnlySet<String>                                 RestNames);

        private volatile Stores stores = new ([], new InMemoryDNSZone(), new HashSet<String>(StringComparer.Ordinal));

        /// <summary>
        /// The types of record that are added and removed at the command line,
        /// over the JSON API and in the web interface; every other type is
        /// written into the "dnsServer" section by hand.
        /// </summary>
        public static readonly IReadOnlyList<DNSResourceRecordTypes>  Changeable  = [
                                                                                        DNSResourceRecordTypes.A,
                                                                                        DNSResourceRecordTypes.AAAA,
                                                                                        DNSResourceRecordTypes.TXT,
                                                                                        DNSResourceRecordTypes.CNAME,
                                                                                        DNSResourceRecordTypes.MX,
                                                                                        DNSResourceRecordTypes.SRV,
                                                                                        DNSResourceRecordTypes.PTR,
                                                                                        DNSResourceRecordTypes.CAA,
                                                                                        DNSResourceRecordTypes.TLSA,
                                                                                        DNSResourceRecordTypes.SSHFP,
                                                                                        DNSResourceRecordTypes.SVCB,
                                                                                        DNSResourceRecordTypes.HTTPS
                                                                                    ];

        /// <summary>
        /// The types of record that answer with a name - and may be removed by
        /// that name alone when their numbers or parameters are omitted.
        /// </summary>
        public static readonly IReadOnlyList<DNSResourceRecordTypes>  RemovedByName  = [
                                                                                           DNSResourceRecordTypes.MX,
                                                                                           DNSResourceRecordTypes.SRV,
                                                                                           DNSResourceRecordTypes.PTR,
                                                                                           DNSResourceRecordTypes.SVCB,
                                                                                           DNSResourceRecordTypes.HTTPS
                                                                                       ];

        /// <summary>
        /// The types of record that carry hexadecimal key or certificate data -
        /// and may be removed by that hexadecimal value alone when their numbers
        /// are omitted.
        /// </summary>
        public static readonly IReadOnlyList<DNSResourceRecordTypes>  RemovedByHex   = [
                                                                                           DNSResourceRecordTypes.TLSA,
                                                                                           DNSResourceRecordTypes.SSHFP
                                                                                       ];

        #endregion

        #region Properties

        /// <summary>
        /// The TTL of the SOA and NS records the zones make.
        /// </summary>
        public TimeSpan  DefaultTTL          { get; }

        /// <summary>
        /// Whether names neither in a zone nor among the standalone records are
        /// answered NotAuthoritative (REFUSED) so an upstream forwarder asks
        /// for them (RFC 8499 §6), rather than NameError (NXDOMAIN).
        /// </summary>
        public Boolean   ForwardUnheldNames  { get; set; }

        /// <summary>
        /// Every zone the name server is authoritative for, in the order they
        /// were added.
        /// </summary>
        public IReadOnlyList<Zone> Zones
        {
            get
            {
                lock (gate)
                    return [ .. zones ];
            }
        }

        /// <summary>
        /// Every record, in the order they were added.
        /// </summary>
        public IReadOnlyList<IDNSResourceRecord> All
        {
            get
            {
                lock (gate)
                    return [ .. records ];
            }
        }

        /// <summary>
        /// How many records there are.
        /// </summary>
        public Int32 Count
        {
            get
            {
                lock (gate)
                    return records.Count;
            }
        }

        /// <summary>
        /// Monotonically increasing revision of served records for DNS Push
        /// Notifications (RFC 8765, <see cref="IDNSZoneChangeNotifier"/>).
        /// </summary>
        public Int64 Revision
            => Interlocked.Read(ref revision);

        #endregion

        #region Events

        /// <summary>
        /// The records and zones were changed and written: the zones before and
        /// after - where a serial went on, the secondaries of that zone are to
        /// be told. Called within the lock of the records: whoever is told does
        /// what takes time elsewhere.
        /// </summary>
        public event Action<IReadOnlyList<Zone>, IReadOnlyList<Zone>>? OnCommitted;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// The records and zones of a name server.
        /// </summary>
        /// <param name="DefaultTTL">The TTL of the SOA and NS records the zones make.</param>
        /// <param name="Persist">Writes the records, as zone-file lines, and the zones to where they are kept between starts: null where that worked, why not otherwise. Null to keep them in memory only.</param>
        /// <param name="Now">What time it is, for the serials of the zones; the clock by default.</param>
        public ResourceRecords(TimeSpan                                                     DefaultTTL,
                               Func<IReadOnlyList<String>, IReadOnlyList<Zone>, String?>?  Persist   = null,
                               Func<DateTimeOffset>?                                        Now       = null,
                               DNSSECKeyStore?                                              KeyStore  = null)
        {
            this.DefaultTTL  = DefaultTTL;
            this.persist     = Persist;
            this.now         = Now ?? (() => DateTimeOffset.UtcNow);
            this.keyStore    = KeyStore;
        }

        #endregion


        #region (static) TryParse(Lines, DefaultTTL, out Records, out Error)

        /// <summary>
        /// Read records written as zone-file lines, each with its name complete.
        /// </summary>
        public static Boolean TryParse(IEnumerable<String>                                       Lines,
                                       TimeSpan                                                  DefaultTTL,
                                       [NotNullWhen(true)]  out IReadOnlyList<IDNSResourceRecord>? Records,
                                       [NotNullWhen(false)] out String?                          Error)
        {

            Records = null;

            var all = new List<IDNSResourceRecord>();

            foreach (var line in Lines)
            {

                if (String.IsNullOrWhiteSpace(line))
                    continue;

                if (!DNSZoneFile.TryParse(line, out var parsed, out var problem, DefaultTimeToLive: DefaultTTL))
                {
                    Error = $"'{line.Trim()}' is no resource record: {problem}";
                    return false;
                }

                all.AddRange(parsed);

            }

            Records  = all;
            Error    = null;

            return true;

        }

        #endregion

        #region TryLoad(Records, Zones, out Error)

        /// <summary>
        /// Take the given records and zones in, as they were read at the start -
        /// without writing them anywhere.
        /// </summary>
        /// <remarks>
        /// Refused, with nothing taken in, where two zones have the same name,
        /// or where the records hold an SOA or NS record, or a CNAME, at the
        /// name of a zone: its SOA and NS records are the zone's to make, and a
        /// name with a CNAME has no other record (RFC 1034 §3.6.2).
        /// </remarks>
        public Boolean TryLoad(IEnumerable<IDNSResourceRecord>   Records,
                               IEnumerable<Zone>                 Zones,
                               [NotNullWhen(false)] out String?  Error)
        {

            var loadedRecords  = Records.ToList();
            var loadedZones    = new List<Zone>();

            foreach (var zone in Zones)
            {

                if (loadedZones.Any(loaded => loaded.Apex == zone.Apex))
                {
                    Error = $"The zone {zone.Name.FullName} is there twice.";
                    return false;
                }

                if (AtTheApex(loadedRecords, zone) is IDNSResourceRecord clash)
                {
                    Error = $"{ClashAtTheApex(zone, clash)} Take '{Regex.Replace(clash.ToZoneFileString().Trim(), @"\s+", " ")}' out of the records.";
                    return false;
                }

                loadedZones.Add(zone);

            }

            lock (gate)
            {

                records.Clear();
                records.AddRange(loadedRecords);

                zones.Clear();
                zones.AddRange(loadedZones);

                Rebuild();

            }

            Error = null;
            return true;

        }

        #endregion


        #region Named(Name, Type = null)

        /// <summary>
        /// The records at the given name, of the given type, or of every type.
        /// </summary>
        public IReadOnlyList<IDNSResourceRecord> Named(String                   Name,
                                                       DNSResourceRecordTypes?  Type = null)
        {

            var name = Normalized(Name);

            lock (gate)
                return [ .. records.Where(record => Normalized(record.DomainName.FullName) == name &&
                                                    (!Type.HasValue || record.Type == Type.Value)) ];

        }

        #endregion

        #region TryAdd(Record, out Note, out Error, out NotSaved)

        /// <summary>
        /// One record more - an A, AAAA, TXT, CNAME, MX, SRV or PTR record: its
        /// name answers with it as well.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The records of one name and type are one RRset, and every record of an
        /// RRset has the same TTL (RFC 2181 §5.2) - so where the name has records
        /// of the type already, the TTL given now is theirs from now on as well,
        /// and <paramref name="Note"/> says so.
        /// </para>
        /// <para>
        /// A name with a CNAME is an alias and nothing else: it has no other
        /// record, and one CNAME only (RFC 1034 §3.6.2, RFC 2181 §10.1). A CNAME
        /// is refused where the name has records, and a record where the name
        /// has a CNAME.
        /// </para>
        /// <para>
        /// A record is refused, too, where its zone-file line does not read back
        /// as the same record: what is answered now is what the next start
        /// answers.
        /// </para>
        /// </remarks>
        /// <param name="Record">The record, with its name complete.</param>
        /// <param name="Note">What else changed, if anything.</param>
        /// <param name="Error">Why nothing was added.</param>
        /// <param name="NotSaved">Whether nothing was added because the records could not be written: not the caller's fault.</param>
        public Boolean TryAdd(IDNSResourceRecord                Record,
                              out String?                       Note,
                              [NotNullWhen(false)] out String?  Error,
                              out Boolean                       NotSaved)
        {

            Note      = null;
            Error     = null;
            NotSaved  = false;

            if (!Changeable.Contains(Record.Type))
            {
                Error = $"A record of the type {ADNSResourceRecord.TypeName(Record.Type)} is written into the \"dnsServer\" section by hand.";
                return false;
            }

            var fullName  = Record.DomainName.FullName;
            var name      = Normalized(fullName);
            var type      = ADNSResourceRecord.TypeName(Record.Type);

            if (!ReadsBackAsItself(Record, out Error))
                return false;

            if (Record is CNAME alias && Normalized(alias.CName.FullName) == name)
            {
                Error = $"{fullName} cannot be an alias of itself.";
                return false;
            }

            lock (gate)
            {

                if (zones.Where(zone => zone.Contains(name)).
                          OrderByDescending(zone => zone.Apex.Length).
                          FirstOrDefault() is { IsSecondary: true } secondaryZone)
                {
                    Error = $"{fullName} lies in the secondary zone {secondaryZone.Name.FullName} (transferred from {String.Join(", ", secondaryZone.Primaries.Select(Zone.TextOf))}): " +
                             "its records come from its primary and cannot be added here.";
                    return false;
                }

                if (Record is CNAME && zones.FirstOrDefault(zone => zone.Apex == name) is Zone apexOf)
                {
                    Error = $"{fullName} is the name of the zone {apexOf.Name.FullName}, with its SOA and NS records: " +
                             "a name with a CNAME has no other record (RFC 1034 §3.6.2).";
                    return false;
                }

                var atTheName = records.Where(record => Normalized(record.DomainName.FullName) == name).ToArray();

                #region A name with a CNAME has no other record

                if (atTheName.OfType<CNAME>().FirstOrDefault() is CNAME cname)
                {
                    Error = Record is CNAME
                                ? $"{fullName} is an alias of {cname.CName.FullName} already: a name has one CNAME only. Remove it first."
                                : $"{fullName} is an alias of {cname.CName.FullName}: a name with a CNAME has no other record (RFC 1034 §3.6.2).";
                    return false;
                }

                if (Record is CNAME && atTheName.Length > 0)
                {
                    Error = $"{fullName} has records already ({String.Join(", ", atTheName.Select(record => ADNSResourceRecord.TypeName(record.Type)).Distinct())}): " +
                             "a name with a CNAME has no other record (RFC 1034 §3.6.2). Remove them first.";
                    return false;
                }

                #endregion

                var rrset = atTheName.Where(record => record.Type == Record.Type).ToArray();

                if (rrset.FirstOrDefault(record => SameData(record, Record)) is IDNSResourceRecord there)
                {
                    Error = $"{fullName} answers with {Said(there)} already.";
                    return false;
                }

                // The RRset with the new record, every one of them with its TTL.
                var replaced  = rrset.Where(record => record.TimeToLive != Record.TimeToLive).ToArray();

                var updated   = records.Select(existing => replaced.Contains(existing)
                                                               ? WithTTL(existing, Record.TimeToLive)
                                                               : existing).
                                        Append(Record).
                                        ToList();

                if (!TryCommit(updated, Counted(name), out Error))
                {
                    NotSaved = true;
                    return false;
                }

                if (replaced.Length > 0)
                    Note = $"The other {type} record(s) of {fullName} have a TTL of {(Int64) Record.TimeToLive.TotalSeconds} s now as well: " +
                            "the records of one name and type share their TTL (RFC 2181 §5.2).";

                return true;

            }

        }

        #endregion

        #region TryRemove(Name, Type, Matches, out Removed, out Error)

        /// <summary>
        /// Take the records of the given name and type away that match - every
        /// one of them where nothing is to be matched.
        /// </summary>
        /// <param name="Name">The name, complete; a trailing dot is optional.</param>
        /// <param name="Type">The type of the records.</param>
        /// <param name="Matches">Which of them to take away, or null for all.</param>
        /// <param name="Removed">What was taken away: nothing, where nothing matched.</param>
        /// <param name="Error">Why nothing was taken away, though something matched: the records could not be written.</param>
        public Boolean TryRemove(String                                                 Name,
                                 DNSResourceRecordTypes                                 Type,
                                 Func<IDNSResourceRecord, Boolean>?                     Matches,
                                 out IReadOnlyList<IDNSResourceRecord>                  Removed,
                                 [NotNullWhen(false)] out String?                       Error)
        {

            Removed  = [];
            Error    = null;

            var name = Normalized(Name);

            lock (gate)
            {

                if (zones.Where(zone => zone.Contains(name)).
                          OrderByDescending(zone => zone.Apex.Length).
                          FirstOrDefault() is { IsSecondary: true } secondaryZone)
                {
                    Error = $"{Name} lies in the secondary zone {secondaryZone.Name.FullName} (transferred from {String.Join(", ", secondaryZone.Primaries.Select(Zone.TextOf))}): " +
                             "its records come from its primary and cannot be removed here.";
                    return false;
                }

                var gone = records.Where(record => Normalized(record.DomainName.FullName) == name &&
                                                   record.Type == Type &&
                                                   (Matches is null || Matches(record))).
                                   ToArray();

                if (gone.Length == 0)
                    return true;

                var updated = records.Where(record => !gone.Contains(record)).ToList();

                if (!TryCommit(updated, Counted(name), out Error))
                    return false;

                Removed = gone;

                return true;

            }

        }

        #endregion


        #region (static) TryReverseName(Text, out Name)

        /// <summary>
        /// The name an address is looked up by, where the text is an address:
        /// "10.2.0.192.in-addr.arpa." for 192.0.2.10 (RFC 1035 §3.5), and the
        /// nibbles of an IPv6 address backwards below "ip6.arpa." (RFC 3596
        /// §2.5).
        /// </summary>
        public static Boolean TryReverseName(String                                Text,
                                             [NotNullWhen(true)] out DomainName?   Name)
        {

            Name = null;

            var text = Text.Trim();

            // Four numbers of an IPv4 address, or an IPv6 address - and not
            // "10", which .NET would read as 0.0.0.10.
            var isIPv4 = text.Count(c => c == '.') == 3 && text.All(c => c == '.' || Char.IsAsciiDigit(c));
            var isIPv6 = text.Contains(':');

            if (!(isIPv4 || isIPv6) ||
                !System.Net.IPAddress.TryParse(text, out var address))
                return false;

            var bytes = address.GetAddressBytes();

            var reverse = address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
                              ? String.Join(".", bytes.Reverse().Select(octet => octet.ToString(System.Globalization.CultureInfo.InvariantCulture))) + ".in-addr.arpa."
                              : String.Join(".", bytes.Reverse().SelectMany(octet => new[] { octet & 0x0F, octet >> 4 }).Select(nibble => nibble.ToString("x"))) + ".ip6.arpa.";

            return DomainName.TryParseLenient(reverse, out Name, out _);

        }

        #endregion

        #region (static) TryParseName(Text, out Name, out Error)

        /// <summary>
        /// A name a record can be made for: complete, with or without its
        /// trailing dot; underscore labels and a leading wildcard are allowed.
        /// </summary>
        public static Boolean TryParseName(String                                Text,
                                           [NotNullWhen(true)]  out DomainName?  Name,
                                           [NotNullWhen(false)] out String?      Error)
        {

            Name = null;

            var text = Text.Trim();

            if (text.Length == 0 || text == ".")
            {
                Error = "A record needs a name.";
                return false;
            }

            if (!text.EndsWith('.'))
                text += ".";

            if (!DomainName.TryParseLenient(text, out Name, out var problem))
            {
                Error = $"'{Text}' is no domain name: {problem}";
                return false;
            }

            Error = null;
            return true;

        }

        #endregion

        #region (static) Normalized(Name)

        /// <summary>
        /// A name as two names are compared: without its trailing dot, and in
        /// lower case - DNS names are compared without regard to ASCII case
        /// (RFC 4343).
        /// </summary>
        public static String Normalized(String Name)

            => Name.Trim().TrimEnd('.').ToLowerInvariant();

        #endregion

        #region (static) ValueOf(Record) / RDataOf(Record)

        private static readonly Regex zoneFileParts = new (@"^(\S+)\s+(\d+)\s+(\S+)\s+(\S+)\s*(.*)$", RegexOptions.Compiled);

        /// <summary>
        /// The presentation RDATA of a record, as a zone-file line writes it.
        /// </summary>
        public static String RDataOf(IDNSResourceRecord Record)
        {
            var match = zoneFileParts.Match(Record.ToZoneFileString());
            return match.Success ? match.Groups[5].Value.Trim() : "";
        }

        /// <summary>
        /// What a record of a type that can be added and removed here is removed
        /// by when its leading numbers are omitted: the address of an A or AAAA
        /// record, the text of a TXT record, the name a CNAME points to, the mail
        /// exchange of an MX record, the target of an SRV, PTR, SVCB or HTTPS
        /// record, the value of a CAA record, the hexadecimal data of a TLSA or
        /// SSHFP record - null for every other type.
        /// </summary>
        public static String? ValueOf(IDNSResourceRecord Record)

            => Record switch {
                   A     a      => a.IPv4Address.ToString(),
                   // As RFC 5952 writes it, as the zone file does: "2001:db8::10".
                   AAAA  aaaa   => DNSTools.ToZoneFileText(aaaa.IPv6Address),
                   TXT   txt    => txt.Text,
                   CNAME cname  => cname.CName.FullName,
                   MX    mx     => mx.Exchange.FullName,
                   SRV   srv    => srv.Target.FullName,
                   PTR   ptr    => ptr.Target.FullName,
                   CAA   caa    => caa.Value,
                   TLSA  tlsa   => Convert.ToHexString(tlsa.CertificateAssociationData).ToLowerInvariant(),
                   SSHFP sshfp  => Convert.ToHexString(sshfp.Fingerprint).ToLowerInvariant(),
                   SVCB  svcb   => svcb.TargetName.FullName,
                   HTTPS https  => https.TargetName.FullName,
                   _            => null
               };

        #endregion

        #region (static) Said(Record)

        /// <summary>
        /// What a record answers with, in a sentence: "192.0.2.10", "the text
        /// "v=spf1 -all"", "an alias of www.example.org.".
        /// </summary>
        public static String Said(IDNSResourceRecord Record)

            => Record switch {
                   TXT   txt    => $"the text \"{txt.Text}\"",
                   CNAME cname  => $"an alias of {cname.CName.FullName}",
                   MX    mx     => $"the mail exchange {mx.Exchange.FullName}, preference {mx.Preference}",
                   SRV   srv    => $"the service at {srv.Target.FullName} port {srv.Port.ToUInt16()}, priority {srv.Priority}, weight {srv.Weight}",
                   PTR   ptr    => $"the name {ptr.Target.FullName}",
                   CAA   caa    => $"CAA {caa.Flags} {caa.Tag} \"{caa.Value}\"",
                   TLSA  tlsa   => $"TLSA {tlsa.CertificateUsage} {tlsa.Selector} {tlsa.MatchingType} {Convert.ToHexString(tlsa.CertificateAssociationData).ToLowerInvariant()}",
                   SSHFP sshfp  => $"SSHFP {(Byte) sshfp.FingerprintAlgorithm} {(Byte) sshfp.FingerprintType} {Convert.ToHexString(sshfp.Fingerprint).ToLowerInvariant()}",
                   SVCB  svcb   => $"SVCB {RDataOf(svcb)}",
                   HTTPS https  => $"HTTPS {RDataOf(https)}",
                   _            => ValueOf(Record) ?? Record.ToZoneFileString()
               };

        #endregion

        #region (static) SameData(Record1, Record2)

        /// <summary>
        /// Whether two records of the same type answer with the same: then they
        /// are one and the same record, whatever their TTL.
        /// </summary>
        public static Boolean SameData(IDNSResourceRecord Record1,
                                       IDNSResourceRecord Record2)

            => (Record1, Record2) switch {
                   (A     a1, A     a2)  => a1.IPv4Address == a2.IPv4Address,
                   (AAAA  a1, AAAA  a2)  => a1.IPv6Address == a2.IPv6Address,
                   (TXT   t1, TXT   t2)  => t1.Strings.SequenceEqual(t2.Strings, StringComparer.Ordinal),
                   (CNAME c1, CNAME c2)  => Normalized(c1.CName.FullName) == Normalized(c2.CName.FullName),
                   (MX    m1, MX    m2)  => m1.Preference == m2.Preference &&
                                            Normalized(m1.Exchange.FullName) == Normalized(m2.Exchange.FullName),
                   (SRV   s1, SRV   s2)  => s1.Priority == s2.Priority &&
                                            s1.Weight   == s2.Weight   &&
                                            s1.Port     == s2.Port     &&
                                            Normalized(s1.Target.FullName) == Normalized(s2.Target.FullName),
                   (PTR   p1, PTR   p2)  => Normalized(p1.Target.FullName) == Normalized(p2.Target.FullName),
                   (CAA   c1, CAA   c2)  => c1.Flags == c2.Flags &&
                                            String.Equals(c1.Tag, c2.Tag, StringComparison.OrdinalIgnoreCase) &&
                                            String.Equals(c1.Value, c2.Value, StringComparison.Ordinal),
                   (TLSA  t1, TLSA  t2)  => t1.CertificateUsage == t2.CertificateUsage &&
                                            t1.Selector         == t2.Selector         &&
                                            t1.MatchingType     == t2.MatchingType     &&
                                            t1.CertificateAssociationData.AsSpan().SequenceEqual(t2.CertificateAssociationData),
                   (SSHFP s1, SSHFP s2)  => s1.FingerprintAlgorithm == s2.FingerprintAlgorithm &&
                                            s1.FingerprintType      == s2.FingerprintType      &&
                                            s1.Fingerprint.AsSpan().SequenceEqual(s2.Fingerprint),
                   (SVCB  s1, SVCB  s2)  => s1.Priority == s2.Priority &&
                                            Normalized(s1.TargetName.FullName) == Normalized(s2.TargetName.FullName) &&
                                            SameSvcParameters(s1.SVCParameters, s2.SVCParameters),
                   (HTTPS h1, HTTPS h2)  => h1.Priority == h2.Priority &&
                                            Normalized(h1.TargetName.FullName) == Normalized(h2.TargetName.FullName) &&
                                            SameSvcParameters(h1.SVCParameters, h2.SVCParameters),
                   _                     => Record1.Type == Record2.Type &&
                                            Record1.ToZoneFileString() == Record2.ToZoneFileString()
               };

        private static Boolean SameSvcParameters(IEnumerable<SVCParameter> Parameters1,
                                                 IEnumerable<SVCParameter> Parameters2)
        {

            var p1 = Parameters1.OrderBy(p => p.Key).ToArray();
            var p2 = Parameters2.OrderBy(p => p.Key).ToArray();

            if (p1.Length != p2.Length)
                return false;

            for (var i = 0; i < p1.Length; i++)
                if (p1[i].Key != p2[i].Key || !p1[i].Value.AsSpan().SequenceEqual(p2[i].Value))
                    return false;

            return true;

        }

        #endregion


        #region (private static) WithTTL(Record, TTL)

        /// <summary>
        /// The same record, with another TTL.
        /// </summary>
        private static IDNSResourceRecord WithTTL(IDNSResourceRecord  Record,
                                                  TimeSpan            TTL)

            => Record switch {
                   A     a      => new A    (a.    DomainName, a.    Class, TTL, a.IPv4Address),
                   AAAA  aaaa   => new AAAA (aaaa. DomainName, aaaa. Class, TTL, aaaa.IPv6Address),
                   TXT   txt    => new TXT  (txt.  DomainName, txt.  Class, TTL, txt.Strings),
                   CNAME cname  => new CNAME(DomainName.ParseLenient(cname.DomainName.FullName), cname.Class, TTL, cname.CName),
                   MX    mx     => new MX   (DomainName.ParseLenient(mx.   DomainName.FullName), mx.   Class, TTL, mx.Preference, mx.Exchange),
                   SRV   srv    => new SRV  (srv.  DomainName, srv.  Class, TTL, srv.Priority, srv.Weight, srv.Port, srv.Target),
                   PTR   ptr    => new PTR  (ptr.  DomainName, ptr.  Class, TTL, ptr.Target),
                   CAA   caa    => new CAA  (DomainName.ParseLenient(caa.  DomainName.FullName), caa.  Class, TTL, caa.Flags, caa.Tag, caa.Value),
                   TLSA  tlsa   => new TLSA (DomainName.ParseLenient(tlsa. DomainName.FullName), tlsa. Class, TTL, tlsa.CertificateUsage, tlsa.Selector, tlsa.MatchingType, tlsa.CertificateAssociationData),
                   SSHFP sshfp  => new SSHFP(DomainName.ParseLenient(sshfp.DomainName.FullName), sshfp.Class, TTL, sshfp.FingerprintAlgorithm, sshfp.FingerprintType, sshfp.Fingerprint),
                   SVCB  svcb   => new SVCB (DomainName.ParseLenient(svcb. DomainName.FullName), svcb. Class, TTL, svcb.Priority, svcb.TargetName, svcb.SVCParameters),
                   HTTPS https  => new HTTPS(DomainName.ParseLenient(https.DomainName.FullName), https.Class, TTL, https.Priority, https.TargetName, https.SVCParameters),
                   _            => Record
               };

        #endregion

        #region (private static) ReadsBackAsItself(Record, out Error)

        /// <summary>
        /// Whether the zone-file line of the record reads back as the same
        /// record: the line is what the next start reads.
        /// </summary>
        private static Boolean ReadsBackAsItself(IDNSResourceRecord                Record,
                                                 [NotNullWhen(false)] out String?  Error)
        {

            var line = Record.ToZoneFileString();

            if (DNSZoneFile.TryParse(line, out var parsed, out _, DefaultTimeToLive: Record.TimeToLive) &&
                parsed.Count == 1 &&
                parsed[0].Type == Record.Type &&
                Normalized(parsed[0].DomainName.FullName) == Normalized(Record.DomainName.FullName) &&
                parsed[0].TimeToLive == Record.TimeToLive &&
                SameData(parsed[0], Record))
            {
                Error = null;
                return true;
            }

            Error = $"{Said(Record)} cannot be written as a zone-file line that reads back as the same: nothing was added.";
            return false;

        }

        #endregion


        #region TryAddZone(Zone, out Error, out NotSaved)

        /// <summary>
        /// One zone more: the name server is authoritative for its name and
        /// everything below it, with the SOA and NS records it makes.
        /// </summary>
        /// <remarks>
        /// Refused where the zone is there already, and where the records hold
        /// an SOA or NS record, or a CNAME, at its name.
        /// </remarks>
        /// <param name="Zone">The zone.</param>
        /// <param name="Error">Why it was not added.</param>
        /// <param name="NotSaved">Whether it was not added because it could not be written: not the caller's fault.</param>
        public Boolean TryAddZone(Zone                              Zone,
                                  [NotNullWhen(false)] out String?  Error,
                                  out Boolean                       NotSaved)
        {

            NotSaved = false;

            lock (gate)
            {

                if (zones.FirstOrDefault(zone => zone.Apex == Zone.Apex) is Zone there)
                {
                    Error = $"The name server is authoritative for {there.Name.FullName} already.";
                    return false;
                }

                if (AtTheApex(records, Zone) is IDNSResourceRecord clash)
                {
                    Error = $"{ClashAtTheApex(Zone, clash)} Remove it first.";
                    return false;
                }

                if (!TryCommit(records, [ .. zones, Zone ], out Error))
                {
                    NotSaved = true;
                    return false;
                }

                return true;

            }

        }

        #endregion

        #region TryRemoveZone(Name, out Removed, out Error)

        /// <summary>
        /// The name server is no longer authoritative for the zone of the given
        /// name. Its records stay, and are answered by their name exactly, as
        /// every record in no zone is.
        /// </summary>
        /// <param name="Name">The name of the zone; a trailing dot is optional.</param>
        /// <param name="Removed">The zone, or null where there was none of that name.</param>
        /// <param name="Error">Why it was not removed, though it was there: it could not be written.</param>
        public Boolean TryRemoveZone(String                            Name,
                                     out Zone?                         Removed,
                                     [NotNullWhen(false)] out String?  Error)
        {

            Removed  = null;
            Error    = null;

            var name = Normalized(Name);

            lock (gate)
            {

                if (zones.FirstOrDefault(zone => zone.Apex == name) is not Zone gone)
                    return true;

                if (!TryCommit(records, [ .. zones.Where(zone => zone != gone) ], out Error))
                    return false;

                Removed = gone;
                return true;

            }

        }

        #endregion

        #region ZoneOf(Name)

        /// <summary>
        /// The zone the given name is in - the one with the longest name, where
        /// zones are within each other - or null where it is in none.
        /// </summary>
        public Zone? ZoneOf(String Name)
        {

            var name = Normalized(Name);

            lock (gate)
                return zones.Where          (zone => zone.Contains(name)).
                             OrderByDescending(zone => zone.Apex.Length).
                             FirstOrDefault();

        }

        /// <summary>
        /// The zone with the exact given apex name, or null where there is none.
        /// </summary>
        public Zone? ExactZoneOf(String Name)
        {

            var apex = Normalized(Name);

            lock (gate)
                return zones.FirstOrDefault(zone => zone.Apex == apex);

        }

        /// <summary>
        /// Whether the given name is the apex of a secondary zone that has not
        /// yet completed an initial transfer or whose expire timer has elapsed.
        /// </summary>
        public Boolean IsUnavailableSecondary(String Name)
        {

            var apex   = Normalized(Name);
            var moment = now();

            lock (gate)
                return zones.FirstOrDefault(zone => zone.Apex == apex) is { IsSecondary: true } secondary &&
                       (!secondary.HasSyncedData || secondary.IsExpired(moment));

        }

        #endregion

        #region TransferOf(Name)

        /// <summary>
        /// What a zone transfer of the zone of the given name carries (RFC 5936
        /// §2.2): the zone, and its records between its SOA and its SOA again -
        /// or null where the name server is not authoritative for a zone of
        /// that name.
        /// </summary>
        /// <remarks>
        /// The records of the zone are those whose name is in it and in no zone
        /// within it. A zone within it is delegated: its NS records are the
        /// zone's as well, and so are the addresses of its name servers that
        /// are in it - the glue a secondary of the zone alone needs to find them
        /// (RFC 1034 §4.2.1).
        /// </remarks>
        public (Zone Zone, IReadOnlyList<IDNSResourceRecord> Records)? TransferOf(String Name)
        {

            var apex = Normalized(Name);

            lock (gate)
            {

                if (zones.FirstOrDefault(zone => zone.Apex == apex) is not Zone zone)
                    return null;

                if (zone.IsSecondary)
                {

                    if (!zone.HasSyncedData || zone.IsExpired(now()))
                        return null;

                    var secondarySOA = zone.SOA(DefaultTTL);
                    var secondaryRecords = new List<IDNSResourceRecord>(zone.SyncedRecords.Count + 2) { secondarySOA };

                    if (!zone.SyncedRecords.Any(record => record.Type == DNSResourceRecordTypes.NS &&
                                                          Normalized(record.DomainName.FullName) == zone.Apex))
                    {
                        secondaryRecords.AddRange(zone.NS(DefaultTTL));
                    }

                    secondaryRecords.AddRange(zone.SyncedRecords);
                    secondaryRecords.Add(secondarySOA);

                    return (zone, secondaryRecords);

                }

                Zone? OwnerOf(String NormalizedName)

                    => zones.Where          (other => other.Contains(NormalizedName)).
                             OrderByDescending(other => other.Apex.Length).
                             FirstOrDefault();

                // The zones directly within it: in it, and in no other zone within it.
                var delegated  = zones.Where(other => other != zone &&
                                                      zone.Contains(other.Apex) &&
                                                      OwnerOf(ParentOf(other.Apex)) == zone).
                                       ToArray();

                var soa        = zone.SOA(DefaultTTL);
                var transfer   = new List<IDNSResourceRecord> { soa };

                if (zone.DNSSEC.Enabled &&
                    signedCache.TryGetValue(zone.Apex, out var cachedSigned) &&
                    cachedSigned.State.Signed)
                {
                    foreach (var signedRecord in cachedSigned.SignedRecords)
                        if (signedRecord.Type != DNSResourceRecordTypes.SOA)
                            transfer.Add(signedRecord);

                    transfer.Add(soa);
                    return (zone, transfer);
                }

                transfer.AddRange(zone.NS(DefaultTTL));
                transfer.AddRange(records.Where(record => OwnerOf(Normalized(record.DomainName.FullName)) == zone));

                foreach (var child in delegated)
                {

                    transfer.AddRange(child.NS(DefaultTTL));

                    foreach (var nameServer in child.NameServers.Select(nameServer => Normalized(nameServer.FullName)).
                                                                 Where (nameServer => child.Contains(nameServer)))
                        transfer.AddRange(records.Where(record => record.Type is DNSResourceRecordTypes.A or DNSResourceRecordTypes.AAAA &&
                                                                  Normalized(record.DomainName.FullName) == nameServer));

                }

                transfer.Add(soa);

                return (zone, transfer);

            }

        }

        /// <summary>
        /// The name one label above the given one - "example.org" for
        /// "lab.example.org" - or "" for a name of one label.
        /// </summary>
        private static String ParentOf(String NormalizedName)
        {

            var dot = NormalizedName.IndexOf('.');

            return dot < 0
                       ? ""
                       : NormalizedName[(dot + 1)..];

        }

        #endregion

        #region DNSSEC: DNSSECStateOf / SignedZoneCount / ZonesDueForResign / TrySetDNSSEC / TryResignZone / TryRolloverDNSSEC

        /// <summary>
        /// Live DNSSEC signing state of the given zone (never includes private keys).
        /// </summary>
        public ZoneDNSSECState DNSSECStateOf(Zone Zone)
        {
            lock (gate)
            {
                if (signedCache.TryGetValue(Zone.Apex, out var cached))
                    return cached.State;

                var summaries = !Zone.IsSecondary && Zone.DNSSEC.Enabled && keyStore is not null
                                    ? keyStore.SummariesOf(Zone.Name, Zone.DNSSEC)
                                    : [];

                return new ZoneDNSSECState(Zone.DNSSEC, Signed: false, SignedAt: null, SignaturesExpireAt: null, Keys: summaries);
            }
        }

        /// <summary>
        /// Number of primary zones currently served with active DNSSEC signatures.
        /// </summary>
        public Int32 SignedZoneCount
        {
            get
            {
                lock (gate)
                    return signedCache.Values.Count(c => c.State.Signed);
            }
        }

        /// <summary>
        /// Signed primary zones whose RRSIG expiration is within their configured
        /// <see cref="ZoneDNSSEC.ResignBefore"/> window at <paramref name="Now"/>.
        /// </summary>
        public IReadOnlyList<Zone> ZonesDueForResign(DateTimeOffset Now)
        {
            lock (gate)
            {
                var due = new List<Zone>();
                foreach (var zone in zones)
                {
                    if (zone.IsSecondary || !zone.DNSSEC.Enabled)
                        continue;

                    if (!signedCache.TryGetValue(zone.Apex, out var cached) ||
                        !cached.State.Signed ||
                        cached.State.SignaturesExpireAt is not DateTimeOffset expiresAt ||
                        Now + zone.DNSSEC.ResignBefore >= expiresAt)
                    {
                        due.Add(zone);
                    }
                }
                return due;
            }
        }

        /// <summary>
        /// Enable, reconfigure, or disable online DNSSEC signing on a primary zone.
        /// Generates signing keys automatically when needed, bumps the SOA serial,
        /// persists to configuration.json, signs the zone immediately, and triggers NOTIFY.
        /// </summary>
        public Boolean TrySetDNSSEC(String                                  Name,
                                    ZoneDNSSEC                              Policy,
                                    out Zone?                               Changed,
                                    out ZoneDNSSECState?                    State,
                                    [NotNullWhen(false)] out String?        Error,
                                    out Boolean                             NotSaved)
        {

            Changed  = null;
            State    = null;
            Error    = null;
            NotSaved = false;

            var apex = Normalized(Name);

            lock (gate)
            {

                if (zones.FirstOrDefault(z => z.Apex == apex) is not Zone zone)
                {
                    Error = $"The name server is not authoritative for {Name}.";
                    return false;
                }

                if (zone.IsSecondary)
                {
                    Error = $"Cannot configure local DNSSEC signing on secondary zone {zone.Name.FullName}: signed records transferred from its primary are served as received.";
                    return false;
                }

                if (Policy.Enabled && keyStore is null)
                {
                    Error = "No DNSSEC key store is configured on this server.";
                    return false;
                }

                if (Policy.Enabled)
                {
                    try
                    {
                        keyStore!.EnsureKeys(zone.Name, Policy);
                    }
                    catch (Exception e)
                    {
                        Error = $"Could not prepare DNSSEC keys for {zone.Name.FullName}: {e.Message}";
                        return false;
                    }
                }

                var updated = zone with {
                                  DNSSEC = Policy,
                                  Serial = Zone.NextSerial(zone.Serial, now())
                              };

                var nextZones = zones.Select(other => other == zone ? updated : other).ToList();

                if (!TryCommit(records, nextZones, out Error, ForceResignApex: apex))
                {
                    NotSaved = true;
                    return false;
                }

                Changed = updated;
                State   = DNSSECStateOf(updated);
                return true;

            }

        }

        /// <summary>
        /// Force an immediate re-sign of a DNSSEC-enabled primary zone with fresh
        /// signature inception/expiration timestamps and a bumped SOA serial.
        /// </summary>
        public Boolean TryResignZone(String                                 Name,
                                     out Zone?                              Changed,
                                     out ZoneDNSSECState?                   State,
                                     [NotNullWhen(false)] out String?       Error,
                                     out Boolean                            NotSaved)
        {

            Changed  = null;
            State    = null;
            Error    = null;
            NotSaved = false;

            var apex = Normalized(Name);

            lock (gate)
            {

                if (zones.FirstOrDefault(z => z.Apex == apex) is not Zone zone)
                {
                    Error = $"The name server is not authoritative for {Name}.";
                    return false;
                }

                if (zone.IsSecondary)
                {
                    Error = $"Cannot re-sign secondary zone {zone.Name.FullName}.";
                    return false;
                }

                if (!zone.DNSSEC.Enabled)
                {
                    Error = $"DNSSEC signing is not enabled on {zone.Name.FullName}.";
                    return false;
                }

                if (keyStore is null)
                {
                    Error = "No DNSSEC key store is configured on this server.";
                    return false;
                }

                var updated   = zone with { Serial = Zone.NextSerial(zone.Serial, now()) };
                var nextZones = zones.Select(other => other == zone ? updated : other).ToList();

                if (!TryCommit(records, nextZones, out Error, ForceResignApex: apex))
                {
                    NotSaved = true;
                    return false;
                }

                Changed = updated;
                State   = DNSSECStateOf(updated);
                return true;

            }

        }

        /// <summary>
        /// Rotate ZSK, KSK, or all active signing keys of a DNSSEC-enabled primary zone,
        /// bump its SOA serial, re-sign immediately, and return the updated key summaries &amp; DS records.
        /// </summary>
        public Boolean TryRolloverDNSSEC(String                                 Name,
                                         DNSSECRolloverRole                     Role,
                                         out Zone?                              Changed,
                                         out ZoneDNSSECState?                   State,
                                         [NotNullWhen(false)] out String?       Error,
                                         out Boolean                            NotSaved)
        {

            Changed  = null;
            State    = null;
            Error    = null;
            NotSaved = false;

            var apex = Normalized(Name);

            lock (gate)
            {

                if (zones.FirstOrDefault(z => z.Apex == apex) is not Zone zone)
                {
                    Error = $"The name server is not authoritative for {Name}.";
                    return false;
                }

                if (zone.IsSecondary)
                {
                    Error = $"Cannot roll over DNSSEC keys on secondary zone {zone.Name.FullName}.";
                    return false;
                }

                if (!zone.DNSSEC.Enabled)
                {
                    Error = $"DNSSEC signing is not enabled on {zone.Name.FullName}.";
                    return false;
                }

                if (keyStore is null)
                {
                    Error = "No DNSSEC key store is configured on this server.";
                    return false;
                }

                try
                {
                    keyStore.Rollover(zone.Name, zone.DNSSEC, Role);
                }
                catch (Exception e)
                {
                    Error = $"Could not roll over DNSSEC keys for {zone.Name.FullName}: {e.Message}";
                    return false;
                }

                var updated   = zone with { Serial = Zone.NextSerial(zone.Serial, now()) };
                var nextZones = zones.Select(other => other == zone ? updated : other).ToList();

                if (!TryCommit(records, nextZones, out Error, ForceResignApex: apex))
                {
                    NotSaved = true;
                    return false;
                }

                Changed = updated;
                State   = DNSSECStateOf(updated);
                return true;

            }

        }

        #endregion

        #region TrySetTransfer(Name, Transfer, TransferKeys, Notify, out Changed, out Error, out NotSaved)

        /// <summary>
        /// To whom the zone of the given name may be transferred, by which TSIG
        /// keys, and whom it tells of a new serial: what is given is the whole
        /// of it from now on, what is null stays as it is. Its serial stays as
        /// well: what it holds did not change.
        /// </summary>
        public Boolean TrySetTransfer(String                                 Name,
                                      IReadOnlyList<System.Net.IPNetwork>?   Transfer,
                                      IReadOnlyList<DomainName>?             TransferKeys,
                                      IReadOnlyList<System.Net.IPEndPoint>?  Notify,
                                      out Zone?                              Changed,
                                      [NotNullWhen(false)] out String?       Error,
                                      out Boolean                            NotSaved)
        {

            Changed   = null;
            NotSaved  = false;

            var apex  = Normalized(Name);

            lock (gate)
            {

                if (zones.FirstOrDefault(zone => zone.Apex == apex) is not Zone zone)
                {
                    Error = $"The name server is not authoritative for {Name}.";
                    return false;
                }

                var changed = zone with {
                                  Transfer      = Transfer     ?? zone.Transfer,
                                  TransferKeys  = TransferKeys ?? zone.TransferKeys,
                                  Notify        = Notify       ?? zone.Notify
                              };

                if (!TryCommit(records, [ .. zones.Select(other => other == zone ? changed : other) ], out Error))
                {
                    NotSaved = true;
                    return false;
                }

                Changed = changed;
                return true;

            }

        }

        #endregion

        #region TrySetZoneSOA(...) / TrySetZonePrimaries(...) / TryApplySecondaryTransfer(...) / TryTouchSecondaryRefresh(...)

        /// <summary>
        /// Updates the SOA parameters and/or authoritative NS list of a primary
        /// zone at runtime, advancing its serial whenever any SOA or NS field
        /// changed so secondaries and caches pick up the new values.
        /// </summary>
        public Boolean TrySetZoneSOA(String                             Name,
                                     IReadOnlyList<DomainName>?         NameServers,
                                     org.GraphDefined.Vanaheimr.Hermod.Mail.SimpleEMailAddress?  Hostmaster,
                                     TimeSpan?                          Refresh,
                                     TimeSpan?                          Retry,
                                     TimeSpan?                          Expire,
                                     TimeSpan?                          Minimum,
                                     out Zone?                          Changed,
                                     [NotNullWhen(false)] out String?   Error,
                                     out Boolean                        NotSaved,
                                     out Boolean                        NotFound)
        {

            Changed   = null;
            NotSaved  = false;
            NotFound  = false;

            var apex  = Normalized(Name);

            lock (gate)
            {

                if (zones.FirstOrDefault(zone => zone.Apex == apex) is not Zone zone)
                {
                    NotFound = true;
                    Error    = $"The name server is not authoritative for {Name}.";
                    return false;
                }

                if (zone.IsSecondary)
                {
                    Error = $"{zone.Name.FullName} is a secondary zone (transferred from {String.Join(", ", zone.Primaries.Select(Zone.TextOf))}): " +
                            "its SOA and NS records come from its primary.";
                    return false;
                }

                if (NameServers is { Count: 0 })
                {
                    Error = $"The zone {zone.Name.FullName} needs at least one name server.";
                    return false;
                }

                var nextNameServers = NameServers ?? zone.NameServers;
                var nextHostmaster  = Hostmaster  ?? zone.Hostmaster;
                var nextRefresh     = Refresh     ?? zone.Refresh;
                var nextRetry       = Retry       ?? zone.Retry;
                var nextExpire      = Expire      ?? zone.Expire;
                var nextMinimum     = Minimum     ?? zone.Minimum;

                var sameNS = nextNameServers.Count == zone.NameServers.Count &&
                             nextNameServers.Zip(zone.NameServers).All(pair => Normalized(pair.First.FullName) == Normalized(pair.Second.FullName));

                var anyChanged = !sameNS                              ||
                                 nextHostmaster != zone.Hostmaster    ||
                                 nextRefresh    != zone.Refresh       ||
                                 nextRetry      != zone.Retry         ||
                                 nextExpire     != zone.Expire        ||
                                 nextMinimum    != zone.Minimum;

                var changed = zone with {
                                  NameServers  = nextNameServers,
                                  Hostmaster   = nextHostmaster,
                                  Refresh      = nextRefresh,
                                  Retry        = nextRetry,
                                  Expire       = nextExpire,
                                  Minimum      = nextMinimum,
                                  Serial       = anyChanged
                                                     ? Zone.NextSerial(zone.Serial, now())
                                                     : zone.Serial
                              };

                if (anyChanged &&
                    !TryCommit(records, [ .. zones.Select(other => other == zone ? changed : other) ], out Error))
                {
                    NotSaved = true;
                    return false;
                }

                Error   = null;
                Changed = changed;
                return true;

            }

        }

        /// <summary>
        /// Updates the primary server endpoints and/or TSIG key of a secondary
        /// zone at runtime.
        /// </summary>
        public Boolean TrySetZonePrimaries(String                                 Name,
                                           IReadOnlyList<System.Net.IPEndPoint>?  Primaries,
                                           DomainName?                            PrimaryKey,
                                           Boolean                                UpdatePrimaryKey,
                                           out Zone?                              Changed,
                                           [NotNullWhen(false)] out String?       Error,
                                           out Boolean                            NotSaved,
                                           out Boolean                            NotFound)
        {

            Changed   = null;
            NotSaved  = false;
            NotFound  = false;

            var apex  = Normalized(Name);

            lock (gate)
            {

                if (zones.FirstOrDefault(zone => zone.Apex == apex) is not Zone zone)
                {
                    NotFound = true;
                    Error    = $"The name server is not authoritative for {Name}.";
                    return false;
                }

                if (!zone.IsSecondary)
                {
                    Error = $"{zone.Name.FullName} is a primary zone, not a secondary zone.";
                    return false;
                }

                if (Primaries is { Count: 0 })
                {
                    Error = $"The secondary zone {zone.Name.FullName} needs at least one primary server.";
                    return false;
                }

                var changed = zone with {
                                  Primaries   = Primaries ?? zone.Primaries,
                                  PrimaryKey  = UpdatePrimaryKey ? PrimaryKey : zone.PrimaryKey
                              };

                if (!TryCommit(records, [ .. zones.Select(other => other == zone ? changed : other) ], out Error))
                {
                    NotSaved = true;
                    return false;
                }

                Changed = changed;
                return true;

            }

        }

        /// <summary>
        /// Atomically installs a newly transferred snapshot (SOA and all records
        /// between the opening and closing SOA) into a secondary zone.
        /// </summary>
        public Boolean TryApplySecondaryTransfer(String                             Name,
                                                 SOA                                OpeningSOA,
                                                 IReadOnlyList<IDNSResourceRecord>  TransferredRecords,
                                                 DateTimeOffset                     SyncedAt,
                                                 out Zone?                          Updated,
                                                 [NotNullWhen(false)] out String?   Error)
        {

            Updated  = null;
            var apex = Normalized(Name);

            lock (gate)
            {

                if (zones.FirstOrDefault(zone => zone.Apex == apex) is not { IsSecondary: true } zone)
                {
                    Error = $"The name server has no secondary zone {Name}.";
                    return false;
                }

                // A primary may name the root where there is nobody to write to, but
                // the SOA a zone makes is written from an e-mail address: kept under
                // another one, the zone would no longer be the one of its primary.
                if (OpeningSOA.EMail is not SimpleEMailAddress hostmaster)
                {
                    Error = $"The SOA of {zone.Name.FullName} names '{OpeningSOA.ResponsibleName.FullName}' as its hostmaster, which is no mailbox.";
                    return false;
                }

                var apexNS = TransferredRecords.
                                 OfType<NS>().
                                 Where (ns => Normalized(ns.DomainName.FullName) == apex).
                                 Select(ns => ns.NameServer).
                                 DistinctBy(ns => Normalized(ns.FullName)).
                                 ToList();

                // Ensure the SOA MNAME comes first so Zone.SOA() reproduces the
                // primary's MNAME faithfully.
                var mname = Normalized(OpeningSOA.Server.FullName);
                var existingIndex = apexNS.FindIndex(ns => Normalized(ns.FullName) == mname);
                if (existingIndex > 0)
                {
                    var primaryNS = apexNS[existingIndex];
                    apexNS.RemoveAt(existingIndex);
                    apexNS.Insert(0, primaryNS);
                }
                else if (existingIndex < 0)
                {
                    apexNS.Insert(0, OpeningSOA.Server);
                }

                var updated = zone with {
                                  NameServers    = apexNS,
                                  Hostmaster     = hostmaster,
                                  Serial         = OpeningSOA.Serial,
                                  Refresh        = OpeningSOA.Refresh,
                                  Retry          = OpeningSOA.Retry,
                                  Expire         = OpeningSOA.Expire,
                                  Minimum        = OpeningSOA.Minimum,
                                  SOATTL         = OpeningSOA.TimeToLive,
                                  SyncedAt       = SyncedAt,
                                  SyncedRecords  = [ .. TransferredRecords ]
                              };

                if (!TryCommit(records, [ .. zones.Select(other => other == zone ? updated : other) ], out Error))
                    return false;

                Updated = updated;
                return true;

            }

        }

        /// <summary>
        /// Updates <see cref="Zone.SyncedAt"/> of a secondary zone after an SOA
        /// refresh query confirmed its serial is still current, resetting its
        /// expire timer (RFC 1034 §4.3.5).
        /// </summary>
        public Boolean TryTouchSecondaryRefresh(String                            Name,
                                                DateTimeOffset                    SyncedAt,
                                                [NotNullWhen(false)] out String?  Error)
        {

            var apex = Normalized(Name);

            lock (gate)
            {

                if (zones.FirstOrDefault(zone => zone.Apex == apex) is not { IsSecondary: true } zone)
                {
                    Error = $"The name server has no secondary zone {Name}.";
                    return false;
                }

                var updated = zone with { SyncedAt = SyncedAt };

                return TryCommit(records, [ .. zones.Select(other => other == zone ? updated : other) ], out Error);

            }

        }

        #endregion

        #region MadeByTheZones()

        /// <summary>
        /// The SOA and NS records every zone makes, zone by zone.
        /// </summary>
        public IReadOnlyList<IDNSResourceRecord> MadeByTheZones()
        {

            lock (gate)
                return [ .. zones.SelectMany(zone => MadeBy(zone)) ];

        }

        /// <summary>
        /// The SOA and NS records the given zone makes.
        /// </summary>
        public IReadOnlyList<IDNSResourceRecord> MadeBy(Zone Zone)
        {

            if (Zone.IsSecondary)
            {

                if (!Zone.HasSyncedData)
                    return [];

                var syncedNS = Zone.SyncedRecords.
                                   OfType<NS>().
                                   Where(ns => Normalized(ns.DomainName.FullName) == Zone.Apex).
                                   Cast<IDNSResourceRecord>().
                                   ToArray();

                return syncedNS.Length > 0
                           ? [ Zone.SOA(DefaultTTL), .. syncedNS ]
                           : [ Zone.SOA(DefaultTTL), .. Zone.NS(DefaultTTL) ];

            }

            return [ Zone.SOA(DefaultTTL), .. Zone.NS(DefaultTTL) ];

        }

        #endregion

        #region NameServersWithoutAddress(Zone)

        /// <summary>
        /// The name servers of the zone that are in it and have no A or AAAA
        /// record: a resolver sent to them by the NS records cannot find them.
        /// </summary>
        public IReadOnlyList<DomainName> NameServersWithoutAddress(Zone Zone)
        {

            if (Zone.IsSecondary)
                return [];

            lock (gate)
                return [ .. Zone.NameServers.Where(nameServer => {

                                                       var name = Normalized(nameServer.FullName);

                                                       return Zone.Contains(name) &&
                                                              !records.Any(record => record.Type is DNSResourceRecordTypes.A
                                                                                                 or DNSResourceRecordTypes.AAAA &&
                                                                                     Normalized(record.DomainName.FullName) == name);

                                                   }) ];

        }

        #endregion


        #region Subscribe(OnChange, Filter = null)

        /// <summary>
        /// Atomically captures the currently served records passing
        /// <paramref name="Filter"/> and subscribes <paramref name="OnChange"/>
        /// to every subsequent revision's <see cref="DNSZoneChangeSet"/>
        /// (RFC 8765 DNS Push Notifications).
        /// </summary>
        public DNSZoneSubscription Subscribe(Action<DNSZoneChangeSet>            OnChange,
                                             Func<IDNSResourceRecord, Boolean>?  Filter = null)
        {

            ArgumentNullException.ThrowIfNull(OnChange);

            var filter = Filter ?? (_ => true);

            lock (gate)
            {

                var snapshot     = servedByIdentity.Values.Where(filter).ToArray();
                var subscription = new DNSZoneSubscription(Interlocked.Read(ref revision), snapshot, Unsubscribe);

                subscribers.Add(new Subscriber(subscription, OnChange, filter));

                return subscription;

            }

        }

        private void Unsubscribe(DNSZoneSubscription Subscription)
        {
            lock (gate)
                subscribers.RemoveAll(entry => ReferenceEquals(entry.Subscription, Subscription));
        }

        #endregion

        #region Lookup(Question, DNSSECOK, CancellationToken)

        /// <summary>
        /// Answer one question: from the zone its name is in, or from the
        /// records in no zone.
        /// </summary>
        public async Task<DNSZoneLookupResult> Lookup(DNSQuestion        Question,
                                                      Boolean            DNSSECOK            = false,
                                                      CancellationToken  CancellationToken   = default)
        {

            var current  = stores;
            var name     = Normalized(Question.DomainName.FullName);

            foreach (var (zone, store) in current.Zones)
                if (zone.Contains(name))
                {

                    if (zone.IsSecondary && (store is null || zone.IsExpired(now())))
                        return DNSZoneLookupResult.ServerFailure();

                    return await store!.Lookup(Question, DNSSECOK, CancellationToken).ConfigureAwait(false);

                }

            var result = await current.Rest.Lookup(Question, DNSSECOK, CancellationToken).ConfigureAwait(false);

            // Above a zone, a name that is not held is no name that does not
            // exist: the zone's names are below it. NXDOMAIN would deny them too
            // (RFC 8020 §2), and it is no name the server is authoritative for.
            // And when upstream forwarding is switched on, any name held neither
            // by a zone nor among the standalone records is NotAuthoritative so
            // the forwarder passes it upstream (RFC 8499 §6).
            var aboveZone = current.Zones.Any(served => Zone.IsAtOrBelow(served.Zone.Apex, name));

            if (result.Status == DNSZoneLookupStatus.NameError &&
                (aboveZone || ForwardUnheldNames))
            {
                var holdsBelow = aboveZone || current.RestNames.Any(held => Zone.IsAtOrBelow(held, name));
                return DNSZoneLookupResult.NotAuthoritative(HoldsNamesBelow: holdsBelow);
            }

            return result;

        }

        #endregion


        #region (private static) AtTheApex(Records, Zone) / ClashAtTheApex(Zone, Record)

        /// <summary>
        /// The record at the name of the zone that the zone cannot be beside:
        /// an SOA or NS record - the zone makes its own - or a CNAME.
        /// </summary>
        private static IDNSResourceRecord? AtTheApex(IEnumerable<IDNSResourceRecord>  Records,
                                                     Zone                             Zone)

            => Records.FirstOrDefault(record => record.Type is DNSResourceRecordTypes.SOA
                                                            or DNSResourceRecordTypes.NS
                                                            or DNSResourceRecordTypes.CNAME &&
                                                Normalized(record.DomainName.FullName) == Zone.Apex);

        private static String ClashAtTheApex(Zone                Zone,
                                             IDNSResourceRecord  Record)

            => Record is CNAME cname
                   ? $"{Zone.Name.FullName} is an alias of {cname.CName.FullName}: the name of a zone has its SOA and NS records, and a name with a CNAME has no other record (RFC 1034 §3.6.2)."
                   : $"The records hold an {ADNSResourceRecord.TypeName(Record.Type)} record at {Zone.Name.FullName}: the zone makes its SOA and NS records itself.";

        #endregion

        #region (private) Counted(Name)

        /// <summary>
        /// The zones, with the serial of the one the given name is in counted
        /// on: a change of one of its records is a change of the zone.
        /// </summary>
        private List<Zone> Counted(String Name)
        {

            var changed = zones.Where          (zone => zone.Contains(Name)).
                                OrderByDescending(zone => zone.Apex.Length).
                                FirstOrDefault();

            return [ .. zones.Select(zone => zone == changed
                                                 ? zone with { Serial = Zone.NextSerial(zone.Serial, now()) }
                                                 : zone) ];

        }

        #endregion

        #region (private) TryCommit(Records, Zones, out Error, ForceResignApex = null)

        /// <summary>
        /// Write the given records and zones, and - where that worked - answer
        /// with them from now on; change nothing otherwise.
        /// </summary>
        private Boolean TryCommit(IReadOnlyList<IDNSResourceRecord>  Records,
                                  IReadOnlyList<Zone>                Zones,
                                  [NotNullWhen(false)] out String?   Error,
                                  String?                            ForceResignApex = null)
        {

            Error = persist?.Invoke([ .. Records.Select(record => record.ToZoneFileString()) ], Zones);

            if (Error is not null)
                return false;

            // Copied first: the records given may be the list itself.
            var updatedRecords  = Records.ToArray();
            var updatedZones    = Zones.  ToArray();

            var before          = zones.ToArray();

            records.Clear();
            records.AddRange(updatedRecords);

            zones.Clear();
            zones.AddRange(updatedZones);

            Rebuild(ForceResignApex);

            OnCommitted?.Invoke(before, updatedZones);

            return true;

        }

        #endregion

        #region (private) Rebuild(ForceResignApex = null)

        /// <summary>
        /// The stores made anew from the records and zones, and put in place in
        /// one step: a lookup in between finds either all of what was before, or
        /// all of what is now.
        /// </summary>
        private void Rebuild(String? ForceResignApex = null)
        {

            if (notifying)
                throw new InvalidOperationException("ResourceRecords cannot be mutated from within an IDNSZoneChangeNotifier callback.");

            var before = servedByIdentity;
            var after  = new Dictionary<String, IDNSResourceRecord>(StringComparer.Ordinal);

            void Track(IDNSResourceRecord Record)
                => after[DNSZoneRecordIdentity.Of(Record)] = Record;

            var orderedZones = zones.OrderByDescending(zone => zone.Apex.Length).ToArray();
            var activeApexes = orderedZones.Select(zone => zone.Apex).ToHashSet(StringComparer.Ordinal);

            // Drop DNSSEC cache entries for zones that were removed.
            foreach (var staleApex in signedCache.Keys.Where(k => !activeApexes.Contains(k)).ToArray())
                signedCache.Remove(staleApex);

            // Partition records by longest-matching zone (or standalone rest).
            var ownedByZone = new Dictionary<String, List<IDNSResourceRecord>>(StringComparer.Ordinal);
            foreach (var zone in orderedZones)
                ownedByZone[zone.Apex] = [];

            var rest      = new InMemoryDNSZone();
            var restNames = new HashSet<String>(StringComparer.Ordinal);

            foreach (var record in records)
            {

                var name    = Normalized(record.DomainName.FullName);
                var matched = orderedZones.FirstOrDefault(z => z.Contains(name));

                if (matched is not null)
                {
                    if (!matched.IsSecondary)
                        ownedByZone[matched.Apex].Add(record);
                }
                else
                {
                    rest.Add(record);
                    restNames.Add(name);
                    Track(record);
                }

            }

            var served = orderedZones.Select(zone => {

                if (zone.IsSecondary)
                {

                    signedCache.Remove(zone.Apex);

                    if (!zone.HasSyncedData)
                        return (Zone: zone, Store: (InMemoryDNSZone?) null);

                    var soa            = zone.SOA(DefaultTTL);
                    var secondaryStore = new InMemoryDNSZone().Add([ soa ]);
                    Track(soa);

                    if (!zone.SyncedRecords.Any(record => record.Type == DNSResourceRecordTypes.NS &&
                                                          Normalized(record.DomainName.FullName) == zone.Apex))
                    {
                        var fallbackNS = zone.NS(DefaultTTL);
                        secondaryStore.Add(fallbackNS);
                        foreach (var ns in fallbackNS)
                            Track(ns);
                    }

                    secondaryStore.Add(zone.SyncedRecords);
                    foreach (var synced in zone.SyncedRecords)
                        Track(synced);

                    return (Zone: zone, Store: (InMemoryDNSZone?) secondaryStore);

                }

                var unsigned = new List<IDNSResourceRecord>();
                unsigned.AddRange(MadeBy(zone));
                unsigned.AddRange(ownedByZone[zone.Apex]);

                if (zone.DNSSEC.Enabled && keyStore is not null)
                {

                    // Include direct child zone delegations (NS + glue) so the signed
                    // NSEC/NSEC3 chain and AXFR represent delegations accurately (RFC 4035 §2.2).
                    Zone? OwnerOf(String NormalizedName)
                        => orderedZones.FirstOrDefault(other => other.Contains(NormalizedName));

                    var delegated = orderedZones.Where(other => other != zone &&
                                                                zone.Contains(other.Apex) &&
                                                                OwnerOf(ParentOf(other.Apex)) == zone);

                    foreach (var child in delegated)
                    {
                        unsigned.AddRange(child.NS(DefaultTTL));
                        foreach (var nameServer in child.NameServers.Select(ns => Normalized(ns.FullName)).
                                                                     Where (ns => child.Contains(ns)))
                            unsigned.AddRange(records.Where(r => r.Type is DNSResourceRecordTypes.A or DNSResourceRecordTypes.AAAA &&
                                                                 Normalized(r.DomainName.FullName) == nameServer));
                    }

                    var (keys, summaries) = keyStore.EnsureKeys(zone.Name, zone.DNSSEC);

                    var fingerprint = String.Join("\n",
                                          new[] {
                                              $"serial:{zone.Serial}",
                                              "keys:" + String.Join(",", summaries.Select(s => $"{s.Role}:{s.Algorithm}:{s.KeyTag}"))
                                          }.Concat(unsigned.Select(r => $"{DNSZoneRecordIdentity.Of(r)}@{(Int64) r.TimeToLive.TotalSeconds}").
                                                            OrderBy(s => s, StringComparer.Ordinal)));

                    IReadOnlyList<IDNSResourceRecord> signedRecords;

                    if (!String.Equals(ForceResignApex, zone.Apex, StringComparison.Ordinal) &&
                        signedCache.TryGetValue(zone.Apex, out var cached) &&
                        cached.Fingerprint == fingerprint &&
                        cached.Policy == zone.DNSSEC)
                    {
                        signedRecords = cached.SignedRecords;
                    }
                    else
                    {
                        var signedAt   = now();
                        var inception  = signedAt.UtcDateTime.AddHours(-1);
                        var expiration = signedAt.UtcDateTime.Add(zone.DNSSEC.SignatureValidity);
                        signedRecords  = DNSSECZoneSigner.Sign(
                                             unsigned,
                                             zone.Name,
                                             keys,
                                             inception,
                                             expiration,
                                             zone.DNSSEC.ToNSEC3Parameters()
                                         );

                        var state = new ZoneDNSSECState(
                                        Settings:            zone.DNSSEC,
                                        Signed:              true,
                                        SignedAt:            signedAt,
                                        SignaturesExpireAt:  signedAt.Add(zone.DNSSEC.SignatureValidity),
                                        Keys:                summaries
                                    );

                        signedCache[zone.Apex] = new SignedZoneCache(fingerprint, zone.DNSSEC, signedRecords, state);
                    }

                    foreach (var rr in signedRecords)
                        Track(rr);

                    return (Zone: zone, Store: (InMemoryDNSZone?) new InMemoryDNSZone().Add(signedRecords));

                }

                signedCache.Remove(zone.Apex);

                foreach (var rr in unsigned)
                    Track(rr);

                return (Zone: zone, Store: (InMemoryDNSZone?) new InMemoryDNSZone().Add(unsigned));

            }).ToArray();

            stores           = new Stores(served, rest, restNames);
            servedByIdentity = after;

            var added   = after. Where (entry => !before.TryGetValue(entry.Key, out var was) || was.TimeToLive != entry.Value.TimeToLive).
                                 Select(entry => entry.Value).
                                 ToArray();

            var removed = before.Where (entry => !after.ContainsKey(entry.Key)).
                                 Select(entry => entry.Value).
                                 ToArray();

            if (added.Length == 0 && removed.Length == 0)
                return;

            var currentRevision = Interlocked.Increment(ref revision);

            if (subscribers.Count == 0)
                return;

            var changeSet = new DNSZoneChangeSet(currentRevision, added, removed);

            notifying = true;

            try
            {

                foreach (var subscriber in subscribers.ToArray())
                {

                    if (subscriber.Subscription.IsEnded)
                        continue;

                    try
                    {

                        var matching = changeSet.Where(subscriber.Filter);

                        if (!matching.IsEmpty)
                            subscriber.OnChange(matching);

                    }
                    catch (Exception e)
                    {
                        subscriber.Subscription.Faulted(e);
                    }

                }

            }
            finally
            {
                notifying = false;
            }

        }

        #endregion
    }

}
