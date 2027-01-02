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

using System.Net;
using System.Text;
using System.Globalization;
using System.Text.RegularExpressions;
using System.Diagnostics.CodeAnalysis;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace cloud.charging.open.DNSServer
{

    /// <summary>
    /// What came of a change of the records: what to say, and - where nothing
    /// changed - why not, by whose fault.
    /// </summary>
    /// <param name="Said">What changed, in a sentence - or, where nothing did, why not.</param>
    /// <param name="Note">What else changed with it, if anything.</param>
    /// <param name="Outcome">Whether it changed, and why not.</param>
    public sealed record RecordsChange(String               Said,
                                       String?              Note,
                                       RecordsChangeOutcome Outcome)
    {

        /// <summary>
        /// Whether the records changed.
        /// </summary>
        public Boolean Changed
            => Outcome == RecordsChangeOutcome.Changed;

    }

    /// <summary>
    /// Whether a change of the records was made, and why not.
    /// </summary>
    public enum RecordsChangeOutcome
    {

        /// <summary>
        /// In effect, and written.
        /// </summary>
        Changed,

        /// <summary>
        /// What was asked for is no change that can be made: no name, no
        /// address, a record there already.
        /// </summary>
        Refused,

        /// <summary>
        /// There was nothing to take away.
        /// </summary>
        NothingMatched,

        /// <summary>
        /// The records could not be written, so nothing was put into effect.
        /// </summary>
        NotSaved

    }


    public partial class DNSServerNode
    {

        #region Add(Type, Name, Data, TTL, By)

        /// <summary>
        /// The given name answers with a record of the given type as well, from
        /// now on - as the command line's "*Records add" commands and the JSON
        /// API's ADD v1/dnsServer/records/{type} say it.
        /// </summary>
        /// <param name="Type">A, AAAA, TXT, CNAME, MX, SRV, PTR, CAA, TLSA, SSHFP, SVCB or HTTPS.</param>
        /// <param name="Name">The name, complete; a trailing dot is optional. For a PTR record an IPv4 or IPv6 address as well, for the name it is looked up by.</param>
        /// <param name="Data">What it answers with, as it was typed - as a zone file writes it.</param>
        /// <param name="TTL">The TTL as it was typed - seconds, or with s, m, h or d after it - or null for the "defaultTTL".</param>
        /// <param name="By">Who added it, for the log.</param>
        public RecordsChange Add(DNSResourceRecordTypes  Type,
                                 String                  Name,
                                 String                  Data,
                                 String?                 TTL,
                                 String                  By)
        {

            if (!ResourceRecords.Changeable.Contains(Type))
                return new ($"A record of the type {ADNSResourceRecord.TypeName(Type)} is written into the \"dnsServer\" section by hand.", null, RecordsChangeOutcome.Refused);

            if (!TryParseOwner(Type, Name, out var domainName, out var error) ||
                !TryCheckConfigurableName(domainName, out error))
                return new (error, null, RecordsChangeOutcome.Refused);

            var ttl = Settings.DefaultTTL;

            if (!String.IsNullOrWhiteSpace(TTL) && !DNSServerSettings.TryParseTTL(TTL, out ttl))
                return new ($"'{TTL}' is no TTL: a number of seconds, or one with s, m, h or d after it.", null, RecordsChangeOutcome.Refused);

            if (!TryMake(Type, domainName, Data, ttl, out var record, out error))
                return new (error, null, RecordsChangeOutcome.Refused);

            if (!Records.TryAdd(record, out var note, out error, out var notSaved))
                return new (error, null, notSaved ? RecordsChangeOutcome.NotSaved : RecordsChangeOutcome.Refused);

            var said = record is CNAME cname
                           ? $"{domainName.FullName} is an alias of {cname.CName.FullName} from now on, TTL {(Int64) ttl.TotalSeconds} s."
                           : $"{domainName.FullName} answers with {ResourceRecords.Said(record)} from now on, TTL {(Int64) ttl.TotalSeconds} s.";

            Log.Notice($"{said} ({By})", "dnsserver", "records");

            return new (said, CombineNotes(note, LinkLocalNote(domainName)), RecordsChangeOutcome.Changed);

        }

        #endregion

        #region Remove(Type, Name, Data, By)

        /// <summary>
        /// The given name no longer answers with the given record of the given
        /// type - with any of the type, where no data is given - as the command
        /// line's "... remove" and the JSON API's
        /// REMOVE v1/dnsServer/records/{type} say it.
        /// </summary>
        /// <param name="Type">A, AAAA, TXT, CNAME, MX, SRV, PTR, CAA, TLSA, SSHFP, SVCB or HTTPS.</param>
        /// <param name="Name">The name, complete; a trailing dot is optional. For a PTR record an IPv4 or IPv6 address as well.</param>
        /// <param name="Data">What the record is removed by, as it was typed - either its full RDATA for one exact record, or the single distinguishing value (mail exchange, target name, CAA value, hexadecimal fingerprint/certificate data) - or null for every record of the type.</param>
        /// <param name="By">Who removed it, for the log.</param>
        public RecordsChange Remove(DNSResourceRecordTypes  Type,
                                    String                  Name,
                                    String?                 Data,
                                    String                  By)
        {

            var type = ADNSResourceRecord.TypeName(Type);

            if (!ResourceRecords.Changeable.Contains(Type))
                return new ($"A record of the type {type} is taken out of the \"dnsServer\" section by hand.", null, RecordsChangeOutcome.Refused);

            Func<IDNSResourceRecord, Boolean>? matches = null;
            String?                            said    = null;

            if (!TryParseOwner(Type, Name, out var owner, out var ownerError))
                return new (ownerError, null, RecordsChangeOutcome.Refused);

            if (!String.IsNullOrEmpty(Data))
            {

                if (String.IsNullOrWhiteSpace(Data))
                    return new ("What should be removed?", null, RecordsChangeOutcome.Refused);

                // Where the whole RDATA is given, match that one record alone so
                // other records of the same owner and target stay untouched.
                if (TryMake(Type, owner, Data, Settings.DefaultTTL, out var exactWanted, out var makeError))
                {
                    matches  = record => ResourceRecords.SameData(record, exactWanted);
                    said     = ResourceRecords.Said(exactWanted);
                }

                else if (ResourceRecords.RemovedByName.Contains(Type))
                {

                    var words = Data.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

                    if (words.Length != 1)
                        return new (makeError, null, RecordsChangeOutcome.Refused);

                    DomainName? target;

                    if (Type is DNSResourceRecordTypes.SVCB or DNSResourceRecordTypes.HTTPS && words[0] == ".")
                        target = DomainName.ParseLenient(".");
                    else if (!ResourceRecords.TryParseName(words[0], out target, out var targetError))
                        return new (targetError, null, RecordsChangeOutcome.Refused);

                    var wantedName = ResourceRecords.Normalized(target.FullName);

                    matches  = record => ResourceRecords.ValueOf(record) is String value &&
                                         ResourceRecords.Normalized(value) == wantedName;
                    said     = Type switch {
                                   DNSResourceRecordTypes.MX                           => $"the mail exchange {target.FullName}",
                                   DNSResourceRecordTypes.SRV                          => $"the service at {target.FullName}",
                                   DNSResourceRecordTypes.SVCB or
                                   DNSResourceRecordTypes.HTTPS                        => $"target {target.FullName}",
                                   _                                                   => $"the name {target.FullName}"
                               };

                }

                else if (ResourceRecords.RemovedByHex.Contains(Type))
                {

                    var words = Data.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

                    if (words.Length != 1)
                        return new (makeError, null, RecordsChangeOutcome.Refused);

                    if (!TryParseHex(words[0],
                                     Type == DNSResourceRecordTypes.TLSA ? "certificate association data" : "SSH key fingerprint",
                                     out var hexBytes,
                                     out var hexError))
                        return new (hexError, null, RecordsChangeOutcome.Refused);

                    var wantedHex = Convert.ToHexString(hexBytes).ToLowerInvariant();

                    matches  = record => ResourceRecords.ValueOf(record) == wantedHex;
                    said     = wantedHex;

                }

                else if (Type == DNSResourceRecordTypes.CAA)
                {

                    var trimmed          = Data.Trim();
                    var isQuotedSingle   = trimmed.Length >= 2 && trimmed.StartsWith('"') && trimmed.EndsWith('"') && !trimmed[1..^1].Contains('"');
                    var isUnquotedSingle = !trimmed.Any(Char.IsWhiteSpace) && !trimmed.Contains('"');

                    if (!isQuotedSingle && !isUnquotedSingle)
                        return new (makeError, null, RecordsChangeOutcome.Refused);

                    var wantedValue = isQuotedSingle ? trimmed[1..^1] : trimmed;

                    matches  = record => ResourceRecords.ValueOf(record) == wantedValue;
                    said     = $"CAA value \"{wantedValue}\"";

                }

                else
                    return new (makeError, null, RecordsChangeOutcome.Refused);

            }

            if (!Records.TryRemove(owner.FullName, Type, matches, out var removed, out var notSaved))
                return new (notSaved, null, RecordsChangeOutcome.NotSaved);

            if (removed.Count == 0)
                return new (said is not null
                                ? $"{owner.FullName} does not answer with {said}: nothing was removed."
                                : $"{owner.FullName} has no {type} record: nothing was removed.",
                            null,
                            RecordsChangeOutcome.NothingMatched);

            var fullName  = removed[0].DomainName.FullName;

            var told      = removed[0] is CNAME cname
                                ? $"{fullName} is no longer an alias of {cname.CName.FullName}."
                                : $"{fullName} no longer answers with {String.Join(", ", removed.Select(ResourceRecords.Said))}.";

            Log.Notice($"{told} ({By})", "dnsserver", "records");

            return new (told, null, RecordsChangeOutcome.Changed);

        }

        #endregion

        #region AddZone(Name, NameServers, By)

        /// <summary>
        /// The name server is authoritative for the zone of the given name from
        /// now on, with the SOA and NS records it makes - as the command line's
        /// "zones add" and the JSON API's ADD v1/dnsServer/zones say it.
        /// </summary>
        /// <param name="Name">The name of the zone; a trailing dot is optional.</param>
        /// <param name="NameServers">The name servers its NS records name, the first the primary of its SOA - or none for "ns." and the zone.</param>
        /// <param name="By">Who added it, for the log.</param>
        public RecordsChange AddZone(String               Name,
                                     IEnumerable<String>  NameServers,
                                     String               By)
        {

            if (!TryParseZoneName(Name, out var zoneName, out var error) ||
                !TryCheckConfigurableName(zoneName, out error))
                return new (error, null, RecordsChangeOutcome.Refused);

            var nameServers = new List<DomainName>();

            foreach (var nameServer in NameServers.Where(nameServer => !String.IsNullOrWhiteSpace(nameServer)))
            {

                if (!ResourceRecords.TryParseName(nameServer, out var nameServerName, out error))
                    return new (error, null, RecordsChangeOutcome.Refused);

                if (nameServers.Any(known => ResourceRecords.Normalized(known.FullName) == ResourceRecords.Normalized(nameServerName.FullName)))
                    return new ($"{nameServerName.FullName} is given twice.", null, RecordsChangeOutcome.Refused);

                nameServers.Add(nameServerName);

            }

            var zone = Zone.New(zoneName, nameServers, DateTimeOffset.UtcNow);

            if (!Records.TryAddZone(zone, out error, out var notSaved))
                return new (error, null, notSaved ? RecordsChangeOutcome.NotSaved : RecordsChangeOutcome.Refused);

            var said = $"The name server is authoritative for {zone.Name.FullName} from now on: " +
                       $"its SOA names {zone.NameServers[0].FullName} as the primary and {zone.Hostmaster} as the hostmaster, " +
                       $"its NS records {String.Join(", ", zone.NameServers.Select(nameServer => nameServer.FullName))}; serial {zone.Serial}.";

            Log.Notice($"{said} ({By})", "dnsserver", "zones");

            return new (said, CombineNotes(WithoutAddressNote(zone), LinkLocalNote(zone.Name)), RecordsChangeOutcome.Changed);

        }

        /// <summary>
        /// Adds a secondary zone transferred from <paramref name="Primaries"/>
        /// (optionally authenticated with <paramref name="PrimaryKey"/>).
        /// </summary>
        public RecordsChange AddSecondaryZone(String               Name,
                                              IEnumerable<String>  Primaries,
                                              String?              PrimaryKey,
                                              String               By)
        {

            if (!TryParseZoneName(Name, out var zoneName, out var error) ||
                !TryCheckConfigurableName(zoneName, out error))
                return new (error, null, RecordsChangeOutcome.Refused);

            var primaries = new List<IPEndPoint>();

            foreach (var text in Primaries.Where(text => !String.IsNullOrWhiteSpace(text)))
            {

                if (!Zone.TryParseNotify(text, out var endPoint))
                    return new ($"'{text.Trim()}' is no primary server address: \"192.0.2.1\", \"192.0.2.1:5353\", \"[2001:db8::1]:5353\".",
                                null,
                                RecordsChangeOutcome.Refused);

                if (!primaries.Contains(endPoint))
                    primaries.Add(endPoint);

            }

            if (primaries.Count == 0)
                return new ($"A secondary zone needs at least one primary server address.", null, RecordsChangeOutcome.Refused);

            DomainName? primaryKey = null;

            if (!String.IsNullOrWhiteSpace(PrimaryKey))
            {

                if (!ResourceRecords.TryParseName(PrimaryKey, out var parsedKey, out _) ||
                    !Settings.TSIGKeys.Any(key => ResourceRecords.Normalized(key.Name.FullName) == ResourceRecords.Normalized(parsedKey.FullName)))
                {
                    return new ($"'{PrimaryKey.Trim()}' is no TSIG key of this name server: " +
                                (Settings.TSIGKeys.Count == 0
                                     ? $"it has none - they are written into the \"tsigKeys\" of the \"{DNSServerSettings.SectionName}\" section by hand."
                                     : $"it has {String.Join(", ", Settings.TSIGKeys.Select(key => key.Name.FullName))}."),
                                null,
                                RecordsChangeOutcome.Refused);
                }

                primaryKey = parsedKey;

            }

            var zone = Zone.NewSecondary(zoneName, primaries, primaryKey);

            if (!Records.TryAddZone(zone, out error, out var notSaved))
                return new (error, null, notSaved ? RecordsChangeOutcome.NotSaved : RecordsChangeOutcome.Refused);

            var said = $"Secondary zone {zone.Name.FullName} added, pulled from {String.Join(", ", zone.Primaries.Select(Zone.TextOf))}" +
                       (zone.PrimaryKey is not null ? $" (TSIG key {zone.PrimaryKey.FullName})." : ".");

            Log.Notice($"{said} ({By})", "dnsserver", "zones", "secondary");

            return new (said, LinkLocalNote(zone.Name), RecordsChangeOutcome.Changed);

        }

        #endregion

        #region RemoveZone(Name, By)

        /// <summary>
        /// The name server is no longer authoritative for the zone of the given
        /// name - as the command line's "zones remove" and the JSON API's
        /// REMOVE v1/dnsServer/zones say it. Its records stay.
        /// </summary>
        /// <param name="Name">The name of the zone; a trailing dot is optional.</param>
        /// <param name="By">Who removed it, for the log.</param>
        public RecordsChange RemoveZone(String  Name,
                                        String  By)
        {

            if (!TryParseZoneName(Name, out var zoneName, out var error))
                return new (error, null, RecordsChangeOutcome.Refused);

            if (!Records.TryRemoveZone(zoneName.FullName, out var removed, out var notSaved))
                return new (notSaved, null, RecordsChangeOutcome.NotSaved);

            if (removed is null)
                return new ($"The name server is not authoritative for {zoneName.FullName}: nothing was removed.", null, RecordsChangeOutcome.NothingMatched);

            var said = removed.IsSecondary
                           ? $"Secondary zone {removed.Name.FullName} removed."
                           : $"The name server is no longer authoritative for {removed.Name.FullName}: its SOA and NS records are gone, " +
                             "and its records are answered by their name alone.";

            Log.Notice($"{said} ({By})", "dnsserver", "zones");

            return new (said, null, RecordsChangeOutcome.Changed);

        }

        #endregion

        #region SetTransfer(Name, Transfer, TransferKeys, Notify, By)

        /// <summary>
        /// To whom the zone of the given name may be transferred, by which TSIG
        /// keys, and whom it tells of a new serial - as the command line's
        /// "zones transfer", "zones transferKeys" and "zones notify" and the JSON
        /// API's PUT v1/dnsServer/zones/transfer say it. What is given is the
        /// whole of it from now on, an empty list nobody; what is null stays.
        /// </summary>
        /// <param name="Name">The name of the zone; a trailing dot is optional.</param>
        /// <param name="Transfer">Addresses and prefixes: "192.0.2.53", "2001:db8::/32".</param>
        /// <param name="TransferKeys">Names of TSIG keys of the "tsigKeys" of the section.</param>
        /// <param name="Notify">Addresses, with a port where not 53: "192.0.2.53", "[2001:db8::53]:5353".</param>
        /// <param name="By">Who changed it, for the log.</param>
        public RecordsChange SetTransfer(String                Name,
                                         IEnumerable<String>?  Transfer,
                                         IEnumerable<String>?  TransferKeys,
                                         IEnumerable<String>?  Notify,
                                         String                By)
        {

            if (!TryParseZoneName(Name, out var zoneName, out var error))
                return new (error, null, RecordsChangeOutcome.Refused);

            List<System.Net.IPNetwork>?   transfer      = null;
            List<DomainName>?             transferKeys  = null;
            List<System.Net.IPEndPoint>?  notify        = null;

            if (Transfer is not null)
            {

                transfer = [];

                foreach (var text in Transfer.Where(text => !String.IsNullOrWhiteSpace(text)))
                {

                    if (!Zone.TryParseTransfer(text, out var network))
                        return new ($"'{text.Trim()}' is no address or prefix to transfer a zone to: \"192.0.2.53\", \"192.0.2.0/24\", \"2001:db8::/32\".", null, RecordsChangeOutcome.Refused);

                    if (!transfer.Contains(network))
                        transfer.Add(network);

                }

            }

            if (TransferKeys is not null)
            {

                transferKeys = [];

                foreach (var text in TransferKeys.Where(text => !String.IsNullOrWhiteSpace(text)))
                {

                    if (!ResourceRecords.TryParseName(text, out var keyName, out _) ||
                        !Settings.TSIGKeys.Any(key => ResourceRecords.Normalized(key.Name.FullName) == ResourceRecords.Normalized(keyName.FullName)))
                        return new ($"'{text.Trim()}' is no TSIG key of this name server: " +
                                    (Settings.TSIGKeys.Count == 0
                                         ? $"it has none - they are written into the \"tsigKeys\" of the \"{DNSServerSettings.SectionName}\" section by hand, and are known from the next start on."
                                         : $"it has {String.Join(", ", Settings.TSIGKeys.Select(key => key.Name.FullName))}."),
                                    null,
                                    RecordsChangeOutcome.Refused);

                    if (!transferKeys.Any(known => ResourceRecords.Normalized(known.FullName) == ResourceRecords.Normalized(keyName.FullName)))
                        transferKeys.Add(keyName);

                }

            }

            if (Notify is not null)
            {

                notify = [];

                foreach (var text in Notify.Where(text => !String.IsNullOrWhiteSpace(text)))
                {

                    if (!Zone.TryParseNotify(text, out var endPoint))
                        return new ($"'{text.Trim()}' is no address to tell of a new serial: \"192.0.2.53\", \"192.0.2.53:5353\", \"[2001:db8::53]:5353\".", null, RecordsChangeOutcome.Refused);

                    if (!notify.Contains(endPoint))
                        notify.Add(endPoint);

                }

            }

            if (!Records.TrySetTransfer(zoneName.FullName, transfer, transferKeys, notify, out var changed, out error, out var notSaved))
                return new (error, null, notSaved ? RecordsChangeOutcome.NotSaved : RecordsChangeOutcome.NothingMatched);

            var said = $"The zone {changed!.Name.FullName} is transferred to {TransferText(changed)}" +
                       (changed.Notify.Count > 0
                            ? $", and tells {String.Join(", ", changed.Notify.Select(Zone.TextOf))} of each new serial."
                            : ", and tells nobody of a new serial.");

            Log.Notice($"{said} ({By})", "dnsserver", "zones", "transfer");

            // Where a zone is transferred to nobody, but tells somebody of a new
            // serial, that somebody is told of what it may not ask for.
            var note = changed.Notify.Count > 0 && changed.Transfer.Count == 0 && changed.TransferKeys.Count == 0
                           ? "It tells secondaries of a new serial that it transfers to nobody: they are refused when they ask for it."
                           : null;

            return new (said, note, RecordsChangeOutcome.Changed);

        }

        /// <summary>
        /// Updates the SOA parameters (hostmaster, refresh, retry, expire,
        /// minimum) and/or NS records of a primary zone at runtime, bumping
        /// its serial when any parameter changed.
        /// </summary>
        public RecordsChange SetZoneSOA(String               Name,
                                        IEnumerable<String>? NameServers,
                                        String?              Hostmaster,
                                        String?              Refresh,
                                        String?              Retry,
                                        String?              Expire,
                                        String?              Minimum,
                                        String               By)
        {

            if (!TryParseZoneName(Name, out var zoneName, out var error))
                return new (error, null, RecordsChangeOutcome.Refused);

            List<DomainName>? nameServers = null;

            if (NameServers is not null)
            {

                nameServers = [];

                foreach (var text in NameServers.Where(text => !String.IsNullOrWhiteSpace(text)))
                {

                    if (!ResourceRecords.TryParseName(text, out var nsName, out var nsProblem))
                        return new (nsProblem, null, RecordsChangeOutcome.Refused);

                    if (nameServers.Any(known => ResourceRecords.Normalized(known.FullName) == ResourceRecords.Normalized(nsName.FullName)))
                        return new ($"{nsName.FullName} is given twice.", null, RecordsChangeOutcome.Refused);

                    nameServers.Add(nsName);

                }

                if (nameServers.Count == 0)
                    return new ($"The zone {zoneName.FullName} needs at least one name server.", null, RecordsChangeOutcome.Refused);

            }

            org.GraphDefined.Vanaheimr.Hermod.Mail.SimpleEMailAddress? hostmaster = null;

            if (Hostmaster is not null)
            {

                if (!Zone.TryParseHostmaster(Hostmaster, out var parsedHostmaster))
                    return new ($"'{Hostmaster.Trim()}' is no hostmaster e-mail address with no dot before its @ (e.g. hostmaster@{zoneName.FullName.TrimEnd('.')}).",
                                null,
                                RecordsChangeOutcome.Refused);

                hostmaster = parsedHostmaster;

            }

            TimeSpan? refresh = null;
            TimeSpan? retry   = null;
            TimeSpan? expire  = null;
            TimeSpan? minimum = null;

            foreach (var (label, raw, requirePositive, assign) in new (String, String?, Boolean, Action<TimeSpan>)[] {
                                                                      ("refresh", Refresh, true,  v => refresh = v),
                                                                      ("retry",   Retry,   true,  v => retry   = v),
                                                                      ("expire",  Expire,  true,  v => expire  = v),
                                                                      ("minimum", Minimum, false, v => minimum = v)
                                                                  })
            {

                if (raw is null)
                    continue;

                if (!DNSServerSettings.TryParseTTL(raw, out var parsed) ||
                    (requirePositive && parsed <= TimeSpan.Zero))
                {
                    return new ($"'{raw.Trim()}' is no valid {label} timer (a duration in seconds, or with s, m, h or d, {(requirePositive ? "at least 1s" : "0 or more")}).",
                                null,
                                RecordsChangeOutcome.Refused);
                }

                assign(parsed);

            }

            if (!Records.TrySetZoneSOA(zoneName.FullName, nameServers, hostmaster, refresh, retry, expire, minimum, out var changed, out error, out var notSaved, out var notFound))
            {
                return new (error,
                            null,
                            notSaved
                                ? RecordsChangeOutcome.NotSaved
                                : notFound
                                      ? RecordsChangeOutcome.NothingMatched
                                      : RecordsChangeOutcome.Refused);
            }

            var said = $"SOA of {changed!.Name.FullName} is now primary {changed.NameServers[0].FullName}, hostmaster {changed.Hostmaster}, " +
                       $"refresh {(Int64) changed.Refresh.TotalSeconds}s, retry {(Int64) changed.Retry.TotalSeconds}s, " +
                       $"expire {(Int64) changed.Expire.TotalSeconds}s, minimum {(Int64) changed.Minimum.TotalSeconds}s; serial {changed.Serial}.";

            Log.Notice($"{said} ({By})", "dnsserver", "zones", "soa");

            return new (said, WithoutAddressNote(changed), RecordsChangeOutcome.Changed);

        }

        /// <summary>
        /// Updates the primary server endpoints and/or primary TSIG key of a
        /// secondary zone at runtime.
        /// </summary>
        public RecordsChange SetZonePrimaries(String               Name,
                                              IEnumerable<String>? Primaries,
                                              String?              PrimaryKey,
                                              Boolean              UpdatePrimaryKey,
                                              String               By)
        {

            if (!TryParseZoneName(Name, out var zoneName, out var error))
                return new (error, null, RecordsChangeOutcome.Refused);

            List<IPEndPoint>? primaries = null;

            if (Primaries is not null)
            {

                primaries = [];

                foreach (var text in Primaries.Where(text => !String.IsNullOrWhiteSpace(text)))
                {

                    if (!Zone.TryParseNotify(text, out var endPoint))
                        return new ($"'{text.Trim()}' is no primary server address: \"192.0.2.1\", \"192.0.2.1:5353\", \"[2001:db8::1]:5353\".",
                                    null,
                                    RecordsChangeOutcome.Refused);

                    if (!primaries.Contains(endPoint))
                        primaries.Add(endPoint);

                }

                if (primaries.Count == 0)
                    return new ($"The secondary zone {zoneName.FullName} needs at least one primary server address.",
                                null,
                                RecordsChangeOutcome.Refused);

            }

            DomainName? primaryKey = null;

            if (UpdatePrimaryKey && !String.IsNullOrWhiteSpace(PrimaryKey))
            {

                if (!ResourceRecords.TryParseName(PrimaryKey, out var parsedKey, out _) ||
                    !Settings.TSIGKeys.Any(key => ResourceRecords.Normalized(key.Name.FullName) == ResourceRecords.Normalized(parsedKey.FullName)))
                {
                    return new ($"'{PrimaryKey.Trim()}' is no TSIG key of this name server.",
                                null,
                                RecordsChangeOutcome.Refused);
                }

                primaryKey = parsedKey;

            }

            if (!Records.TrySetZonePrimaries(zoneName.FullName, primaries, primaryKey, UpdatePrimaryKey, out var changed, out error, out var notSaved, out var notFound))
            {
                return new (error!,
                            null,
                            notSaved
                                ? RecordsChangeOutcome.NotSaved
                                : notFound
                                      ? RecordsChangeOutcome.NothingMatched
                                      : RecordsChangeOutcome.Refused);
            }

            var said = $"Secondary zone {changed!.Name.FullName} pulls from {String.Join(", ", changed.Primaries.Select(Zone.TextOf))}" +
                       (changed.PrimaryKey is not null ? $" (TSIG key {changed.PrimaryKey.FullName})." : ".");

            Log.Notice($"{said} ({By})", "dnsserver", "zones", "secondary");

            return new (said, null, RecordsChangeOutcome.Changed);

        }

        #endregion

        #region WithoutAddressNote(Zone) / LinkLocalNote(Name)

        /// <summary>
        /// What the zone lacks to be found: where a name server of it is in it
        /// and has no address, a resolver sent there cannot find it.
        /// </summary>
        public String? WithoutAddressNote(Zone Zone)
        {

            var missing = Records.NameServersWithoutAddress(Zone);

            return missing.Count > 0
                       ? $"{String.Join(", ", missing.Select(nameServer => nameServer.FullName))} {(missing.Count == 1 ? "has" : "have")} no address yet: " +
                         $"a resolver sent there cannot find this name server. Add one - aRecords add {missing[0].FullName} <IPv4>."
                       : null;

        }

        /// <summary>
        /// Warns when a link-local name (.local. or a link-local reverse domain)
        /// is configured while unicast link-local serving is switched off (RFC 6762 §22.1).
        /// </summary>
        public String? LinkLocalNote(DomainName Name)

            => !ServeLinkLocal && SpecialUseNames.IsLinkLocal(DNSServiceName.Parse(Name.FullName))
                   ? $"{Name.FullName} is a link-local name of Multicast DNS (RFC 6762 §22.1): " +
                     "unicast queries for it are answered NXDOMAIN while \"serveLinkLocal\" (--serve-link-local, or 'dnsServer linkLocal on') is off."
                   : null;

        private static String? CombineNotes(String? First,
                                            String? Second)

            => String.IsNullOrWhiteSpace(First)
                   ? Second
                   : String.IsNullOrWhiteSpace(Second)
                         ? First
                         : $"{First} {Second}";

        /// <summary>
        /// Refuses the special-use names whose answers RFC 6761 §6.3/§6.4 and
        /// RFC 7686 §2 fix by protocol specification regardless of local zones.
        /// </summary>
        private static Boolean TryCheckConfigurableName(DomainName                        Name,
                                                        [NotNullWhen(false)] out String?  Error)
        {

            var serviceName = DNSServiceName.Parse(Name.FullName);

            if (SpecialUseNames.IsLocalhost(serviceName))
            {
                Error = $"{Name.FullName} is a localhost name (RFC 6761 §6.3): its answers are fixed by the protocol — 127.0.0.1 and ::1 — and cannot be changed here.";
                return false;
            }

            if (SpecialUseNames.IsInvalid(serviceName))
            {
                Error = $"{Name.FullName} is in invalid. (RFC 6761 §6.4): an authoritative server answers it with NXDOMAIN whatever is configured.";
                return false;
            }

            if (SpecialUseNames.IsOnion(serviceName))
            {
                Error = $"{Name.FullName} is a .onion name of the Tor network (RFC 7686 §2): an authoritative server answers it with NXDOMAIN whatever is configured.";
                return false;
            }

            Error = null;
            return true;

        }

        #endregion

        #region (private static) TryParseZoneName(Text, out Name, out Error)

        /// <summary>
        /// The name of a zone: complete, and not the root.
        /// </summary>
        private static Boolean TryParseZoneName(String                                Text,
                                                [NotNullWhen(true)]  out DomainName?  Name,
                                                [NotNullWhen(false)] out String?      Error)
        {

            Name = null;

            if (String.IsNullOrWhiteSpace(Text) || Text.Trim() == ".")
            {
                Error = "A zone needs a name, and the root is none for this name server.";
                return false;
            }

            if (Text.Contains('*'))
            {
                Error = $"'{Text.Trim()}' is no name of a zone: a zone has no wildcard in its name.";
                return false;
            }

            return ResourceRecords.TryParseName(Text, out Name, out Error);

        }

        #endregion


        #region (static) TryParseOwner(Type, Name, out Owner, out Error)

        /// <summary>
        /// The name a record of the given type is made for: as it was typed,
        /// and for a PTR record an address as well - 192.0.2.10 is
        /// 10.2.0.192.in-addr.arpa., the name it is looked up by.
        /// </summary>
        public static Boolean TryParseOwner(DNSResourceRecordTypes                Type,
                                            String                                Name,
                                            [NotNullWhen(true)]  out DomainName?  Owner,
                                            [NotNullWhen(false)] out String?      Error)
        {

            if (Type == DNSResourceRecordTypes.PTR &&
                ResourceRecords.TryReverseName(Name, out Owner))
            {
                Error = null;
                return true;
            }

            return ResourceRecords.TryParseName(Name, out Owner, out Error);

        }

        #endregion

        #region (static) TryMake(Type, Name, Data, TTL, out Record, out Error)

        /// <summary>
        /// The most a TXT record's data may hold: 65535 octets of RDATA, each
        /// character-string of at most 255 octets with one of its length before it.
        /// </summary>
        private const Int32 MaxTXTRData = UInt16.MaxValue;

        /// <summary>
        /// The record of the given type the given name answers with, made from
        /// the data as it was typed.
        /// </summary>
        public static Boolean TryMake(DNSResourceRecordTypes                        Type,
                                      DomainName                                    Name,
                                      String                                        Data,
                                      TimeSpan                                      TTL,
                                      [NotNullWhen(true)]  out IDNSResourceRecord?  Record,
                                      [NotNullWhen(false)] out String?              Error)
        {

            Record  = null;
            Error   = null;

            switch (Type)
            {

                case DNSResourceRecordTypes.A:
                    if (!IPv4Address.TryParse(Data.Trim(), out var ipv4))
                    {
                        Error = $"'{Data}' is no IPv4 address.";
                        return false;
                    }
                    Record = new A(Name, DNSQueryClasses.IN, TTL, ipv4);
                    return true;

                case DNSResourceRecordTypes.AAAA:
                    if (!IPv6Address.TryParse(Data.Trim(), out var ipv6))
                    {
                        Error = $"'{Data}' is no IPv6 address.";
                        return false;
                    }
                    Record = new AAAA(Name, DNSQueryClasses.IN, TTL, ipv6);
                    return true;

                case DNSResourceRecordTypes.TXT:

                    if (Data.Length == 0)
                    {
                        Error = "A TXT record needs a text.";
                        return false;
                    }

                    var txt = new TXT(Name, DNSQueryClasses.IN, TTL, Data);

                    if (txt.Strings.Sum(text => Encoding.UTF8.GetByteCount(text) + 1) > MaxTXTRData)
                    {
                        Error = $"The text is too long for one TXT record: it holds {MaxTXTRData} octets at most.";
                        return false;
                    }

                    Record = txt;
                    return true;

                case DNSResourceRecordTypes.CNAME:

                    if (String.IsNullOrWhiteSpace(Data))
                    {
                        Error = "A CNAME needs the name it is an alias of.";
                        return false;
                    }

                    if (!ResourceRecords.TryParseName(Data, out var target, out Error))
                        return false;

                    Record = new CNAME(Name, DNSQueryClasses.IN, TTL, target);
                    return true;

                case DNSResourceRecordTypes.MX:
                {

                    // "10 mail.example.org": its preference, and the mail exchange.
                    var words = Data.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

                    if (words.Length != 2)
                    {
                        Error = "An MX record needs a preference and a mail exchange: '10 mail.example.org'.";
                        return false;
                    }

                    if (!UInt16.TryParse(words[0], NumberStyles.None, CultureInfo.InvariantCulture, out var preference))
                    {
                        Error = $"'{words[0]}' is no preference: a number from 0 to 65535, the lowest preferred.";
                        return false;
                    }

                    if (!TryParseHostName(words[1], "mail exchange", out var exchange, out Error))
                        return false;

                    Record = new MX(Name, DNSQueryClasses.IN, TTL, preference, exchange);
                    return true;

                }

                case DNSResourceRecordTypes.SRV:
                {

                    // "0 5 443 host.example.org": priority, weight, port and target (RFC 2782).
                    var words = Data.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

                    if (words.Length != 4)
                    {
                        Error = "An SRV record needs a priority, a weight, a port and a target: '0 5 443 host.example.org'.";
                        return false;
                    }

                    if (!UInt16.TryParse(words[0], NumberStyles.None, CultureInfo.InvariantCulture, out var priority))
                    {
                        Error = $"'{words[0]}' is no priority: a number from 0 to 65535, the lowest tried first.";
                        return false;
                    }

                    if (!UInt16.TryParse(words[1], NumberStyles.None, CultureInfo.InvariantCulture, out var weight))
                    {
                        Error = $"'{words[1]}' is no weight: a number from 0 to 65535, among those of one priority.";
                        return false;
                    }

                    if (!UInt16.TryParse(words[2], NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port == 0)
                    {
                        Error = $"'{words[2]}' is no port: a number from 1 to 65535.";
                        return false;
                    }

                    if (!TryParseHostName(words[3], "target", out var srvTarget, out Error))
                        return false;

                    // An SRV record is owned by a service name: "_ocpp._tcp.example.org.".
                    Record = new SRV(DNSServiceName.Parse(Name.FullName), DNSQueryClasses.IN, TTL, priority, weight, IPPort.Parse(port), srvTarget);
                    return true;

                }

                case DNSResourceRecordTypes.PTR:
                {

                    if (String.IsNullOrWhiteSpace(Data))
                    {
                        Error = "A PTR record needs the name it points to.";
                        return false;
                    }

                    if (!ResourceRecords.TryParseName(Data, out var pointsTo, out Error))
                        return false;

                    Record = new PTR(DNSServiceName.Parse(Name.FullName), DNSQueryClasses.IN, TTL, DNSServiceName.Parse(pointsTo.FullName));
                    return true;

                }

                case DNSResourceRecordTypes.CAA:
                {

                    // "0 issue \"letsencrypt.org\"": flags, tag and value (RFC 8659).
                    if (!TrySplitFirstTokens(Data, 2, out var head, out var rawValue) || rawValue.Length == 0)
                    {
                        Error = "A CAA record needs flags, a tag and a value: '0 issue \"letsencrypt.org\"' (RFC 8659).";
                        return false;
                    }

                    if (!Byte.TryParse(head[0], NumberStyles.None, CultureInfo.InvariantCulture, out var flags))
                    {
                        Error = $"'{head[0]}' are no CAA flags: a number from 0 to 255 (0, or 128 for issuer-critical).";
                        return false;
                    }

                    var tag = head[1];

                    if (tag.Length is < 1 or > 255 || !tag.All(Char.IsAsciiLetterOrDigit))
                    {
                        Error = $"'{tag}' is no CAA tag: ASCII letters and digits, such as 'issue', 'issuewild' or 'iodef' (RFC 8659 §4.1.1).";
                        return false;
                    }

                    if (rawValue.StartsWith('"') || rawValue.EndsWith('"'))
                    {

                        if (rawValue.Length < 2 || !rawValue.StartsWith('"') || !rawValue.EndsWith('"'))
                        {
                            Error = "The value of the CAA record has an unmatched quote.";
                            return false;
                        }

                        rawValue = rawValue[1..^1];

                    }

                    if (rawValue.Any(c => c < 0x20 || c > 0x7E || c == '"'))
                    {
                        Error = "The value of a CAA record holds printable ASCII characters without inner quotes (RFC 8659 §4.1.1).";
                        return false;
                    }

                    if (2 + tag.Length + rawValue.Length > UInt16.MaxValue)
                    {
                        Error = $"The CAA record is too long: its RDATA holds {UInt16.MaxValue} octets at most.";
                        return false;
                    }

                    Record = new CAA(Name, DNSQueryClasses.IN, TTL, flags, tag, rawValue);
                    return true;

                }

                case DNSResourceRecordTypes.TLSA:
                {

                    // "3 1 1 <hex>": usage, selector, matching type and certificate association data (RFC 6698).
                    var words = Data.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

                    if (words.Length < 4)
                    {
                        Error = "A TLSA record needs a usage, a selector, a matching type and hexadecimal certificate data: '3 1 1 <sha256>' (RFC 6698).";
                        return false;
                    }

                    if (!TryParseTLSAUsage(words[0], out var usage))
                    {
                        Error = $"'{words[0]}' is no TLSA certificate usage: 0 (pkix-ta), 1 (pkix-ee), 2 (dane-ta) or 3 (dane-ee) (RFC 6698 §2.1.1).";
                        return false;
                    }

                    if (!TryParseTLSASelector(words[1], out var selector))
                    {
                        Error = $"'{words[1]}' is no TLSA selector: 0 (cert) or 1 (spki) (RFC 6698 §2.1.2).";
                        return false;
                    }

                    if (!TryParseTLSAMatchingType(words[2], out var matchingType))
                    {
                        Error = $"'{words[2]}' is no TLSA matching type: 0 (full), 1 (sha256) or 2 (sha512) (RFC 6698 §2.1.3).";
                        return false;
                    }

                    if (!TryParseHex(String.Concat(words[3..]), "certificate association data", out var certData, out Error))
                        return false;

                    if (matchingType == (Byte) TLSA_MatchingType.SHA256 && certData.Length != 32)
                    {
                        Error = $"A TLSA record with matching type 1 (SHA-256) needs 32 octets (64 hexadecimal digits), not {certData.Length}.";
                        return false;
                    }

                    if (matchingType == (Byte) TLSA_MatchingType.SHA512 && certData.Length != 64)
                    {
                        Error = $"A TLSA record with matching type 2 (SHA-512) needs 64 octets (128 hexadecimal digits), not {certData.Length}.";
                        return false;
                    }

                    if (3 + certData.Length > UInt16.MaxValue)
                    {
                        Error = $"The TLSA certificate association data is too long: RDATA holds {UInt16.MaxValue} octets at most.";
                        return false;
                    }

                    Record = new TLSA(Name, DNSQueryClasses.IN, TTL, usage, selector, matchingType, certData);
                    return true;

                }

                case DNSResourceRecordTypes.SSHFP:
                {

                    // "4 2 <hex>": algorithm, fingerprint type and hexadecimal fingerprint (RFC 4255).
                    var words = Data.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

                    if (words.Length < 3)
                    {
                        Error = "An SSHFP record needs an algorithm, a fingerprint type and a hexadecimal fingerprint: '4 2 <sha256>' (RFC 4255).";
                        return false;
                    }

                    if (!TryParseSSHFPAlgorithm(words[0], out var algorithm))
                    {
                        Error = $"'{words[0]}' is no SSHFP algorithm: 1 (rsa), 2 (dsa), 3 (ecdsa), 4 (ed25519) or 6 (ed448) (RFC 4255, RFC 7479, RFC 8709).";
                        return false;
                    }

                    if (!TryParseSSHFPFingerprintType(words[1], out var fpType))
                    {
                        Error = $"'{words[1]}' is no SSHFP fingerprint type: 1 (sha1) or 2 (sha256) (RFC 4255, RFC 6594).";
                        return false;
                    }

                    if (!TryParseHex(String.Concat(words[2..]), "SSH key fingerprint", out var fpData, out Error))
                        return false;

                    if (fpType == SSHFP_FingerprintType.SHA1 && fpData.Length != 20)
                    {
                        Error = $"An SSHFP record with fingerprint type 1 (SHA-1) needs 20 octets (40 hexadecimal digits), not {fpData.Length}.";
                        return false;
                    }

                    if (fpType == SSHFP_FingerprintType.SHA256 && fpData.Length != 32)
                    {
                        Error = $"An SSHFP record with fingerprint type 2 (SHA-256) needs 32 octets (64 hexadecimal digits), not {fpData.Length}.";
                        return false;
                    }

                    Record = new SSHFP(Name, DNSQueryClasses.IN, TTL, algorithm, fpType, fpData);
                    return true;

                }

                case DNSResourceRecordTypes.SVCB:
                case DNSResourceRecordTypes.HTTPS:
                {

                    // "1 . alpn=\"h2,h3\" port=8443" or "0 svc.example.org": priority, target and SvcParams (RFC 9460).
                    var typeName = ADNSResourceRecord.TypeName(Type);

                    if (!TrySplitFirstTokens(Data, 2, out var head, out var paramsText))
                    {
                        Error = $"An {typeName} record needs a priority and a target, and optional SvcParams: '1 . alpn=\"h2\"' or '0 svc.example.org' (RFC 9460).";
                        return false;
                    }

                    if (!UInt16.TryParse(head[0], NumberStyles.None, CultureInfo.InvariantCulture, out var priority))
                    {
                        Error = $"'{head[0]}' is no priority: 0 for AliasMode, or 1 to 65535 for ServiceMode (RFC 9460 §2.4.1).";
                        return false;
                    }

                    DomainName? svcbTarget;

                    if (head[1] == ".")
                        svcbTarget = DomainName.ParseLenient(".");
                    else if (!TryParseHostName(head[1], "target", out svcbTarget, out Error))
                        return false;

                    var presentation = String.IsNullOrWhiteSpace(paramsText)
                                           ? $"{priority} {svcbTarget.FullName}"
                                           : $"{priority} {svcbTarget.FullName} {paramsText}";

                    var parsed = Type == DNSResourceRecordTypes.SVCB
                                     ? (IDNSResourceRecord?) SVCB.TryParseFromJSON(Name, TTL, presentation)
                                     : org.GraphDefined.Vanaheimr.Hermod.DNS.HTTPS.TryParseFromJSON(Name, TTL, presentation);

                    if (parsed is null)
                    {
                        Error = $"'{paramsText}' are no valid SvcParams (RFC 9460 §2.1): keys such as alpn=\"h2,h3\", no-default-alpn, port=8443, ipv4hint=192.0.2.10, ipv6hint=2001:db8::10, ech=... or mandatory=..., each at most once and self-consistent.";
                        return false;
                    }

                    Record = parsed;
                    return true;

                }

                default:
                    Error = $"A record of the type {ADNSResourceRecord.TypeName(Type)} is written into the \"dnsServer\" section by hand.";
                    return false;

            }

        }

        #endregion


        #region (private static) TryParseHostName(Text, What, out Name, out Error)

        /// <summary>
        /// The name of a host an MX or SRV record points to: a name, and no
        /// address - an MX or SRV record names its host, whose A and AAAA
        /// records say where it is (RFC 1035 §3.3.9, RFC 2782).
        /// </summary>
        private static Boolean TryParseHostName(String                                Text,
                                                String                                What,
                                                [NotNullWhen(true)]  out DomainName?  Name,
                                                [NotNullWhen(false)] out String?      Error)
        {

            Name = null;

            if (System.Net.IPAddress.TryParse(Text.Trim(), out _) &&
                (Text.Contains(':') || Text.Count(c => c == '.') == 3))
            {
                Error = $"'{Text}' is an address, and the {What} is a name: one with an A or AAAA record.";
                return false;
            }

            return ResourceRecords.TryParseName(Text, out Name, out Error);

        }

        private static Boolean TrySplitFirstTokens(String      Text,
                                                   Int32       Count,
                                                   out String[] Head,
                                                   out String   Remainder)
        {

            Head       = [];
            Remainder  = "";

            var trimmed = Text.Trim();
            var found   = new List<String>(Count);
            var index   = 0;

            while (found.Count < Count && index < trimmed.Length)
            {

                while (index < trimmed.Length && Char.IsWhiteSpace(trimmed[index]))
                    index++;

                var start = index;

                while (index < trimmed.Length && !Char.IsWhiteSpace(trimmed[index]))
                    index++;

                if (index > start)
                    found.Add(trimmed[start..index]);

            }

            if (found.Count < Count)
                return false;

            Head       = [ .. found ];
            Remainder  = index < trimmed.Length ? trimmed[index..].Trim() : "";
            return true;

        }

        private static Boolean TryParseHex(String                            Text,
                                           String                            What,
                                           [NotNullWhen(true)]  out Byte[]?  Bytes,
                                           [NotNullWhen(false)] out String?  Error)
        {

            Bytes = null;

            var cleaned = Text.Trim();

            if (cleaned.Length == 0)
            {
                Error = $"The {What} is missing.";
                return false;
            }

            if (cleaned.Length % 2 != 0 || !cleaned.All(Uri.IsHexDigit))
            {
                Error = $"'{Text}' is no hexadecimal {What}: an even number of digits 0-9 and a-f.";
                return false;
            }

            Bytes = Convert.FromHexString(cleaned);
            Error = null;
            return true;

        }

        private static Boolean TryParseTLSAUsage(String    Text,
                                                 out Byte  Usage)
        {

            switch (Text.Trim().ToLowerInvariant())
            {
                case "0" or "pkix-ta":   Usage = (Byte) TLSA_CertificateUsage.PKIX_TA; return true;
                case "1" or "pkix-ee":   Usage = (Byte) TLSA_CertificateUsage.PKIX_EE; return true;
                case "2" or "dane-ta":   Usage = (Byte) TLSA_CertificateUsage.DANE_TA; return true;
                case "3" or "dane-ee":   Usage = (Byte) TLSA_CertificateUsage.DANE_EE; return true;
                case "255" or "privcert": Usage = 255;                                 return true;
                default:                 Usage = 0;                                    return false;
            }

        }

        private static Boolean TryParseTLSASelector(String    Text,
                                                    out Byte  Selector)
        {

            switch (Text.Trim().ToLowerInvariant())
            {
                case "0" or "cert" or "full": Selector = (Byte) TLSA_Selector.FullCertificate;      return true;
                case "1" or "spki":           Selector = (Byte) TLSA_Selector.SubjectPublicKeyInfo; return true;
                default:                      Selector = 0;                                         return false;
            }

        }

        private static Boolean TryParseTLSAMatchingType(String    Text,
                                                        out Byte  MatchingType)
        {

            switch (Text.Trim().ToLowerInvariant())
            {
                case "0" or "full" or "exact":     MatchingType = (Byte) TLSA_MatchingType.Full;   return true;
                case "1" or "sha256" or "sha-256": MatchingType = (Byte) TLSA_MatchingType.SHA256; return true;
                case "2" or "sha512" or "sha-512": MatchingType = (Byte) TLSA_MatchingType.SHA512; return true;
                default:                           MatchingType = 0;                               return false;
            }

        }

        private static Boolean TryParseSSHFPAlgorithm(String               Text,
                                                      out SSHFP_Algorithm  Algorithm)
        {

            switch (Text.Trim().ToLowerInvariant())
            {
                case "1" or "rsa":              Algorithm = SSHFP_Algorithm.RSA;     return true;
                case "2" or "dsa" or "dss":     Algorithm = SSHFP_Algorithm.DSS;     return true;
                case "3" or "ecdsa":            Algorithm = SSHFP_Algorithm.ECDSA;   return true;
                case "4" or "ed25519":          Algorithm = SSHFP_Algorithm.Ed25519; return true;
                case "6" or "ed448":            Algorithm = SSHFP_Algorithm.Ed448;   return true;
                default:                        Algorithm = default;                 return false;
            }

        }

        private static Boolean TryParseSSHFPFingerprintType(String                     Text,
                                                            out SSHFP_FingerprintType  FingerprintType)
        {

            switch (Text.Trim().ToLowerInvariant())
            {
                case "1" or "sha1" or "sha-1":     FingerprintType = SSHFP_FingerprintType.SHA1;   return true;
                case "2" or "sha256" or "sha-256": FingerprintType = SSHFP_FingerprintType.SHA256; return true;
                default:                           FingerprintType = default;                      return false;
            }

        }

        #endregion


        #region SetZoneDNSSEC / ResignZone / RolloverZoneDNSSEC

        /// <summary>
        /// Enable, reconfigure, or disable online DNSSEC signing for a primary zone.
        /// </summary>
        public RecordsChange SetZoneDNSSEC(String      Name,
                                           ZoneDNSSEC  Policy,
                                           String      By)
        {

            if (!TryParseZoneName(Name, out var zoneName, out var error))
                return new (error, null, RecordsChangeOutcome.Refused);

            if (!Records.TrySetDNSSEC(zoneName.FullName, Policy, out var updated, out var state, out error, out var notSaved))
                return new (error, null, notSaved ? RecordsChangeOutcome.NotSaved : RecordsChangeOutcome.Refused);

            var said = Policy.Enabled
                           ? $"Online DNSSEC signing enabled on {updated!.Name.FullName}: " +
                             $"{DNSSECSigning.AlgorithmName(Policy.Algorithm)} ({Policy.Algorithm}), " +
                             $"{(Policy.Denial == DNSSECDenialMode.NSEC3 ? "NSEC3" : "NSEC")}, " +
                             $"keys: {String.Join(", ", state!.Keys.Select(k => $"{k.Role} {k.KeyTag}"))}; " +
                             $"serial {updated.Serial}, signatures valid until {state.SignaturesExpireAt:yyyy-MM-dd HH:mm} UTC."
                           : $"Online DNSSEC signing disabled on {updated!.Name.FullName}; serial {updated.Serial}.";

            Log.Notice($"{said} ({By})", "dnsserver", "dnssec");

            var note = Policy.Enabled && state!.Keys.Count > 0
                           ? "Publish DS record(s) in the parent zone: " +
                             String.Join(" ; ", state.Keys.Where(k => k.Role is "KSK" or "CSK").Select(k => k.DSSha256))
                           : null;

            return new (said, note, RecordsChangeOutcome.Changed);

        }

        /// <summary>
        /// Force an immediate re-sign of a DNSSEC-enabled primary zone.
        /// </summary>
        public RecordsChange ResignZone(String  Name,
                                        String  By)
        {

            if (!TryParseZoneName(Name, out var zoneName, out var error))
                return new (error, null, RecordsChangeOutcome.Refused);

            if (!Records.TryResignZone(zoneName.FullName, out var updated, out var state, out error, out var notSaved))
                return new (error, null, notSaved ? RecordsChangeOutcome.NotSaved : RecordsChangeOutcome.Refused);

            var said = $"Re-signed DNSSEC zone {updated!.Name.FullName}: serial {updated.Serial}, " +
                       $"signatures valid until {state!.SignaturesExpireAt:yyyy-MM-dd HH:mm} UTC.";

            Log.Notice($"{said} ({By})", "dnsserver", "dnssec");

            return new (said, null, RecordsChangeOutcome.Changed);

        }

        /// <summary>
        /// Rotate ZSK, KSK, or all active signing keys of a DNSSEC-enabled primary zone.
        /// </summary>
        public RecordsChange RolloverZoneDNSSEC(String              Name,
                                                DNSSECRolloverRole  Role,
                                                String              By)
        {

            if (!TryParseZoneName(Name, out var zoneName, out var error))
                return new (error, null, RecordsChangeOutcome.Refused);

            if (!Records.TryRolloverDNSSEC(zoneName.FullName, Role, out var updated, out var state, out error, out var notSaved))
                return new (error, null, notSaved ? RecordsChangeOutcome.NotSaved : RecordsChangeOutcome.Refused);

            var said = $"Rolled over {Role} DNSSEC key(s) on {updated!.Name.FullName}: " +
                       $"active keys {String.Join(", ", state!.Keys.Select(k => $"{k.Role} {k.KeyTag}"))}; " +
                       $"serial {updated.Serial}.";

            Log.Notice($"{said} ({By})", "dnsserver", "dnssec");

            var note = Role is DNSSECRolloverRole.KSK or DNSSECRolloverRole.All || updated.DNSSEC.SingleKey
                           ? "Update DS record(s) in the parent zone: " +
                             String.Join(" ; ", state.Keys.Where(k => k.Role is "KSK" or "CSK").Select(k => k.DSSha256))
                           : null;

            return new (said, note, RecordsChangeOutcome.Changed);

        }

        #endregion

        #region RecordsJSON()

        /// <summary>
        /// Every record, in the order they were added: each with its name, type,
        /// class, TTL and data, and as the zone-file line it is written as.
        /// </summary>
        public JArray RecordsJSON()

            => new (Records.All.Select(RecordJSON));

        #endregion

        #region ZonesJSON()

        /// <summary>
        /// Every zone, in the order they were added: what it is, the SOA and NS
        /// records it makes, and what it lacks to be found.
        /// </summary>
        public JArray ZonesJSON()

                    => new (Records.Zones.Select(zone => {

                        var now  = DateTimeOffset.UtcNow;
                        var json = zone.ToJSON(IncludeSyncedRecords: false);

                        json.Remove("dnssec");
                        json.Add(new JProperty("role",                    zone.IsSecondary ? "secondary" : "primary"));
                        json.Add(new JProperty("expired",                 zone.IsExpired(now)));
                        json.Add(new JProperty("transferredRecordCount",  zone.IsSecondary ? zone.SyncedRecords.Count : null));
                        json.Add(new JProperty("syncStatus",              zone.IsSecondary ? Synchronizer.StatusOf(zone.Apex)?.ToJSON() : null));
                        json.Add(new JProperty("dnssec",                  Records.DNSSECStateOf(zone).ToJSON()));
                        json.Add(new JProperty("records",                 new JArray(Records.MadeBy(zone).Select(RecordJSON))));
                        json.Add(new JProperty("note",                    CombineNotes(WithoutAddressNote(zone), LinkLocalNote(zone.Name))));
                        json.Add(new JProperty("lastTransfer",            Transfers.LastTransfers.TryGetValue(zone.Apex, out var transfer)
                                                                              ? transfer.ToJSON()
                                                                              : null));
                        json.Add(new JProperty("notified",                new JArray(Notifier.LastNotifies.
                                                                                         Where  (notified => notified.Key.StartsWith(zone.Apex + " ", StringComparison.Ordinal)).
                                                                                         OrderBy(notified => notified.Key, StringComparer.Ordinal).
                                                                                         Select (notified => notified.Value.ToJSON()))));

                        return json;

                    }));

        #endregion

        #region (static) RecordJSON(Record)

        /// <summary>
        /// The presentation form, name TTL class type data, taken apart.
        /// </summary>
        private static readonly Regex zoneFileLine = new (@"^(\S+)\s+(\d+)\s+(\S+)\s+(\S+)\s*(.*)$", RegexOptions.Compiled);

        /// <summary>
        /// One record, as the JSON API and the web interface say it.
        /// </summary>
        public static JObject RecordJSON(IDNSResourceRecord Record)
        {

            var line   = Record.ToZoneFileString();
            var parts  = zoneFileLine.Match(line);

            return new (
                       new JProperty("name",   Record.DomainName.FullName),
                       new JProperty("type",   ADNSResourceRecord.TypeName (Record.Type)),
                       new JProperty("class",  ADNSResourceRecord.ClassName(Record.Class)),
                       new JProperty("ttl",    (Int64) Record.TimeToLive.TotalSeconds),
                       new JProperty("data",   parts.Success ? parts.Groups[5].Value.Trim() : null),
                       new JProperty("value",  ResourceRecords.ValueOf(Record)),
                       new JProperty("line",   Regex.Replace(line.Trim(), @"\s+", " "))
                   );

        }

        #endregion

    }

}
