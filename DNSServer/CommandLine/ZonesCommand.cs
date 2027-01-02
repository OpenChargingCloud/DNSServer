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

using org.GraphDefined.Vanaheimr.CLI;

using cloud.charging.open.protocols.WWCP.Node.Web;

#endregion

namespace cloud.charging.open.DNSServer.CommandLine
{

    /// <summary>
    /// The zones the name server is authoritative for: listed, added and
    /// removed. Their SOA and NS records are made by the server.
    /// </summary>
    /// <remarks>
    /// <code>
    /// zones                                                        every zone, with its SOA and NS records
    /// zones &lt;zone&gt;                                                 one of them
    /// zones add &lt;zone&gt; [&lt;nameServer&gt; ...]                         add a primary zone
    /// zones addSecondary &lt;zone&gt; &lt;primary[:port]&gt; ... [key &lt;key&gt;]   add a secondary zone pulled from primaries
    /// zones remove &lt;zone&gt;                                          remove a zone (primary records stay; secondary records go)
    /// zones soa &lt;zone&gt; [hostmaster &lt;email&gt;] [refresh &lt;d&gt;] [retry &lt;d&gt;] [expire &lt;d&gt;] [minimum &lt;d&gt;] [nameServers &lt;ns&gt; ...]
    /// zones nameServers &lt;zone&gt; &lt;nameServer&gt; ...                    update a primary zone's NS records (first is SOA primary)
    /// zones primaries &lt;zone&gt; &lt;primary[:port]&gt; ... [key &lt;key&gt;|none] update a secondary zone's primaries and TSIG key
    /// zones refresh &lt;zone&gt; [force]                                 pull a secondary zone from its primary right now
    /// zones transfer &lt;zone&gt; &lt;address|prefix&gt; ...                   whom it may be transferred to (AXFR, IXFR) - none: to nobody
    /// zones transferKeys &lt;zone&gt; &lt;key&gt; ...                         by which TSIG keys as well - none: by none
    /// zones notify &lt;zone&gt; &lt;address[:port]&gt; ...                    whom it tells of each new serial (NOTIFY) - none: nobody
    /// </code>
    /// The name servers are those its NS records name, the first the primary of
    /// its SOA; without one, "ns." and the zone. The hostmaster is
    /// "hostmaster@" and the zone, and the serial is counted on by every change
    /// of a record in the zone. The hostmaster and the timers of the SOA are
    /// changed in the "zones" of the "dnsServer" section, by hand.
    /// </remarks>
    /// <param name="CLI">The command line of the DNS server.</param>
    public class ZonesCommand(DNSServerCLI CLI) : ACLICommand<DNSServerCLI>(CLI),
                                                  ICLICommand
    {

        #region Data

        /// <summary>
        /// The name this is typed as.
        /// </summary>
        public const String CommandName = "zones";

        private static readonly String[] Add          = [ "add" ];
        private static readonly String[] AddSecondary = [ "addSecondary", "add-secondary" ];
        private static readonly String[] Remove       = [ "remove", "delete" ];
        private static readonly String[] SOA          = [ "soa" ];
        private static readonly String[] NameServers  = [ "nameServers", "ns" ];
        private static readonly String[] Primaries    = [ "primaries" ];
        private static readonly String[] Refresh      = [ "refresh", "sync" ];
        private static readonly String[] DNSSEC       = [ "dnssec" ];

        /// <summary>
        /// What is set of a zone's transfers, and how it is typed.
        /// </summary>
        private static readonly String[] Transfers = [ "transfer", "transferKeys", "notify" ];

        #endregion

        #region Suggest(Arguments)

        public override IEnumerable<SuggestionResponse> Suggest(String[] Arguments)
        {

            if (Arguments.Length == 1)
                return CommandName.StartsWith(Arguments[0], StringComparison.OrdinalIgnoreCase)
                           ? [ SuggestionResponse.CommandCompleted(CommandName) ]
                           : [];

            if (Arguments.Length == 2)
                return ((String[]) [ "add", "addSecondary", "remove", "soa", "nameServers", "primaries", "refresh", "dnssec", .. Transfers ]).
                           Where (sub => sub.StartsWith(Arguments[1], StringComparison.OrdinalIgnoreCase)).
                           Select(sub => SuggestionResponse.ParameterCompleted($"{CommandName} {sub}"));

            // The zones there are, for the one to take away or change.
            if (Arguments.Length == 3 &&
                (Is(Arguments[1], Remove) || Is(Arguments[1], Transfers) || Is(Arguments[1], SOA) ||
                 Is(Arguments[1], NameServers) || Is(Arguments[1], Primaries) || Is(Arguments[1], Refresh) ||
                 Is(Arguments[1], DNSSEC)))
                return cli.DNSServer.Records.Zones.
                           Select(zone => zone.Name.FullName).
                           Where (name => name.StartsWith(Arguments[2], StringComparison.OrdinalIgnoreCase)).
                           Select(name => SuggestionResponse.ParameterCompleted($"{CommandName} {Arguments[1]} {name}"));

            return [];

        }

        #endregion

        #region Execute(Arguments, CancellationToken)

        public override async Task<String[]> Execute(String[]           Arguments,
                                                     CancellationToken  CancellationToken)
        {

            if (Arguments.Length >= 2 && Is(Arguments[1], Add))
                return Added(Arguments);

            if (Arguments.Length >= 2 && Is(Arguments[1], AddSecondary))
                return AddedSecondary(Arguments);

            if (Arguments.Length >= 2 && Is(Arguments[1], Remove))
                return Removed(Arguments);

            if (Arguments.Length >= 2 && Is(Arguments[1], SOA))
                return SOASet(Arguments);

            if (Arguments.Length >= 2 && Is(Arguments[1], NameServers))
                return NameServersSet(Arguments);

            if (Arguments.Length >= 2 && Is(Arguments[1], Primaries))
                return PrimariesSet(Arguments);

            if (Arguments.Length >= 2 && Is(Arguments[1], Refresh))
                return await RefreshedAsync(Arguments, CancellationToken).ConfigureAwait(false);

            if (Arguments.Length >= 2 && Is(Arguments[1], DNSSEC))
                return DNSSECExecuted(Arguments);

            if (Arguments.Length >= 2 && Is(Arguments[1], Transfers))
                return TransferSet(Arguments);

            return Listed(Arguments);

        }

        #endregion


        #region (private) Listed (Arguments)

        private String[] Listed(String[] Arguments)
        {

            if (Arguments.Length > 2)
                return [ Help() ];

            if (!cli.MayDo(Permission.Read(DNSServerAccess.NameServer), CommandName, out var refused))
                return [ refused ];

            var records = cli.DNSServer.Records;

            var zones   = Arguments.Length == 2
                              ? records.Zones.Where(zone => zone.Apex == ResourceRecords.Normalized(Arguments[1])).ToArray()
                              : [ .. records.Zones ];

            if (zones.Length == 0)
                return [ Arguments.Length == 2
                             ? $"The name server is not authoritative for {Arguments[1]}."
                             : $"The name server is authoritative for no zone. '{CommandName} add <zone>' adds one." ];

            var lines = new List<String> { $"{zones.Length} zone(s):" };

            foreach (var zone in zones)
            {

                if (zone.IsSecondary)
                {

                    var expired = zone.IsExpired(DateTimeOffset.UtcNow);
                    var sync    = cli.DNSServer.Synchronizer.StatusOf(zone.Apex);

                    lines.Add($"    {zone.Name.FullName}  [secondary] " +
                              (zone.HasSyncedData
                                   ? $"serial {zone.Serial}, {zone.SyncedRecords.Count} record(s){(expired ? " (EXPIRED - answering SERVFAIL)" : "")}"
                                   : "awaiting initial transfer (answering SERVFAIL)"));
                    lines.Add($"        pulled from {String.Join(", ", zone.Primaries.Select(Zone.TextOf))}" +
                              (zone.PrimaryKey is not null ? $" (TSIG key {zone.PrimaryKey.FullName})" : ""));

                    if (sync is not null)
                        lines.Add($"        sync state: {sync.State}" +
                                  (sync.FromPrimary is not null ? $" from {sync.FromPrimary}" : "") +
                                  (sync.Error is not null ? $" - {sync.Error}" : ""));

                }
                else
                {
                    var dnssecState = records.DNSSECStateOf(zone);
                    lines.Add($"    {zone.Name.FullName}  serial {zone.Serial}, hostmaster {zone.Hostmaster}" +
                              (dnssecState.Signed
                                   ? $"  [DNSSEC: {org.GraphDefined.Vanaheimr.Hermod.DNS.DNSSECSigning.AlgorithmName(zone.DNSSEC.Algorithm)}, {(zone.DNSSEC.Denial == DNSSECDenialMode.NSEC3 ? "NSEC3" : "NSEC")}, expires {dnssecState.SignaturesExpireAt:yyyy-MM-dd} UTC]"
                                   : ""));
                }

                foreach (var record in records.MadeBy(zone))
                    lines.Add($"        {Regex.Replace(record.ToZoneFileString().Trim(), @"\s+", " ")}");

                if (cli.DNSServer.WithoutAddressNote(zone) is String note)
                    lines.Add($"        {note}");

                lines.Add($"        transferred to {DNSServerNode.TransferText(zone)}" +
                          (zone.Notify.Count > 0 ? $", tells {String.Join(", ", zone.Notify.Select(Zone.TextOf))} of a new serial" : ""));

                if (cli.DNSServer.Transfers.LastTransfers.TryGetValue(zone.Apex, out var last))
                    lines.Add(last.Refused is null
                                  ? $"        last {last.Kind} {last.At.UtcDateTime:yyyy-MM-dd HH:mm:ss} UTC to {last.To}, serial {last.Serial}{(last.Messages > 1 ? $" ({last.Messages} messages)" : "")}"
                                  : $"        last {last.Kind} refused {last.At.UtcDateTime:yyyy-MM-dd HH:mm:ss} UTC to {last.To}: {last.Refused}");

                foreach (var notified in cli.DNSServer.Notifier.LastNotifies.
                                             Where  (entry => entry.Key.StartsWith(zone.Apex + " ", StringComparison.Ordinal)).
                                             OrderBy(entry => entry.Key, StringComparer.Ordinal).
                                             Select (entry => entry.Value))
                    lines.Add($"        NOTIFY of serial {notified.Serial} to {notified.To} {notified.At.UtcDateTime:yyyy-MM-dd HH:mm:ss} UTC: " +
                              (notified.Answered ? "answered" : $"not answered after {notified.Tries} tries"));

            }

            return [ .. lines ];

        }

        #endregion

        #region (private) Added  (Arguments)

        private String[] Added(String[] Arguments)
        {

            if (Arguments.Length < 3)
                return [ $"{CommandName} add <zone> [<nameServer> ...] - e.g. '{CommandName} add example.org ns1.example.org ns2.example.org'" ];

            if (!cli.MayDo(Permission.Edit(DNSServerAccess.NameServer), CommandName, out var refused))
                return [ refused ];

            var change = cli.DNSServer.AddZone(Arguments[2],
                                               Arguments.Skip(3),
                                               cli.Caller.ToString());

            return change.Note is not null
                       ? [ change.Said, change.Note ]
                       : [ change.Said ];

        }

        private String[] AddedSecondary(String[] Arguments)
        {

            if (Arguments.Length < 4)
                return [ $"{CommandName} addSecondary <zone> <primary[:port]> ... [key <tsigKey>] - e.g. '{CommandName} addSecondary partner.example.org 192.0.2.1:5353'" ];

            if (!cli.MayDo(Permission.Edit(DNSServerAccess.NameServer), CommandName, out var refused))
                return [ refused ];

            var     primaries  = new List<String>();
            String? primaryKey = null;

            for (var i = 3; i < Arguments.Length; i++)
            {
                if (Arguments[i].StartsWith("key=", StringComparison.OrdinalIgnoreCase))
                {
                    var val = Arguments[i][4..].Trim();
                    if (val.Length == 0)
                        return [ "Missing TSIG key name after 'key='." ];
                    primaryKey = val;
                }
                else if (Arguments[i].Equals("key", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 >= Arguments.Length)
                        return [ "Missing TSIG key name after 'key'." ];
                    primaryKey = Arguments[++i];
                }
                else
                    primaries.Add(Arguments[i]);
            }

            var change = cli.DNSServer.AddSecondaryZone(Arguments[2], primaries, primaryKey, cli.Caller.ToString());

            return change.Note is not null
                       ? [ change.Said, change.Note ]
                       : [ change.Said ];

        }

        private String[] SOASet(String[] Arguments)
        {

            var usage = $"{CommandName} soa <zone> [hostmaster <email>] [refresh <d>] [retry <d>] [expire <d>] [minimum <d>] [nameServers <ns> ...] " +
                        $"(or positional: '{CommandName} soa <zone> <hostmaster> <refresh> <retry> <expire> <minimum>')";

            if (Arguments.Length < 4)
                return [ usage ];

            if (!cli.MayDo(Permission.Edit(DNSServerAccess.NameServer), CommandName, out var refused))
                return [ refused ];

            var           zoneName    = Arguments[2];
            String?       hostmaster  = null;
            String?       refresh     = null;
            String?       retry       = null;
            String?       expire      = null;
            String?       minimum     = null;
            List<String>? nameServers = null;

            var keywords = new[] { "hostmaster", "refresh", "retry", "expire", "minimum", "nameservers", "ns" };

            static Boolean IsKeywordToken(String Token, String[] Keywords)
            {
                var eq   = Token.IndexOf('=');
                var head = (eq > 0 ? Token[..eq] : Token).ToLowerInvariant();
                return Keywords.Contains(head);
            }

            // Positional shorthand: zones soa <zone> <hostmaster> <refresh> <retry> <expire> <minimum>
            if (Arguments.Length == 8 && !IsKeywordToken(Arguments[3], keywords))
            {
                hostmaster = Arguments[3];
                refresh    = Arguments[4];
                retry      = Arguments[5];
                expire     = Arguments[6];
                minimum    = Arguments[7];
            }
            else
            {
                for (var i = 3; i < Arguments.Length; i++)
                {
                    var token       = Arguments[i];
                    var eq          = token.IndexOf('=');
                    var key         = (eq > 0 ? token[..eq] : token).ToLowerInvariant();
                    var inlineValue = eq > 0 ? token[(eq + 1)..] : null;

                    String? NextValue(ref Int32 Index)
                    {
                        if (inlineValue is not null)
                            return inlineValue.Length > 0 ? inlineValue : null;
                        return Index + 1 < Arguments.Length ? Arguments[++Index] : null;
                    }

                    switch (key)
                    {
                        case "hostmaster":
                            hostmaster = NextValue(ref i);
                            if (hostmaster is null) return [ usage ];
                            break;
                        case "refresh":
                            refresh = NextValue(ref i);
                            if (refresh is null) return [ usage ];
                            break;
                        case "retry":
                            retry = NextValue(ref i);
                            if (retry is null) return [ usage ];
                            break;
                        case "expire":
                            expire = NextValue(ref i);
                            if (expire is null) return [ usage ];
                            break;
                        case "minimum":
                            minimum = NextValue(ref i);
                            if (minimum is null) return [ usage ];
                            break;
                        case "nameservers" or "ns":
                            nameServers = [];
                            if (inlineValue is not null)
                            {
                                foreach (var part in inlineValue.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                                    nameServers.Add(part);
                            }
                            while (i + 1 < Arguments.Length && !IsKeywordToken(Arguments[i + 1], keywords))
                            {
                                foreach (var part in Arguments[++i].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                                    nameServers.Add(part);
                            }
                            if (nameServers.Count == 0) return [ usage ];
                            break;
                        default:
                            return [ $"Unknown SOA field '{Arguments[i]}'. {usage}" ];
                    }
                }
            }

            var change = cli.DNSServer.SetZoneSOA(zoneName, nameServers, hostmaster, refresh, retry, expire, minimum, cli.Caller.ToString());

            return change.Note is not null
                       ? [ change.Said, change.Note ]
                       : [ change.Said ];

        }

        private String[] NameServersSet(String[] Arguments)
        {

            if (Arguments.Length < 4)
                return [ $"{CommandName} nameServers <zone> <nameServer> ... - e.g. '{CommandName} nameServers example.org ns1.example.org ns2.example.org'" ];

            if (!cli.MayDo(Permission.Edit(DNSServerAccess.NameServer), CommandName, out var refused))
                return [ refused ];

            var change = cli.DNSServer.SetZoneSOA(Arguments[2], Arguments[3..], null, null, null, null, null, cli.Caller.ToString());

            return change.Note is not null
                       ? [ change.Said, change.Note ]
                       : [ change.Said ];

        }

        private String[] PrimariesSet(String[] Arguments)
        {

            if (Arguments.Length < 4)
                return [ $"{CommandName} primaries <zone> <primary[:port]> ... [key <tsigKey>|none]" ];

            if (!cli.MayDo(Permission.Edit(DNSServerAccess.NameServer), CommandName, out var refused))
                return [ refused ];

            var     primaries  = new List<String>();
            String? primaryKey = null;
            var     updateKey  = false;

            for (var i = 3; i < Arguments.Length; i++)
            {
                if (Arguments[i].StartsWith("key=", StringComparison.OrdinalIgnoreCase))
                {
                    var next = Arguments[i][4..].Trim();
                    if (next.Length == 0)
                        return [ "Missing TSIG key name (or 'none') after 'key='." ];
                    updateKey  = true;
                    primaryKey = next.Equals("none", StringComparison.OrdinalIgnoreCase) ? null : next;
                }
                else if (Arguments[i].Equals("key", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 >= Arguments.Length)
                        return [ "Missing TSIG key name (or 'none') after 'key'." ];
                    var next = Arguments[++i];
                    updateKey  = true;
                    primaryKey = next.Equals("none", StringComparison.OrdinalIgnoreCase) ? null : next;
                }
                else
                    primaries.Add(Arguments[i]);
            }

            var change = cli.DNSServer.SetZonePrimaries(Arguments[2],
                                                        primaries.Count > 0 ? primaries : null,
                                                        primaryKey,
                                                        updateKey,
                                                        cli.Caller.ToString());

            return [ change.Said ];

        }

        private async Task<String[]> RefreshedAsync(String[]           Arguments,
                                                    CancellationToken  CancellationToken)
        {

            if (Arguments.Length is < 3 or > 4)
                return [ $"{CommandName} refresh <zone> [force]" ];

            if (!cli.MayDo(Permission.Edit(DNSServerAccess.NameServer), CommandName, out var refused))
                return [ refused ];

            var force = Arguments.Length == 4 && Arguments[3].Equals("force", StringComparison.OrdinalIgnoreCase);

            var (_, _, message) = await cli.DNSServer.Synchronizer.RefreshNowAsync(Arguments[2], force, CancellationToken).ConfigureAwait(false);

            return [ message ];

        }

        #endregion

        #region (private) Removed(Arguments)

        private String[] Removed(String[] Arguments)
        {

            if (Arguments.Length != 3)
                return [ $"{CommandName} remove <zone> - e.g. '{CommandName} remove example.org'" ];

            if (!cli.MayDo(Permission.Edit(DNSServerAccess.NameServer), CommandName, out var refused))
                return [ refused ];

            return [ cli.DNSServer.RemoveZone(Arguments[2], cli.Caller.ToString()).Said ];

        }

        #endregion


        #region (private) DNSSECExecuted(Arguments)

        /// <summary>
        /// zones dnssec &lt;zone&gt;
        /// zones dnssec &lt;zone&gt; on [alg=13|15|8|10|14|16|ECDSAP256SHA256|ED25519|...] [denial=nsec|nsec3] [salt=&lt;hex|none&gt;] [iterations=&lt;n&gt;] [optout=on|off] [validity=&lt;d&gt;] [resign=&lt;d&gt;] [csk=on|off]
        /// zones dnssec &lt;zone&gt; off
        /// zones dnssec &lt;zone&gt; resign
        /// zones dnssec &lt;zone&gt; rollover [zsk|ksk|all]
        /// </summary>
        private String[] DNSSECExecuted(String[] Arguments)
        {

            if (Arguments.Length < 3)
                return [
                    $"{CommandName} dnssec <zone> [on [alg=<alg>] [denial=nsec|nsec3] [salt=<hex|none>] [iterations=<n>] [optout=on|off] [validity=<d>] [resign=<d>] [csk=on|off] | off | resign | rollover [zsk|ksk|all]]"
                ];

            // Also accept action-first forms: 'zones dnssec resign <zone>' and 'zones dnssec rollover <zone> [role]'.
            String zoneArg;
            String? action;
            String[] rest;

            if (Arguments[2].Equals("resign", StringComparison.OrdinalIgnoreCase) ||
                Arguments[2].Equals("rollover", StringComparison.OrdinalIgnoreCase))
            {
                if (Arguments.Length < 4)
                    return [ $"{CommandName} dnssec {Arguments[2].ToLowerInvariant()} <zone>{(Arguments[2].Equals("rollover", StringComparison.OrdinalIgnoreCase) ? " [zsk|ksk|all]" : "")}" ];
                action  = Arguments[2];
                zoneArg = Arguments[3];
                rest    = Arguments.Length > 4 ? Arguments[4..] : [];
            }
            else
            {
                zoneArg = Arguments[2];
                action  = Arguments.Length >= 4 ? Arguments[3] : null;
                rest    = Arguments.Length > 4 ? Arguments[4..] : [];
            }

            if (action is null)
            {

                if (!cli.MayDo(Permission.Read(DNSServerAccess.NameServer), CommandName, out var readRefused))
                    return [ readRefused ];

                var zone = cli.DNSServer.Records.ExactZoneOf(zoneArg);
                if (zone is null)
                    return [ $"The name server is not authoritative for {zoneArg}." ];

                if (zone.IsSecondary)
                    return [ $"{zone.Name.FullName} is a secondary zone: any DNSSEC records transferred from its primary are served as received." ];

                var state = cli.DNSServer.Records.DNSSECStateOf(zone);
                var lines = new List<String> {
                    $"zone              {zone.Name.FullName}",
                    $"DNSSEC            {(state.Signed ? "signed" : zone.DNSSEC.Enabled ? "enabled (pending)" : "off")}",
                    $"algorithm         {org.GraphDefined.Vanaheimr.Hermod.DNS.DNSSECSigning.AlgorithmName(zone.DNSSEC.Algorithm)} ({zone.DNSSEC.Algorithm})",
                    $"denial            {(zone.DNSSEC.Denial == DNSSECDenialMode.NSEC3 ? $"NSEC3 (iterations {zone.DNSSEC.NSEC3Iterations}, salt {(String.IsNullOrEmpty(zone.DNSSEC.NSEC3Salt) ? "none" : zone.DNSSEC.NSEC3Salt)}, opt-out {(zone.DNSSEC.NSEC3OptOut ? "on" : "off")})" : "NSEC")}",
                    $"key mode          {(zone.DNSSEC.SingleKey ? "CSK (single combined key)" : "KSK + ZSK")}",
                    $"validity / resign {(Int64) zone.DNSSEC.SignatureValidity.TotalDays}d / {(Int64) zone.DNSSEC.ResignBefore.TotalDays}d before expiry"
                };

                if (state.SignedAt is DateTimeOffset signedAt)
                    lines.Add($"signed at         {signedAt.UtcDateTime:yyyy-MM-dd HH:mm:ss} UTC (expires {state.SignaturesExpireAt!.Value.UtcDateTime:yyyy-MM-dd HH:mm:ss} UTC)");

                if (state.Keys.Count > 0)
                {
                    lines.Add("active keys:");
                    foreach (var key in state.Keys)
                    {
                        lines.Add($"    {key.Role}  tag {key.KeyTag}  {key.AlgorithmName} ({key.Algorithm})  flags {key.Flags}");
                        if (key.Role is "KSK" or "CSK")
                        {
                            lines.Add($"        DS (SHA-256): {key.DSSha256}");
                            lines.Add($"        DS (SHA-384): {key.DSSha384}");
                        }
                    }
                }

                return [ .. lines ];

            }

            if (!cli.MayDo(Permission.Edit(DNSServerAccess.NameServer), CommandName, out var editRefused))
                return [ editRefused ];

            var caller = cli.Caller.ToString();

            switch (action.ToLowerInvariant())
            {

                case "resign":
                {
                    var change = cli.DNSServer.ResignZone(zoneArg, caller);
                    return change.Note is not null ? [ change.Said, change.Note ] : [ change.Said ];
                }

                case "rollover":
                {
                    var role = DNSSECRolloverRole.ZSK;
                    if (rest.Length > 0)
                    {
                        switch (rest[0].ToLowerInvariant())
                        {
                            case "zsk": role = DNSSECRolloverRole.ZSK; break;
                            case "ksk": role = DNSSECRolloverRole.KSK; break;
                            case "all": role = DNSSECRolloverRole.All; break;
                            default:    return [ $"Unknown rollover role '{rest[0]}': expected zsk, ksk, or all." ];
                        }
                    }
                    var change = cli.DNSServer.RolloverZoneDNSSEC(zoneArg, role, caller);
                    return change.Note is not null ? [ change.Said, change.Note ] : [ change.Said ];
                }

                case "off":
                {
                    var existing = cli.DNSServer.Records.ExactZoneOf(zoneArg)?.DNSSEC ?? ZoneDNSSEC.Disabled;
                    var change   = cli.DNSServer.SetZoneDNSSEC(zoneArg, existing with { Enabled = false }, caller);
                    return change.Note is not null ? [ change.Said, change.Note ] : [ change.Said ];
                }

                case "on":
                {
                    var existing = cli.DNSServer.Records.ExactZoneOf(zoneArg)?.DNSSEC ?? ZoneDNSSEC.Disabled;
                    var policyObj = new Newtonsoft.Json.Linq.JObject(new Newtonsoft.Json.Linq.JProperty("enabled", true));

                    foreach (var token in rest)
                    {
                        var eq = token.IndexOf('=');
                        if (eq <= 0 || eq == token.Length - 1)
                            return [ $"Expected key=value parameter, got '{token}'." ];

                        var key = token[..eq].Trim().ToLowerInvariant();
                        var val = token[(eq + 1)..].Trim();

                        switch (key)
                        {
                            case "alg" or "algorithm":
                                policyObj["algorithm"] = val;
                                break;
                            case "denial":
                                policyObj["denial"] = val;
                                break;
                            case "salt":
                                policyObj["nsec3Salt"] = val;
                                break;
                            case "iterations":
                                if (!Int32.TryParse(val, out var iters))
                                    return [ $"Invalid NSEC3 iterations '{val}'." ];
                                policyObj["nsec3Iterations"] = iters;
                                break;
                            case "optout":
                                policyObj["nsec3OptOut"] = val.Equals("on", StringComparison.OrdinalIgnoreCase) || val.Equals("true", StringComparison.OrdinalIgnoreCase);
                                break;
                            case "validity":
                                policyObj["signatureValidity"] = val;
                                break;
                            case "resign":
                                policyObj["resignBefore"] = val;
                                break;
                            case "csk" or "singlekey":
                                policyObj["singleKey"] = val.Equals("on", StringComparison.OrdinalIgnoreCase) || val.Equals("true", StringComparison.OrdinalIgnoreCase);
                                break;
                            default:
                                return [ $"Unknown DNSSEC option '{key}': use alg, denial, salt, iterations, optout, validity, resign, or csk." ];
                        }
                    }

                    if (!ZoneDNSSEC.TryParse(policyObj, $"zones dnssec {zoneArg}", out var parsed, out var parseError, existing))
                        return [ parseError ];

                    var change = cli.DNSServer.SetZoneDNSSEC(zoneArg, parsed, caller);
                    return change.Note is not null ? [ change.Said, change.Note ] : [ change.Said ];
                }

                default:
                    return [ $"Unknown action '{action}': expected on, off, resign, or rollover." ];

            }

        }

        #endregion


        #region (private) TransferSet(Arguments)

        /// <summary>
        /// zones transfer|transferKeys|notify &lt;zone&gt; &lt;value&gt; ... - or "none".
        /// </summary>
        private String[] TransferSet(String[] Arguments)
        {

            var what = Transfers.First(word => word.Equals(Arguments[1], StringComparison.OrdinalIgnoreCase));

            if (Arguments.Length < 4)
                return [ what switch {
                             "transfer"      => $"{CommandName} transfer <zone> <address|prefix> ... | none - e.g. '{CommandName} transfer example.org 192.0.2.53 2001:db8:53::/48'",
                             "transferKeys"  => $"{CommandName} transferKeys <zone> <key> ... | none - e.g. '{CommandName} transferKeys example.org ns2-transfer'",
                             _               => $"{CommandName} notify <zone> <address[:port]> ... | none - e.g. '{CommandName} notify example.org 192.0.2.53 [2001:db8:53::1]:5353'"
                         } ];

            if (!cli.MayDo(Permission.Edit(DNSServerAccess.NameServer), CommandName, out var refused))
                return [ refused ];

            String[] values = Arguments.Length == 4 && Arguments[3].Equals("none", StringComparison.OrdinalIgnoreCase)
                                  ? []
                                  : Arguments[3..];

            var change = cli.DNSServer.SetTransfer(Arguments[2],
                                                   what == "transfer"     ? values : null,
                                                   what == "transferKeys" ? values : null,
                                                   what == "notify"       ? values : null,
                                                   cli.Caller.ToString());

            return change.Note is not null
                       ? [ change.Said, change.Note ]
                       : [ change.Said ];

        }

        #endregion


        #region (private static) Is(Text, Words)

        private static Boolean Is(String Text, String[] Words)

            => Words.Any(word => word.Equals(Text, StringComparison.OrdinalIgnoreCase));

        #endregion

        #region Help()

        public override String Help()

            => $"{CommandName} [<zone> | add <zone> [<ns> ...] | addSecondary <zone> <primary[:port]> ... [key <key>] | remove <zone> | " +
                "soa <zone> ... | nameServers <zone> <ns> ... | primaries <zone> <primary[:port]> ... | refresh <zone> [force] | " +
                "dnssec <zone> [on ... | off | resign | rollover [zsk|ksk|all]] | " +
                "transfer|transferKeys|notify <zone> <value> ... | none] - " +
                "primary and secondary zones, SOA parameters, DNSSEC signing, transfers and synchronization";

        #endregion

    }

}
