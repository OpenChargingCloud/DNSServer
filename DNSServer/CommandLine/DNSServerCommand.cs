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

using org.GraphDefined.Vanaheimr.CLI;
using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.WWCP.Node.Web;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

#endregion

namespace cloud.charging.open.DNSServer.CommandLine
{

    /// <summary>
    /// How the name server stands, and runtime switches for upstream
    /// forwarding, link-local unicast serving, DNS over TLS (DoT) and DNS over
    /// HTTPS (DoH).
    /// </summary>
    /// <remarks>
    /// <code>
    /// dnsServer                                                    how the name server stands
    /// dnsServer forward on|off [&lt;timeout&gt;|default]                 split-horizon forwarding to the node's DNS client
    /// dnsServer linkLocal on|off                                   answer .local names over unicast DNS (RFC 6762 §22.1)
    /// dnsServer dot on|off [&lt;port&gt;] [store|&lt;cert&gt;[,&lt;key&gt;]]         DNS over TLS (RFC 7858)
    /// dnsServer doh on|off [&lt;port&gt;] [&lt;path&gt;] [store|&lt;cert&gt;[,&lt;key&gt;]] DNS over HTTPS (RFC 8484)
    /// </code>
    /// </remarks>
    /// <param name="CLI">The command line of the DNS server to ask.</param>
    public class DNSServerCommand(DNSServerCLI CLI) : ACLICommand<DNSServerCLI>(CLI),
                                                      ICLICommand
    {

        #region Data

        /// <summary>
        /// The name this is typed as: "DNSServerCommand" without its last seven
        /// characters, and with its first in lower case.
        /// </summary>
        public static readonly String CommandName = "dnsServer";

        private static readonly String[] subcommands = [ "forward", "linkLocal", "dot", "doh", "rateLimit", "dso", "metrics" ];

        #endregion

        #region Suggest(Arguments)

        public override IEnumerable<SuggestionResponse> Suggest(String[] Arguments)
        {

            if (Arguments.Length == 1)
                return CommandName.StartsWith(Arguments[0], StringComparison.OrdinalIgnoreCase)
                           ? [ SuggestionResponse.CommandCompleted(CommandName) ]
                           : [];

            if (Arguments.Length == 2)
                return subcommands.Where (sub => sub.StartsWith(Arguments[1], StringComparison.OrdinalIgnoreCase)).
                                   Select(sub => SuggestionResponse.ParameterCompleted($"{CommandName} {sub}"));

            if (Arguments.Length == 3 &&
                subcommands.Where(s => !s.Equals("metrics", StringComparison.OrdinalIgnoreCase)).
                            Any(sub => sub.Equals(Arguments[1], StringComparison.OrdinalIgnoreCase)))
                return new[] { "on", "off" }.
                           Where (state => state.StartsWith(Arguments[2], StringComparison.OrdinalIgnoreCase)).
                           Select(state => SuggestionResponse.ParameterCompleted($"{CommandName} {Arguments[1]} {state}"));

            return [];

        }

        #endregion

        #region Execute(Arguments, CancellationToken)

        public override async Task<String[]> Execute(String[]           Arguments,
                                                     CancellationToken  CancellationToken)
        {

            var node = cli.DNSServer;

            if (Arguments.Length == 1)
            {

                if (!cli.MayDo(Permission.Read(DNSServerAccess.NameServer), CommandName, out var refused))
                    return [ refused ];

                var records = node.Records.All;
                var status  = node.StatusJSON();

                return [
                    $"answering       {(node.IsServing ? "yes" : "no - see the log")}",
                    $"DNS             {node.ListenersText()}",
                    $"over TLS (DoT)  {(node.TLSSocket is IPSocket dotSocket
                                            ? $"tls://{dotSocket} ({status["dot"]?["certificate"]?["shows"] ?? "TLS"})"
                                            : node.Settings.DoT.Enabled
                                                  ? $"switched on (port {node.Settings.DoT.EffectivePort}), waiting for certificate: {status["dot"]?["certificate"]?["problem"]}"
                                                  : "switched off")}",
                    $"over HTTPS      {(node.DoHSocket is IPSocket dohSocket
                                            ? $"https://{dohSocket}{node.Settings.DoH.EffectivePath} ({(node.Settings.DoH.HTTP2 ? "HTTP/2 + HTTP/1.1" : "HTTP/1.1")})"
                                            : node.Settings.DoH.Enabled
                                                  ? $"switched on (port {node.Settings.DoH.EffectivePort}{node.Settings.DoH.EffectivePath}), waiting for certificate: {status["doh"]?["certificate"]?["problem"]}"
                                                  : "switched off")}",
                    $"over SSH        {(node.DNSOverSSH
                                            ? $"{node.SSHURL}, subsystem {org.GraphDefined.Vanaheimr.Hermod.DNS.DNSServer.SSHSubsystemName}"
                                            : node.Settings.SSHEnabled
                                                  ? "switched on, but the SSH server is off"
                                                  : "switched off")}; {node.Settings.SSHClients.Count} DNS client(s) - see '{DNSClientsCommand.CommandName}'",
                    $"forwarding      {(node.Settings.Forward.Enabled
                                            ? $"switched on{(node.Settings.Forward.Timeout is TimeSpan t ? $" (timeout {(Int64) t.TotalSeconds} s)" : "")} - unheld names asked of the node's DNS client"
                                            : "switched off - authoritative only")}",
                    $"link-local      {(node.Settings.ServeLinkLocal ? "served over unicast (.local.)" : "NXDOMAIN over unicast (RFC 6762 §22.1)")}",
                    $"records         {records.Count}" +
                                      (records.Count > 0
                                           ? $" - {String.Join(", ", records.GroupBy(record => record.Type).OrderBy(group => group.Key.ToString()).Select(group => $"{group.Count()} {group.Key}"))}; " +
                                             $"see '{RecordsCommand.CommandName}'"
                                           : $" - '{ARecordsCommand.CommandName} add <name> <IPv4>' adds one"),
                    $"zones           {(node.Records.Zones.Count > 0
                                            ? $"{String.Join(", ", node.Records.Zones.Select(zone => zone.Name.FullName))}; see '{ZonesCommand.CommandName}'"
                                            : $"none - '{ZonesCommand.CommandName} add <zone>' adds one, with its SOA and NS records")}",
                    $"default TTL     {(Int64) node.Settings.DefaultTTL.TotalSeconds} s",
                    $"rate limit      {(node.Settings.RateLimit.Enabled
                                            ? $"{node.Settings.RateLimit.ResponsesPerSecond}/s per /{node.Settings.RateLimit.IPv4PrefixLength} or /{node.Settings.RateLimit.IPv6PrefixLength} UDP prefix (slip {node.Settings.RateLimit.Slip})"
                                            : "UDP RRL off")}, max TCP/DoT {(node.Settings.RateLimit.MaxTCPConnections == 0 ? "unlimited" : node.Settings.RateLimit.MaxTCPConnections)}",
                    $"DSO / Push      {(node.Settings.DSO.Enabled
                                            ? $"enabled (inactivity {FormatDSOTimeout(node.Settings.DSO.EffectiveInactivityTimeout)}, keepalive {FormatDSOTimeout(node.Settings.DSO.EffectiveKeepaliveInterval)}), " +
                                              $"DNS Push {(node.Settings.DSO.Push ? $"on ({(node.Settings.DSO.PushOverTCP ? "DoT/SSH/TCP" : "DoT/SSH")}{(node.Settings.DSO.PushProxy ? ", proxy on" : "")})" : "off")}, " +
                                              $"{node.Server.ActiveDSOSessions} session(s), {node.Server.ActiveDNSPushSubscriptions} subscription(s) - see '{CommandName} dso'"
                                            : "switched off")}",
                    $"DNSSEC          {node.Records.SignedZoneCount} signed zone(s), {node.Metrics.DNSSECDOQueries} DO=1 query(s), {node.Metrics.DNSSECSignedResponses} signed response(s) - see '{ZonesCommand.CommandName} dnssec <zone>'",
                    $"answered        {node.ResponsesSent} response(s) to {node.RequestsReceived} request(s) - '{CommandName} metrics' shows details"
                ];

            }

            if (Arguments.Length == 2 && Arguments[1].Equals("dso", StringComparison.OrdinalIgnoreCase))
            {

                if (!cli.MayDo(Permission.Read(DNSServerAccess.NameServer), CommandName, out var refused))
                    return [ refused ];

                var dso  = node.Settings.DSO;
                var subs = node.ActivePushSubscriptions;
                var ups  = node.ServerPushProxy?.Upstreams ?? [];

                var lines = new List<String> {
                    $"DSO (RFC 8490)    {(dso.Enabled ? "enabled" : "disabled")} (inactivity {FormatDSOTimeout(dso.EffectiveInactivityTimeout)}, keepalive {FormatDSOTimeout(dso.EffectiveKeepaliveInterval)})",
                    $"DNS Push (8765)   {(dso.Enabled && dso.Push ? "enabled" : "disabled")} (plain TCP: {(dso.PushOverTCP ? "allowed" : "refused")}, upstream proxy: {(dso.PushProxy ? "on" : "off")}, max/client: {(dso.EffectiveMaxSubscriptionsPerClient?.ToString() ?? "unlimited")}, max queue: {dso.MaxQueuedChanges})",
                    $"active            {node.Server.ActiveDSOSessions} DSO session(s), {node.Server.ActiveDNSPushSubscriptions} push subscription(s), {ups.Count} upstream watch(es)"
                };

                if (subs.Count > 0)
                {
                    lines.Add("subscriptions:");
                    foreach (var (info, since) in subs)
                        lines.Add($"    {info.ClientIdentity ?? info.RemoteSocket.ToString()} -> {info.Name.FullName} {org.GraphDefined.Vanaheimr.Hermod.DNS.ADNSResourceRecord.TypeName(info.Type)} {info.Class} (since {since.UtcDateTime:yyyy-MM-dd HH:mm:ss} UTC)");
                }

                if (ups.Count > 0)
                {
                    lines.Add("upstream watches:");
                    foreach (var up in ups)
                        lines.Add($"    {up.Name.FullName} {org.GraphDefined.Vanaheimr.Hermod.DNS.ADNSResourceRecord.TypeName(up.Type)}: {up.Subscribers} subscriber(s), {up.Mode}");
                }

                return [ .. lines ];

            }

            if (Arguments.Length == 2 && Arguments[1].Equals("metrics", StringComparison.OrdinalIgnoreCase))
            {

                if (!cli.MayDo(Permission.Read(DNSServerAccess.NameServer), CommandName, out var refused))
                    return [ refused ];

                var metrics      = node.Metrics.ToJSON(node.Server.ActiveStreamConnections,
                                                       node.Server.ActiveDSOSessions,
                                                       node.Server.ActiveDNSPushSubscriptions,
                                                       node.ServerPushProxy?.Names ?? 0,
                                                       node.Records.SignedZoneCount);
                var byTransport  = (Newtonsoft.Json.Linq.JObject) metrics["byTransport"]!;
                var byType       = (Newtonsoft.Json.Linq.JObject) metrics["byQueryType"]!;
                var byCode       = (Newtonsoft.Json.Linq.JObject) metrics["byResponseCode"]!;
                var answering    = (Newtonsoft.Json.Linq.JObject) metrics["answering"]!;
                var rl           = (Newtonsoft.Json.Linq.JObject) metrics["rateLimit"]!;
                var dsoMetrics   = (Newtonsoft.Json.Linq.JObject) metrics["dso"]!;
                var dnssecMetrics = (Newtonsoft.Json.Linq.JObject) metrics["dnssec"]!;

                String TransportLine(String Key, String Label)
                    => $"{Label,-8} {byTransport[Key]?["requests"]} request(s), {byTransport[Key]?["responses"]} response(s)";

                return [
                    $"total           {node.RequestsReceived} request(s), {node.ResponsesSent} response(s)",
                    $"transports      {TransportLine("udp", "UDP")} | {TransportLine("tcp", "TCP")} | {TransportLine("dot", "DoT")} | {TransportLine("doh", "DoH")} | {TransportLine("ssh", "SSH")}",
                    $"query types     {(byType.Properties().Any() ? String.Join(", ", byType.Properties().Select(p => $"{p.Name}: {p.Value}")) : "none yet")}",
                    $"response codes  {(byCode.Properties().Any() ? String.Join(", ", byCode.Properties().Select(p => $"{p.Name}: {p.Value}")) : "none yet")}",
                    $"answering       authoritative {answering["authoritative"]}, forwarded {answering["forwarded"]} (failures {answering["forwardFailures"]}), NODATA {answering["noData"]}, truncated {answering["truncated"]}, transfers {answering["transfers"]}, NOTIFY {answering["notifiesReceived"]}",
                    $"rate limiting   UDP dropped {rl["dropped"]}, UDP slipped {rl["slipped"]}, TCP rejected {rl["tcpRejected"]}, active TCP/DoT streams {rl["activeTCPConnections"]}",
                    $"DSO / Push      active sessions {dsoMetrics["activeSessions"]}, active subscriptions {dsoMetrics["activeSubscriptions"]}, accepted {dsoMetrics["subscribesAccepted"]}, refused {dsoMetrics["subscribesRefused"]}, ended {dsoMetrics["subscriptionsEnded"]}, upstream watches {dsoMetrics["proxyUpstreams"]}",
                    $"DNSSEC          signed zones {dnssecMetrics["signedZones"]}, DO=1 queries {dnssecMetrics["doQueries"]}, signed responses {dnssecMetrics["signedResponses"]}"
                ];

            }

            if (Arguments.Length < 3 || Arguments[2].ToLowerInvariant() is not ("on" or "off"))
                return [ Help() ];

            if (!cli.MayDo(Permission.Edit(DNSServerAccess.NameServer), CommandName, out var editRefused))
                return [ editRefused ];

            var on  = Arguments[2].Equals("on", StringComparison.OrdinalIgnoreCase);
            var by  = cli.Caller.ToString();

            switch (Arguments[1].ToLowerInvariant())
            {

                case "forward":
                {

                    if (Arguments.Length > 4)
                        return [ Help() ];

                    TimeSpan? timeout      = null;
                    var       clearTimeout = false;

                    if (Arguments.Length == 4)
                    {
                        if (Arguments[3].Equals("default", StringComparison.OrdinalIgnoreCase))
                            clearTimeout = true;
                        else if (!DNSServerSettings.TryParseTTL(Arguments[3], out var parsedTimeout) ||
                                 parsedTimeout <= TimeSpan.Zero ||
                                 parsedTimeout > TimeSpan.FromMinutes(5))
                            return [ $"'{Arguments[3]}' is no upstream timeout: a positive duration up to 5m (e.g. 5s), or 'default'." ];
                        else
                            timeout = parsedTimeout;
                    }

                    if (!node.TrySetForward(on, timeout, clearTimeout, by, out var notSaved))
                        return [ $"Not saved: {notSaved}" ];

                    return [
                        on ? $"Upstream DNS forwarding is switched on{(node.Settings.Forward.Timeout is TimeSpan t ? $" (timeout {(Int64) t.TotalSeconds} s)" : "")}: names outside this server's zones and records are asked of the node's DNS client."
                           : "Upstream DNS forwarding is switched off: only this server's own zones and records are answered."
                    ];

                }

                case "linklocal":
                {

                    if (Arguments.Length != 3)
                        return [ Help() ];

                    if (!node.TrySetServeLinkLocal(on, by, out var notSaved))
                        return [ $"Not saved: {notSaved}" ];

                    return [
                        on ? "Link-local names (.local.) are answered from the server's zones and records over unicast from now on."
                           : "Link-local names (.local.) are answered NXDOMAIN over unicast from now on (RFC 6762 §22.1)."
                    ];

                }

                case "dot":
                {

                    if (Arguments.Length > 5)
                        return [ Help() ];

                    var port = node.Settings.DoT.Port;
                    var cert = node.Settings.DoT.Certificate;

                    for (var i = 3; i < Arguments.Length; i++)
                    {
                        if (UInt16.TryParse(Arguments[i], out var p) && p > 0)
                            port = IPPort.Parse(p);
                        else if (DNSServerSettings.TryParseCertificateArgument(Arguments[i], out var parsedCert))
                            cert = parsedCert;
                        else
                            return [ $"'{Arguments[i]}' is neither a TCP port (1..65535) nor a certificate source ('store' or '<fullchain>[,<privateKey>]')." ];
                    }

                    var (changed, error) = await node.TrySetEncryptedDNSAsync(new DNSDoTSettings(on, port, cert), null, by).ConfigureAwait(false);

                    if (!changed)
                        return [ error ?? "Could not update DNS over TLS." ];

                    return [
                        on ? node.TLSSocket is IPSocket dotSock
                                 ? $"DNS over TLS (DoT) is answered on tls://{dotSock} from now on."
                                 : $"DNS over TLS (DoT) is switched on (port {node.Settings.DoT.EffectivePort}), waiting for a TLS server identity for '{DNSServerNode.DoTListener}'."
                           : "DNS over TLS (DoT) is switched off."
                    ];

                }

                case "doh":
                {

                    if (Arguments.Length > 6)
                        return [ Help() ];

                    var port = node.Settings.DoH.Port;
                    var path = node.Settings.DoH.Path;
                    var cert = node.Settings.DoH.Certificate;

                    for (var i = 3; i < Arguments.Length; i++)
                    {
                        if (UInt16.TryParse(Arguments[i], out var p) && p > 0)
                            port = IPPort.Parse(p);
                        else if (Arguments[i].StartsWith('/'))
                            path = HTTPPath.Parse(Arguments[i]);
                        else if (DNSServerSettings.TryParseCertificateArgument(Arguments[i], out var parsedCert))
                            cert = parsedCert;
                        else
                            return [ $"'{Arguments[i]}' is neither a TCP port, a URI path starting with '/', nor a certificate source ('store' or '<fullchain>[,<privateKey>]')." ];
                    }

                    var (changed, error) = await node.TrySetEncryptedDNSAsync(null,
                                                                              node.Settings.DoH with {
                                                                                  Enabled      = on,
                                                                                  Port         = port,
                                                                                  Path         = path,
                                                                                  Certificate  = cert
                                                                              },
                                                                              by).ConfigureAwait(false);

                    if (!changed)
                        return [ error ?? "Could not update DNS over HTTPS." ];

                    return [
                        on ? node.DoHSocket is IPSocket dohSock
                                 ? $"DNS over HTTPS (DoH) is answered on https://{dohSock}{node.Settings.DoH.EffectivePath} from now on."
                                 : $"DNS over HTTPS (DoH) is switched on (port {node.Settings.DoH.EffectivePort}{node.Settings.DoH.EffectivePath}), waiting for a TLS server identity for '{DNSServerNode.DoHListener}'."
                           : "DNS over HTTPS (DoH) is switched off."
                    ];

                }

                case "ratelimit":
                {

                    var rl = node.Settings.RateLimit with { Enabled = on };

                    for (var i = 3; i < Arguments.Length; i++)
                    {
                        var token       = Arguments[i];
                        var eq          = token.IndexOf('=');
                        var head        = (eq > 0 ? token[..eq] : token).ToLowerInvariant();
                        var inlineValue = eq > 0 ? token[(eq + 1)..] : null;

                        if (head == "slip")
                        {
                            var raw = inlineValue ?? (i + 1 < Arguments.Length ? Arguments[++i] : "");
                            if (!Int32.TryParse(raw, out var slip) || slip is < 0 or > 1000)
                                return [ "Invalid slip value after 'slip' (0..1000)." ];
                            rl = rl with { Slip = slip };
                        }
                        else if (head is "tcp" or "maxtcp")
                        {
                            var raw = inlineValue ?? (i + 1 < Arguments.Length ? Arguments[++i] : "");
                            if (!Int32.TryParse(raw, out var maxTcp) || maxTcp is < 0 or > 65535)
                                return [ "Invalid max TCP connection limit after 'tcp' (0..65535; 0 = unlimited)." ];
                            rl = rl with { MaxTCPConnections = maxTcp };
                        }
                        else if (head == "rps")
                        {
                            var raw = inlineValue ?? (i + 1 < Arguments.Length ? Arguments[++i] : "");
                            if (!Int32.TryParse(raw, out var rpsVal) || rpsVal is < 1 or > 1000000)
                                return [ "Invalid responses-per-second value after 'rps' (1..1000000)." ];
                            rl = rl with { ResponsesPerSecond = rpsVal };
                        }
                        else if (head == "window")
                        {
                            var raw = (inlineValue ?? (i + 1 < Arguments.Length ? Arguments[++i] : "")).TrimEnd('s', 'S');
                            if (!Int32.TryParse(raw, out var winVal) || winVal is < 1 or > 300)
                                return [ "Invalid window duration in seconds after 'window' (1..300)." ];
                            rl = rl with { WindowSeconds = winVal };
                        }
                        else if (inlineValue is null && Int32.TryParse(token, out var rps) && rps is >= 1 and <= 1000000)
                        {
                            rl = rl with { ResponsesPerSecond = rps };
                        }
                        else
                        {
                            return [ $"'{Arguments[i]}' is no rate-limit parameter: '{CommandName} rateLimit on|off [<perSecond>|rps=<n>] [slip <n>] [tcp <maxConnections>] [window <seconds>]'." ];
                        }
                    }

                    if (!node.TrySetRateLimit(rl, by, out var notSaved))
                        return [ $"Not saved: {notSaved}" ];

                    return [
                        rl.Enabled
                            ? $"UDP Response Rate Limiting is switched on ({rl.ResponsesPerSecond}/s per /{rl.IPv4PrefixLength} or /{rl.IPv6PrefixLength} prefix, slip {rl.Slip}); max TCP/DoT connections: {(rl.MaxTCPConnections == 0 ? "unlimited" : rl.MaxTCPConnections)}."
                            : $"UDP Response Rate Limiting is switched off; max TCP/DoT connections: {(rl.MaxTCPConnections == 0 ? "unlimited" : rl.MaxTCPConnections)}."
                    ];

                }

                case "dso":
                {

                    var merged = node.Settings.DSO.ToJSON();
                    merged["enabled"] = on;

                    for (var i = 3; i < Arguments.Length; i++)
                    {

                        var token       = Arguments[i];
                        var eq          = token.IndexOf('=');
                        var head        = (eq > 0 ? token[..eq] : token).ToLowerInvariant();
                        var inlineValue = eq > 0 ? token[(eq + 1)..] : null;
                        var raw         = inlineValue ?? (i + 1 < Arguments.Length ? Arguments[++i] : "");

                        Boolean TryOnOff(String Value, out Boolean Flag)
                        {
                            if (Value.Equals("on", StringComparison.OrdinalIgnoreCase) || Value.Equals("true", StringComparison.OrdinalIgnoreCase))
                            {
                                Flag = true;
                                return true;
                            }
                            if (Value.Equals("off", StringComparison.OrdinalIgnoreCase) || Value.Equals("false", StringComparison.OrdinalIgnoreCase))
                            {
                                Flag = false;
                                return true;
                            }
                            Flag = false;
                            return false;
                        }

                        switch (head)
                        {
                            case "push":
                                if (!TryOnOff(raw, out var pushFlag))
                                    return [ "Expected 'on' or 'off' for 'push'." ];
                                merged["push"] = pushFlag;
                                break;
                            case "tcp" or "pushovertcp":
                                if (!TryOnOff(raw, out var tcpFlag))
                                    return [ "Expected 'on' or 'off' for 'tcp'." ];
                                merged["pushOverTCP"] = tcpFlag;
                                break;
                            case "proxy" or "pushproxy":
                                if (!TryOnOff(raw, out var proxyFlag))
                                    return [ "Expected 'on' or 'off' for 'proxy'." ];
                                merged["pushProxy"] = proxyFlag;
                                break;
                            case "inactivity" or "inactivitytimeout":
                                merged["inactivityTimeout"] = raw;
                                break;
                            case "keepalive" or "keepaliveinterval":
                                merged["keepaliveInterval"] = raw;
                                break;
                            case "maxsubs" or "maxsubscriptions":
                                if (!Int32.TryParse(raw, out var maxSubs))
                                    return [ $"'{raw}' is no valid subscription limit (0..100000)." ];
                                merged["maxSubscriptionsPerClient"] = maxSubs;
                                break;
                            case "maxqueue" or "maxqueuedchanges":
                                if (!Int32.TryParse(raw, out var maxQueue))
                                    return [ $"'{raw}' is no valid queue limit (1..1000000)." ];
                                merged["maxQueuedChanges"] = maxQueue;
                                break;
                            default:
                                return [ $"'{Arguments[i]}' is no DSO parameter: '{CommandName} dso [on|off] [push=on|off] [tcp=on|off] [proxy=on|off] [inactivity=<d>] [keepalive=<d>] [maxSubs=<n>] [maxQueue=<n>]'." ];
                        }

                    }

                    if (!DNSServerSettings.TryParseDSO(merged, out var parsedDSO, out var parseError))
                        return [ parseError ];

                    var (changed, saveError) = await node.TrySetDSOAsync(parsedDSO, by).ConfigureAwait(false);

                    if (!changed)
                        return [ $"Not saved: {saveError}" ];

                    return [
                        parsedDSO.Enabled
                            ? $"DNS Stateful Operations (DSO) enabled (inactivity {FormatDSOTimeout(parsedDSO.EffectiveInactivityTimeout)}, keepalive {FormatDSOTimeout(parsedDSO.EffectiveKeepaliveInterval)}), " +
                              $"DNS Push {(parsedDSO.Push ? $"on ({(parsedDSO.PushOverTCP ? "DoT/SSH/TCP" : "DoT/SSH")}, proxy {(parsedDSO.PushProxy ? "on" : "off")}, max {(parsedDSO.EffectiveMaxSubscriptionsPerClient?.ToString() ?? "unlimited")}/client)" : "off")}."
                            : "DNS Stateful Operations (DSO) and DNS Push Notifications switched off."
                    ];

                }

                default:
                    return [ Help() ];

            }

        }

        #endregion

        private static String FormatDSOTimeout(TimeSpan Value)
            => Value == Timeout.InfiniteTimeSpan
                   ? "infinite"
                   : $"{(Int64) Value.TotalSeconds} s";

        #region Help()

        public override String Help()

            => $"{CommandName} [metrics | dso [on|off ...] | forward on|off [<timeout>|default] | linkLocal on|off | dot on|off [<port>] [store|<cert>[,<key>]] | doh on|off [<port>] [<path>] [store|<cert>[,<key>]] | rateLimit on|off [<rps>] [slip <n>] [tcp <max>]] - " +
                "how the name server stands, its metrics, DSO/DNS Push, encrypted transports, forwarding and rate limiting";

        #endregion

    }

}
