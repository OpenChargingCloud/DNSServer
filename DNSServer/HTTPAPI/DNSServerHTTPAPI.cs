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

using System.Diagnostics.CodeAnalysis;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.WWCP.Node.Web;
using cloud.charging.open.protocols.WWCP.Node.Logging;

#endregion

namespace cloud.charging.open.DNSServer
{

    /// <summary>
    /// The JSON API of a DNS server: what every node's has, and the name server
    /// at "/api/v1/dnsServer".
    /// </summary>
    /// <remarks>
    /// <list type="bullet">
    ///   <item>GET    /api/v1/dnsServer                       - how the name server stands: where it listens, encrypted transports, upstream forwarding, how many records it answers with, and how much it answered.</item>
    ///   <item>GET    /api/v1/dnsServer/settings              - the "dnsServer" section as it is in effect, the switches of this start included.</item>
    ///   <item>PUT    /api/v1/dnsServer/forward               - { "enabled"?, "timeout"?, "serveLinkLocal"? }: upstream DNS forwarding (split-horizon DNS) and unicast .local serving - answered as GET /api/v1/dnsServer.</item>
    ///   <item>PUT    /api/v1/dnsServer/tls                   - { "dot"?: { "enabled"?, "port"?, "certificate"? }, "doh"?: { "enabled"?, "port"?, "path"?, "http2"?, "http1Port"?, "certificate"? } }: DNS over TLS (RFC 7858) and DNS over HTTPS (RFC 8484) - answered as GET /api/v1/dnsServer.</item>
    ///   <item>GET    /api/v1/dnsServer/records               - every record: its name, type, class, TTL, data and value, and its zone-file line.</item>
    ///   <item>ADD    /api/v1/dnsServer/records/{type}        - the name answers with the record as well - answered with { "said", "note", "records" }.</item>
    ///   <item>REMOVE /api/v1/dnsServer/records/{type}        - the name no longer answers with the record, or with any of the type - answered with { "said", "records" }.</item>
    ///   <item>GET    /api/v1/dnsServer/zones                 - every zone the name server is authoritative for: its name, name servers, hostmaster, serial and timers, the SOA and NS records it makes, and a "note" on what it lacks.</item>
    ///   <item>ADD    /api/v1/dnsServer/zones                 - { "name", "nameServers"? }: the name server is authoritative for the zone from now on - answered with { "said", "note", "zones" }.</item>
    ///   <item>REMOVE /api/v1/dnsServer/zones                 - { "name" }: it no longer is; its records stay - answered with { "said", "zones" }.</item>
    ///   <item>PUT    /api/v1/dnsServer/zones/transfer        - { "name", "transfer"?, "transferKeys"?, "notify"? }: whom the zone may be transferred to, by which TSIG keys, and whom it tells of a new serial - each list given the whole of it, each left out as it is - answered with { "said", "note", "zones" }.</item>
    ///   <item>GET    /api/v1/dnsServer/ssh                   - DNS over SSH, the DNS clients with their keys, and what each login asked over SSH since the start.</item>
    ///   <item>PUT    /api/v1/dnsServer/ssh                   - { "enabled"?, "clients"?: [ { "name", "keys", "enabled" } ] }: DNS over SSH, and who may ask there - answered as GET.</item>
    /// </list>
    /// {type} is a, aaaa, txt, cname, mx, srv, ptr, caa, tlsa, sshfp, svcb or https.
    /// A change is in effect at once and written to the configuration file;
    /// one that could not be written is not in effect either.
    /// </remarks>
    public class DNSServerHTTPAPI : NodeHTTPAPI
    {

        #region Data

        /// <summary>
        /// REMOVE a record from a resource: the counterpart of ADD, which Hermod
        /// knows already. Registered once, as Hermod has every method that code
        /// declares itself - a method that arrives over the wire is matched by
        /// its name.
        /// </summary>
        public static readonly HTTPMethod REMOVE = HTTPMethod.Register("REMOVE",
                                                                       IsIdempotent:  true,
                                                                       Description:   "REMOVE a value from a resource");

        #endregion

        #region Properties

        /// <summary>
        /// The DNS server this API speaks for.
        /// </summary>
        public DNSServerNode  DNSServer  { get; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create and register the JSON API within the given HTTP server.
        /// </summary>
        public DNSServerHTTPAPI(HTTPServer     HTTPServer,
                                DNSServerNode  Node,
                                HTTPExtAPI     ExtAPI,
                                EventLog       Log,
                                HTTPPath?      APIPath   = null,
                                String?        Version   = null)

            : base(HTTPServer,
                   Node,
                   ExtAPI,
                   Log,
                   APIPath,
                   Version ?? typeof(DNSServerHTTPAPI).Assembly.GetName().Version?.ToString(3) ?? "0.0.0")

        {

            this.DNSServer = Node;

            var root = HTTPPath.Root + "v1/dnsServer";

            AddHandler(root,                         GetStatus,     HTTPMethod.GET);
            AddHandler(root + "/settings",           GetSettings,   HTTPMethod.GET);
            AddHandler(root + "/forward",            PutForward,    HTTPMethod.PUT);
            AddHandler(root + "/tls",                PutTLS,        HTTPMethod.PUT);
            AddHandler(root + "/rateLimit",          PutRateLimit,  HTTPMethod.PUT);
            AddHandler(root + "/dso",                PutDSO,        HTTPMethod.PUT);
            AddHandler(root + "/records",            GetRecords,    HTTPMethod.GET);
            AddHandler(root + "/zones",              GetZones,      HTTPMethod.GET);
            AddHandler(root + "/zones",              AddZone,       HTTPMethod.ADD);
            AddHandler(root + "/zones",              RemoveZone,    REMOVE);
            AddHandler(root + "/zones/transfer",     PutTransfer,   HTTPMethod.PUT);
            AddHandler(root + "/zones/soa",          PutZoneSOA,    HTTPMethod.PUT);
            AddHandler(root + "/zones/primaries",       PutPrimaries,         HTTPMethod.PUT);
            AddHandler(root + "/zones/refresh",         PostRefresh,          HTTPMethod.POST);
            AddHandler(root + "/zones/dnssec",          PutZoneDNSSEC,        HTTPMethod.PUT);
            AddHandler(root + "/zones/dnssec/resign",   PostZoneDNSSECResign, HTTPMethod.POST);
            AddHandler(root + "/zones/dnssec/rollover", PostZoneDNSSECRollover, HTTPMethod.POST);
            AddHandler(root + "/ssh",                   GetSSH,               HTTPMethod.GET);
            AddHandler(root + "/ssh",                PutSSH,        HTTPMethod.PUT);

            // records/a, records/aaaa, records/txt, records/cname: ADD a
            // record, REMOVE one or every one of a name.
            foreach (var type in ResourceRecords.Changeable)
            {

                var path = root + $"/records/{ADNSResourceRecord.TypeName(type).ToLowerInvariant()}";

                AddHandler(path,  request => Add   (type, request),  HTTPMethod.ADD);
                AddHandler(path,  request => Remove(type, request),  REMOVE);

            }

        }

        #endregion


        #region (private) GetStatus(Request)

        private Task<HTTPResponse> GetStatus(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Read(DNSServerAccess.NameServer), false, out _, out var refused))
                return Task.FromResult(refused);

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, DNSServer.StatusJSON()));

        }

        #endregion

        #region (private) GetSettings(Request)

        private Task<HTTPResponse> GetSettings(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Read(DNSServerAccess.NameServer), false, out _, out var refused))
                return Task.FromResult(refused);

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, DNSServer.Settings.ToJSON()));

        }

        #endregion

        #region (private) GetRecords(Request)

        private Task<HTTPResponse> GetRecords(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Read(DNSServerAccess.NameServer), false, out _, out var refused))
                return Task.FromResult(refused);

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, DNSServer.RecordsJSON()));

        }

        #endregion

        #region (private) GetZones(Request)

        private Task<HTTPResponse> GetZones(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Read(DNSServerAccess.NameServer), false, out _, out var refused))
                return Task.FromResult(refused);

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, DNSServer.ZonesJSON()));

        }

        #endregion

        #region (private) AddZone(Request)

        /// <summary>
        /// One zone more, as the command line's "zones add".
        /// </summary>
        private Task<HTTPResponse> AddZone(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(DNSServerAccess.NameServer), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryParseJSONObject(Request, out var json, out var badRequest))
                return Task.FromResult(badRequest);

            if (!TryText(json, "name", true, true, out var name, out var problem))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, problem));

            if (UnknownKeyOf(json, "name", "nameServers", "primaries", "primaryKey") is String unknownZoneKey)
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest,
                                                 $"\"{unknownZoneKey}\" is no key of ADD /v1/dnsServer/zones: \"name\", \"nameServers\", \"primaries\", \"primaryKey\"."));

            if (json["primaries"] is JToken primariesToken && primariesToken.Type != JTokenType.Null)
            {

                if (primariesToken is not JArray primariesArray ||
                    primariesArray.Any(entry => entry.Type != JTokenType.String))
                    return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"primaries\" is a list of primary server addresses."));

                if (json["nameServers"] is JToken nsTok && nsTok.Type != JTokenType.Null)
                    return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, "A secondary zone takes \"primaries\" rather than \"nameServers\": its NS records come from its primary."));

                String? primaryKey = null;

                if (json["primaryKey"] is JToken keyTok && keyTok.Type != JTokenType.Null)
                {
                    if (keyTok.Type != JTokenType.String)
                        return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"primaryKey\" is the name of a TSIG key."));
                    primaryKey = keyTok.Value<String>();
                }

                var primaries = primariesArray.Select(entry => entry.Value<String>()!).ToList();

                return Task.FromResult(Answer(Request, DNSServer.AddSecondaryZone(name!, primaries, primaryKey, user.Id.ToString()), Zones: true));

            }

            if (json["primaryKey"] is JToken orphanKey && orphanKey.Type != JTokenType.Null)
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"primaryKey\" is only for a secondary zone with \"primaries\"."));

            var nameServers = new List<String>();

            if (json["nameServers"] is JToken nameServersToken && nameServersToken.Type != JTokenType.Null)
            {

                if (nameServersToken is not JArray nameServersArray ||
                    nameServersArray.Any(nameServer => nameServer.Type != JTokenType.String))
                    return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"nameServers\" is a list of names."));

                nameServers.AddRange(nameServersArray.Select(nameServer => nameServer.Value<String>()!));

            }

            return Task.FromResult(Answer(Request, DNSServer.AddZone(name!, nameServers, user.Id.ToString()), Zones: true));

        }

        #endregion

        #region (private) RemoveZone(Request)

        /// <summary>
        /// One zone less, as the command line's "zones remove".
        /// </summary>
        private Task<HTTPResponse> RemoveZone(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(DNSServerAccess.NameServer), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryParseJSONObject(Request, out var json, out var badRequest))
                return Task.FromResult(badRequest);

            if (!TryText(json, "name", true, true, out var name, out var problem))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, problem));

            return Task.FromResult(Answer(Request, DNSServer.RemoveZone(name!, user.Id.ToString()), Zones: true));

        }

        #endregion


        #region (private) GetSSH(Request)

        /// <summary>
        /// DNS over SSH and the DNS clients, each key with its fingerprint: what
        /// the DNS clients page shows.
        /// </summary>
        private Task<HTTPResponse> GetSSH(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Read(DNSServerAccess.NameServer), false, out _, out var refused))
                return Task.FromResult(refused);

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, DNSServer.SSHJSON()));

        }

        #endregion

        #region (private) PutSSH(Request)

        /// <summary>
        /// DNS over SSH switched on or off, and the DNS clients as a whole: what
        /// the request leaves out stays as it is. Everything is read before
        /// anything is changed.
        /// </summary>
        private Task<HTTPResponse> PutSSH(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(DNSServerAccess.NameServer), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryParseJSONObject(Request, out var json, out var badRequest))
                return Task.FromResult(badRequest);

            if (UnknownKeyOf(json, "enabled", "clients") is String unknownKey)
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, $"\"{unknownKey}\" is no key of /v1/dnsServer/ssh: \"enabled\", \"clients\"."));

            Boolean? enabled = null;

            if (json["enabled"] is JToken enabledToken && enabledToken.Type != JTokenType.Null)
            {

                if (enabledToken.Type != JTokenType.Boolean)
                    return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"enabled\" is true or false."));

                enabled = enabledToken.Value<Boolean>();

            }

            List<DNSClientEntry>? clients = null;

            if (json["clients"] is JToken clientsToken && clientsToken.Type != JTokenType.Null)
            {

                if (clientsToken is not JArray clientsArray)
                    return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"clients\" is a list of { \"name\", \"keys\", \"enabled\" }."));

                clients = [];

                foreach (var clientToken in clientsArray)
                {

                    if (!DNSServerSettings.TryParseClient(clientToken, out var client, out var error))
                        return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, error));

                    if (clients.Any(known => String.Equals(known.Name, client.Name, StringComparison.OrdinalIgnoreCase)))
                        return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, $"The DNS client '{client.Name}' is listed twice."));

                    if (!DNSServer.SSHClients.Knows(User_Id.Parse(client.Name), IgnoreCase: true) &&
                        DNSServer.ExtAPI.TryGetUser(User_Id.Parse(client.Name), out _))
                        return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest,
                                                         $"'{client.Name}' is an account of this {DNSServer.Kind.Name} already, and a name that is both is let in as neither. Choose another name."));

                    clients.Add(client);

                }

            }

            if (enabled is Boolean on && on != DNSServer.Settings.SSHEnabled)
            {

                if (!DNSServer.TrySetSSHEnabled(on, out var notSaved, user.Id.ToString()))
                    return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.InternalServerError, notSaved));

            }

            if (clients is not null)
            {

                if (!DNSServer.TrySetSSHClients(clients, out var notSaved, user.Id.ToString()))
                    return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.InternalServerError, notSaved));

            }

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, DNSServer.SSHJSON()));

        }

        #endregion

        #region (private) PutForward(Request) / PutTLS(Request)

        /// <summary>
        /// Upstream DNS forwarding (split-horizon DNS) and unicast .local
        /// serving switched on or off.
        /// </summary>
        private Task<HTTPResponse> PutForward(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(DNSServerAccess.NameServer), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryParseJSONObject(Request, out var json, out var badRequest))
                return Task.FromResult(badRequest);

            if (UnknownKeyOf(json, "enabled", "timeout", "serveLinkLocal") is String unknownKey)
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest,
                                                 $"\"{unknownKey}\" is no key of /v1/dnsServer/forward: \"enabled\", \"timeout\", \"serveLinkLocal\"."));

            Boolean?  enabled         = null;
            TimeSpan? timeout         = null;
            var       clearTimeout    = false;
            Boolean?  serveLinkLocal  = null;

            if (json.TryGetValue("enabled", out var enabledToken) && enabledToken.Type != JTokenType.Null)
            {

                if (enabledToken.Type != JTokenType.Boolean)
                    return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"enabled\" is true or false."));

                enabled = enabledToken.Value<Boolean>();

            }

            if (json.TryGetValue("timeout", out var timeoutToken))
            {

                if (timeoutToken.Type == JTokenType.Null ||
                    (timeoutToken.Type == JTokenType.String && String.IsNullOrWhiteSpace(timeoutToken.Value<String>())))
                {
                    clearTimeout = true;
                }
                else if (timeoutToken.Type is not (JTokenType.Integer or JTokenType.String) ||
                         !DNSServerSettings.TryParseTTL(timeoutToken.ToString(), out var parsedTimeout) ||
                         parsedTimeout <= TimeSpan.Zero ||
                         parsedTimeout > TimeSpan.FromMinutes(5))
                {
                    return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest,
                                                     "\"timeout\" is a positive duration up to 5m (e.g. 5 or \"5s\"), or null for the DNS client's default."));
                }
                else
                    timeout = parsedTimeout;

            }

            if (json.TryGetValue("serveLinkLocal", out var linkLocalToken) && linkLocalToken.Type != JTokenType.Null)
            {

                if (linkLocalToken.Type != JTokenType.Boolean)
                    return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"serveLinkLocal\" is true or false."));

                serveLinkLocal = linkLocalToken.Value<Boolean>();

            }

            if (enabled is null && timeout is null && !clearTimeout && serveLinkLocal is null)
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest,
                                                 "Nothing to change: \"enabled\", \"timeout\" or \"serveLinkLocal\"."));

            if ((enabled is not null || timeout is not null || clearTimeout) &&
                !DNSServer.TrySetForward(enabled, timeout, clearTimeout, user.Id.ToString(), out var forwardError))
            {
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.InternalServerError, forwardError));
            }

            if (serveLinkLocal is Boolean linkLocal &&
                !DNSServer.TrySetServeLinkLocal(linkLocal, user.Id.ToString(), out var linkLocalError))
            {
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.InternalServerError, linkLocalError));
            }

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, DNSServer.StatusJSON()));

        }

        /// <summary>
        /// DNS over TLS (DoT, RFC 7858) and DNS over HTTPS (DoH, RFC 8484)
        /// settings updated at runtime.
        /// </summary>
        private async Task<HTTPResponse> PutTLS(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(DNSServerAccess.NameServer), true, out var user, out var refused))
                return refused;

            if (!TryParseJSONObject(Request, out var json, out var badRequest))
                return badRequest;

            if (UnknownKeyOf(json, "dot", "doh") is String unknownKey)
                return ErrorJSON(Request, HTTPStatusCode.BadRequest,
                                 $"\"{unknownKey}\" is no key of /v1/dnsServer/tls: \"dot\", \"doh\".");

            DNSDoTSettings? nextDoT = null;
            DNSDoHSettings? nextDoH = null;

            if (json["dot"] is JToken dotToken && dotToken.Type != JTokenType.Null)
            {

                if (dotToken is not JObject dotObj)
                    return ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"dot\" is an object: { \"enabled\"?, \"port\"?, \"certificate\"? }.");

                var merged = DNSServer.Settings.DoT.ToJSON();

                foreach (var property in dotObj.Properties())
                    merged[property.Name] = property.Value;

                if (!DNSServerSettings.TryParseDoT(merged, out var parsedDoT, out var dotError))
                    return ErrorJSON(Request, HTTPStatusCode.BadRequest, dotError);

                nextDoT = parsedDoT;

            }

            if (json["doh"] is JToken dohToken && dohToken.Type != JTokenType.Null)
            {

                if (dohToken is not JObject dohObj)
                    return ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"doh\" is an object: { \"enabled\"?, \"port\"?, \"path\"?, \"http2\"?, \"http1Port\"?, \"certificate\"? }.");

                var merged = DNSServer.Settings.DoH.ToJSON();

                foreach (var property in dohObj.Properties())
                {
                    if (property.Name == "http1Port" && property.Value.Type == JTokenType.Null)
                        merged.Remove("http1Port");
                    else
                        merged[property.Name] = property.Value;
                }

                if (!DNSServerSettings.TryParseDoH(merged, out var parsedDoH, out var dohError))
                    return ErrorJSON(Request, HTTPStatusCode.BadRequest, dohError);

                nextDoH = parsedDoH;

            }

            if (nextDoT is null && nextDoH is null)
                return ErrorJSON(Request, HTTPStatusCode.BadRequest, "Nothing to change: \"dot\" or \"doh\".");

            var (changed, error) = await DNSServer.TrySetEncryptedDNSAsync(nextDoT, nextDoH, user.Id.ToString()).ConfigureAwait(false);

            if (!changed)
                return ErrorJSON(Request, HTTPStatusCode.BadRequest, error ?? "Could not update encrypted DNS settings.");

            return JSONResponse(Request, HTTPStatusCode.OK, DNSServer.StatusJSON());

        }

        /// <summary>
        /// UDP Response Rate Limiting (RRL) and TCP/DoT stream concurrency
        /// limits updated at runtime.
        /// </summary>
        private Task<HTTPResponse> PutRateLimit(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(DNSServerAccess.NameServer), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryParseJSONObject(Request, out var json, out var badRequest))
                return Task.FromResult(badRequest);

            if (UnknownKeyOf(json, "enabled", "responsesPerSecond", "windowSeconds", "slip", "ipv4PrefixLength", "ipv6PrefixLength", "maxTCPConnections") is String unknownKey)
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest,
                                                 $"\"{unknownKey}\" is no key of /v1/dnsServer/rateLimit."));

            if (json.Count == 0)
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, "Nothing to change."));

            var merged = DNSServer.Settings.RateLimit.ToJSON();

            foreach (var property in json.Properties())
                merged[property.Name] = property.Value;

            if (!DNSServerSettings.TryParseRateLimit(merged, out var parsed, out var parseError))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, parseError));

            if (!DNSServer.TrySetRateLimit(parsed, user.Id.ToString(), out var saveError))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.InternalServerError, saveError));

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, DNSServer.StatusJSON()));

        }

        /// <summary>
        /// DNS Stateful Operations (RFC 8490) and DNS Push Notifications
        /// (RFC 8765) settings updated at runtime.
        /// </summary>
        private async Task<HTTPResponse> PutDSO(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(DNSServerAccess.NameServer), true, out var user, out var refused))
                return refused;

            if (!TryParseJSONObject(Request, out var json, out var badRequest))
                return badRequest;

            if (UnknownKeyOf(json, "enabled", "inactivityTimeout", "keepaliveInterval", "push", "pushOverTCP", "pushProxy", "maxSubscriptionsPerClient", "maxQueuedChanges") is String unknownKey)
                return ErrorJSON(Request, HTTPStatusCode.BadRequest,
                                 $"\"{unknownKey}\" is no key of /v1/dnsServer/dso.");

            if (json.Count == 0)
                return ErrorJSON(Request, HTTPStatusCode.BadRequest, "Nothing to change.");

            var merged = DNSServer.Settings.DSO.ToJSON();

            foreach (var property in json.Properties())
                merged[property.Name] = property.Value;

            if (!DNSServerSettings.TryParseDSO(merged, out var parsed, out var parseError))
                return ErrorJSON(Request, HTTPStatusCode.BadRequest, parseError);

            var (changed, error) = await DNSServer.TrySetDSOAsync(parsed, user.Id.ToString()).ConfigureAwait(false);

            if (!changed)
                return ErrorJSON(Request, HTTPStatusCode.InternalServerError, error ?? "Could not update DSO settings.");

            return JSONResponse(Request, HTTPStatusCode.OK, DNSServer.StatusJSON());

        }

        #endregion

        #region (private) PutTransfer(Request)

        /// <summary>
        /// Whom a zone may be transferred to, as the command line's "zones
        /// transfer", "zones transferKeys" and "zones notify".
        /// </summary>
        private Task<HTTPResponse> PutTransfer(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(DNSServerAccess.NameServer), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryParseJSONObject(Request, out var json, out var badRequest))
                return Task.FromResult(badRequest);

            if (!TryText(json, "name", true, true, out var name, out var problem))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, problem));

            var lists = new Dictionary<String, List<String>?>();

            foreach (var key in new[] { "transfer", "transferKeys", "notify" })
            {

                lists[key] = null;

                if (json[key] is not JToken token || token.Type == JTokenType.Null)
                    continue;

                if (token is not JArray array || array.Any(entry => entry.Type != JTokenType.String))
                    return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, $"\"{key}\" is a list of texts."));

                lists[key] = [ .. array.Select(entry => entry.Value<String>()!) ];

            }

            if (lists.Values.All(list => list is null))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, "Nothing to change: \"transfer\", \"transferKeys\" or \"notify\"."));

            return Task.FromResult(Answer(Request,
                                          DNSServer.SetTransfer(name!, lists["transfer"], lists["transferKeys"], lists["notify"], user.Id.ToString()),
                                          Zones: true));

        }

        /// <summary>
        /// Updates the SOA parameters (hostmaster, refresh, retry, expire,
        /// minimum) and/or NS list of a primary zone at runtime.
        /// </summary>
        private Task<HTTPResponse> PutZoneSOA(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(DNSServerAccess.NameServer), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryParseJSONObject(Request, out var json, out var badRequest))
                return Task.FromResult(badRequest);

            if (UnknownKeyOf(json, "name", "nameServers", "hostmaster", "refresh", "retry", "expire", "minimum") is String unknownKey)
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest,
                                                 $"\"{unknownKey}\" is no key of /v1/dnsServer/zones/soa: \"name\", \"nameServers\", \"hostmaster\", \"refresh\", \"retry\", \"expire\", \"minimum\"."));

            if (!TryText(json, "name", true, true, out var name, out var problem))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, problem));

            List<String>? nameServers = null;

            if (json["nameServers"] is JToken nsToken && nsToken.Type != JTokenType.Null)
            {

                if (nsToken is not JArray nsArray || nsArray.Any(entry => entry.Type != JTokenType.String))
                    return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"nameServers\" is a list of domain names."));

                nameServers = [ .. nsArray.Select(entry => entry.Value<String>()!) ];

            }

            String? hostmaster = null;

            if (json["hostmaster"] is JToken hmToken && hmToken.Type != JTokenType.Null)
            {
                if (hmToken.Type != JTokenType.String)
                    return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"hostmaster\" is an e-mail address."));
                hostmaster = hmToken.Value<String>();
            }

            var timers = new Dictionary<String, String?>(StringComparer.Ordinal);

            foreach (var timerKey in new[] { "refresh", "retry", "expire", "minimum" })
            {

                timers[timerKey] = null;

                if (json[timerKey] is not JToken timerToken || timerToken.Type == JTokenType.Null)
                    continue;

                if (timerToken.Type is not (JTokenType.Integer or JTokenType.String))
                    return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, $"\"{timerKey}\" is a number of seconds, or a duration with s, m, h or d."));

                timers[timerKey] = timerToken.ToString();

            }

            if (nameServers is null && hostmaster is null && timers.Values.All(v => v is null))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest,
                                                 "Nothing to change: \"nameServers\", \"hostmaster\", \"refresh\", \"retry\", \"expire\" or \"minimum\"."));

            return Task.FromResult(Answer(Request,
                                          DNSServer.SetZoneSOA(name!,
                                                               nameServers,
                                                               hostmaster,
                                                               timers["refresh"],
                                                               timers["retry"],
                                                               timers["expire"],
                                                               timers["minimum"],
                                                               user.Id.ToString()),
                                          Zones: true));

        }

        /// <summary>
        /// Updates the primary server addresses and/or TSIG key of a secondary
        /// zone at runtime.
        /// </summary>
        private Task<HTTPResponse> PutPrimaries(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(DNSServerAccess.NameServer), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryParseJSONObject(Request, out var json, out var badRequest))
                return Task.FromResult(badRequest);

            if (UnknownKeyOf(json, "name", "primaries", "primaryKey") is String unknownKey)
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest,
                                                 $"\"{unknownKey}\" is no key of /v1/dnsServer/zones/primaries: \"name\", \"primaries\", \"primaryKey\"."));

            if (!TryText(json, "name", true, true, out var name, out var problem))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, problem));

            List<String>? primaries = null;

            if (json["primaries"] is JToken primariesToken && primariesToken.Type != JTokenType.Null)
            {

                if (primariesToken is not JArray primariesArray || primariesArray.Any(entry => entry.Type != JTokenType.String))
                    return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"primaries\" is a list of primary server addresses."));

                primaries = [ .. primariesArray.Select(entry => entry.Value<String>()!) ];

            }

            var     updatePrimaryKey = json.ContainsKey("primaryKey");
            String? primaryKey       = null;

            if (updatePrimaryKey && json["primaryKey"] is JToken keyToken && keyToken.Type != JTokenType.Null)
            {
                if (keyToken.Type != JTokenType.String)
                    return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"primaryKey\" is the name of a TSIG key, or null for none."));
                primaryKey = keyToken.Value<String>();
            }

            if (primaries is null && !updatePrimaryKey)
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, "Nothing to change: \"primaries\" or \"primaryKey\"."));

            return Task.FromResult(Answer(Request,
                                          DNSServer.SetZonePrimaries(name!, primaries, primaryKey, updatePrimaryKey, user.Id.ToString()),
                                          Zones: true));

        }

        /// <summary>
        /// Immediately checks and transfers a secondary zone from its primary.
        /// </summary>
        private async Task<HTTPResponse> PostRefresh(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(DNSServerAccess.NameServer), true, out _, out var refused))
                return refused;

            if (!TryParseJSONObject(Request, out var json, out var badRequest))
                return badRequest;

            if (UnknownKeyOf(json, "name", "force") is String unknownKey)
                return ErrorJSON(Request, HTTPStatusCode.BadRequest,
                                 $"\"{unknownKey}\" is no key of /v1/dnsServer/zones/refresh: \"name\", \"force\".");

            if (!TryText(json, "name", true, true, out var name, out var problem))
                return ErrorJSON(Request, HTTPStatusCode.BadRequest, problem);

            var force = false;

            if (json["force"] is JToken forceToken && forceToken.Type != JTokenType.Null)
            {
                if (forceToken.Type != JTokenType.Boolean)
                    return ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"force\" is true or false.");
                force = forceToken.Value<Boolean>();
            }

            var (succeeded, status, message) = await DNSServer.Synchronizer.RefreshNowAsync(name!, force).ConfigureAwait(false);

            if (!succeeded)
                return ErrorJSON(Request,
                                 status is null ? HTTPStatusCode.BadRequest : HTTPStatusCode.BadGateway,
                                 message);

            return JSONResponse(Request,
                                HTTPStatusCode.OK,
                                new JObject(
                                    new JProperty("said",   message),
                                    new JProperty("zones",  DNSServer.ZonesJSON())
                                ));

        }

        /// <summary>
        /// Enable, reconfigure, or disable online DNSSEC signing for a primary zone.
        /// </summary>
        private Task<HTTPResponse> PutZoneDNSSEC(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(DNSServerAccess.NameServer), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryParseJSONObject(Request, out var json, out var badRequest))
                return Task.FromResult(badRequest);

            if (!TryText(json, "name", true, true, out var name, out var problem))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, problem));

            var currentZone = DNSServer.Records.ExactZoneOf(name!);
            var defaults    = currentZone?.DNSSEC ?? ZoneDNSSEC.Disabled;

            var policyObj   = (JObject) json.DeepClone();
            policyObj.Remove("name");

            if (!ZoneDNSSEC.TryParse(policyObj, $"PUT /v1/dnsServer/zones/dnssec ({name})", out var policy, out var parseError, defaults))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, parseError));

            return Task.FromResult(Answer(Request,
                                          DNSServer.SetZoneDNSSEC(name!, policy, user.Id.ToString()),
                                          Zones: true));

        }

        /// <summary>
        /// Force an immediate re-sign of a DNSSEC-enabled primary zone.
        /// </summary>
        private Task<HTTPResponse> PostZoneDNSSECResign(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(DNSServerAccess.NameServer), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryParseJSONObject(Request, out var json, out var badRequest))
                return Task.FromResult(badRequest);

            if (UnknownKeyOf(json, "name") is String unknownKey)
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest,
                                                 $"\"{unknownKey}\" is no key of /v1/dnsServer/zones/dnssec/resign: \"name\"."));

            if (!TryText(json, "name", true, true, out var name, out var problem))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, problem));

            return Task.FromResult(Answer(Request,
                                          DNSServer.ResignZone(name!, user.Id.ToString()),
                                          Zones: true));

        }

        /// <summary>
        /// Rotate ZSK, KSK, or all active signing keys of a DNSSEC-enabled primary zone.
        /// </summary>
        private Task<HTTPResponse> PostZoneDNSSECRollover(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(DNSServerAccess.NameServer), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryParseJSONObject(Request, out var json, out var badRequest))
                return Task.FromResult(badRequest);

            if (UnknownKeyOf(json, "name", "role") is String unknownKey)
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest,
                                                 $"\"{unknownKey}\" is no key of /v1/dnsServer/zones/dnssec/rollover: \"name\", \"role\"."));

            if (!TryText(json, "name", true, true, out var name, out var problem))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, problem));

            var role = DNSSECRolloverRole.ZSK;

            if (json["role"] is JToken roleToken && roleToken.Type != JTokenType.Null)
            {
                if (roleToken.Type != JTokenType.String)
                    return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"role\" must be \"zsk\", \"ksk\", or \"all\"."));

                switch (roleToken.Value<String>()!.Trim().ToLowerInvariant())
                {
                    case "zsk": role = DNSSECRolloverRole.ZSK; break;
                    case "ksk": role = DNSSECRolloverRole.KSK; break;
                    case "all": role = DNSSECRolloverRole.All; break;
                    default:
                        return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, $"\"role\" must be \"zsk\", \"ksk\", or \"all\", not '{roleToken}'."));
                }
            }

            return Task.FromResult(Answer(Request,
                                          DNSServer.RolloverZoneDNSSEC(name!, role, user.Id.ToString()),
                                          Zones: true));

        }

        #endregion

        #region (static) KeyOf(Type) / NumbersOf(Type)

        /// <summary>
        /// The key of the JSON object that carries the main distinguishing value
        /// of a record of the given type.
        /// </summary>
        public static String KeyOf(DNSResourceRecordTypes Type)

            => Type switch {
                   DNSResourceRecordTypes.TXT    => "text",
                   DNSResourceRecordTypes.CNAME  => "target",
                   DNSResourceRecordTypes.MX     => "exchange",
                   DNSResourceRecordTypes.SRV    => "target",
                   DNSResourceRecordTypes.PTR    => "target",
                   DNSResourceRecordTypes.CAA    => "value",
                   DNSResourceRecordTypes.TLSA   => "certificateData",
                   DNSResourceRecordTypes.SSHFP  => "fingerprint",
                   DNSResourceRecordTypes.SVCB   => "target",
                   DNSResourceRecordTypes.HTTPS  => "target",
                   _                             => "address"
               };

        /// <summary>
        /// The 16-bit unsigned integer fields a record of the given type carries
        /// before its main value, in the order a zone file writes them.
        /// </summary>
        public static IReadOnlyList<String> NumbersOf(DNSResourceRecordTypes Type)

            => Type switch {
                   DNSResourceRecordTypes.MX     => [ "preference" ],
                   DNSResourceRecordTypes.SRV    => [ "priority", "weight", "port" ],
                   DNSResourceRecordTypes.SVCB   => [ "priority" ],
                   DNSResourceRecordTypes.HTTPS  => [ "priority" ],
                   _                             => []
               };

        /// <summary>
        /// The leading fields of a record that may be written either as a small
        /// integer or as a standard mnemonic (e.g. TLSA usage "3" or "dane-ee",
        /// SSHFP algorithm "4" or "ed25519", CAA flags + tag).
        /// </summary>
        private static IReadOnlyList<String> TokensBeforeKeyOf(DNSResourceRecordTypes Type)

            => Type switch {
                   DNSResourceRecordTypes.CAA    => [ "flags", "tag" ],
                   DNSResourceRecordTypes.TLSA   => [ "usage", "selector", "matchingType" ],
                   DNSResourceRecordTypes.SSHFP  => [ "algorithm", "fingerprintType" ],
                   _                             => []
               };

        #endregion

        #region (private) Add   (Type, Request)

        /// <summary>
        /// One record of the given type more, as the command line's "... add".
        /// </summary>
        private Task<HTTPResponse> Add(DNSResourceRecordTypes  Type,
                                       HTTPRequest             Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(DNSServerAccess.NameServer), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryParseJSONObject(Request, out var json, out var badRequest))
                return Task.FromResult(badRequest);

            if (!TryText(json, "name", true, true, out var name, out var problem))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, problem));

            if (!TryComposeRecordData(Type, json, ForRemove: false, out var data, out problem))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, problem));

            // A number of seconds, or the text the command line takes: "1h".
            String? ttl = null;

            if (json["ttl"] is JToken ttlToken && ttlToken.Type != JTokenType.Null)
            {

                if (ttlToken.Type is not (JTokenType.Integer or JTokenType.String))
                    return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"ttl\" is a number of seconds, or one with s, m, h or d after it."));

                ttl = ttlToken.ToString();

            }

            return Task.FromResult(Answer(Request, DNSServer.Add(Type, name!, data!, ttl, user.Id.ToString())));

        }

        #endregion

        #region (private) Remove(Type, Request)

        /// <summary>
        /// One record of the given type, or every one of a name, taken away, as
        /// the command line's "... remove".
        /// </summary>
        private Task<HTTPResponse> Remove(DNSResourceRecordTypes  Type,
                                          HTTPRequest             Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(DNSServerAccess.NameServer), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryParseJSONObject(Request, out var json, out var badRequest))
                return Task.FromResult(badRequest);

            if (!TryText(json, "name", true, true, out var name, out var problem))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, problem));

            if (!TryComposeRecordData(Type, json, ForRemove: true, out var data, out problem))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, problem));

            return Task.FromResult(Answer(Request, DNSServer.Remove(Type, name!, data, user.Id.ToString())));

        }

        private static Boolean TryComposeRecordData(DNSResourceRecordTypes            Type,
                                                    JObject                           JSON,
                                                    Boolean                           ForRemove,
                                                    out String?                       Data,
                                                    [NotNullWhen(false)] out String?  Problem)
        {

            Data     = null;
            Problem  = null;

            // On REMOVE (or ADD with raw zone-file RDATA), "data" carries the
            // exact presentation RDATA of one row, e.g. "0 5 443 csms.example.org.".
            if (JSON["data"] is JToken rawDataToken && rawDataToken.Type != JTokenType.Null)
            {

                if (rawDataToken.Type != JTokenType.String || String.IsNullOrWhiteSpace(rawDataToken.Value<String>()))
                {
                    Problem = "\"data\" is text, and not empty.";
                    return false;
                }

                Data = Type == DNSResourceRecordTypes.TXT
                           ? rawDataToken.Value<String>()!
                           : rawDataToken.Value<String>()!.Trim();
                return true;

            }

            var valueKey = KeyOf(Type);
            String? mainValue;

            if (Type == DNSResourceRecordTypes.CAA)
            {
                // RFC 8659 allows an empty CAA value (e.g. ""), so allow empty string on CAA "value".
                if (JSON[valueKey] is not JToken caaValueToken || caaValueToken.Type == JTokenType.Null)
                {
                    if (ForRemove)
                        return true;
                    Problem = $"\"{valueKey}\" is missing.";
                    return false;
                }

                if (caaValueToken.Type != JTokenType.String)
                {
                    Problem = $"\"{valueKey}\" is text.";
                    return false;
                }

                mainValue = caaValueToken.Value<String>()!;
            }
            else
            {
                if (!TryText(JSON, valueKey, Required: !ForRemove, Trim: Type != DNSResourceRecordTypes.TXT, out mainValue, out Problem))
                    return false;

                if (ForRemove && mainValue is null)
                    return true;
            }

            // 16-bit numeric fields (MX preference, SRV priority/weight/port, SVCB/HTTPS priority).
            var numberKeys   = NumbersOf(Type);
            var numbers      = new List<String>();
            var anyNumberSet = numberKeys.Any(key => JSON[key] is JToken t && t.Type != JTokenType.Null);

            if (!ForRemove || anyNumberSet)
            {
                foreach (var key in numberKeys)
                {

                    if (JSON[key] is not JToken number || number.Type == JTokenType.Null)
                    {
                        Problem = $"\"{key}\" is missing.";
                        return false;
                    }

                    if (number.Type is not (JTokenType.Integer or JTokenType.String) ||
                        !UInt16.TryParse(number.ToString(), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out _))
                    {
                        Problem = $"\"{key}\" is a number from 0 to 65535.";
                        return false;
                    }

                    numbers.Add(number.ToString());

                }
            }

            // Leading integer-or-mnemonic fields (CAA flags + tag, TLSA usage/selector/matchingType, SSHFP algorithm/fingerprintType).
            var tokenKeys   = TokensBeforeKeyOf(Type);
            var leadTokens  = new List<String>();
            var anyTokenSet = tokenKeys.Any(key => JSON[key] is JToken t && t.Type != JTokenType.Null);

            if (!ForRemove || anyTokenSet)
            {
                foreach (var key in tokenKeys)
                {

                    if (JSON[key] is not JToken token || token.Type == JTokenType.Null)
                    {
                        Problem = $"\"{key}\" is missing.";
                        return false;
                    }

                    if (token.Type is not (JTokenType.Integer or JTokenType.String) ||
                        String.IsNullOrWhiteSpace(token.ToString()))
                    {
                        Problem = $"\"{key}\" is missing or invalid.";
                        return false;
                    }

                    leadTokens.Add(token.ToString().Trim());

                }
            }

            if (Type == DNSResourceRecordTypes.CAA)
            {
                Data = leadTokens.Count == 2
                           ? $"{leadTokens[0]} {leadTokens[1]} \"{mainValue}\""
                           : $"\"{mainValue}\"";
                return true;
            }

            if (leadTokens.Count > 0)
            {
                Data = String.Join(" ", [ .. leadTokens, mainValue! ]);
                return true;
            }

            if (Type is DNSResourceRecordTypes.SVCB or DNSResourceRecordTypes.HTTPS)
            {

                String? svcParams = null;

                if (JSON["params"] is JToken paramsToken && paramsToken.Type != JTokenType.Null)
                {
                    if (paramsToken.Type == JTokenType.String)
                        svcParams = paramsToken.Value<String>()?.Trim();
                    else if (paramsToken is JArray paramsArray && paramsArray.All(item => item.Type == JTokenType.String))
                        svcParams = String.Join(" ", paramsArray.Select(item => item.Value<String>()!.Trim()).Where(item => item.Length > 0));
                    else
                    {
                        Problem = "\"params\" is a text of SvcParams (e.g. 'alpn=\"h2,h3\" port=8443') or a list of them.";
                        return false;
                    }
                }

                if (numbers.Count > 0)
                {
                    Data = String.IsNullOrWhiteSpace(svcParams)
                               ? $"{numbers[0]} {mainValue}"
                               : $"{numbers[0]} {mainValue} {svcParams}";
                    return true;
                }

            }

            Data = numbers.Count > 0
                       ? String.Join(" ", [ .. numbers, mainValue! ])
                       : mainValue;

            return true;

        }

        #endregion


        #region (private) Answer(Request, Change, Zones = false)

        /// <summary>
        /// What a change came to: what it said, and the records - or the zones -
        /// as they are now; or why nothing changed, with the status that says
        /// whose fault.
        /// </summary>
        private HTTPResponse Answer(HTTPRequest    Request,
                                    RecordsChange  Change,
                                    Boolean        Zones   = false)

            => Change.Outcome switch {

                   RecordsChangeOutcome.Changed         => JSONResponse(Request, HTTPStatusCode.OK, new JObject(
                                                               new JProperty("said",     Change.Said),
                                                               new JProperty("note",     Change.Note),
                                                               Zones
                                                                   ? new JProperty("zones",    DNSServer.ZonesJSON())
                                                                   : new JProperty("records",  DNSServer.RecordsJSON())
                                                           )),

                   RecordsChangeOutcome.NothingMatched  => ErrorJSON(Request, HTTPStatusCode.NotFound,            Change.Said),
                   RecordsChangeOutcome.NotSaved        => ErrorJSON(Request, HTTPStatusCode.InternalServerError, $"Nothing was changed, since it could not be saved: {Change.Said}"),
                   _                                    => ErrorJSON(Request, HTTPStatusCode.BadRequest,          Change.Said)

               };

        #endregion

        #region (private static) TryText(JSON, Key, Required, Trim, out Text, out Problem)

        /// <summary>
        /// The text of the given key: trimmed, unless it is a text that is
        /// answered with as it is - that of a TXT record.
        /// </summary>
        private static Boolean TryText(JObject                           JSON,
                                       String                            Key,
                                       Boolean                           Required,
                                       Boolean                           Trim,
                                       out String?                       Text,
                                       [NotNullWhen(false)] out String?  Problem)
        {

            Text     = null;
            Problem  = null;

            if (JSON[Key] is not JToken token || token.Type == JTokenType.Null)
            {

                if (!Required)
                    return true;

                Problem = $"\"{Key}\" is missing.";
                return false;

            }

            if (token.Type != JTokenType.String || String.IsNullOrWhiteSpace(token.Value<String>()))
            {
                Problem = $"\"{Key}\" is text, and not empty.";
                return false;
            }

            Text = Trim
                       ? token.Value<String>()!.Trim()
                       : token.Value<String>()!;

            return true;

        }

        private static String? UnknownKeyOf(JObject          JSON,
                                            params String[]  Allowed)
        {

            foreach (var property in JSON.Properties())
                if (!Allowed.Contains(property.Name, StringComparer.Ordinal))
                    return property.Name;

            return null;

        }

        #endregion

    }

}
