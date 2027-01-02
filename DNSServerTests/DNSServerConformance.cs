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
using System.Security.Cryptography;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;

using cloud.charging.open.protocols.WWCP.Node;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.TestKit;

#endregion

namespace cloud.charging.open.DNSServer.Tests
{

    /// <summary>
    /// What every node has to answer, asked of a DNS server - the conformance
    /// suite of WWCP_Node_TestKit - and the name server's own JSON API, which
    /// the web interface is drawn from.
    /// </summary>
    /// <remarks>
    /// DNS listens on the loopback address only, on ports the system chose, so
    /// that the suite's nodes do not fight over 53.
    /// </remarks>
    public class DNSServerConformance : NodeConformanceTests
    {

        /// <summary>
        /// The methods the records are changed with: ADD a record, REMOVE one.
        /// </summary>
        private static readonly HttpMethod ADD     = new ("ADD");
        private static readonly HttpMethod REMOVE  = new ("REMOVE");

        protected override WWCPNode NewNode(String   Directory,
                                            JObject  Configuration)
            => Make(Directory, Configuration, null);

        protected override WWCPNode? NewNodeWritingLogFiles(String   Directory,
                                                            JObject  Configuration,
                                                            String   LogPath)
            => Make(Directory, Configuration, LogPath);

        private static DNSServerNode Make(String   Directory,
                                          JObject  Configuration,
                                          String?  LogPath)
        {

            if (Configuration[DNSServerSettings.SectionName] is not JObject)
                Configuration[DNSServerSettings.SectionName] = new JObject(
                                                                   new JProperty("listen", "127.0.0.1")
                                                               );

            var file = Path.Combine(Directory, WWCPConfigFile.DefaultFileName);
            File.WriteAllText(file, Configuration.ToString());

            return new DNSServerNode(
                       HTTPPort:          TestPorts.Free(),
                       AccountsPath:      Path.Combine(Directory, "accounts"),
                       ConfigFile:        new WWCPConfigFile(file),
                       CertificatesPath:  Path.Combine(Directory, "certificates"),
                       LogToConsole:      false,
                       LogPath:           LogPath,
                       BridgeDebugLog:    false,
                       CommandLine:       settings => settings with { Port = IPPort.Zero }
                   );

        }


        #region TheRecordsAreChangedOverTheJSONAPI()

        /// <summary>
        /// An A record added with ADD and removed with REMOVE by whoever may edit
        /// the name server: answered with what was said and the records as they
        /// are now - and what is no address refused, nothing to remove said so,
        /// and a POST, which changed the records before, changing nothing.
        /// </summary>
        [Test]
        public async Task TheRecordsAreChangedOverTheJSONAPI()
        {

            using var http          = await SignedIn();

            var (added, answer)     = await Send(http, ADD,    "api/v1/dnsServer/records/a",
                                                 new JObject(new JProperty("name",     "www.example.org"),
                                                             new JProperty("address",  "192.0.2.10"),
                                                             new JProperty("ttl",      "10m")));

            Assert.That(added,                                         Is.EqualTo(HttpStatusCode.OK), answer.ToString());
            Assert.That(answer["said"]!.Value<String>(),               Does.Contain("192.0.2.10"));
            Assert.That(answer["records"]!.Count(),                    Is.EqualTo(1));
            Assert.That(answer["records"]![0]!["name"]!.Value<String>(), Is.EqualTo("www.example.org."));
            Assert.That(answer["records"]![0]!["type"]!.Value<String>(), Is.EqualTo("A"));
            Assert.That(answer["records"]![0]!["ttl"]!.Value<Int64>(),   Is.EqualTo(600));
            Assert.That(answer["records"]![0]!["data"]!.Value<String>(), Is.EqualTo("192.0.2.10"));

            var records             = JArray.Parse(await http.GetStringAsync("api/v1/dnsServer/records"));

            Assert.That(records.Count(),                               Is.EqualTo(1));

            var status              = await GetJSON(http, "api/v1/dnsServer");

            Assert.That(status["serving"]!.Value<Boolean>(),           Is.True);
            Assert.That(status["recordTypes"]!["A"]!.Value<Int32>(),   Is.EqualTo(1));

            var (refused, why)      = await Send(http, ADD,    "api/v1/dnsServer/records/a",
                                                 new JObject(new JProperty("name",     "www.example.org"),
                                                             new JProperty("address",  "not-an-address")));

            Assert.That(refused,                                       Is.EqualTo(HttpStatusCode.BadRequest), why.ToString());

            var (removed, after)    = await Send(http, REMOVE, "api/v1/dnsServer/records/a",
                                                 new JObject(new JProperty("name",     "www.example.org."),
                                                             new JProperty("address",  "192.0.2.10")));

            Assert.That(removed,                                       Is.EqualTo(HttpStatusCode.OK), after.ToString());
            Assert.That(after["records"]!.Count(),                     Is.Zero);
            Assert.That(((DNSServerNode) Node).Records.Count,          Is.Zero);

            var (nothing, said)     = await Send(http, REMOVE, "api/v1/dnsServer/records/a",
                                                 new JObject(new JProperty("name",     "www.example.org")));

            Assert.That(nothing,                                       Is.EqualTo(HttpStatusCode.NotFound), said.ToString());

            // ADD and REMOVE, not POST: what changes the records is said by its method.
            var (posted, _)         = await Send(http, HttpMethod.Post, "api/v1/dnsServer/records/a",
                                                 new JObject(new JProperty("name",     "www.example.org"),
                                                             new JProperty("address",  "192.0.2.10")));

            Assert.That(posted,                                        Is.Not.EqualTo(HttpStatusCode.OK));
            Assert.That(((DNSServerNode) Node).Records.Count,          Is.Zero);

        }

        #endregion

        #region AAAA_TXT_AndCNAMERecordsAreChangedOverTheJSONAPI()

        /// <summary>
        /// An AAAA, a TXT and a CNAME record added and removed: each with the key
        /// of its type - "address", "text", "target" - and listed with the value
        /// it is removed by; a text taken as it is, quotes and spaces included;
        /// and a record beside a CNAME refused.
        /// </summary>
        [Test]
        public async Task AAAA_TXT_AndCNAMERecordsAreChangedOverTheJSONAPI()
        {

            using var http          = await SignedIn();

            var text                = " v=spf1 \"quoted\" -all";

            var (aaaa, aaaaAnswer)  = await Send(http, ADD,    "api/v1/dnsServer/records/aaaa",
                                                 new JObject(new JProperty("name",     "www.example.org"),
                                                             new JProperty("address",  "2001:db8::10")));

            var (txt,  txtAnswer)   = await Send(http, ADD,    "api/v1/dnsServer/records/txt",
                                                 new JObject(new JProperty("name",     "example.org"),
                                                             new JProperty("text",     text),
                                                             new JProperty("ttl",      300)));

            var (cname, cnameAnswer) = await Send(http, ADD,    "api/v1/dnsServer/records/cname",
                                                 new JObject(new JProperty("name",     "docs.example.org"),
                                                             new JProperty("target",   "www.example.org")));

            Assert.Multiple(() => {
                Assert.That(aaaa,   Is.EqualTo(HttpStatusCode.OK), aaaaAnswer. ToString());
                Assert.That(txt,    Is.EqualTo(HttpStatusCode.OK), txtAnswer.  ToString());
                Assert.That(cname,  Is.EqualTo(HttpStatusCode.OK), cnameAnswer.ToString());
            });

            var records             = JArray.Parse(await http.GetStringAsync("api/v1/dnsServer/records"));
            var byType              = records.ToDictionary(record => record["type"]!.Value<String>()!);

            Assert.Multiple(() => {
                Assert.That(records.Count,                                    Is.EqualTo(3));
                Assert.That(byType["AAAA"] ["value"]!.Value<String>(),        Is.EqualTo("2001:db8::10"));
                Assert.That(byType["TXT"]  ["value"]!.Value<String>(),        Is.EqualTo(text), "the text as it was sent");
                Assert.That(byType["TXT"]  ["data"]! .Value<String>(),        Is.EqualTo("\" v=spf1 \\\"quoted\\\" -all\""), "the text as a zone file writes it");
                Assert.That(byType["TXT"]  ["ttl"]!  .Value<Int64>(),         Is.EqualTo(300));
                Assert.That(byType["CNAME"]["value"]!.Value<String>(),        Is.EqualTo("www.example.org."));
            });

            var (beside, why)       = await Send(http, ADD,    "api/v1/dnsServer/records/a",
                                                 new JObject(new JProperty("name",     "docs.example.org"),
                                                             new JProperty("address",  "192.0.2.10")));

            Assert.That(beside,                                        Is.EqualTo(HttpStatusCode.BadRequest), why.ToString());
            Assert.That(why.ToString(),                                Does.Contain("alias"));

            var (noKey, missing)    = await Send(http, ADD,    "api/v1/dnsServer/records/txt",
                                                 new JObject(new JProperty("name",     "example.org"),
                                                             new JProperty("address",  "192.0.2.10")));

            Assert.That(noKey,                                         Is.EqualTo(HttpStatusCode.BadRequest), missing.ToString());
            Assert.That(missing.ToString(),                            Does.Contain("\\\"text\\\" is missing"));

            foreach (var (type, key, value) in new[] { ("aaaa",  "address", "2001:db8::10"),
                                                       ("txt",   "text",    text),
                                                       ("cname", "target",  "www.example.org.") })
            {

                var name            = byType[type.ToUpperInvariant()]["name"]!.Value<String>()!;

                var (removed, after) = await Send(http, REMOVE, $"api/v1/dnsServer/records/{type}",
                                                  new JObject(new JProperty("name",  name),
                                                              new JProperty(key,     value)));

                Assert.That(removed,                                   Is.EqualTo(HttpStatusCode.OK), after.ToString());

            }

            Assert.That(((DNSServerNode) Node).Records.Count,          Is.Zero);

        }

        #endregion

        #region MX_SRV_AndPTRRecordsAreChangedOverTheJSONAPI()

        /// <summary>
        /// An MX, an SRV and a PTR record added with the numbers and the name of
        /// their type - a PTR record for an address - listed as a zone file writes
        /// them, and removed by the name they point to; a number that is none and
        /// a missing one refused.
        /// </summary>
        [Test]
        public async Task MX_SRV_AndPTRRecordsAreChangedOverTheJSONAPI()
        {

            using var http          = await SignedIn();

            var (mx,  mxAnswer)     = await Send(http, ADD,    "api/v1/dnsServer/records/mx",
                                                 new JObject(new JProperty("name",        "example.org"),
                                                             new JProperty("preference",  10),
                                                             new JProperty("exchange",    "mail.example.org")));

            var (srv, srvAnswer)    = await Send(http, ADD,    "api/v1/dnsServer/records/srv",
                                                 new JObject(new JProperty("name",        "_ocpp._tcp.example.org"),
                                                             new JProperty("priority",    0),
                                                             new JProperty("weight",      "5"),
                                                             new JProperty("port",        443),
                                                             new JProperty("target",      "csms.example.org")));

            var (ptr, ptrAnswer)    = await Send(http, ADD,    "api/v1/dnsServer/records/ptr",
                                                 new JObject(new JProperty("name",        "192.0.2.10"),
                                                             new JProperty("target",      "www.example.org")));

            Assert.Multiple(() => {
                Assert.That(mx,   Is.EqualTo(HttpStatusCode.OK), mxAnswer. ToString());
                Assert.That(srv,  Is.EqualTo(HttpStatusCode.OK), srvAnswer.ToString());
                Assert.That(ptr,  Is.EqualTo(HttpStatusCode.OK), ptrAnswer.ToString());
            });

            var records             = JArray.Parse(await http.GetStringAsync("api/v1/dnsServer/records"));
            var byType              = records.ToDictionary(record => record["type"]!.Value<String>()!);

            Assert.Multiple(() => {
                Assert.That(byType["MX"] ["data"]! .Value<String>(),          Is.EqualTo("10 mail.example.org."));
                Assert.That(byType["MX"] ["value"]!.Value<String>(),          Is.EqualTo("mail.example.org."));
                Assert.That(byType["SRV"]["name"]! .Value<String>(),          Is.EqualTo("_ocpp._tcp.example.org."));
                Assert.That(byType["SRV"]["data"]! .Value<String>(),          Is.EqualTo("0 5 443 csms.example.org."));
                Assert.That(byType["SRV"]["value"]!.Value<String>(),          Is.EqualTo("csms.example.org."));
                Assert.That(byType["PTR"]["name"]! .Value<String>(),          Is.EqualTo("10.2.0.192.in-addr.arpa."));
                Assert.That(byType["PTR"]["value"]!.Value<String>(),          Is.EqualTo("www.example.org."));
            });

            var (noNumber, why)     = await Send(http, ADD,    "api/v1/dnsServer/records/mx",
                                                 new JObject(new JProperty("name",        "example.org"),
                                                             new JProperty("preference",  "ten"),
                                                             new JProperty("exchange",    "backup.example.org")));

            var (noPort, missing)   = await Send(http, ADD,    "api/v1/dnsServer/records/srv",
                                                 new JObject(new JProperty("name",        "_sip._udp.example.org"),
                                                             new JProperty("priority",    0),
                                                             new JProperty("weight",      5),
                                                             new JProperty("target",      "sip.example.org")));

            Assert.Multiple(() => {
                Assert.That(noNumber,                                  Is.EqualTo(HttpStatusCode.BadRequest), why.ToString());
                Assert.That(why.ToString(),                            Does.Contain("\\\"preference\\\" is a number"));
                Assert.That(noPort,                                    Is.EqualTo(HttpStatusCode.BadRequest), missing.ToString());
                Assert.That(missing.ToString(),                        Does.Contain("\\\"port\\\" is missing"));
            });

            foreach (var (type, name, key, value) in new[] { ("mx",  "example.org",             "exchange", "mail.example.org"),
                                                             ("srv", "_ocpp._tcp.example.org",  "target",   "csms.example.org"),
                                                             ("ptr", "192.0.2.10",              "target",   "www.example.org") })
            {

                var (removed, after) = await Send(http, REMOVE, $"api/v1/dnsServer/records/{type}",
                                                  new JObject(new JProperty("name",  name),
                                                              new JProperty(key,     value)));

                Assert.That(removed,                                   Is.EqualTo(HttpStatusCode.OK), after.ToString());

            }

            Assert.That(((DNSServerNode) Node).Records.Count,          Is.Zero);

        }

        #endregion

        #region TheZonesAreChangedOverTheJSONAPI()

        /// <summary>
        /// A zone added with ADD and removed with REMOVE: listed with the SOA and
        /// NS records it makes and what it lacks to be found, its serial counted
        /// on by a record of it, and what cannot be a zone refused.
        /// </summary>
        [Test]
        public async Task TheZonesAreChangedOverTheJSONAPI()
        {

            using var http          = await SignedIn();

            var (added, answer)     = await Send(http, ADD,    "api/v1/dnsServer/zones",
                                                 new JObject(new JProperty("name",         "example.org"),
                                                             new JProperty("nameServers",  new JArray("ns1.example.org", "ns2.example.net"))));

            Assert.That(added,                                         Is.EqualTo(HttpStatusCode.OK), answer.ToString());
            Assert.That(answer["said"]!.Value<String>(),               Does.Contain("authoritative for example.org. from now on"));
            Assert.That(answer["note"]!.Value<String>(),               Does.StartWith("ns1.example.org. has no address yet"));

            var zone                = answer["zones"]![0]!;

            Assert.Multiple(() => {
                Assert.That(answer["zones"]!.Count(),                  Is.EqualTo(1));
                Assert.That(zone["name"]!.Value<String>(),             Is.EqualTo("example.org."));
                Assert.That(zone["nameServers"]!.Values<String>(),     Is.EqualTo(new[] { "ns1.example.org.", "ns2.example.net." }));
                Assert.That(zone["hostmaster"]!.Value<String>(),       Is.EqualTo("hostmaster@example.org"));
                Assert.That(zone["records"]!.Select(record => record["type"]!.Value<String>()), Is.EqualTo(new[] { "SOA", "NS", "NS" }));
                Assert.That(zone["records"]![0]!["data"]!.Value<String>(), Does.StartWith("ns1.example.org. hostmaster.example.org. "));
            });

            var serial              = zone["serial"]!.Value<UInt32>();

            await Send(http, ADD, "api/v1/dnsServer/records/a",
                       new JObject(new JProperty("name",     "ns1.example.org"),
                                   new JProperty("address",  "192.0.2.53")));

            var zones               = JArray.Parse(await http.GetStringAsync("api/v1/dnsServer/zones"));

            Assert.Multiple(() => {
                Assert.That(zones[0]["serial"]!.Value<UInt32>(),       Is.EqualTo(serial + 1));
                Assert.That(zones[0]["note"]!.Type,                    Is.EqualTo(JTokenType.Null), "ns1.example.org. has its address now");
            });

            var status              = await GetJSON(http, "api/v1/dnsServer");

            Assert.That(status["zones"]!.Values<String>(),             Is.EqualTo(new[] { "example.org." }));

            var (again, why)        = await Send(http, ADD,    "api/v1/dnsServer/zones",
                                                 new JObject(new JProperty("name",         "example.org.")));

            var (badList, notNames) = await Send(http, ADD,    "api/v1/dnsServer/zones",
                                                 new JObject(new JProperty("name",         "example.com"),
                                                             new JProperty("nameServers",  "ns.example.com")));

            Assert.Multiple(() => {
                Assert.That(again,                                     Is.EqualTo(HttpStatusCode.BadRequest), why.ToString());
                Assert.That(why.ToString(),                            Does.Contain("already"));
                Assert.That(badList,                                   Is.EqualTo(HttpStatusCode.BadRequest), notNames.ToString());
            });

            var (removed, after)    = await Send(http, REMOVE, "api/v1/dnsServer/zones",
                                                 new JObject(new JProperty("name",         "EXAMPLE.org")));

            Assert.That(removed,                                       Is.EqualTo(HttpStatusCode.OK), after.ToString());
            Assert.That(after["zones"]!.Count(),                       Is.Zero);
            Assert.That(((DNSServerNode) Node).Records.Count,          Is.EqualTo(1), "its records stay");

            var (nothing, said)     = await Send(http, REMOVE, "api/v1/dnsServer/zones",
                                                 new JObject(new JProperty("name",         "example.org")));

            Assert.That(nothing,                                       Is.EqualTo(HttpStatusCode.NotFound), said.ToString());

        }

        #endregion

        #region TheDNSClientsAreChangedOverTheJSONAPI()

        /// <summary>
        /// The DNS clients set with PUT: each key shown with its fingerprint, the
        /// whole of it written down, DNS over SSH switched off and on, and what
        /// cannot be a DNS client refused with nothing changed.
        /// </summary>
        [Test]
        public async Task TheDNSClientsAreChangedOverTheJSONAPI()
        {

            using var http          = await SignedIn();

            var key                 = org.GraphDefined.Vanaheimr.Hermod.SSH.SshPublicKey.FromHostKey(
                                          org.GraphDefined.Vanaheimr.Hermod.SSH.SshHostKey.GenerateEd25519(), "cs001").ToAuthorizedKeyLine();

            var (put, answer)       = await Send(http, HttpMethod.Put, "api/v1/dnsServer/ssh",
                                                 new JObject(new JProperty("clients", new JArray(
                                                     new JObject(new JProperty("name", "cs001"),
                                                                 new JProperty("keys", new JArray(key)))))));

            Assert.That(put,                                           Is.EqualTo(HttpStatusCode.OK), answer.ToString());

            var client              = answer["clients"]![0]!;

            Assert.Multiple(() => {
                Assert.That(answer["enabled"]!.Value<Boolean>(),       Is.True);
                Assert.That(answer["subsystem"]!.Value<String>(),      Is.EqualTo("dns@open.charging.cloud"));
                Assert.That(client["name"]!.Value<String>(),           Is.EqualTo("cs001"));
                Assert.That(client["enabled"]!.Value<Boolean>(),       Is.True);
                Assert.That(client["keys"]![0]!["algorithm"]!.Value<String>(),   Is.EqualTo("ssh-ed25519"));
                Assert.That(client["keys"]![0]!["fingerprint"]!.Value<String>(), Does.StartWith("SHA256:"));
                Assert.That(client["activity"]!["queries"]!.Value<Int64>(),      Is.Zero);
            });

            var (off, switchedOff)  = await Send(http, HttpMethod.Put, "api/v1/dnsServer/ssh",
                                                 new JObject(new JProperty("enabled", false)));

            Assert.That(off,                                           Is.EqualTo(HttpStatusCode.OK), switchedOff.ToString());
            Assert.That(switchedOff["enabled"]!.Value<Boolean>(),      Is.False);
            Assert.That(switchedOff["clients"]!.Count(),               Is.EqualTo(1), "what the request left out stays");

            var settings            = await GetJSON(http, "api/v1/dnsServer/settings");

            Assert.That(settings["ssh"]!["enabled"]!.Value<Boolean>(), Is.False);
            Assert.That(settings["ssh"]!["clients"]![0]!["keys"]![0]!.Value<String>(), Is.EqualTo(key));

            var (twice, why)        = await Send(http, HttpMethod.Put, "api/v1/dnsServer/ssh",
                                                 new JObject(new JProperty("enabled", true),
                                                             new JProperty("clients", new JArray(
                                                                 new JObject(new JProperty("name", "cs002")),
                                                                 new JObject(new JProperty("name", "CS002"))))));

            var (badKey, notAKey)   = await Send(http, HttpMethod.Put, "api/v1/dnsServer/ssh",
                                                 new JObject(new JProperty("clients", new JArray(
                                                     new JObject(new JProperty("name", "cs003"),
                                                                 new JProperty("keys", new JArray("no key at all")))))));

            var (account, isOne)    = await Send(http, HttpMethod.Put, "api/v1/dnsServer/ssh",
                                                 new JObject(new JProperty("clients", new JArray(
                                                     new JObject(new JProperty("name", AdminLogin.ToString()))))));

            Assert.Multiple(() => {
                Assert.That(twice,                                     Is.EqualTo(HttpStatusCode.BadRequest), why.ToString());
                Assert.That(why.ToString(),                            Does.Contain("listed twice"));
                Assert.That(badKey,                                    Is.EqualTo(HttpStatusCode.BadRequest), notAKey.ToString());
                Assert.That(notAKey.ToString(),                        Does.Contain("authorized_keys"));
                Assert.That(account,                                   Is.EqualTo(HttpStatusCode.BadRequest), isOne.ToString());
                Assert.That(isOne.ToString(),                          Does.Contain("is an account"));
            });

            var after               = await GetJSON(http, "api/v1/dnsServer/ssh");

            Assert.Multiple(() => {
                Assert.That(after["enabled"]!.Value<Boolean>(),        Is.False, "a refused request switched DNS over SSH on");
                Assert.That(after["clients"]!.Select(entry => entry["name"]!.Value<String>()), Is.EqualTo(new[] { "cs001" }));
            });

        }

        #endregion

        #region TheTransfersOfAZoneAreSetOverTheJSONAPI()

        /// <summary>
        /// Whom a zone is transferred to and whom it tells of a new serial, set
        /// with PUT - each list the whole of it, each left out as it is - and
        /// what is no address, a zone that is none and nothing to set refused.
        /// </summary>
        [Test]
        public async Task TheTransfersOfAZoneAreSetOverTheJSONAPI()
        {

            using var http          = await SignedIn();

            await Send(http, ADD, "api/v1/dnsServer/zones", new JObject(new JProperty("name", "example.org")));

            var (set, answer)       = await Send(http, HttpMethod.Put, "api/v1/dnsServer/zones/transfer",
                                                 new JObject(new JProperty("name",      "example.org"),
                                                             new JProperty("transfer",  new JArray("192.0.2.53", "2001:db8:53::/48")),
                                                             new JProperty("notify",    new JArray("192.0.2.53"))));

            Assert.That(set,                                           Is.EqualTo(HttpStatusCode.OK), answer.ToString());
            Assert.That(answer["said"]!.Value<String>(),               Does.StartWith("The zone example.org. is transferred to 192.0.2.53, 2001:db8:53::/48"));

            var zone                = answer["zones"]![0]!;

            Assert.Multiple(() => {
                Assert.That(zone["transfer"]!.Values<String>(),        Is.EqualTo(new[] { "192.0.2.53", "2001:db8:53::/48" }));
                Assert.That(zone["notify"]!.Values<String>(),          Is.EqualTo(new[] { "192.0.2.53" }));
                Assert.That(zone["transferKeys"]!.Values<String>(),    Is.Empty);
                Assert.That(zone["lastTransfer"]!.Type,                Is.EqualTo(JTokenType.Null));
            });

            var (kept, keptAnswer)  = await Send(http, HttpMethod.Put, "api/v1/dnsServer/zones/transfer",
                                                 new JObject(new JProperty("name",      "example.org."),
                                                             new JProperty("notify",    new JArray())));

            Assert.That(kept,                                          Is.EqualTo(HttpStatusCode.OK), keptAnswer.ToString());
            Assert.That(keptAnswer["zones"]![0]!["transfer"]!.Count(), Is.EqualTo(2), "what was left out stays");
            Assert.That(keptAnswer["zones"]![0]!["notify"]!.Count(),   Is.Zero);

            var (badAddress, why)   = await Send(http, HttpMethod.Put, "api/v1/dnsServer/zones/transfer",
                                                 new JObject(new JProperty("name",      "example.org"),
                                                             new JProperty("transfer",  new JArray("secondary.example.org"))));

            var (noZone, notOne)    = await Send(http, HttpMethod.Put, "api/v1/dnsServer/zones/transfer",
                                                 new JObject(new JProperty("name",      "example.com"),
                                                             new JProperty("transfer",  new JArray("192.0.2.53"))));

            var (nothing, said)     = await Send(http, HttpMethod.Put, "api/v1/dnsServer/zones/transfer",
                                                 new JObject(new JProperty("name",      "example.org")));

            Assert.Multiple(() => {
                Assert.That(badAddress,                                Is.EqualTo(HttpStatusCode.BadRequest), why.ToString());
                Assert.That(why.ToString(),                            Does.Contain("is no address or prefix"));
                Assert.That(noZone,                                    Is.EqualTo(HttpStatusCode.NotFound),   notOne.ToString());
                Assert.That(nothing,                                   Is.EqualTo(HttpStatusCode.BadRequest), said.ToString());
            });

        }

        #endregion

        #region AnOperatorMayReadTheRecordsButNotChangeThem()

        [Test]
        public async Task AnOperatorMayReadTheRecordsButNotChangeThem()
        {

            var password            = "An-Operator-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(12));

            await AccountIn(User_Id.Parse("operator1"), DNSServerAccess.Operator.Name, password);

            using var http          = await SignedInAs("operator1", password);

            var records             = JArray.Parse(await http.GetStringAsync("api/v1/dnsServer/records"));

            Assert.That(records.Count(),                               Is.Zero);

            var (status, answer)    = await Send(http, ADD,    "api/v1/dnsServer/records/a",
                                                 new JObject(new JProperty("name",     "www.example.org"),
                                                             new JProperty("address",  "192.0.2.10")));

            Assert.That(status,                                        Is.EqualTo(HttpStatusCode.Forbidden), answer.ToString());
            Assert.That(((DNSServerNode) Node).Records.Count,          Is.Zero);

        }

        #endregion

        #region AHostmasterMayChangeTheRecords()

        [Test]
        public async Task AHostmasterMayChangeTheRecords()
        {

            var password            = "A-Hostmaster-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(12));

            await AccountIn(User_Id.Parse("hostmaster1"), DNSServerAccess.Hostmaster.Name, password);

            using var http          = await SignedInAs("hostmaster1", password);

            var (status, answer)    = await Send(http, ADD,    "api/v1/dnsServer/records/a",
                                                 new JObject(new JProperty("name",     "www.example.org"),
                                                             new JProperty("address",  "192.0.2.10")));

            Assert.That(status,                                        Is.EqualTo(HttpStatusCode.OK), answer.ToString());
            Assert.That(((DNSServerNode) Node).Records.Count,          Is.EqualTo(1));

        }

        #endregion

        #region NewRecordTypes_ExactRowRemoval_Forwarding_AndEncryptedDNS_OverTheJSONAPI()

        [Test]
        public async Task NewRecordTypes_ExactRowRemoval_Forwarding_AndEncryptedDNS_OverTheJSONAPI()
        {

            using var http = await SignedIn();
            var hex32      = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

            var (caaStatus,   _) = await Send(http, ADD, "api/v1/dnsServer/records/caa",
                                              new JObject(new JProperty("name",  "example.org"),
                                                          new JProperty("flags", 0),
                                                          new JProperty("tag",   "issue"),
                                                          new JProperty("value", "letsencrypt.org")));

            var (tlsaStatus,  _) = await Send(http, ADD, "api/v1/dnsServer/records/tlsa",
                                              new JObject(new JProperty("name",            "_443._tcp.example.org"),
                                                          new JProperty("usage",           3),
                                                          new JProperty("selector",        1),
                                                          new JProperty("matchingType",    1),
                                                          new JProperty("certificateData", hex32)));

            var (sshfpStatus, _) = await Send(http, ADD, "api/v1/dnsServer/records/sshfp",
                                              new JObject(new JProperty("name",            "host.example.org"),
                                                          new JProperty("algorithm",       4),
                                                          new JProperty("fingerprintType", 2),
                                                          new JProperty("fingerprint",     hex32)));

            var (httpsStatus, _) = await Send(http, ADD, "api/v1/dnsServer/records/https",
                                              new JObject(new JProperty("name",     "example.org"),
                                                          new JProperty("priority", 1),
                                                          new JProperty("target",   "."),
                                                          new JProperty("params",   "alpn=\"h2,h3\" port=8443")));

            // Two SRV records pointing to the same target on different ports:
            // REMOVE with "data" deletes only the requested row.
            await Send(http, ADD, "api/v1/dnsServer/records/srv",
                       new JObject(new JProperty("name", "_ocpp._tcp.example.org"), new JProperty("priority", 0), new JProperty("weight", 5), new JProperty("port", 443),  new JProperty("target", "csms.example.org")));
            await Send(http, ADD, "api/v1/dnsServer/records/srv",
                       new JObject(new JProperty("name", "_ocpp._tcp.example.org"), new JProperty("priority", 0), new JProperty("weight", 5), new JProperty("port", 8443), new JProperty("target", "csms.example.org")));

            var (srvRemoved, srvAfter) = await Send(http, REMOVE, "api/v1/dnsServer/records/srv",
                                                    new JObject(new JProperty("name",   "_ocpp._tcp.example.org."),
                                                                new JProperty("target", "csms.example.org."),
                                                                new JProperty("data",   "0 5 443 csms.example.org.")));

            var (fwdStatus, fwdBody)   = await Send(http, HttpMethod.Put, "api/v1/dnsServer/forward",
                                                    new JObject(new JProperty("enabled",        true),
                                                                new JProperty("timeout",        "5s"),
                                                                new JProperty("serveLinkLocal", true)));

            var dotPort = TestPorts.Free().ToUInt16();
            var dohPort = TestPorts.Free().ToUInt16();
            var (tlsStatus, tlsBody)   = await Send(http, HttpMethod.Put, "api/v1/dnsServer/tls",
                                                    new JObject(new JProperty("dot", new JObject(new JProperty("enabled", true), new JProperty("port", dotPort))),
                                                                new JProperty("doh", new JObject(new JProperty("enabled", true), new JProperty("port", dohPort), new JProperty("path", "/dns-query")))));

            Assert.Multiple(() => {
                Assert.That(caaStatus,   Is.EqualTo(HttpStatusCode.OK));
                Assert.That(tlsaStatus,  Is.EqualTo(HttpStatusCode.OK));
                Assert.That(sshfpStatus, Is.EqualTo(HttpStatusCode.OK));
                Assert.That(httpsStatus, Is.EqualTo(HttpStatusCode.OK));
                Assert.That(srvRemoved,  Is.EqualTo(HttpStatusCode.OK), srvAfter.ToString());
                Assert.That(srvAfter["records"]!.Count(r => r["type"]!.Value<String>() == "SRV"), Is.EqualTo(1));
                Assert.That(fwdStatus,   Is.EqualTo(HttpStatusCode.OK), fwdBody.ToString());
                Assert.That(fwdBody["forward"]!["enabled"]!.Value<Boolean>(), Is.True);
                Assert.That(fwdBody["serveLinkLocal"]!.Value<Boolean>(),      Is.True);
                Assert.That(tlsStatus,   Is.EqualTo(HttpStatusCode.OK), tlsBody.ToString());
                Assert.That(tlsBody["dot"]!["enabled"]!.Value<Boolean>(),     Is.True);
                Assert.That(tlsBody["doh"]!["enabled"]!.Value<Boolean>(),     Is.True);
            });

        }

        #endregion

        #region SOA_SecondaryZones_AndRateLimitAreManagedOverTheJSONAPI()

        [Test]
        public async Task SOA_SecondaryZones_AndRateLimitAreManagedOverTheJSONAPI()
        {

            using var http = await SignedIn();

            // 1. Primary zone + runtime SOA update via PUT api/v1/dnsServer/zones/soa.
            var (primaryAdded, _) = await Send(http, ADD, "api/v1/dnsServer/zones",
                                               new JObject(new JProperty("name", "primary.example.org")));

            var (soaUpdated, soaBody) = await Send(http, HttpMethod.Put, "api/v1/dnsServer/zones/soa",
                                                   new JObject(new JProperty("name",        "primary.example.org."),
                                                               new JProperty("nameServers", new JArray("ns1.example.net", "ns2.example.net")),
                                                               new JProperty("hostmaster",  "dnsadmin@example.org"),
                                                               new JProperty("refresh",     3600),
                                                               new JProperty("retry",       900),
                                                               new JProperty("expire",      604800),
                                                               new JProperty("minimum",     300)));

            // 2. Secondary zone add, primaries update, and refresh attempt over HTTP API.
            var (secAdded, secAddBody) = await Send(http, ADD, "api/v1/dnsServer/zones",
                                                    new JObject(new JProperty("name",      "mirror.example.org"),
                                                                new JProperty("primaries", new JArray("127.0.0.1:1"))));

            var (primUpdated, primBody) = await Send(http, HttpMethod.Put, "api/v1/dnsServer/zones/primaries",
                                                     new JObject(new JProperty("name",      "mirror.example.org."),
                                                                 new JProperty("primaries", new JArray("127.0.0.1:2"))));

            var (refreshed, refreshBody) = await Send(http, HttpMethod.Post, "api/v1/dnsServer/zones/refresh",
                                                      new JObject(new JProperty("name", "mirror.example.org.")));

            // 3. Rate-limit update via PUT api/v1/dnsServer/rateLimit.
            var (rlStatus, rlBody) = await Send(http, HttpMethod.Put, "api/v1/dnsServer/rateLimit",
                                                new JObject(new JProperty("enabled",            true),
                                                            new JProperty("responsesPerSecond", 40),
                                                            new JProperty("slip",               4),
                                                            new JProperty("maxTCPConnections",  128)));

            Assert.Multiple(() => {
                Assert.That(primaryAdded,                                                                 Is.EqualTo(HttpStatusCode.OK));
                Assert.That(soaUpdated,                                                                   Is.EqualTo(HttpStatusCode.OK), soaBody.ToString());
                Assert.That(soaBody["zones"]![0]!["hostmaster"]!.Value<String>(),                         Is.EqualTo("dnsadmin@example.org"));
                Assert.That(soaBody["zones"]![0]!["refresh"]!.Value<Int64>(),                             Is.EqualTo(3600));
                Assert.That(secAdded,                                                                     Is.EqualTo(HttpStatusCode.OK), secAddBody.ToString());
                Assert.That(secAddBody["zones"]!.First(z => z["name"]!.Value<String>() == "mirror.example.org.")["role"]!.Value<String>(), Is.EqualTo("secondary"));
                Assert.That(primUpdated,                                                                  Is.EqualTo(HttpStatusCode.OK), primBody.ToString());
                Assert.That(refreshed,                                                                    Is.EqualTo(HttpStatusCode.BadGateway), refreshBody.ToString());
                Assert.That(refreshBody["error"]!.Value<String>(),                                        Does.Contain("mirror.example.org."));
                Assert.That(rlStatus,                                                                     Is.EqualTo(HttpStatusCode.OK), rlBody.ToString());
                Assert.That(rlBody["rateLimit"]!["enabled"]!.Value<Boolean>(),                            Is.True);
                Assert.That(rlBody["rateLimit"]!["responsesPerSecond"]!.Value<Int32>(),                   Is.EqualTo(40));
                Assert.That(rlBody["rateLimit"]!["slip"]!.Value<Int32>(),                                 Is.EqualTo(4));
                Assert.That(rlBody["rateLimit"]!["maxTCPConnections"]!.Value<Int32>(),                    Is.EqualTo(128));
                Assert.That(rlBody["metrics"],                                                            Is.Not.Null);
            });

        }

        #endregion

        #region DSOAndDNSPushAreManagedOverTheJSONAPI()

        [Test]
        public async Task DSOAndDNSPushAreManagedOverTheJSONAPI()
        {

            using var http = await SignedIn();

            var (updated, body) = await Send(http, HttpMethod.Put, "api/v1/dnsServer/dso",
                                             new JObject(new JProperty("enabled",                   true),
                                                         new JProperty("inactivityTimeout",         "30s"),
                                                         new JProperty("keepaliveInterval",         "15m"),
                                                         new JProperty("push",                      true),
                                                         new JProperty("pushOverTCP",               true),
                                                         new JProperty("pushProxy",                 false),
                                                         new JProperty("maxSubscriptionsPerClient", 25),
                                                         new JProperty("maxQueuedChanges",          2000)));

            // RFC 8490 §6.5.2 forbids a keepalive interval below 10 seconds.
            var (refused, why) = await Send(http, HttpMethod.Put, "api/v1/dnsServer/dso",
                                            new JObject(new JProperty("enabled",           true),
                                                        new JProperty("keepaliveInterval", "5s")));

            Assert.Multiple(() => {
                Assert.That(updated,                                                                Is.EqualTo(HttpStatusCode.OK), body.ToString());
                Assert.That(body["dso"]!["enabled"]!.Value<Boolean>(),                              Is.True);
                Assert.That(body["dso"]!["inactivityTimeout"]!.Value<Int64>(),                      Is.EqualTo(30));
                Assert.That(body["dso"]!["keepaliveInterval"]!.Value<Int64>(),                      Is.EqualTo(900));
                Assert.That(body["dso"]!["push"]!.Value<Boolean>(),                                 Is.True);
                Assert.That(body["dso"]!["pushOverTCP"]!.Value<Boolean>(),                          Is.True);
                Assert.That(body["dso"]!["maxSubscriptionsPerClient"]!.Value<Int32>(),              Is.EqualTo(25));
                Assert.That(body["dso"]!["maxQueuedChanges"]!.Value<Int32>(),                       Is.EqualTo(2000));
                Assert.That(body["metrics"]!["dso"],                                                Is.Not.Null);
                Assert.That(refused,                                                                Is.EqualTo(HttpStatusCode.BadRequest), why.ToString());
                Assert.That(why["error"]!.Value<String>(),                                          Does.Contain("keepaliveInterval"));
            });

        }

        #endregion

        #region DNSSECOnlineSigningIsManagedOverTheJSONAPI()

        [Test]
        public async Task DNSSECOnlineSigningIsManagedOverTheJSONAPI()
        {

            using var http = await SignedIn();

            var (zoneAdded, _) = await Send(http, ADD, "api/v1/dnsServer/zones",
                                            new JObject(new JProperty("name", "sec.example.org")));

            var (enabled, enableBody) = await Send(http, HttpMethod.Put, "api/v1/dnsServer/zones/dnssec",
                                                   new JObject(new JProperty("name",      "sec.example.org."),
                                                               new JProperty("enabled",   true),
                                                               new JProperty("algorithm", 13),
                                                               new JProperty("denial",    "nsec3")));

            var zoneAfterEnable = enableBody["zones"]!.First(z => z["name"]!.Value<String>() == "sec.example.org.");
            var kskBefore       = zoneAfterEnable["dnssec"]!["keys"]!.First(k => k["role"]!.Value<String>() == "KSK")["keyTag"]!.Value<Int32>();
            var zskBefore       = zoneAfterEnable["dnssec"]!["keys"]!.First(k => k["role"]!.Value<String>() == "ZSK")["keyTag"]!.Value<Int32>();

            var (resigned, resignBody) = await Send(http, HttpMethod.Post, "api/v1/dnsServer/zones/dnssec/resign",
                                                    new JObject(new JProperty("name", "sec.example.org.")));

            var (rolled, rollBody) = await Send(http, HttpMethod.Post, "api/v1/dnsServer/zones/dnssec/rollover",
                                                new JObject(new JProperty("name", "sec.example.org."),
                                                            new JProperty("role", "zsk")));

            var zoneAfterRoll = rollBody["zones"]!.First(z => z["name"]!.Value<String>() == "sec.example.org.");
            var kskAfter      = zoneAfterRoll["dnssec"]!["keys"]!.First(k => k["role"]!.Value<String>() == "KSK")["keyTag"]!.Value<Int32>();
            var zskAfter      = zoneAfterRoll["dnssec"]!["keys"]!.First(k => k["role"]!.Value<String>() == "ZSK")["keyTag"]!.Value<Int32>();

            // RFC 8624 §3.1 forbids RSA/SHA-1 (algorithm 5) for new signatures.
            var (badAlg, badAlgBody) = await Send(http, HttpMethod.Put, "api/v1/dnsServer/zones/dnssec",
                                                  new JObject(new JProperty("name",      "sec.example.org."),
                                                              new JProperty("enabled",   true),
                                                              new JProperty("algorithm", 5)));

            Assert.Multiple(() => {
                Assert.That(zoneAdded,                                                    Is.EqualTo(HttpStatusCode.OK));
                Assert.That(enabled,                                                      Is.EqualTo(HttpStatusCode.OK), enableBody.ToString());
                Assert.That(zoneAfterEnable["dnssec"]!["signed"]!.Value<Boolean>(),       Is.True);
                Assert.That(enableBody.ToString(),                                        Does.Not.Contain("privateKey"));
                Assert.That(resigned,                                                     Is.EqualTo(HttpStatusCode.OK), resignBody.ToString());
                Assert.That(rolled,                                                       Is.EqualTo(HttpStatusCode.OK), rollBody.ToString());
                Assert.That(kskAfter,                                                     Is.EqualTo(kskBefore), "ZSK rollover must keep KSK unchanged");
                Assert.That(zskAfter,                                                     Is.Not.EqualTo(zskBefore), "ZSK rollover must generate a new ZSK");
                Assert.That(badAlg,                                                       Is.EqualTo(HttpStatusCode.BadRequest), badAlgBody.ToString());
            });

        }

        #endregion

    }

}
