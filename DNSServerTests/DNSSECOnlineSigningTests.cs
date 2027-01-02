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

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;
using cloud.charging.open.protocols.WWCP.Node.TestKit;

using cloud.charging.open.DNSServer.CommandLine;

#endregion

namespace cloud.charging.open.DNSServer.Tests
{

    /// <summary>
    /// End-to-end integration tests for authoritative online DNSSEC signing
    /// (RFC 4035, RFC 5155, RFC 6781, RFC 8624, RFC 9276):
    /// - Online signing with ECDSAP256SHA256 + NSEC3 and cryptographic RRSIG + DS verification
    /// - Stripping RRSIG/NSEC3 when EDNS0 DO=0 vs serving full proofs when DO=1
    /// - Automatic online re-signing on runtime record mutations
    /// - ED25519 + NSEC + single-key (CSK) mode, private key persistence across restarts
    ///   without leaking private keys into configuration.json or JSON APIs, key rollover,
    ///   and automatic background re-signing before RRSIG expiration
    /// - Signed primary -> AXFR -> secondary serving valid DNSSEC records, and refusal
    ///   of local DNSSEC signing on secondary zones
    /// </summary>
    [TestFixture]
    [NonParallelizable]
    public class DNSSECOnlineSigningTests
    {

        #region Data

        private static readonly TimeSpan      Wait         = TimeSpan.FromSeconds(8);
        private readonly List<DNSServerNode>  nodes        = [];
        private readonly List<String>         directories  = [];

        #endregion

        #region TearDown

        [TearDown]
        public async Task TearDown()
        {

            foreach (var node in nodes)
            {
                try { await node.DisposeAsync(); } catch { }
            }

            nodes.Clear();

            foreach (var directory in directories)
            {
                try { Directory.Delete(directory, true); } catch { }
            }

            directories.Clear();

        }

        #endregion

        #region Helpers

        private String NewDirectory()
        {
            var directory = Path.Combine(Path.GetTempPath(), "DNSServerTests-" + Guid.NewGuid().ToString("N")[..12]);
            Directory.CreateDirectory(directory);
            directories.Add(directory);
            return directory;
        }

        private async Task<DNSServerNode> StartNode(String    Directory,
                                                    JObject?  Section = null)
        {

            var configPath = Path.Combine(Directory, WWCPConfigFile.DefaultFileName);

            if (!File.Exists(configPath))
            {

                var dnsSection = Section ?? new JObject();

                if (dnsSection["listen"] is null)
                    dnsSection["listen"] = "127.0.0.1";

                File.WriteAllText(configPath, new JObject(new JProperty(DNSServerSettings.SectionName, dnsSection)).ToString());

            }

            var node = new DNSServerNode(
                           HTTPPort:          TestPorts.Free(),
                           AccountsPath:      Path.Combine(Directory, "accounts"),
                           ConfigFile:        new WWCPConfigFile(configPath),
                           CertificatesPath:  Path.Combine(Directory, "certificates"),
                           LogToConsole:      false,
                           BridgeDebugLog:    false,
                           SSH:               new SSHSettings(Enabled: false),
                           CommandLine:       settings => settings with { Port = IPPort.Zero }
                       );

            nodes.Add(node);

            await node.Start();

            return node;

        }

        private static async Task<String[]> ConsoleOf(DNSServerNode  Node,
                                                      String         Command)
        {
            using var cli = new DNSServerCLI(Node);
            return await cli.Execute(Command);
        }

        private static async Task<DNSInfo> QueryTCPAsync(DNSServerNode           Node,
                                                         String                  Name,
                                                         DNSResourceRecordTypes  Type,
                                                         Boolean                 DnssecOK)
        {
            await using var tcp = new DNSTCPClient(IPv4Address.Localhost,
                                                   Port:          Node.TCPSocket!.Value.Port,
                                                   QueryTimeout:  Wait) {
                                      DnssecOK = DnssecOK
                                  };
            return await tcp.Query(DomainName.Parse(Name), [ Type ]);
        }

        private static Boolean VerifyRRSIG(IEnumerable<IDNSResourceRecord>  RRSet,
                                           RRSIG                            Signature,
                                           IEnumerable<DNSKEY>              Keys)
        {
            var rrset = RRSet.ToArray();
            var key   = Keys.FirstOrDefault(k => k.Algorithm == Signature.Algorithm &&
                                                 DNSSECValidator.ComputeKeyTag(k) == Signature.KeyTag);
            if (key is null)
                return false;

            var signedData = DNSSECCanonical.SignedData(rrset, Signature);
            return DNSSECValidator.VerifySignature(key.Algorithm, key.PublicKey, signedData, Signature.Signature);
        }

        private static async Task Eventually(Func<Boolean> Condition, String Because)
        {
            var until = DateTime.UtcNow + Wait;
            while (!Condition())
            {
                if (DateTime.UtcNow > until)
                    Assert.Fail(Because);
                await Task.Delay(25);
            }
        }

        #endregion


        #region OnlineSigning_ECDSAP256_NSEC3_ValidatesCryptographically_AndReSignsOnMutation()

        [Test]
        public async Task OnlineSigning_ECDSAP256_NSEC3_ValidatesCryptographically_AndReSignsOnMutation()
        {

            var dir  = NewDirectory();
            var node = await StartNode(dir, new JObject(
                           new JProperty("zones",   new JArray(new JObject(new JProperty("name", "example.org."), new JProperty("nameServers", new JArray("ns1.example.org."))))),
                           new JProperty("records", new JArray("ns1.example.org. 300 IN A 192.0.2.53",
                                                               "www.example.org. 300 IN A 192.0.2.10"))
                       ));

            var enableOut = String.Join('\n', await ConsoleOf(node, "zones dnssec example.org on alg=ECDSAP256SHA256 denial=nsec3"));
            Assert.That(enableOut, Does.Contain("Online DNSSEC signing enabled on example.org."));

            // 1. DNSKEY query with DO=1 returns KSK (257), ZSK (256), and a valid RRSIG over DNSKEY signed by KSK.
            var dnskeyReply = await QueryTCPAsync(node, "example.org.", DNSResourceRecordTypes.DNSKEY, DnssecOK: true);
            var dnskeys     = dnskeyReply.Answers.OfType<DNSKEY>().ToArray();
            var dnskeySig   = dnskeyReply.Answers.OfType<RRSIG>().Single(s => s.TypeCovered == DNSResourceRecordTypes.DNSKEY);
            var ksk         = dnskeys.Single(k => (k.Flags & 0x0001) != 0);
            var zsk         = dnskeys.Single(k => (k.Flags & 0x0001) == 0);

            Assert.Multiple(() => {
                Assert.That(dnskeys, Has.Length.EqualTo(2));
                Assert.That(ksk.Algorithm, Is.EqualTo(13));
                Assert.That(zsk.Algorithm, Is.EqualTo(13));
                Assert.That(dnskeySig.KeyTag, Is.EqualTo(DNSSECValidator.ComputeKeyTag(ksk)));
                Assert.That(VerifyRRSIG(dnskeys, dnskeySig, dnskeys), Is.True, "DNSKEY RRSIG must validate cryptographically against KSK");
            });

            // Verify published DS record from CLI / state matches the live KSK.
            var state = node.Records.DNSSECStateOf(node.Records.ExactZoneOf("example.org.")!);
            var kskSummary = state.Keys.Single(k => k.Role == "KSK");
            Assert.That(DNSZoneFile.TryParse(kskSummary.DSSha256, out var parsedDS, out _), Is.True);
            Assert.That(DNSSECValidator.VerifyDS(ksk, (DS) parsedDS[0]), Is.True, "Published DS (SHA-256) must match KSK");

            // 2. Positive A query with DO=1 carries valid RRSIG signed by ZSK.
            var aSigned   = await QueryTCPAsync(node, "www.example.org.", DNSResourceRecordTypes.A, DnssecOK: true);
            var aRecords  = aSigned.Answers.OfType<A>().ToArray();
            var aRRSIG    = aSigned.Answers.OfType<RRSIG>().Single(s => s.TypeCovered == DNSResourceRecordTypes.A);
            Assert.Multiple(() => {
                Assert.That(aRecords.Single().IPv4Address.ToString(), Is.EqualTo("192.0.2.10"));
                Assert.That(aRRSIG.KeyTag, Is.EqualTo(DNSSECValidator.ComputeKeyTag(zsk)));
                Assert.That(VerifyRRSIG(aRecords, aRRSIG, dnskeys), Is.True, "A RRSIG must validate cryptographically against ZSK");
            });

            // 3. Same query WITHOUT DO=1 must NOT include RRSIG or NSEC3 (RFC 4035 §3.2.1).
            var aUnsigned = await QueryTCPAsync(node, "www.example.org.", DNSResourceRecordTypes.A, DnssecOK: false);
            Assert.Multiple(() => {
                Assert.That(aUnsigned.Answers.OfType<A>().Count(),     Is.EqualTo(1));
                Assert.That(aUnsigned.Answers.OfType<RRSIG>(),         Is.Empty);
                Assert.That(aUnsigned.Authorities.OfType<NSEC3>(),     Is.Empty);
            });

            // 4. NXDOMAIN query with DO=1 carries NSEC3 + RRSIGs in Authority section.
            var nxReply = await QueryTCPAsync(node, "nonexistent.example.org.", DNSResourceRecordTypes.A, DnssecOK: true);
            Assert.Multiple(() => {
                Assert.That(nxReply.ResponseCode,                           Is.EqualTo(DNSResponseCodes.NameError));
                Assert.That(nxReply.Authorities.OfType<NSEC3>().Count(),    Is.GreaterThanOrEqualTo(1));
                Assert.That(nxReply.Authorities.OfType<RRSIG>().Any(r => r.TypeCovered == DNSResourceRecordTypes.NSEC3), Is.True);
                Assert.That(nxReply.Authorities.OfType<RRSIG>().Any(r => r.TypeCovered == DNSResourceRecordTypes.SOA),   Is.True);
            });

            // 5. Runtime record addition is immediately signed online!
            await ConsoleOf(node, "aRecords add api.example.org 192.0.2.20 300");

            var apiSigned = await QueryTCPAsync(node, "api.example.org.", DNSResourceRecordTypes.A, DnssecOK: true);
            var apiA      = apiSigned.Answers.OfType<A>().ToArray();
            var apiRRSIG  = apiSigned.Answers.OfType<RRSIG>().Single(s => s.TypeCovered == DNSResourceRecordTypes.A);
            Assert.Multiple(() => {
                Assert.That(apiA.Single().IPv4Address.ToString(),  Is.EqualTo("192.0.2.20"));
                Assert.That(VerifyRRSIG(apiA, apiRRSIG, dnskeys),  Is.True, "Newly added record must be signed immediately online");
                Assert.That(node.Records.SignedZoneCount,          Is.EqualTo(1));
                Assert.That(node.Metrics.DNSSECDOQueries,          Is.GreaterThanOrEqualTo(4));
                Assert.That(node.Metrics.DNSSECSignedResponses,    Is.GreaterThanOrEqualTo(4));
            });

        }

        #endregion

        #region OnlineSigning_ED25519_NSEC_PersistsKeysAcrossRestart_Rollover_AndBackgroundResign()

        [Test]
        public async Task OnlineSigning_ED25519_NSEC_PersistsKeysAcrossRestart_Rollover_AndBackgroundResign()
        {

            var dir   = NewDirectory();
            var node1 = await StartNode(dir, new JObject(
                            new JProperty("zones",   new JArray(new JObject(new JProperty("name", "ed.example.org."), new JProperty("nameServers", new JArray("ns1.ed.example.org."))))),
                            new JProperty("records", new JArray("www.ed.example.org. 300 IN A 198.51.100.1"))
                        ));

            await ConsoleOf(node1, "zones dnssec ed.example.org on alg=ED25519 denial=nsec csk=on validity=30d resign=7d");

            var state1 = node1.Records.DNSSECStateOf(node1.Records.ExactZoneOf("ed.example.org.")!);
            Assert.Multiple(() => {
                Assert.That(state1.Signed,            Is.True);
                Assert.That(state1.Keys.Count,        Is.EqualTo(1));
                Assert.That(state1.Keys[0].Role,      Is.EqualTo("CSK"));
                Assert.That(state1.Keys[0].Algorithm, Is.EqualTo(15));
            });
            var originalKeyTag = state1.Keys[0].KeyTag;

            // Verify NSEC proof on NXDOMAIN.
            var nx1 = await QueryTCPAsync(node1, "missing.ed.example.org.", DNSResourceRecordTypes.A, DnssecOK: true);
            Assert.That(nx1.Authorities.OfType<NSEC>().Any(), Is.True, "NSEC mode should return NSEC records on NXDOMAIN");

            // Private keys MUST NOT appear in configuration.json or ZonesJSON()!
            var configText = File.ReadAllText(Path.Combine(dir, WWCPConfigFile.DefaultFileName));
            var zonesText  = node1.ZonesJSON().ToString();
            Assert.Multiple(() => {
                Assert.That(configText, Does.Not.Contain("privateKey"));
                Assert.That(zonesText,  Does.Not.Contain("privateKey"));
            });

            // Restart a fresh node on the SAME directory -> exact same CSK key tag reloaded from dnssec/.
            await node1.DisposeAsync();
            nodes.Remove(node1);

            var node2  = await StartNode(dir);
            var state2 = node2.Records.DNSSECStateOf(node2.Records.ExactZoneOf("ed.example.org.")!);
            Assert.Multiple(() => {
                Assert.That(state2.Signed,         Is.True);
                Assert.That(state2.Keys[0].KeyTag, Is.EqualTo(originalKeyTag), "Restart must reuse persisted DNSSEC key from dnssec/");
            });

            // Rollover replaces the CSK, bumps serial, and signs with the new key.
            var serialBeforeRoll = node2.Records.ExactZoneOf("ed.example.org.")!.Serial;
            await ConsoleOf(node2, "zones dnssec rollover ed.example.org all");
            var stateAfterRoll = node2.Records.DNSSECStateOf(node2.Records.ExactZoneOf("ed.example.org.")!);
            Assert.Multiple(() => {
                Assert.That(stateAfterRoll.Keys[0].KeyTag, Is.Not.EqualTo(originalKeyTag));
                Assert.That(node2.Records.ExactZoneOf("ed.example.org.")!.Serial, Is.GreaterThan(serialBeforeRoll));
            });

            // Background resigner triggers when clock enters ResignBefore window (e.g., 25 days later).
            var serialBeforeResign = node2.Records.ExactZoneOf("ed.example.org.")!.Serial;
            using var futureResigner = new DNSSECResigner(node2.Records, Now: () => DateTimeOffset.UtcNow.AddDays(25));
            var resignedCount        = futureResigner.CheckNow();
            Assert.Multiple(() => {
                Assert.That(resignedCount, Is.EqualTo(1));
                Assert.That(node2.Records.ExactZoneOf("ed.example.org.")!.Serial, Is.GreaterThan(serialBeforeResign));
            });

        }

        #endregion

        #region SignedPrimary_AXFRToSecondary_ServesValidDNSSECFromSecondary_AndRefusesLocalSigning()

        [Test]
        public async Task SignedPrimary_AXFRToSecondary_ServesValidDNSSECFromSecondary_AndRefusesLocalSigning()
        {

            var primaryDir   = NewDirectory();
            var secondaryDir = NewDirectory();

            var primary = await StartNode(primaryDir, new JObject(
                              new JProperty("zones", new JArray(
                                  new JObject(
                                      new JProperty("name",        "signed.example.org."),
                                      new JProperty("nameServers", new JArray("ns1.signed.example.org.")),
                                      new JProperty("transfer",    new JArray("127.0.0.1")),
                                      new JProperty("dnssec",      new JObject(
                                          new JProperty("enabled",   true),
                                          new JProperty("algorithm", 13),
                                          new JProperty("denial",    "nsec3")
                                      ))
                                  )
                              )),
                              new JProperty("records", new JArray("www.signed.example.org. 300 IN A 203.0.113.42"))
                          ));

            var primaryEndpoint = $"127.0.0.1:{primary.TCPSocket!.Value.Port.ToUInt16()}";

            var secondary = await StartNode(secondaryDir, new JObject(
                                new JProperty("zones", new JArray(
                                    new JObject(
                                        new JProperty("name",      "signed.example.org."),
                                        new JProperty("primaries", new JArray(primaryEndpoint))
                                    )
                                ))
                            ));

            await Eventually(() => secondary.Records.ExactZoneOf("signed.example.org.")?.HasSyncedData == true,
                             "secondary did not complete signed AXFR from primary");

            // Secondary serves the transferred DNSKEY + RRSIGs when asked with DO=1!
            var secDNSKEYReply = await QueryTCPAsync(secondary, "signed.example.org.",     DNSResourceRecordTypes.DNSKEY, DnssecOK: true);
            var secAReply      = await QueryTCPAsync(secondary, "www.signed.example.org.", DNSResourceRecordTypes.A,      DnssecOK: true);

            var secKeys  = secDNSKEYReply.Answers.OfType<DNSKEY>().ToArray();
            var secA     = secAReply.Answers.OfType<A>().ToArray();
            var secASig  = secAReply.Answers.OfType<RRSIG>().Single(r => r.TypeCovered == DNSResourceRecordTypes.A);

            // Local DNSSEC signing on a secondary zone must be refused.
            var refusedLocal = String.Join('\n', await ConsoleOf(secondary, "zones dnssec signed.example.org on"));

            Assert.Multiple(() => {
                Assert.That(secKeys.Length,                                   Is.EqualTo(2));
                Assert.That(secA.Single().IPv4Address.ToString(),             Is.EqualTo("203.0.113.42"));
                Assert.That(VerifyRRSIG(secA, secASig, secKeys),              Is.True, "Secondary must serve cryptographically valid RRSIGs received via AXFR");
                Assert.That(refusedLocal,                                     Does.Contain("secondary zone"));
            });

        }

        #endregion

    }

}
