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

using System.Buffers.Binary;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.protocols.WWCP.Node;
using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.TestKit;

using cloud.charging.open.DNSServer.CommandLine;

#endregion

namespace cloud.charging.open.DNSServer.Tests
{

    /// <summary>
    /// Integration tests for:
    /// - CAA, TLSA, SSHFP, SVCB and HTTPS records (CLI, JSON API, wire queries and persistence)
    /// - Exact single-record SRV/MX removal vs shorthand target removal
    /// - Special-use names (.localhost, .invalid, .onion refusal; .local + serveLinkLocal)
    /// - Strict configuration validation, listen "::" vs "any", RFC 8945 §6.2.1 TSIG secret lengths, ZoneNotifier coalescing
    /// - Upstream forwarding (split-horizon DNS)
    /// - DNS over TLS (DoT, RFC 7858) and DNS over HTTPS (DoH over HTTP/2 and HTTP/1.1, RFC 8484)
    /// </summary>
    [TestFixture]
    [NonParallelizable]
    public class EncryptedDNSAndForwardingTests
    {

        #region Data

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

        private async Task<DNSServerNode> StartNode(String                                      Directory,
                                                    JObject?                                    Section      = null,
                                                    DNSClient?                                  Upstream     = null,
                                                    Func<DNSServerSettings, DNSServerSettings>? CommandLine  = null)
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
                           DNSClient:         Upstream,
                           CertificatesPath:  Path.Combine(Directory, "certificates"),
                           LogToConsole:      false,
                           BridgeDebugLog:    false,
                           CommandLine:       settings => {
                                                  var s = settings with { Port = IPPort.Zero };
                                                  return CommandLine is not null ? CommandLine(s) : s;
                                              }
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

        private sealed record WireReply(DNSResponseCodes          ResponseCode,
                                        Boolean                   IsAuthoritativeAnswer,
                                        Boolean                   IsRecursionAvailable,
                                        List<IDNSResourceRecord>  Answers);

        private static Byte[] BuildWireQuery(String                  QName,
                                             DNSResourceRecordTypes  QType,
                                             UInt16                  Id = 0x1234)
        {

            var fullName = QName.EndsWith('.') ? QName : QName + ".";

            var packet = new DNSPacket(
                             TransactionId:        Id,
                             QueryOrResponse:      DNSQueryResponse.Query,
                             Opcode:               0,
                             AuthoritativeAnswer:  false,
                             Truncation:           false,
                             RecursionDesired:     true,
                             RecursionAvailable:   false,
                             ResponseCode:         DNSResponseCodes.NoError,
                             Questions:            [ new DNSQuestion(DNSServiceName.Parse(fullName), QType, DNSQueryClasses.IN) ],
                             AnswerRRs:            [],
                             AuthorityRRs:         [],
                             AdditionalRRs:        []
                         );

            using var stream = new MemoryStream();
            packet.Serialize(stream);
            return stream.ToArray();

        }

        private static WireReply ParseWireReply(Byte[] Buffer)
        {

            var header = DNSPacket.Parse(IPSocket.Zero, IPSocket.Zero, new MemoryStream(Buffer));

            var stream = new MemoryStream(Buffer) { Position = 12 };
            for (var q = 0; q < BinaryPrimitives.ReadUInt16BigEndian(Buffer.AsSpan(4, 2)); q++)
            {
                DNSTools.ExtractName(stream);
                stream.Position += 4;
            }

            var answers = new List<IDNSResourceRecord>();
            for (var i = 0; i < BinaryPrimitives.ReadUInt16BigEndian(Buffer.AsSpan(6, 2)); i++)
                answers.Add(DNSInfo.ReadResourceRecord(stream)!);

            return new WireReply(header.ResponseCode,
                                 header.AuthoritativeAnswer,
                                 header.RecursionAvailable,
                                 answers);

        }

        private static async Task<WireReply> QueryUDPAsync(DNSServerNode           Node,
                                                           String                  QName,
                                                           DNSResourceRecordTypes  QType)
        {

            var query = BuildWireQuery(QName, QType);

            using var udp     = new UdpClient();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));

            await udp.SendAsync(query, new IPEndPoint(System.Net.IPAddress.Loopback, Node.UDPSocket!.Value.Port.ToUInt16()), timeout.Token);
            var reply = await udp.ReceiveAsync(timeout.Token);

            return ParseWireReply(reply.Buffer);

        }

        private static X509Certificate2 GenerateSelfSignedServerCertificate(String CommonName = "dns.charging.open")
        {

            using var ecdsa   = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var       request = new CertificateRequest($"CN={CommonName}", ecdsa, HashAlgorithmName.SHA256);

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid("1.3.6.1.5.5.7.3.1") ], false));

            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName(CommonName);
            san.AddIpAddress(System.Net.IPAddress.Loopback);
            request.CertificateExtensions.Add(san.Build());

            using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5),
                                                      DateTimeOffset.UtcNow.AddDays(30));

            return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);

        }

        private static String Base64UrlEncode(Byte[] Bytes)

            => Convert.ToBase64String(Bytes).
                   TrimEnd('=').
                   Replace('+', '-').
                   Replace('/', '_');

        #endregion


        #region CAA_TLSA_SSHFP_SVCB_AndHTTPS_WorkAtCLI_Persist_AndAnswerOnWire()

        [Test]
        public async Task CAA_TLSA_SSHFP_SVCB_AndHTTPS_WorkAtCLI_Persist_AndAnswerOnWire()
        {

            var dir   = NewDirectory();
            var node  = await StartNode(dir);
            var hex32 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

            var caaAdded   = await ConsoleOf(node, "caaRecords add example.org 0 issue \"letsencrypt.org\" 10m");
            var tlsaAdded  = await ConsoleOf(node, $"tlsaRecords add _443._tcp.example.org dane-ee spki sha256 {hex32}");
            var sshfpAdded = await ConsoleOf(node, $"sshfpRecords add host.example.org ed25519 sha256 {hex32}");
            var svcbAdded  = await ConsoleOf(node, "svcbRecords add _dns.resolver.arpa 1 dns.example.org alpn=dot port=853 30m");
            var httpsAdded = await ConsoleOf(node, "httpsRecords add example.org 1 . alpn=\"h2,h3\" port=8443");

            Assert.Multiple(() => {
                Assert.That(caaAdded[0],   Does.Contain("CAA 0 issue \"letsencrypt.org\""));
                Assert.That(tlsaAdded[0],  Does.Contain($"TLSA 3 1 1 {hex32}"));
                Assert.That(sshfpAdded[0], Does.Contain($"SSHFP 4 2 {hex32}"));
                Assert.That(svcbAdded[0],  Does.Contain("SVCB 1 dns.example.org.").And.Contain("TTL 1800 s"));
                Assert.That(httpsAdded[0], Does.Contain("HTTPS 1 ."));
            });

            // Invalid inputs are refused with RFC-specific messages.
            var badTLSA  = await ConsoleOf(node, "tlsaRecords add _443._tcp.example.org 3 1 1 deadbeef");
            var badSSHFP = await ConsoleOf(node, "sshfpRecords add host.example.org 5 2 " + hex32);
            var badCAA   = await ConsoleOf(node, "caaRecords add example.org 0 bad_tag! \"letsencrypt.org\"");

            Assert.Multiple(() => {
                Assert.That(badTLSA[0],  Does.Contain("32 octets"));
                Assert.That(badSSHFP[0], Does.Contain("no SSHFP algorithm"));
                Assert.That(badCAA[0],   Does.Contain("no CAA tag"));
            });

            // Query every new type over UDP wire format.
            var caaWire   = await QueryUDPAsync(node, "example.org",           DNSResourceRecordTypes.CAA);
            var tlsaWire  = await QueryUDPAsync(node, "_443._tcp.example.org", DNSResourceRecordTypes.TLSA);
            var sshfpWire = await QueryUDPAsync(node, "host.example.org",      DNSResourceRecordTypes.SSHFP);
            var svcbWire  = await QueryUDPAsync(node, "_dns.resolver.arpa",    DNSResourceRecordTypes.SVCB);
            var httpsWire = await QueryUDPAsync(node, "example.org",           DNSResourceRecordTypes.HTTPS);

            Assert.Multiple(() => {
                Assert.That(caaWire.  Answers.OfType<CAA>().  Single().Value,                    Is.EqualTo("letsencrypt.org"));
                Assert.That(tlsaWire. Answers.OfType<TLSA>(). Single().CertificateUsage,         Is.EqualTo(3));
                Assert.That(sshfpWire.Answers.OfType<SSHFP>().Single().FingerprintAlgorithm,     Is.EqualTo(SSHFP_Algorithm.Ed25519));
                Assert.That(svcbWire. Answers.OfType<SVCB>(). Single().TargetName.FullName,      Is.EqualTo("dns.example.org."));
                Assert.That(httpsWire.Answers.OfType<HTTPS>().Single().Priority,                 Is.EqualTo(1));
            });

            // Restart from configuration.json and verify all 5 round-tripped cleanly.
            await node.DisposeAsync();
            nodes.Remove(node);

            var restarted = await StartNode(dir);
            Assert.That(restarted.Records.Count, Is.EqualTo(5));

            // Exact removal of one CAA record leaves another CAA record with the same value intact.
            await ConsoleOf(restarted, "caaRecords add example.org 0 issuewild \"letsencrypt.org\"");
            await ConsoleOf(restarted, "caaRecords remove example.org 0 issue \"letsencrypt.org\"");

            var remainingCAA = restarted.Records.Named("example.org", DNSResourceRecordTypes.CAA).Cast<CAA>().Single();
            Assert.That(remainingCAA.Tag, Is.EqualTo("issuewild"));

        }

        #endregion

        #region ExactSRVRemoval_LeavesSiblingPortsIntact()

        [Test]
        public async Task ExactSRVRemoval_LeavesSiblingPortsIntact()
        {

            var node = await StartNode(NewDirectory());

            await ConsoleOf(node, "srvRecords add _ocpp._tcp.example.org 0 5 443 csms.example.org");
            await ConsoleOf(node, "srvRecords add _ocpp._tcp.example.org 0 5 8443 csms.example.org");
            await ConsoleOf(node, "srvRecords add _ocpp._tcp.example.org 10 5 443 backup.example.org");

            // Removing port 443 on csms.example.org leaves port 8443 on csms.example.org untouched.
            var removedOne = await ConsoleOf(node, "srvRecords remove _ocpp._tcp.example.org 0 5 443 csms.example.org");
            Assert.That(removedOne[0], Does.Contain("port 443"));

            var remaining = node.Records.Named("_ocpp._tcp.example.org", DNSResourceRecordTypes.SRV).Cast<SRV>().ToArray();
            Assert.That(remaining.Select(r => $"{r.Port.ToUInt16()} {r.Target.FullName}"),
                        Is.EquivalentTo(new[] { "8443 csms.example.org.", "443 backup.example.org." }));

            // Shorthand removal by target hostname alone still works and removes csms.example.org.
            await ConsoleOf(node, "srvRecords remove _ocpp._tcp.example.org csms.example.org");
            Assert.That(node.Records.Named("_ocpp._tcp.example.org", DNSResourceRecordTypes.SRV).Cast<SRV>().Single().Target.FullName,
                        Is.EqualTo("backup.example.org."));

        }

        #endregion

        #region SpecialUseNames_AreEnforced_AndLinkLocalCanBeToggled()

        [Test]
        public async Task SpecialUseNames_AreEnforced_AndLinkLocalCanBeToggled()
        {

            var node = await StartNode(NewDirectory());

            // .localhost, .invalid and .onion are fixed by RFC 6761 / RFC 7686 and refused.
            var localhostRefused = node.Add(DNSResourceRecordTypes.A, "app.localhost", "192.0.2.1", null, "test");
            var invalidRefused   = node.Add(DNSResourceRecordTypes.A, "bad.invalid",   "192.0.2.1", null, "test");
            var onionRefused     = node.AddZone("hidden.onion", [], "test");

            Assert.Multiple(() => {
                Assert.That(localhostRefused.Outcome, Is.EqualTo(RecordsChangeOutcome.Refused));
                Assert.That(invalidRefused.Outcome,   Is.EqualTo(RecordsChangeOutcome.Refused));
                Assert.That(onionRefused.Outcome,     Is.EqualTo(RecordsChangeOutcome.Refused));
            });

            // .local warns while serveLinkLocal is off, and answers NXDOMAIN over unicast.
            var localAdded = node.Add(DNSResourceRecordTypes.A, "charger.local", "192.168.1.50", null, "test");
            Assert.That(localAdded.Changed, Is.True);
            Assert.That(localAdded.Note,    Does.Contain("RFC 6762"));

            var nxdomain = await QueryUDPAsync(node, "charger.local", DNSResourceRecordTypes.A);
            Assert.That(nxdomain.ResponseCode, Is.EqualTo(DNSResponseCodes.NameError));

            // Switching linkLocal on answers charger.local over unicast at once.
            await ConsoleOf(node, "dnsServer linkLocal on");

            var answered = await QueryUDPAsync(node, "charger.local", DNSResourceRecordTypes.A);
            Assert.Multiple(() => {
                Assert.That(answered.ResponseCode,                       Is.EqualTo(DNSResponseCodes.NoError));
                Assert.That(answered.Answers.OfType<A>().Single().IPv4Address.ToString(), Is.EqualTo("192.168.1.50"));
            });

        }

        #endregion

        #region SettingsValidation_IPv6Listen_UnknownKeys_TSIGMinLength_AndNotifierCoalescing()

        [Test]
        public async Task SettingsValidation_IPv6Listen_UnknownKeys_TSIGMinLength_AndNotifierCoalescing()
        {

            // "::" is pure IPv6 wildcard (distinct from "any" dual-stack).
            Assert.That(DNSServerSettings.TryParse(JObject.Parse("""{ "listen": "::" }"""), out var ipv6Settings, out var err), Is.True, err);
            Assert.Multiple(() => {
                Assert.That(ipv6Settings!.Listen is IPv6Address,              Is.True);
                Assert.That(ipv6Settings.Listen is IPvXAddress,               Is.False);
                Assert.That(DNSServerSettings.TextOf(ipv6Settings.Listen),    Is.EqualTo("::"));
                Assert.That(ipv6Settings.ToJSON()["listen"]!.Value<String>(), Is.EqualTo("::"));
            });

            // Unknown keys are rejected across all sections.
            Assert.That(DNSServerSettings.TryParse(JObject.Parse("""{ "typoKey": true }"""), out _, out var unknownTop), Is.False);
            Assert.That(unknownTop, Does.Contain("typoKey"));

            Assert.That(DNSServerSettings.TryParse(JObject.Parse("""{ "forward": { "upstream": "1.1.1.1" } }"""), out _, out var unknownFwd), Is.False);
            Assert.That(unknownFwd, Does.Contain("upstream"));

            // RFC 8945 §6.2.1: hmac-sha512 requires at least 32 octets (half of 64-byte SHA-512 output).
            var secret20 = Convert.ToBase64String(new Byte[20]);
            var secret32 = Convert.ToBase64String(new Byte[32]);

            Assert.That(DNSServerSettings.TryParse(
                            JObject.Parse($$"""{ "tsigKeys": [ { "name": "k.", "algorithm": "hmac-sha512", "secret": "{{secret20}}" } ] }"""),
                            out _, out var short512),
                        Is.False);
            Assert.That(short512, Does.Contain("32 octets"));

            Assert.That(DNSServerSettings.TryParse(
                            JObject.Parse($$"""{ "tsigKeys": [ { "name": "k.", "algorithm": "hmac-sha512", "secret": "{{secret32}}" } ] }"""),
                            out _, out var ok512),
                        Is.True, ok512);

            // ZoneNotifier coalescing: a newer serial cancels an older slow retry loop so the newer serial wins.
            var startedFirst = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var secondDone   = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            using var secondarySocket = new UdpClient(new IPEndPoint(System.Net.IPAddress.Loopback, 0));
            var target                = (IPEndPoint) secondarySocket.Client.LocalEndPoint!;

            using var listenerCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var listenerTask      = Task.Run(async () => {
                while (!listenerCts.IsCancellationRequested)
                {
                    var received = await secondarySocket.ReceiveAsync(listenerCts.Token);
                    var parsed   = ParseWireReply(received.Buffer);
                    var serial   = parsed.Answers.OfType<SOA>().Single().Serial;

                    if (serial == 1)
                    {
                        startedFirst.TrySetResult();
                        continue; // Drop serial 1 so its retry loop stays in-flight!
                    }

                    var reply = new Byte[received.Buffer.Length];
                    Buffer.BlockCopy(received.Buffer, 0, reply, 0, reply.Length);
                    reply[2] |= 0x80; // QR = 1, NOERROR
                    await secondarySocket.SendAsync(reply, received.RemoteEndPoint, listenerCts.Token);
                    secondDone.TrySetResult();
                    break;
                }
            });

            var savedFirstWait = ZoneNotifier.FirstWait;
            ZoneNotifier.FirstWait = TimeSpan.FromMilliseconds(400);

            try
            {

                using var notifier = new ZoneNotifier(TimeSpan.FromHours(1));

                var zone0 = Zone.New(DomainName.Parse("example.org."), [], DateTimeOffset.UtcNow) with { Serial = 0, Notify = [ target ] };
                var zone1 = zone0 with { Serial = 1 };
                var zone2 = zone0 with { Serial = 2 };

                notifier.Changed([ zone0 ], [ zone1 ]);
                await startedFirst.Task.WaitAsync(TimeSpan.FromSeconds(3));

                notifier.Changed([ zone1 ], [ zone2 ]);
                await secondDone.Task.WaitAsync(TimeSpan.FromSeconds(3));
                await listenerTask;
                await Task.Delay(150);

                var recorded = notifier.LastNotifies.Values.Single();
                Assert.Multiple(() => {
                    Assert.That(recorded.Serial,   Is.EqualTo(2u));
                    Assert.That(recorded.Answered, Is.True);
                });

            }
            finally
            {
                ZoneNotifier.FirstWait = savedFirstWait;
            }

        }

        #endregion

        #region SplitHorizonForwarding_AnswersLocalAuthoritatively_AndForwardsUnheldNamesUpstream()

        [Test]
        public async Task SplitHorizonForwarding_AnswersLocalAuthoritatively_AndForwardsUnheldNamesUpstream()
        {

            // Upstream authoritative server holding csms.charging.open. -> 198.51.100.42.
            var upstream = await StartNode(NewDirectory(), new JObject(
                               new JProperty("records", new JArray("csms.charging.open. 300 IN A 198.51.100.42"))
                           ));

            var upstreamClient = new DNSClient(
                                     ManualDNSServers:        [ new DNSServerConfig(IPv4Address.Localhost, upstream.UDPSocket!.Value.Port) ],
                                     QueryTimeout:            TimeSpan.FromSeconds(3),
                                     SearchForIPv4DNSServers: false,
                                     SearchForIPv6DNSServers: false,
                                     UseQueryCache:           false
                                 );

            // Local split-horizon server authoritative for lan., forwarding everything else to upstreamClient.
            var local = await StartNode(
                            NewDirectory(),
                            new JObject(
                                new JProperty("forward", new JObject(new JProperty("enabled", true))),
                                new JProperty("zones",   new JArray(new JObject(new JProperty("name", "lan.")))),
                                new JProperty("records", new JArray(
                                    "ns.lan.      3600 IN A 192.168.10.1",
                                    "charger.lan. 300  IN A 192.168.10.5"
                                ))
                            ),
                            Upstream: upstreamClient
                        );

            var localHit    = await QueryUDPAsync(local, "charger.lan",        DNSResourceRecordTypes.A);
            var localMiss   = await QueryUDPAsync(local, "unknown.lan",        DNSResourceRecordTypes.A);
            var forwarded   = await QueryUDPAsync(local, "csms.charging.open", DNSResourceRecordTypes.A);

            Assert.Multiple(() => {
                Assert.That(localHit.ResponseCode,                                         Is.EqualTo(DNSResponseCodes.NoError));
                Assert.That(localHit.IsAuthoritativeAnswer,                                Is.True);
                Assert.That(localHit.IsRecursionAvailable,                                 Is.True);
                Assert.That(localHit.Answers.OfType<A>().Single().IPv4Address.ToString(),  Is.EqualTo("192.168.10.5"));

                Assert.That(localMiss.ResponseCode,                                        Is.EqualTo(DNSResponseCodes.NameError));
                Assert.That(localMiss.IsAuthoritativeAnswer,                               Is.True);

                Assert.That(forwarded.ResponseCode,                                        Is.EqualTo(DNSResponseCodes.NoError));
                Assert.That(forwarded.IsAuthoritativeAnswer,                               Is.False);
                Assert.That(forwarded.IsRecursionAvailable,                                Is.True);
                Assert.That(forwarded.Answers.OfType<A>().Single().IPv4Address.ToString(), Is.EqualTo("198.51.100.42"));
            });

            // Switching forwarding off at the console stops querying upstream:
            // unheld names are answered locally as not there (NameError, no answers).
            await ConsoleOf(local, "dnsServer forward off");

            var notForwardedNow = await QueryUDPAsync(local, "csms.charging.open", DNSResourceRecordTypes.A);
            Assert.Multiple(() => {
                Assert.That(notForwardedNow.ResponseCode, Is.EqualTo(DNSResponseCodes.NameError));
                Assert.That(notForwardedNow.Answers,      Is.Empty);
            });

        }

        #endregion

        #region DoT_AndDoH_ServeOverTLS_HTTP2_AndHTTP11_FromCertificateStore()

        [Test]
        public async Task DoT_AndDoH_ServeOverTLS_HTTP2_AndHTTP11_FromCertificateStore()
        {

            var dir  = NewDirectory();
            using var tlsCert = GenerateSelfSignedServerCertificate("dns.charging.open");
            var pfxBytes      = tlsCert.Export(X509ContentType.Pfx, "test-secret");

            // Start with DoT and DoH enabled on free test ports, initially waiting for a certificate in the store.
            var dotTestPort = TestPorts.Free();
            var dohTestPort = TestPorts.Free();

            var node = await StartNode(dir, new JObject(
                           new JProperty("records", new JArray("csms.charging.open. 600 IN A 198.51.100.77")),
                           new JProperty("dot",     new JObject(new JProperty("enabled", true), new JProperty("port", dotTestPort.ToUInt16()), new JProperty("certificate", "store"))),
                           new JProperty("doh",     new JObject(new JProperty("enabled", true), new JProperty("port", dohTestPort.ToUInt16()), new JProperty("path", "/dns-query"), new JProperty("http2", true), new JProperty("certificate", "store")))
                       ));

            Assert.Multiple(() => {
                Assert.That(node.TLSSocket, Is.Null, "DoT waits while the certificate store has no identity");
                Assert.That(node.DoHSocket, Is.Null, "DoH waits while the certificate store has no identity");
            });

            // Import a TLS server identity for 'dot' and 'doh' into the running node's store -> listeners come up automatically!
            var imported = node.Certificates.Import(
                               pfxBytes,
                               CertificateKind.TLSServerIdentity,
                               "test-secret",
                               "dns-tls",
                               [ DNSServerNode.DoTListener, DNSServerNode.DoHListener ],
                               out _,
                               out var importError
                           );
            Assert.That(imported, Is.True, importError);

            var deadline = DateTime.UtcNow.AddSeconds(5);
            while ((node.TLSSocket is null || node.DoHSocket is null) && DateTime.UtcNow < deadline)
                await Task.Delay(50);

            Assert.Multiple(() => {
                Assert.That(node.TLSSocket, Is.Not.Null, "DoT listener did not start after importing certificate");
                Assert.That(node.DoHSocket, Is.Not.Null, "DoH listener did not start after importing certificate");
            });

            var wireQuery = BuildWireQuery("csms.charging.open", DNSResourceRecordTypes.A);

            // 1. DNS over TLS (RFC 7858): 2-octet big-endian length prefix inside TLS.
            using (var tcp = new TcpClient())
            {
                await tcp.ConnectAsync(System.Net.IPAddress.Loopback, node.TLSSocket!.Value.Port.ToUInt16());
                await using var ssl = new SslStream(tcp.GetStream(), false, (_, cert, _, _) => cert?.GetCertHashString() == tlsCert.GetCertHashString());
                await ssl.AuthenticateAsClientAsync("dns.charging.open");

                var framed = new Byte[wireQuery.Length + 2];
                framed[0]  = (Byte) (wireQuery.Length >> 8);
                framed[1]  = (Byte)  wireQuery.Length;
                Buffer.BlockCopy(wireQuery, 0, framed, 2, wireQuery.Length);

                await ssl.WriteAsync(framed);
                await ssl.FlushAsync();

                var lenBuf = new Byte[2];
                await ssl.ReadExactlyAsync(lenBuf);
                var respLen = (lenBuf[0] << 8) | lenBuf[1];
                var respBuf = new Byte[respLen];
                await ssl.ReadExactlyAsync(respBuf);

                var dotInfo = ParseWireReply(respBuf);
                Assert.That(dotInfo.Answers.OfType<A>().Single().IPv4Address.ToString(), Is.EqualTo("198.51.100.77"));
            }

            // 2. DNS over HTTPS (RFC 8484): HTTP/2 POST (application/dns-message) and HTTP/1.1 GET (?dns=...) on the same ALPN port.
            using var handler = new SocketsHttpHandler {
                SslOptions = new SslClientAuthenticationOptions {
                    RemoteCertificateValidationCallback = (_, cert, _, _) => cert?.GetCertHashString() == tlsCert.GetCertHashString()
                }
            };
            using var http = new HttpClient(handler);
            var dohPort    = node.DoHSocket!.Value.Port.ToUInt16();

            // 2a. HTTP/2 POST
            using (var postReq = new HttpRequestMessage(HttpMethod.Post, $"https://127.0.0.1:{dohPort}/dns-query") {
                       Version        = HttpVersion.Version20,
                       VersionPolicy  = HttpVersionPolicy.RequestVersionExact,
                       Content        = new ByteArrayContent(wireQuery)
                   })
            {
                postReq.Content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
                postReq.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));

                using var postResp = await http.SendAsync(postReq);
                Assert.Multiple(() => {
                    Assert.That(postResp.StatusCode, Is.EqualTo(HttpStatusCode.OK));
                    Assert.That(postResp.Version,    Is.EqualTo(HttpVersion.Version20));
                });

                var dohBytes = await postResp.Content.ReadAsByteArrayAsync();
                var dohInfo  = ParseWireReply(dohBytes);
                Assert.That(dohInfo.Answers.OfType<A>().Single().IPv4Address.ToString(), Is.EqualTo("198.51.100.77"));
            }

            // 2b. HTTP/1.1 GET via ALPN fallback on the same DoH port
            var dnsParam = Base64UrlEncode(BuildWireQuery("csms.charging.open", DNSResourceRecordTypes.A, Id: 0));
            using (var getReq = new HttpRequestMessage(HttpMethod.Get, $"https://127.0.0.1:{dohPort}/dns-query?dns={dnsParam}") {
                       Version        = HttpVersion.Version11,
                       VersionPolicy  = HttpVersionPolicy.RequestVersionExact
                   })
            {
                getReq.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));

                using var getResp = await http.SendAsync(getReq);
                Assert.Multiple(() => {
                    Assert.That(getResp.StatusCode, Is.EqualTo(HttpStatusCode.OK));
                    Assert.That(getResp.Version,    Is.EqualTo(HttpVersion.Version11));
                });

                var doh1Bytes = await getResp.Content.ReadAsByteArrayAsync();
                var doh1Info  = ParseWireReply(doh1Bytes);
                Assert.That(doh1Info.Answers.OfType<A>().Single().IPv4Address.ToString(), Is.EqualTo("198.51.100.77"));
            }

        }

        #endregion

    }

}
