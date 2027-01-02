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
using System.Diagnostics;
using System.Net;
using IPAddress = System.Net.IPAddress;
using System.Net.Sockets;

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
    /// Integration tests for:
    /// - Runtime SOA parameter and NS record editing (CLI, persistence, serial bump, secondary refusal)
    /// - Multi-message AXFR (RFC 5936 §2.2) with unsigned and RFC 8945 §5.3.1 chained TSIG verification
    /// - Secondary zone synchronization, multi-message TSIG transfer, incoming RFC 1996 NOTIFY wakeup,
    ///   unauthorized NOTIFY refusal, local-edit refusal, and RFC 1034 §4.3.5 SERVFAIL before sync and after expiry
    /// - Per-prefix UDP Response Rate Limiting (RRL) with TC=1 slip and silent drops, TCP concurrency limit,
    ///   and detailed lock-free metrics across transports, query types, response codes and answering modes
    /// </summary>
    [TestFixture]
    [NonParallelizable]
    public class SecondaryZonesAndRateLimitTests
    {

        #region Data

        private readonly List<DNSServerNode>  nodes        = [];
        private readonly List<String>         directories  = [];

        private const String Secret = "c2VjcmV0LW9mLW5zMi10cmFuc2Zlci0zMi1vY3RldHMh";

        private static readonly TSIGKey Key = TSIGKey.ParseBase64(DomainName.Parse("ns2-transfer."), Secret);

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
                           CertificatesPath:  Path.Combine(Directory, "certificates"),
                           LogToConsole:      false,
                           BridgeDebugLog:    false,
                           SSH:               new SSHSettings(Enabled: false),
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
                                        Boolean                   IsTruncated,
                                        List<IDNSResourceRecord>  Answers);

        private static Byte[] BuildWireQuery(String                  QName,
                                             DNSResourceRecordTypes  QType,
                                             UInt16                  Id     = 0x2468,
                                             Byte                    Opcode = 0)
        {

            var fullName = QName.EndsWith('.') ? QName : QName + ".";

            var packet = new DNSPacket(
                             TransactionId:        Id,
                             QueryOrResponse:      DNSQueryResponse.Query,
                             Opcode:               Opcode,
                             AuthoritativeAnswer:  Opcode == 4,
                             Truncation:           false,
                             RecursionDesired:     Opcode == 0,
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
                                 header.Truncation,
                                 answers);

        }

        private static async Task<WireReply?> TryQueryUDPAsync(DNSServerNode           Node,
                                                               String                  QName,
                                                               DNSResourceRecordTypes  QType,
                                                               TimeSpan?               Timeout = null,
                                                               UInt16                  Id      = 0x2468,
                                                               Byte                    Opcode  = 0)
        {

            var query = BuildWireQuery(QName, QType, Id, Opcode);

            using var udp     = new UdpClient();
            using var timeout = new CancellationTokenSource(Timeout ?? TimeSpan.FromSeconds(3));

            await udp.SendAsync(query, new IPEndPoint(IPAddress.Loopback, Node.UDPSocket!.Value.Port.ToUInt16()), timeout.Token);

            try
            {
                var reply = await udp.ReceiveAsync(timeout.Token);
                return ParseWireReply(reply.Buffer);
            }
            catch (OperationCanceledException)
            {
                return null;
            }

        }

        private static async Task<WireReply> QueryTCPAsync(DNSServerNode           Node,
                                                           String                  QName,
                                                           DNSResourceRecordTypes  QType)
        {

            var query = BuildWireQuery(QName, QType);

            using var tcp     = new TcpClient();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));

            await tcp.ConnectAsync(IPAddress.Loopback, Node.TCPSocket!.Value.Port.ToUInt16(), timeout.Token);

            var stream = tcp.GetStream();
            var framed = new Byte[query.Length + 2];
            BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (UInt16) query.Length);
            Buffer.BlockCopy(query, 0, framed, 2, query.Length);

            await stream.WriteAsync(framed, timeout.Token);
            await stream.FlushAsync(timeout.Token);

            var frame = await ReadSingleTCPFrameAsync(stream, timeout.Token);

            return ParseWireReply(frame);

        }

        private static async Task<Byte[]> ReadSingleTCPFrameAsync(NetworkStream      Stream,
                                                                  CancellationToken  CancellationToken)
        {

            var lengthBuf = new Byte[2];
            await ReadExactAsync(Stream, lengthBuf, CancellationToken);

            var length = BinaryPrimitives.ReadUInt16BigEndian(lengthBuf);
            var body   = new Byte[length];
            await ReadExactAsync(Stream, body, CancellationToken);

            return body;

        }

        private static async Task ReadExactAsync(Stream             Stream,
                                                 Memory<Byte>       Buffer,
                                                 CancellationToken  CancellationToken)
        {

            var total = 0;

            while (total < Buffer.Length)
            {
                var read = await Stream.ReadAsync(Buffer[total..], CancellationToken);
                if (read == 0)
                    throw new EndOfStreamException("Unexpected EOF while reading framed DNS stream.");
                total += read;
            }

        }

        private static async Task WaitUntilAsync(Func<Boolean>  Predicate,
                                                 TimeSpan       Timeout,
                                                 String         FailureMessage)
        {

            var sw = Stopwatch.StartNew();

            while (sw.Elapsed < Timeout)
            {
                if (Predicate())
                    return;

                await Task.Delay(50);
            }

            Assert.Fail(FailureMessage);

        }

        #endregion


        #region RuntimeSOAEditing_UpdatesSOAApexNS_BumpsSerial_AndPersists()

        [Test]
        public async Task RuntimeSOAEditing_UpdatesSOAApexNS_BumpsSerial_AndPersists()
        {

            var dir  = NewDirectory();
            var node = await StartNode(dir);

            await ConsoleOf(node, "zones add example.org ns1.example.org");
            await ConsoleOf(node, "aRecords add ns1.example.org 192.0.2.53");
            await ConsoleOf(node, "aRecords add www.example.org 192.0.2.10");

            var initialSerial = node.Records.Zones.Single().Serial;

            var updated = await ConsoleOf(node, "zones soa example.org hostmaster=dnsadmin@example.org refresh=3600 retry=900 expire=604800 minimum=300 ns=ns1.example.net,ns2.example.net");

            Assert.That(updated[0], Does.Contain("SOA of example.org. is now primary ns1.example.net."));
            Assert.That(node.Records.Zones.Single().Serial, Is.EqualTo(initialSerial + 1));

            var soaReply = (await TryQueryUDPAsync(node, "example.org", DNSResourceRecordTypes.SOA))!;
            var soa      = soaReply.Answers.OfType<SOA>().Single();

            var nsReply  = (await TryQueryUDPAsync(node, "example.org", DNSResourceRecordTypes.NS))!;
            var nsNames  = nsReply.Answers.OfType<NS>().Select(ns => ns.NameServer.FullName).ToArray();

            Assert.Multiple(() => {
                Assert.That(soa.Server.FullName,   Is.EqualTo("ns1.example.net."));
                Assert.That(soa.EMail.ToString(),  Is.EqualTo("dnsadmin@example.org"));
                Assert.That(soa.Serial,            Is.EqualTo(initialSerial + 1));
                Assert.That(soa.Refresh,           Is.EqualTo(TimeSpan.FromSeconds(3600)));
                Assert.That(soa.Retry,             Is.EqualTo(TimeSpan.FromSeconds(900)));
                Assert.That(soa.Expire,            Is.EqualTo(TimeSpan.FromSeconds(604800)));
                Assert.That(soa.Minimum,           Is.EqualTo(TimeSpan.FromSeconds(300)));
                Assert.That(nsNames,               Is.EquivalentTo(new[] { "ns1.example.net.", "ns2.example.net." }));
            });

            var nsUpdated = await ConsoleOf(node, "zones nameServers example.org ns3.example.net");
            Assert.That(nsUpdated[0], Does.Contain("ns3.example.net."));
            Assert.That(node.Records.Zones.Single().Serial, Is.EqualTo(initialSerial + 2));

            // Persisted in configuration.json and survives restart.
            await node.DisposeAsync();
            nodes.Remove(node);

            var restarted = await StartNode(dir);
            var zoneAfter = restarted.Records.Zones.Single();

            Assert.Multiple(() => {
                Assert.That(zoneAfter.Serial,                                       Is.EqualTo(initialSerial + 2));
                Assert.That(zoneAfter.Hostmaster.ToString(),                        Is.EqualTo("dnsadmin@example.org"));
                Assert.That(zoneAfter.NameServers.Select(n => n.FullName).ToArray(), Is.EqualTo(new[] { "ns3.example.net." }));
                Assert.That(zoneAfter.Refresh,                                      Is.EqualTo(TimeSpan.FromSeconds(3600)));
                Assert.That(zoneAfter.Retry,                                        Is.EqualTo(TimeSpan.FromSeconds(900)));
                Assert.That(zoneAfter.Expire,                                       Is.EqualTo(TimeSpan.FromSeconds(604800)));
                Assert.That(zoneAfter.Minimum,                                      Is.EqualTo(TimeSpan.FromSeconds(300)));
            });

        }

        #endregion

        #region MultiMessageAXFR_UnsignedAndTSIGChained_TransfersLargeZoneIntact()

        [Test]
        public async Task MultiMessageAXFR_UnsignedAndTSIGChained_TransfersLargeZoneIntact()
        {

            const Int32 txtCount = 550;

            var records = new JArray("ns.large.example.org. 600 IN A 192.0.2.53");
            var payload = new String('x', 130);

            for (var i = 0; i < txtCount; i++)
                records.Add($"rec{i:D4}.large.example.org. 600 IN TXT \"{i:D4}-{payload}\"");

            var section = new JObject(
                              new JProperty("records",  records),
                              new JProperty("tsigKeys", new JArray(
                                  new JObject(new JProperty("name",   "ns2-transfer."),
                                              new JProperty("secret", Secret))
                              )),
                              new JProperty("zones",    new JArray(
                                  new JObject(new JProperty("name",         "large.example.org."),
                                              new JProperty("serial",       2026121300),
                                              new JProperty("transfer",     new JArray("127.0.0.1")),
                                              new JProperty("transferKeys", new JArray("ns2-transfer.")))
                              ))
                          );

            var node = await StartNode(NewDirectory(), section);

            // 1. Unsigned multi-message AXFR over TCP.
            var (unsignedFrames, unsignedRRs) = await ReadAXFRFramesAsync(
                                                    node.TCPSocket!.Value.Port.ToUInt16(),
                                                    BuildWireQuery("large.example.org.", DNSResourceRecordTypes.AXFR),
                                                    SignWithTSIG: false
                                                );

            Assert.Multiple(() => {
                Assert.That(unsignedFrames,                                              Is.GreaterThanOrEqualTo(2), "550 x ~150-byte TXT records exceed one 64 KiB DNS message");
                Assert.That(node.Transfers.LastTransfers["large.example.org"].Messages,  Is.EqualTo(unsignedFrames));
                Assert.That(unsignedRRs.First(),                                         Is.InstanceOf<SOA>());
                Assert.That(unsignedRRs.Last(),                                          Is.InstanceOf<SOA>());
                Assert.That(unsignedRRs.OfType<TXT>().Count(),                           Is.EqualTo(txtCount));
            });

            // 2. TSIG-signed multi-message AXFR over TCP (RFC 8945 §5.3.1 chained MACs + TSIG Timers).
            var (signedFrames, signedRRs) = await ReadAXFRFramesAsync(
                                                node.TCPSocket!.Value.Port.ToUInt16(),
                                                BuildWireQuery("large.example.org.", DNSResourceRecordTypes.AXFR),
                                                SignWithTSIG: true
                                            );

            Assert.Multiple(() => {
                Assert.That(signedFrames,                    Is.GreaterThanOrEqualTo(2));
                Assert.That(signedRRs.First(),               Is.InstanceOf<SOA>());
                Assert.That(signedRRs.Last(),                Is.InstanceOf<SOA>());
                Assert.That(signedRRs.OfType<TXT>().Count(), Is.EqualTo(txtCount));
            });

        }

        private static async Task<(Int32 FrameCount, List<IDNSResourceRecord> Records)> ReadAXFRFramesAsync(UInt16   Port,
                                                                                                            Byte[]   UnsignedQuery,
                                                                                                            Boolean  SignWithTSIG)
        {

            Byte[]? requestMAC = null;
            Byte[]  wireQuery;

            if (SignWithTSIG)
            {
                wireQuery  = TSIGSigner.Sign(UnsignedQuery, Key);
                requestMAC = TSIGSigner.Verify(wireQuery, Key).MAC;
            }
            else
            {
                wireQuery  = UnsignedQuery;
            }

            using var tcp     = new TcpClient();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));

            await tcp.ConnectAsync(IPAddress.Loopback, Port, timeout.Token);

            var stream = tcp.GetStream();
            var framed = new Byte[wireQuery.Length + 2];
            BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (UInt16) wireQuery.Length);
            Buffer.BlockCopy(wireQuery, 0, framed, 2, wireQuery.Length);

            await stream.WriteAsync(framed, timeout.Token);
            await stream.FlushAsync(timeout.Token);

            var allRRs     = new List<IDNSResourceRecord>();
            var frames     = 0;
            var soaSeen    = 0;
            Byte[]? prior  = null;
            UInt64? prevTs = null;

            while (soaSeen < 2)
            {

                var frame = await ReadSingleTCPFrameAsync(stream, timeout.Token);

                Byte[] unsignedFrame;

                if (SignWithTSIG)
                {

                    var verification = frames == 0
                                           ? TSIGSigner.Verify(frame, Key, RequestMAC: requestMAC)
                                           : TSIGSigner.VerifySubsequent(frame, Key, prior!, PreviousTimeSigned: prevTs);

                    Assert.That(verification.IsValid, Is.True, $"Frame {frames} failed TSIG verification: {verification.Description}");

                    Assert.That(TSIGSigner.TryStripTSIG(frame, out var stripped, out var tsig), Is.True);
                    prior         = tsig!.MAC;
                    prevTs        = tsig.TimeSigned;
                    unsignedFrame = stripped!;

                }
                else
                {
                    unsignedFrame = frame;
                }

                var reply = ParseWireReply(unsignedFrame);
                Assert.That(reply.ResponseCode, Is.EqualTo(DNSResponseCodes.NoError));

                foreach (var rr in reply.Answers)
                {
                    allRRs.Add(rr);
                    if (rr is SOA)
                        soaSeen++;
                }

                frames++;

            }

            return (frames, allRRs);

        }

        #endregion

        #region SecondaryZone_SyncsMultiMessageFromPrimary_FollowsNOTIFY_RefusesLocalEdits_AndExpiresToServFail()

        [Test]
        public async Task SecondaryZone_SyncsMultiMessageFromPrimary_FollowsNOTIFY_RefusesLocalEdits_AndExpiresToServFail()
        {

            const Int32 txtCount = 520;

            var primaryRecords = new JArray(
                                     "ns.corp.example.org.  600 IN A 192.0.2.53",
                                     "www.corp.example.org. 600 IN A 192.0.2.77"
                                 );
            var payload        = new String('z', 130);

            for (var i = 0; i < txtCount; i++)
                primaryRecords.Add($"item{i:D4}.corp.example.org. 600 IN TXT \"{i:D4}-{payload}\"");

            var tsigSection = new JArray(
                                  new JObject(new JProperty("name",   "ns2-transfer."),
                                              new JProperty("secret", Secret))
                              );

            var primary = await StartNode(
                              NewDirectory(),
                              new JObject(
                                  new JProperty("records",  primaryRecords),
                                  new JProperty("tsigKeys", tsigSection),
                                  new JProperty("zones",    new JArray(
                                      new JObject(new JProperty("name",         "corp.example.org."),
                                                  new JProperty("serial",       2026121301),
                                                  new JProperty("refresh",      3600),
                                                  new JProperty("retry",        60),
                                                  new JProperty("expire",       2),
                                                  new JProperty("minimum",      60),
                                                  new JProperty("transferKeys", new JArray("ns2-transfer.")))
                                  ))
                              )
                          );

            var secondary = await StartNode(
                                NewDirectory(),
                                new JObject(new JProperty("tsigKeys", tsigSection.DeepClone()))
                            );

            // 1. Unsynced secondary zone answers SERVFAIL (AA=0) per RFC 1034 §4.3.5, and refuses incoming NOTIFY from non-primaries.
            await ConsoleOf(secondary, "zones addSecondary offline.example.org 192.0.2.250:53");

            var unsyncedReply  = (await TryQueryUDPAsync(secondary, "www.offline.example.org", DNSResourceRecordTypes.A))!;
            var rogueNotify    = (await TryQueryUDPAsync(secondary, "offline.example.org", DNSResourceRecordTypes.SOA, Opcode: 4))!;
            var unsyncedAXFR   = await QueryTCPAsync(secondary, "offline.example.org", DNSResourceRecordTypes.AXFR);

            Assert.Multiple(() => {
                Assert.That(unsyncedReply.ResponseCode,          Is.EqualTo(DNSResponseCodes.ServerFailure));
                Assert.That(unsyncedReply.IsAuthoritativeAnswer, Is.False);
                Assert.That(rogueNotify.ResponseCode,            Is.EqualTo(DNSResponseCodes.Refused));
                Assert.That(unsyncedAXFR.ResponseCode,           Is.EqualTo(DNSResponseCodes.ServerFailure));
            });

            await ConsoleOf(secondary, "zones remove offline.example.org");

            // 2. Wire Primary -> Secondary NOTIFY, add Secondary for corp.example.org with TSIG, and verify multi-message initial AXFR sync.
            await ConsoleOf(primary,   $"zones notify corp.example.org 127.0.0.1:{secondary.UDPSocket!.Value.Port.ToUInt16()}");
            await ConsoleOf(secondary, $"zones addSecondary corp.example.org 127.0.0.1:{primary.TCPSocket!.Value.Port.ToUInt16()} key=ns2-transfer");

            await WaitUntilAsync(
                () => secondary.Records.ExactZoneOf("corp.example.org.")?.HasSyncedData == true,
                TimeSpan.FromSeconds(8),
                "Secondary zone did not complete initial multi-message TSIG AXFR from primary."
            );

            var syncedWWW  = (await TryQueryUDPAsync(secondary, "www.corp.example.org",      DNSResourceRecordTypes.A))!;
            var syncedTXT  = (await TryQueryUDPAsync(secondary, "item0500.corp.example.org", DNSResourceRecordTypes.TXT))!;

            Assert.Multiple(() => {
                Assert.That(syncedWWW.ResponseCode,                                       Is.EqualTo(DNSResponseCodes.NoError));
                Assert.That(syncedWWW.IsAuthoritativeAnswer,                              Is.True);
                Assert.That(syncedWWW.Answers.OfType<A>().Single().IPv4Address.ToString(), Is.EqualTo("192.0.2.77"));
                Assert.That(syncedTXT.ResponseCode,                                       Is.EqualTo(DNSResponseCodes.NoError));
                Assert.That(syncedTXT.Answers.OfType<TXT>().Single().Text,                Does.StartWith("0500-"));
            });

            // 3. Local record additions/removals and SOA edits inside a secondary zone are refused.
            var localAddRefused = await ConsoleOf(secondary, "aRecords add local.corp.example.org 192.0.2.99");
            var localSOARefused = await ConsoleOf(secondary, "zones soa corp.example.org refresh=120");

            Assert.Multiple(() => {
                Assert.That(localAddRefused[0], Does.Contain("secondary zone"));
                Assert.That(localSOARefused[0], Does.Contain("secondary zone"));
            });

            // 4. Adding a record on Primary bumps serial and sends NOTIFY (Opcode 4) -> Secondary wakes immediately and pulls new serial.
            await ConsoleOf(primary, "aRecords add api.corp.example.org 192.0.2.88");

            await WaitUntilAsync(
                () => secondary.Records.ExactZoneOf("corp.example.org.")?.Serial == primary.Records.ExactZoneOf("corp.example.org.")?.Serial,
                TimeSpan.FromSeconds(8),
                "Secondary zone did not pull updated serial after Primary NOTIFY."
            );

            var syncedAPI = (await TryQueryUDPAsync(secondary, "api.corp.example.org", DNSResourceRecordTypes.A))!;

            Assert.Multiple(() => {
                Assert.That(syncedAPI.ResponseCode,                                       Is.EqualTo(DNSResponseCodes.NoError));
                Assert.That(syncedAPI.IsAuthoritativeAnswer,                              Is.True);
                Assert.That(syncedAPI.Answers.OfType<A>().Single().IPv4Address.ToString(), Is.EqualTo("192.0.2.88"));
                Assert.That(secondary.Metrics.NotifiesReceived,                           Is.GreaterThanOrEqualTo(1));
            });

            // 5. Stop Primary and wait past SOA expire (2 s) -> Secondary stops answering stale data and returns SERVFAIL (AA=0).
            await primary.DisposeAsync();
            nodes.Remove(primary);

            await Task.Delay(TimeSpan.FromMilliseconds(2400));

            var expiredReply = (await TryQueryUDPAsync(secondary, "www.corp.example.org", DNSResourceRecordTypes.A))!;

            Assert.Multiple(() => {
                Assert.That(expiredReply.ResponseCode,          Is.EqualTo(DNSResponseCodes.ServerFailure));
                Assert.That(expiredReply.IsAuthoritativeAnswer, Is.False);
            });

        }

        #endregion

        #region ATransferWhoseSOANamesNobodyToWriteTo_IsRefusedAndSaysSo()

        /// <summary>
        /// The mailbox of an SOA may be the root, which says that there is nobody
        /// to write to. A zone here has a hostmaster, so such a transfer is not
        /// taken over - and not under another address either.
        /// </summary>
        [Test]
        public async Task ATransferWhoseSOANamesNobodyToWriteTo_IsRefusedAndSaysSo()
        {

            var secondary = await StartNode(NewDirectory());

            await ConsoleOf(secondary, "zones addSecondary nobody.example.org 192.0.2.250:53");

            var name      = DomainName.Parse("nobody.example.org.");
            var nobody    = SOA.TryParseFromJSON(name, TimeSpan.FromHours(1), "ns.example.org. . 7 3600 600 86400 60")!;
            var somebody  = SOA.TryParseFromJSON(name, TimeSpan.FromHours(1), "ns.example.org. dnsadmin.example.org. 8 3600 600 86400 60")!;

            var refused   = secondary.Records.TryApplySecondaryTransfer("nobody.example.org", nobody,   [], DateTimeOffset.UtcNow, out var notUpdated, out var error);
            var taken     = secondary.Records.TryApplySecondaryTransfer("nobody.example.org", somebody, [], DateTimeOffset.UtcNow, out var updated,    out _);

            Assert.Multiple(() => {
                Assert.That(nobody.EMail,                     Is.Null);
                Assert.That(refused,                          Is.False);
                Assert.That(notUpdated,                       Is.Null);
                Assert.That(error,                            Does.Contain("names '.' as its hostmaster"));
                Assert.That(taken,                            Is.True);
                Assert.That(updated?.Serial,                  Is.EqualTo(8));
                Assert.That(updated?.Hostmaster.ToString(),   Is.EqualTo("dnsadmin@example.org"));
            });

        }

        #endregion

        #region RateLimiting_UDPRRL_SlipAndDrop_TCPConcurrencyLimit_AndDetailedMetrics()

        [Test]
        public async Task RateLimiting_UDPRRL_SlipAndDrop_TCPConcurrencyLimit_AndDetailedMetrics()
        {

            // Stay well away from a 5-second UTC boundary so all 9 rapid UDP queries fall in one window.
            if (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() % 5000 > 4200)
                await Task.Delay(900);

            var section = new JObject(
                              new JProperty("records",   new JArray("www.example.org. 600 IN A 192.0.2.10",
                                                                    "ns.example.org.  600 IN A 192.0.2.53")),
                              new JProperty("zones",     new JArray(new JObject(new JProperty("name", "example.org.")))),
                              new JProperty("rateLimit", new JObject(
                                  new JProperty("enabled",            true),
                                  new JProperty("responsesPerSecond", 1),
                                  new JProperty("windowSeconds",      5),
                                  new JProperty("slip",               2),
                                  new JProperty("maxTCPConnections",  2)
                              ))
                          );

            var node = await StartNode(NewDirectory(), section);

            // Budget in the 5-second window is 1 * 5 = 5 normal UDP answers;
            // excess queries 6..9 alternate between silent drop and TC=1 slip (slip = 2).
            var normalAnswers = 0;
            var slippedReplies = 0;
            var droppedReplies = 0;

            for (var i = 0; i < 9; i++)
            {

                var reply = await TryQueryUDPAsync(node,
                                                   "www.example.org",
                                                   DNSResourceRecordTypes.A,
                                                   Timeout: TimeSpan.FromMilliseconds(250),
                                                   Id:      (UInt16) (0x3000 + i));

                if (reply is null)
                    droppedReplies++;
                else if (reply.IsTruncated)
                    slippedReplies++;
                else if (reply.Answers.OfType<A>().Any())
                    normalAnswers++;

            }

            // TCP fallback succeeds unaffected while UDP for the same /24 prefix is throttled!
            var tcpFallback = await QueryTCPAsync(node, "www.example.org", DNSResourceRecordTypes.A);

            Assert.Multiple(() => {
                Assert.That(normalAnswers,                                                  Is.EqualTo(5));
                Assert.That(slippedReplies,                                                 Is.EqualTo(2));
                Assert.That(droppedReplies,                                                 Is.EqualTo(2));
                Assert.That(tcpFallback.ResponseCode,                                       Is.EqualTo(DNSResponseCodes.NoError));
                Assert.That(tcpFallback.Answers.OfType<A>().Single().IPv4Address.ToString(), Is.EqualTo("192.0.2.10"));
            });

            // Hold 2 concurrent TCP connections open (maxTCPConnections = 2) and verify a 3rd is rejected.
            using var hold1 = new TcpClient();
            using var hold2 = new TcpClient();

            var tcpPort = node.TCPSocket!.Value.Port.ToUInt16();

            await hold1.ConnectAsync(IPAddress.Loopback, tcpPort);
            await hold2.ConnectAsync(IPAddress.Loopback, tcpPort);

            await WaitUntilAsync(
                () => node.StatusJSON()["metrics"]?["rateLimit"]?["activeTCPConnections"]?.Value<Int32>() == 2,
                TimeSpan.FromSeconds(2),
                "Server did not register 2 active TCP stream connections."
            );

            using (var excess = new TcpClient())
            {
                await excess.ConnectAsync(IPAddress.Loopback, tcpPort);

                await WaitUntilAsync(
                    () => node.Metrics.TCPConnectionsRejected >= 1,
                    TimeSpan.FromSeconds(2),
                    "3rd concurrent TCP connection was not rejected by MaxConcurrentStreams."
                );
            }

            hold1.Close();
            hold2.Close();

            // Verify detailed metrics JSON and CLI output.
            var statusJson  = node.StatusJSON();
            var metricsJson = (JObject) statusJson["metrics"]!;
            var cliMetrics  = String.Join("\n", await ConsoleOf(node, "dnsServer metrics"));

            Assert.Multiple(() => {
                Assert.That(metricsJson["byTransport"]!["udp"]!["requests"]!.Value<Int64>(),  Is.EqualTo(9));
                Assert.That(metricsJson["byTransport"]!["udp"]!["responses"]!.Value<Int64>(), Is.EqualTo(7), "5 normal + 2 TC=1 slips");
                Assert.That(metricsJson["byTransport"]!["tcp"]!["responses"]!.Value<Int64>(), Is.EqualTo(1));
                Assert.That(metricsJson["byQueryType"]!["A"]!.Value<Int64>(),                 Is.EqualTo(10));
                Assert.That(metricsJson["byResponseCode"]!["NOERROR"]!.Value<Int64>(),        Is.EqualTo(8));
                Assert.That(metricsJson["answering"]!["authoritative"]!.Value<Int64>(),       Is.EqualTo(6), "5 UDP + 1 TCP");
                Assert.That(metricsJson["answering"]!["truncated"]!.Value<Int64>(),           Is.EqualTo(2));
                Assert.That(metricsJson["rateLimit"]!["dropped"]!.Value<Int64>(),             Is.EqualTo(2));
                Assert.That(metricsJson["rateLimit"]!["slipped"]!.Value<Int64>(),             Is.EqualTo(2));
                Assert.That(metricsJson["rateLimit"]!["tcpRejected"]!.Value<Int64>(),         Is.GreaterThanOrEqualTo(1));
                Assert.That(cliMetrics,                                                       Does.Contain("UDP dropped").And.Contain("TCP rejected"));
            });

        }

        #endregion

    }

}
