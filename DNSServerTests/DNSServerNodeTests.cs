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

using System.Net.Sockets;
using System.Buffers.Binary;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod;

using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;
using cloud.charging.open.protocols.WWCP.Node.Systemd;
using cloud.charging.open.protocols.WWCP.Node.TestKit;

using cloud.charging.open.DNSServer.CommandLine;

#endregion

namespace cloud.charging.open.DNSServer.Tests
{

    /// <summary>
    /// A DNS server, started on the loopback address and on ports the system
    /// chose, told at its console what to answer, and asked over UDP and TCP.
    /// </summary>
    /// <remarks>
    /// Nothing here leaves this machine: every server asked is one started here.
    /// </remarks>
    [TestFixture]
    [NonParallelizable]
    public class DNSServerNodeTests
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


        #region (private) Directory() / Started(Directory, Section = null)

        private String NewDirectory()
        {

            var directory = Path.Combine(Path.GetTempPath(), "DNSServerTests-" + Guid.NewGuid().ToString("N")[..12]);

            Directory.CreateDirectory(directory);
            directories.Add(directory);

            return directory;

        }

        private static String ConfigFileIn(String Directory)

            => Path.Combine(Directory, WWCPConfigFile.DefaultFileName);

        /// <summary>
        /// A DNS server on the loopback address, DNS on ports the system chose,
        /// in the given directory - started.
        /// </summary>
        private async Task<DNSServerNode> Started(String                Directory,
                                                  JObject?              Section           = null,
                                                  SystemdSockets?       HandedOverSockets = null,
                                                  IPPort?               Port              = null)
        {

            var file = ConfigFileIn(Directory);

            if (!File.Exists(file) || Section is not null)
            {

                var section = new JObject(
                                  new JProperty("listen",  "127.0.0.1")
                              );

                if (Section is not null)
                    section.Merge(Section);

                File.WriteAllText(file, new JObject(new JProperty(DNSServerSettings.SectionName, section)).ToString());

            }

            var node = new DNSServerNode(
                           HTTPPort:          TestPorts.Free(),
                           AccountsPath:      Path.Combine(Directory, "accounts"),
                           ConfigFile:        new WWCPConfigFile(file),
                           CertificatesPath:  Path.Combine(Directory, "certificates"),
                           LogToConsole:      false,
                           BridgeDebugLog:    false,
                           SSH:               new SSHSettings(Enabled: false),

                           // Port 0: the system chooses, for UDP and TCP each.
                           CommandLine:       settings => settings with { Port = Port ?? IPPort.Zero },
                           HandedOverSockets: HandedOverSockets ?? SystemdSockets.None
                       );

            nodes.Add(node);

            await node.Start();

            return node;

        }

        #endregion

        #region (private static) AtTheConsole(Node, Line)

        private static async Task<String[]> AtTheConsole(DNSServerNode  Node,
                                                         String         Line)
        {

            using var cli    = new DNSServerCLI(Node);
            var       lines  = await cli.Execute(Line);

            TestContext.Out.WriteLine($"> {Line}");
            TestContext.Out.WriteLine(String.Join(Environment.NewLine, lines));

            return lines;

        }

        #endregion

        #region (private static) Ask(Node, Name, OverTCP = false)

        /// <summary>
        /// An A query for the given name, sent as any resolver would, and the
        /// response code and IPv4 addresses of the answer.
        /// </summary>
        private static async Task<(Int32 ResponseCode, Boolean Authoritative, String[] Addresses)> Ask(DNSServerNode  Node,
                                                                                                         String         Name,
                                                                                                         Boolean        OverTCP = false)
        {

            var (responseCode, authoritative, answers) = await AskFor(Node, Name, 1, OverTCP);

            return (responseCode,
                    authoritative,
                    [ .. answers.Where(answer => answer.Type == 1).Select(answer => answer.Data).Order() ]);

        }

        #endregion

        #region (private static) AskFor(Node, Name, Type, OverTCP = false)

        /// <summary>
        /// A query of the given type for the given name, sent as any resolver
        /// would, and the response code and every record of the answer: its
        /// type, and its data as a zone file says it - the address, the text of
        /// a TXT record with its character-strings put together, the name a
        /// CNAME points to.
        /// </summary>
        private static async Task<(Int32 ResponseCode, Boolean Authoritative, (UInt16 Type, String Data)[] Answers)> AskFor(DNSServerNode  Node,
                                                                                                                              String         Name,
                                                                                                                              UInt16         Type,
                                                                                                                              Boolean        OverTCP = false)
        {

            var (responseCode, authoritative, answers, _) = await AskForAll(Node, Name, Type, OverTCP);

            return (responseCode, authoritative, answers);

        }

        /// <summary>
        /// As <see cref="AskFor"/>, with the authority section as well: where a
        /// negative answer says which zone it is from, with the zone's SOA.
        /// </summary>
        private static async Task<(Int32 ResponseCode, Boolean Authoritative, (UInt16 Type, String Data)[] Answers, (UInt16 Type, String Data)[] Authority)> AskForAll(DNSServerNode  Node,
                                                                                                                                                                       String         Name,
                                                                                                                                                                       UInt16         Type,
                                                                                                                                                                       Boolean        OverTCP = false)
        {

            var query = new List<Byte> { 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

            foreach (var label in Name.TrimEnd('.').Split('.'))
            {
                query.Add((Byte) label.Length);
                query.AddRange(System.Text.Encoding.ASCII.GetBytes(label));
            }

            query.AddRange([ 0x00, (Byte) (Type >> 8), (Byte) Type, 0x00, 0x01 ]);

            Byte[] response;

            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));

            if (OverTCP)
            {

                using var tcp = new TcpClient();
                await tcp.ConnectAsync("127.0.0.1", Node.TCPSocket!.Value.Port.ToUInt16(), timeout.Token);

                var stream = tcp.GetStream();
                var length = new Byte[2];

                BinaryPrimitives.WriteUInt16BigEndian(length, (UInt16) query.Count);
                await stream.WriteAsync(length,          timeout.Token);
                await stream.WriteAsync(query.ToArray(), timeout.Token);

                await stream.ReadExactlyAsync(length,    timeout.Token);
                response = new Byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
                await stream.ReadExactlyAsync(response,  timeout.Token);

            }
            else
            {

                using var udp = new UdpClient(AddressFamily.InterNetwork);
                await udp.SendAsync(query.ToArray(), new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, Node.UDPSocket!.Value.Port.ToUInt16()), timeout.Token);

                response = (await udp.ReceiveAsync(timeout.Token)).Buffer;

            }

            Assert.That(BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(0, 2)), Is.EqualTo(0x1234), "the response's id");

            var flags     = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(2, 2));
            var count     = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(6, 2));
            var nsCount   = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(8, 2));

            // Past the question: the name as it was sent, then type and class.
            var offset    = query.Count;
            var answers   = new List<(UInt16, String)>();
            var authority = new List<(UInt16, String)>();

            for (var i = 0; i < count + nsCount; i++)
            {

                NameAt(response, ref offset);

                var type      = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(offset,     2));
                var rdLength  = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(offset + 8, 2));

                offset += 10;

                var rdata     = offset;

                (i < count ? answers : authority).Add((type, type switch {
                    1  when rdLength ==  4  => new System.Net.IPAddress(response.AsSpan(offset, 4)). ToString(),
                    28 when rdLength == 16  => new System.Net.IPAddress(response.AsSpan(offset, 16)).ToString(),
                    2 or 5 or 12            => NameAt(response, ref rdata),
                    15                      => MXAt (response, rdata),
                    33                      => SRVAt(response, rdata),
                    6                       => SOAAt(response, rdata),
                    16                      => TextAt(response, offset, rdLength),
                    _                       => Convert.ToHexString(response, offset, rdLength)
                }));

                offset += rdLength;

            }

            return (flags & 0x000F, (flags & 0x0400) != 0, [ .. answers ], [ .. authority ]);

        }

        /// <summary>
        /// The data of an MX record as a zone file writes it: "10 mail.example.org.".
        /// </summary>
        private static String MXAt(Byte[] Message, Int32 Offset)
        {

            var preference = BinaryPrimitives.ReadUInt16BigEndian(Message.AsSpan(Offset, 2));
            var at         = Offset + 2;

            return $"{preference} {NameAt(Message, ref at)}";

        }

        /// <summary>
        /// The data of an SRV record as a zone file writes it: "0 5 443 csms.example.org.".
        /// </summary>
        private static String SRVAt(Byte[] Message, Int32 Offset)
        {

            var priority  = BinaryPrimitives.ReadUInt16BigEndian(Message.AsSpan(Offset,     2));
            var weight    = BinaryPrimitives.ReadUInt16BigEndian(Message.AsSpan(Offset + 2, 2));
            var port      = BinaryPrimitives.ReadUInt16BigEndian(Message.AsSpan(Offset + 4, 2));
            var at        = Offset + 6;

            return $"{priority} {weight} {port} {NameAt(Message, ref at)}";

        }

        /// <summary>
        /// The name at the given offset - labels, a pointer, or labels and then a
        /// pointer - with its trailing dot; the offset moved past it.
        /// </summary>
        private static String NameAt(Byte[] Message, ref Int32 Offset)
        {

            var labels  = new List<String>();
            var at      = Offset;
            var jumped  = false;

            while (Message[at] != 0)
            {

                if ((Message[at] & 0xC0) == 0xC0)
                {

                    if (!jumped)
                        Offset = at + 2;

                    at      = ((Message[at] & 0x3F) << 8) | Message[at + 1];
                    jumped  = true;
                    continue;

                }

                labels.Add(System.Text.Encoding.ASCII.GetString(Message, at + 1, Message[at]));
                at += Message[at] + 1;

            }

            if (!jumped)
                Offset = at + 1;

            return String.Join('.', labels) + ".";

        }

        /// <summary>
        /// The data of an SOA record as a zone file says it: "MNAME RNAME SERIAL
        /// REFRESH RETRY EXPIRE MINIMUM".
        /// </summary>
        private static String SOAAt(Byte[] Message, Int32 Offset)
        {

            var mname   = NameAt(Message, ref Offset);
            var rname   = NameAt(Message, ref Offset);
            var numbers = Enumerable.Range(0, 5).Select(i => BinaryPrimitives.ReadUInt32BigEndian(Message.AsSpan(Offset + 4 * i, 4)));

            return $"{mname} {rname} {String.Join(' ', numbers)}";

        }

        /// <summary>
        /// The character-strings of a TXT record, put together (RFC 7208 §3.3).
        /// </summary>
        private static String TextAt(Byte[] Message, Int32 Offset, Int32 Length)
        {

            var bytes = new List<Byte>();
            var end   = Offset + Length;

            while (Offset < end)
            {
                bytes.AddRange(Message.AsSpan(Offset + 1, Message[Offset]));
                Offset += Message[Offset] + 1;
            }

            return System.Text.Encoding.UTF8.GetString([ .. bytes ]);

        }

        #endregion


        #region AddA_IsAnsweredAtOnce_OverUDPAndTCP_AndWritten()

        [Test]
        public async Task AddA_IsAnsweredAtOnce_OverUDPAndTCP_AndWritten()
        {

            var directory  = NewDirectory();
            var node       = await Started(directory);

            var before     = await Ask(node, "www.example.org");

            Assert.That(before.Addresses, Is.Empty, "no record yet");

            var said       = await AtTheConsole(node, "aRecords add www.example.org 192.0.2.10 10m");

            Assert.That(said[0], Does.Contain("www.example.org").And.Contain("192.0.2.10").And.Contain("600 s"));

            var overUDP    = await Ask(node, "www.example.org");
            var overTCP    = await Ask(node, "WWW.Example.ORG", OverTCP: true);

            Assert.Multiple(() => {
                Assert.That(overUDP.ResponseCode,   Is.EqualTo(0));
                Assert.That(overUDP.Authoritative,  Is.True);
                Assert.That(overUDP.Addresses,      Is.EqualTo(new[] { "192.0.2.10" }));
                Assert.That(overTCP.Addresses,      Is.EqualTo(new[] { "192.0.2.10" }), "names are compared without regard to case");
            });

            var written    = JObject.Parse(File.ReadAllText(ConfigFileIn(directory)));
            var lines      = written[DNSServerSettings.SectionName]?["records"]?.Values<String>().ToArray();

            Assert.That(lines,     Has.Length.EqualTo(1));
            Assert.That(lines![0], Does.Contain("www.example.org").And.Contain("600").And.Contain("192.0.2.10"));

            var listed     = await AtTheConsole(node, "aRecords");

            Assert.That(String.Join("\n", listed), Does.Contain("192.0.2.10"));

        }

        #endregion

        #region AddA_Twice_IsRefused_AndTheRRsetSharesItsTTL()

        [Test]
        public async Task AddA_Twice_IsRefused_AndTheRRsetSharesItsTTL()
        {

            var node   = await Started(NewDirectory());

            await AtTheConsole(node, "aRecords add host.example.org 192.0.2.1 1h");

            var again  = await AtTheConsole(node, "aRecords add host.example.org. 192.0.2.1");

            Assert.That(again[0], Does.Contain("already"));

            var second = await AtTheConsole(node, "aRecords add host.example.org 192.0.2.2 5m");

            Assert.That(second, Has.Length.EqualTo(2), "a note that the other record's TTL changed with it");

            var records = node.Records.All;

            Assert.That(records,                                      Has.Count.EqualTo(2));
            Assert.That(records.Select(record => record.TimeToLive),  Is.All.EqualTo(TimeSpan.FromMinutes(5)));

            var answer = await Ask(node, "host.example.org");

            Assert.That(answer.Addresses, Is.EqualTo(new[] { "192.0.2.1", "192.0.2.2" }));

        }

        #endregion

        #region RemoveA_OneAddress_ThenTheName()

        [Test]
        public async Task RemoveA_OneAddress_ThenTheName()
        {

            var directory = NewDirectory();
            var node      = await Started(directory);

            await AtTheConsole(node, "aRecords add host.example.org 192.0.2.1");
            await AtTheConsole(node, "aRecords add host.example.org 192.0.2.2");
            await AtTheConsole(node, "aRecords add other.example.org 192.0.2.3");

            var removedOne = await AtTheConsole(node, "aRecords remove host.example.org 192.0.2.1");

            Assert.That(removedOne[0], Does.Contain("no longer answers with 192.0.2.1"));
            Assert.That((await Ask(node, "host.example.org")).Addresses, Is.EqualTo(new[] { "192.0.2.2" }));

            var notThere   = await AtTheConsole(node, "aRecords remove host.example.org 192.0.2.99");

            Assert.That(notThere[0], Does.Contain("nothing was removed"));

            var removedAll = await AtTheConsole(node, "aRecords delete host.example.org");

            Assert.That(removedAll[0], Does.Contain("192.0.2.2"));

            var gone       = await Ask(node, "host.example.org");
            var other      = await Ask(node, "other.example.org");

            Assert.Multiple(() => {
                Assert.That(gone.Addresses,     Is.Empty);
                Assert.That(gone.ResponseCode,  Is.EqualTo(3), "NXDOMAIN: the name has no record left");
                Assert.That(other.Addresses,    Is.EqualTo(new[] { "192.0.2.3" }), "another name is left alone");
            });

            var lines      = JObject.Parse(File.ReadAllText(ConfigFileIn(directory)))[DNSServerSettings.SectionName]?["records"]?.Values<String>().ToArray();

            Assert.That(lines, Has.Length.EqualTo(1));
            Assert.That(lines![0], Does.Contain("other.example.org"));

        }

        #endregion

        #region SocketsFromSystemd_OfThePortOfDNS_AreAnsweredOn_AndNothingIsBound()

        /// <summary>
        /// The sockets systemd handed over for the port of DNS - bound here by
        /// the test, as a .socket unit would, UDP and TCP on one port - are
        /// answered on. The port is held by them, so a probe or a bind of its
        /// own would have failed the start. A socket of another port is not
        /// DNS's, and left to the node, which says nobody took it.
        /// </summary>
        [Test]
        public async Task SocketsFromSystemd_OfThePortOfDNS_AreAnsweredOn_AndNothingIsBound()
        {

            var (udp, tcp)   = SocketsOnOnePort();
            using var other  = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);

            other.Bind(new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, 0));

            using (udp)
            using (tcp)
            {

                var port     = (UInt16) ((System.Net.IPEndPoint) udp.LocalEndPoint!).Port;
                var sockets  = new SystemdSockets([ new HandedOverSocket("dns",   udp),
                                                    new HandedOverSocket("dns",   tcp),
                                                    new HandedOverSocket("other", other) ]);

                var node     = await Started(NewDirectory(),
                                             HandedOverSockets:  sockets,
                                             Port:               IPPort.Parse(port));

                await AtTheConsole(node, "aRecords add www.example.org 192.0.2.10 10m");

                var overUDP  = await Ask(node, "www.example.org");
                var overTCP  = await Ask(node, "www.example.org", OverTCP: true);

                Assert.Multiple(() => {

                    Assert.That(node.SocketsInherited,                       Is.True);
                    Assert.That(node.InheritedUDPSockets,                    Is.EqualTo(new[] { udp }));
                    Assert.That(node.InheritedTCPSockets,                    Is.EqualTo(new[] { tcp }));
                    Assert.That(node.UDPSocket?.Port.ToUInt16(),             Is.EqualTo(port));
                    Assert.That(node.TCPSocket?.Port.ToUInt16(),             Is.EqualTo(port));

                    Assert.That(overUDP.Addresses,                           Is.EqualTo(new[] { "192.0.2.10" }));
                    Assert.That(overTCP.Addresses,                           Is.EqualTo(new[] { "192.0.2.10" }));

                    Assert.That(node.ListenersText(),                        Is.EqualTo($"udp://127.0.0.1:{port} and tcp://127.0.0.1:{port} (from systemd)"));
                    Assert.That(sockets.Untaken.Select(socket => socket.Name), Is.EqualTo(new[] { "other" }));

                });

            }

        }

        #endregion

        #region SocketsFromSystemd_OnlyUDP_IsNoReasonToBindTCP()

        /// <summary>
        /// A .socket unit with only a datagram socket for the port of DNS: DNS
        /// answers over UDP on it, and binds no TCP port of its own beside it -
        /// a second server nobody set up, on a port below 1024 it may not have.
        /// </summary>
        [Test]
        public async Task SocketsFromSystemd_OnlyUDP_IsNoReasonToBindTCP()
        {

            using var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);

            udp.Bind(new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, 0));

            var port     = IPPort.Parse((UInt16) ((System.Net.IPEndPoint) udp.LocalEndPoint!).Port);
            var node     = await Started(NewDirectory(),
                                         HandedOverSockets:  new SystemdSockets([ new HandedOverSocket("dns", udp) ]),
                                         Port:               port);

            await AtTheConsole(node, "aRecords add www.example.org 192.0.2.10 10m");

            var overUDP  = await Ask(node, "www.example.org");

            Assert.Multiple(() => {
                Assert.That(node.TCPSocket,      Is.Null);
                Assert.That(overUDP.Addresses,   Is.EqualTo(new[] { "192.0.2.10" }));
            });

        }

        #endregion

        #region (private static) SocketsOnOnePort()

        /// <summary>
        /// A UDP socket and a listening TCP socket on the same port of the
        /// loopback address, as ListenDatagram= and ListenStream= of one port
        /// bind them; tried again where the port was free for UDP and taken
        /// for TCP.
        /// </summary>
        private static (Socket UDP, Socket TCP) SocketsOnOnePort()
        {

            for (var attempt = 1; ; attempt++)
            {

                var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram,  ProtocolType.Udp);
                var tcp = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);

                try
                {
                    udp.Bind(new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, 0));
                    tcp.Bind(new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, ((System.Net.IPEndPoint) udp.LocalEndPoint!).Port));
                    tcp.Listen(10);
                    return (udp, tcp);
                }
                catch (SocketException) when (attempt < 16)
                {
                    udp.Dispose();
                    tcp.Dispose();
                }

            }

        }

        #endregion

        #region Records_SurviveARestart()

        [Test]
        public async Task Records_SurviveARestart()
        {

            var directory = NewDirectory();
            var first     = await Started(directory);

            await AtTheConsole(first, "aRecords add a.example.org 192.0.2.1 2h");
            await AtTheConsole(first, "aRecords add b.example.org 198.51.100.7");

            await first.DisposeAsync();
            nodes.Remove(first);

            var second    = await Started(directory);

            var a         = await Ask(second, "a.example.org");
            var b         = await Ask(second, "b.example.org", OverTCP: true);

            Assert.Multiple(() => {
                Assert.That(a.Addresses,                                          Is.EqualTo(new[] { "192.0.2.1" }));
                Assert.That(b.Addresses,                                          Is.EqualTo(new[] { "198.51.100.7" }));
                Assert.That(second.Records.Named("a.example.org")[0].TimeToLive,  Is.EqualTo(TimeSpan.FromHours(2)));
            });

            var listed    = await AtTheConsole(second, "records");

            Assert.That(listed[0], Does.Contain("2 record(s)"));

        }

        #endregion

        #region ARecords_RefusesWhatIsNoAddressOrName()

        [Test]
        public async Task ARecords_RefusesWhatIsNoAddressOrName()
        {

            var node = await Started(NewDirectory());

            var noAddress  = await AtTheConsole(node, "aRecords add www.example.org 300.1.2.3");
            var noTTL      = await AtTheConsole(node, "aRecords add www.example.org 192.0.2.1 x");
            var noName     = await AtTheConsole(node, "aRecords add bad..name 192.0.2.1");
            var tooFew     = await AtTheConsole(node, "aRecords add www.example.org");

            Assert.Multiple(() => {
                Assert.That(noAddress[0],  Does.Contain("no IPv4 address"));
                Assert.That(noTTL[0],      Does.Contain("no TTL"));
                Assert.That(noName[0],     Does.Contain("no domain name"));
                Assert.That(tooFew[0],     Does.StartWith("aRecords add <name> <IPv4>"));
            });

            Assert.That(node.Records.Count, Is.Zero);

        }

        #endregion

        #region AAAA_TXT_AndCNAME_AreAnsweredAtOnce_AndSurviveARestart()

        [Test]
        public async Task AAAA_TXT_AndCNAME_AreAnsweredAtOnce_AndSurviveARestart()
        {

            var directory  = NewDirectory();
            var first      = await Started(directory);

            var aaaa       = await AtTheConsole(first, "aaaaRecords add www.example.org 2001:db8::10 10m");
            var txt        = await AtTheConsole(first, "txtRecords add example.org \"v=spf1 ip6:2001:db8::/32 -all\"");
            var cname      = await AtTheConsole(first, "cnameRecords add docs.example.org www.example.org");

            Assert.Multiple(() => {
                Assert.That(aaaa [0], Does.Contain("www.example.org. answers with 2001:db8::10").And.Contain("600 s"));
                Assert.That(txt  [0], Does.Contain("example.org. answers with the text \"v=spf1 ip6:2001:db8::/32 -all\""));
                Assert.That(cname[0], Does.Contain("docs.example.org. is an alias of www.example.org."));
            });

            async Task AnswersAsAdded(DNSServerNode node)
            {

                var askedAAAA   = await AskFor(node, "www.example.org",  28);
                var askedTXT    = await AskFor(node, "example.org",      16, OverTCP: true);
                var askedCNAME  = await AskFor(node, "docs.example.org", 5);

                Assert.Multiple(() => {
                    Assert.That(askedAAAA. Answers, Is.EqualTo(new[] { ((UInt16) 28, "2001:db8::10") }));
                    Assert.That(askedTXT.  Answers, Is.EqualTo(new[] { ((UInt16) 16, "v=spf1 ip6:2001:db8::/32 -all") }));
                    Assert.That(askedCNAME.Answers, Is.EqualTo(new[] { ((UInt16)  5, "www.example.org.") }));
                    Assert.That(node.Records.Named("www.example.org")[0].TimeToLive, Is.EqualTo(TimeSpan.FromMinutes(10)));
                });

            }

            await AnswersAsAdded(first);
            await AnswersAsAdded(await Restarted(first, directory));

            var lines      = JObject.Parse(File.ReadAllText(ConfigFileIn(directory)))[DNSServerSettings.SectionName]?["records"]?.Values<String>().ToArray();

            Assert.That(lines, Has.Length.EqualTo(3));
            Assert.That(lines![1], Does.Contain("TXT").And.Contain("\"v=spf1 ip6:2001:db8::/32 -all\""));

        }

        #endregion

        #region ACNAME_StandsAlone()

        [Test]
        public async Task ACNAME_StandsAlone()
        {

            var node = await Started(NewDirectory());

            await AtTheConsole(node, "aRecords add www.example.org 192.0.2.10");
            await AtTheConsole(node, "cnameRecords add docs.example.org www.example.org");

            var besideA       = await AtTheConsole(node, "cnameRecords add www.example.org other.example.org");
            var besideCNAME   = await AtTheConsole(node, "txtRecords add docs.example.org \"some text\"");
            var secondCNAME   = await AtTheConsole(node, "cnameRecords add docs.example.org other.example.org");
            var itself        = await AtTheConsole(node, "cnameRecords add self.example.org SELF.example.org.");

            Assert.Multiple(() => {
                Assert.That(besideA    [0], Does.Contain("has records already (A)"));
                Assert.That(besideCNAME[0], Does.Contain("is an alias of www.example.org.").And.Contain("no other record"));
                Assert.That(secondCNAME[0], Does.Contain("one CNAME only"));
                Assert.That(itself     [0], Does.Contain("cannot be an alias of itself"));
            });

            Assert.That(node.Records.Count, Is.EqualTo(2));

            var removed       = await AtTheConsole(node, "cnameRecords remove docs.example.org");

            Assert.That(removed[0], Does.Contain("docs.example.org. is no longer an alias of www.example.org."));

            var nowItCan      = await AtTheConsole(node, "txtRecords add docs.example.org \"some text\"");

            Assert.That(nowItCan[0], Does.Contain("answers with the text \"some text\""));

        }

        #endregion

        #region AAAA_AndTXT_AreRemoved_OneByOne_OrAllOfAName()

        [Test]
        public async Task AAAA_AndTXT_AreRemoved_OneByOne_OrAllOfAName()
        {

            var node = await Started(NewDirectory());

            await AtTheConsole(node, "aaaaRecords add host.example.org 2001:db8::1");
            await AtTheConsole(node, "aaaaRecords add host.example.org 2001:db8::2");
            await AtTheConsole(node, "txtRecords add host.example.org first");
            await AtTheConsole(node, "txtRecords add host.example.org \"the second\"");

            // The same address, written otherwise, is the same address.
            var removedOne   = await AtTheConsole(node, "aaaaRecords remove host.example.org 2001:0db8:0:0:0:0:0:1");
            var removedText  = await AtTheConsole(node, "txtRecords remove host.example.org \"the second\"");
            var notThere     = await AtTheConsole(node, "txtRecords remove host.example.org \"the third\"");

            Assert.Multiple(() => {
                Assert.That(removedOne [0], Does.Contain("no longer answers with 2001:db8::1"));
                Assert.That(removedText[0], Does.Contain("no longer answers with the text \"the second\""));
                Assert.That(notThere   [0], Does.Contain("nothing was removed"));
            });

            var aaaa         = await AskFor(node, "host.example.org", 28);
            var txt          = await AskFor(node, "host.example.org", 16);

            Assert.Multiple(() => {
                Assert.That(aaaa.Answers.Select(answer => answer.Data), Is.EqualTo(new[] { "2001:db8::2" }));
                Assert.That(txt. Answers.Select(answer => answer.Data), Is.EqualTo(new[] { "first" }));
            });

            var removedAll   = await AtTheConsole(node, "aaaaRecords delete host.example.org");
            var listed       = await AtTheConsole(node, "aaaaRecords");
            var texts        = await AtTheConsole(node, "txtRecords host.example.org");

            Assert.Multiple(() => {
                Assert.That(removedAll[0], Does.Contain("2001:db8::2"));
                Assert.That(listed    [0], Does.StartWith("There is no AAAA record. 'aaaaRecords add <name> <IPv6>' adds one."));
                Assert.That(texts     [0], Does.StartWith("1 TXT record(s)"));
                Assert.That(texts     [1], Does.Contain("\"first\""));
            });

        }

        #endregion

        #region TheOtherTypes_RefuseWhatTheyCannotTake()

        [Test]
        public async Task TheOtherTypes_RefuseWhatTheyCannotTake()
        {

            var node = await Started(NewDirectory());

            var ipv4InAAAA   = await AtTheConsole(node, "aaaaRecords add www.example.org 192.0.2.1");
            var noIPv6       = await AtTheConsole(node, "aaaaRecords add www.example.org 2001:db8::zz");
            var noText       = await AtTheConsole(node, "txtRecords add www.example.org \"\"");
            var noTarget     = await AtTheConsole(node, "cnameRecords add docs.example.org bad..name");
            var sameText     = await AtTheConsole(node, "txtRecords add example.org hello");
            var again        = await AtTheConsole(node, "txtRecords add example.org. hello");
            var tooFew       = await AtTheConsole(node, "txtRecords add example.org");

            Assert.Multiple(() => {
                Assert.That(ipv4InAAAA[0],  Does.Contain("no IPv6 address"));
                Assert.That(noIPv6    [0],  Does.Contain("no IPv6 address"));
                Assert.That(noText    [0],  Does.Contain("needs a text"));
                Assert.That(noTarget  [0],  Does.Contain("no domain name"));
                Assert.That(sameText  [0],  Does.Contain("answers with the text \"hello\" from now on"));
                Assert.That(again     [0],  Does.Contain("already"));
                Assert.That(tooFew    [0],  Does.StartWith("txtRecords add <name> \"<text>\""));
            });

            Assert.That(node.Records.Count, Is.EqualTo(1));

        }

        #endregion

        #region ALongOrUnicodeText_IsAnsweredAsItIs()

        [Test]
        public async Task ALongOrUnicodeText_IsAnsweredAsItIs()
        {

            var directory  = NewDirectory();
            var first      = await Started(directory);

            // Longer than one character-string of 255 octets: answered in two.
            var long_      = String.Concat(Enumerable.Repeat("0123456789", 30));

            var addedLong  = await AtTheConsole(first, $"txtRecords add long.example.org {long_}");
            var addedUTF8  = await AtTheConsole(first, "txtRecords add utf8.example.org \"Grüße aus Jena\"");

            Assert.Multiple(() => {
                Assert.That(addedLong[0], Does.Contain("from now on"));
                Assert.That(addedUTF8[0], Does.Contain("from now on"));
            });

            async Task AnswersAsItIs(DNSServerNode node)
            {

                var askedLong  = await AskFor(node, "long.example.org", 16, OverTCP: true);
                var askedUTF8  = await AskFor(node, "utf8.example.org", 16);

                Assert.Multiple(() => {
                    Assert.That(askedLong.Answers.Select(answer => answer.Data), Is.EqualTo(new[] { long_ }));
                    Assert.That(askedUTF8.Answers.Select(answer => answer.Data), Is.EqualTo(new[] { "Grüße aus Jena" }));
                });

            }

            await AnswersAsItIs(first);
            await AnswersAsItIs(await Restarted(first, directory));

        }

        #endregion

        #region ATextWithQuotes_IsTypedWithBackslashes()

        [Test]
        public async Task ATextWithQuotes_IsTypedWithBackslashes()
        {

            var node     = await Started(NewDirectory());

            var added    = await AtTheConsole(node, "txtRecords add example.org \"say \\\"hello\\\" C:\\\\temp\"");

            Assert.That(added[0], Does.Contain("answers with the text \"say \"hello\" C:\\temp\""));

            var asked    = await AskFor(node, "example.org", 16);

            Assert.That(asked.Answers.Select(answer => answer.Data), Is.EqualTo(new[] { "say \"hello\" C:\\temp" }));

            var removed  = await AtTheConsole(node, "txtRecords remove example.org \"say \\\"hello\\\" C:\\\\temp\"");

            Assert.That(removed[0],         Does.Contain("no longer answers with"));
            Assert.That(node.Records.Count, Is.Zero);

        }

        #endregion

        #region AZone_MakesItsSOAAndNS_AndAnswersForItsNames()

        [Test]
        public async Task AZone_MakesItsSOAAndNS_AndAnswersForItsNames()
        {

            var directory  = NewDirectory();
            var first      = await Started(directory);

            await AtTheConsole(first, "aRecords add www.example.org 192.0.2.10");
            await AtTheConsole(first, "aRecords add ns.example.org 192.0.2.53");

            var added      = await AtTheConsole(first, "zones add example.org");

            Assert.That(added[0], Does.Contain("authoritative for example.org. from now on").
                                  And.Contain("ns.example.org. as the primary").
                                  And.Contain("hostmaster@example.org as the hostmaster"));

            // ns.example.org has its address: nothing to say about it.
            Assert.That(added, Has.Length.EqualTo(1));

            var serial     = first.Records.Zones[0].Serial;

            Assert.That(serial.ToString(), Does.Match(@"^20\d{6}00$"), "YYYYMMDD00, the first of the day");

            var soa        = await AskFor(first, "example.org", 6);
            var ns         = await AskFor(first, "example.org", 2, OverTCP: true);

            Assert.Multiple(() => {
                Assert.That(soa.Authoritative, Is.True);
                Assert.That(soa.Answers, Is.EqualTo(new[] { ((UInt16) 6, $"ns.example.org. hostmaster.example.org. {serial} 86400 7200 1209600 3600") }));
                Assert.That(ns. Answers, Is.EqualTo(new[] { ((UInt16) 2, "ns.example.org.") }));
            });

            // RFC 2308: a "no" says the zone it is from, with its SOA, so that
            // a resolver may keep it for the SOA's MINIMUM.
            var noName     = await AskForAll(first, "nope.example.org", 1);
            var noData     = await AskForAll(first, "www.example.org", 16);

            Assert.Multiple(() => {
                Assert.That(noName.ResponseCode,  Is.EqualTo(3), "NXDOMAIN");
                Assert.That(noName.Authoritative, Is.True);
                Assert.That(noName.Authority.Select(record => record.Type), Is.EqualTo(new[] { (UInt16) 6 }));
                Assert.That(noData.ResponseCode,  Is.Zero, "NODATA is NOERROR with no answer");
                Assert.That(noData.Answers,       Is.Empty);
                Assert.That(noData.Authority.Select(record => record.Type), Is.EqualTo(new[] { (UInt16) 6 }));
            });

            // Above the zone the server is not authoritative: REFUSED, and not
            // an NXDOMAIN that would deny the zone with it (RFC 8020).
            var above      = await AskFor(first, "org", 1);

            Assert.That(above.ResponseCode, Is.EqualTo(5), "REFUSED");

            // A change of a record of the zone is a change of the zone.
            await AtTheConsole(first, "txtRecords add example.org \"v=spf1 -all\"");

            var counted    = first.Records.Zones[0].Serial;

            Assert.That(counted, Is.EqualTo(serial + 1));

            // ... and one in no zone is none.
            await AtTheConsole(first, "aRecords add host.example.net 192.0.2.20");

            Assert.That(first.Records.Zones[0].Serial, Is.EqualTo(counted));

            var listed     = String.Join("\n", await AtTheConsole(first, "zones"));

            Assert.Multiple(() => {
                Assert.That(listed, Does.StartWith("1 zone(s):"));
                Assert.That(listed, Does.Contain($"example.org.  serial {counted}, hostmaster hostmaster@example.org"));
                Assert.That(listed, Does.Contain("IN SOA ns.example.org. hostmaster.example.org."));
                Assert.That(listed, Does.Contain("IN NS ns.example.org."));
            });

            var second     = await Restarted(first, directory);

            var soaAgain   = await AskFor(second, "example.org", 6);
            var www        = await Ask   (second, "www.example.org");
            var host       = await Ask   (second, "host.example.net");

            Assert.Multiple(() => {
                Assert.That(second.Records.Zones.Select(zone => zone.Serial), Is.EqualTo(new[] { counted }));
                Assert.That(soaAgain.Answers[0].Data, Does.Contain($" {counted} "));
                Assert.That(www. Addresses, Is.EqualTo(new[] { "192.0.2.10" }));
                Assert.That(host.Addresses, Is.EqualTo(new[] { "192.0.2.20" }));
            });

            var zones      = JObject.Parse(File.ReadAllText(ConfigFileIn(directory)))[DNSServerSettings.SectionName]?["zones"] as JArray;

            Assert.Multiple(() => {
                Assert.That(zones,                     Has.Count.EqualTo(1));
                Assert.That(zones![0]["name"]?.ToString(),   Is.EqualTo("example.org."));
                Assert.That(zones [0]["serial"]?.Value<UInt32>(), Is.EqualTo(counted));
                Assert.That(zones [0]["nameServers"]?.Values<String>(), Is.EqualTo(new[] { "ns.example.org." }));
            });

            var removed    = await AtTheConsole(second, "zones remove example.org.");

            Assert.That(removed[0], Does.Contain("no longer authoritative for example.org."));

            // Its records stay, and are answered by their name, as before.
            var wwwAfter   = await Ask   (second, "www.example.org");
            var soaAfter   = await AskFor(second, "example.org", 6);

            Assert.Multiple(() => {
                Assert.That(wwwAfter.Addresses, Is.EqualTo(new[] { "192.0.2.10" }));
                Assert.That(soaAfter.Answers,   Is.Empty);
                Assert.That(second.Records.Zones, Is.Empty);
            });

        }

        #endregion

        #region Zones_WithinEachOther_CountTheirOwnSerials()

        [Test]
        public async Task Zones_WithinEachOther_CountTheirOwnSerials()
        {

            var node   = await Started(NewDirectory());

            await AtTheConsole(node, "zones add example.org ns1.example.net ns2.example.net");
            await AtTheConsole(node, "zones add lab.example.org");

            var parent = node.Records.Zones[0].Serial;
            var child  = node.Records.Zones[1].Serial;

            await AtTheConsole(node, "aRecords add www.lab.example.org 192.0.2.30");

            var ns        = await AskFor   (node, "example.org",          2);
            var soa       = await AskFor   (node, "example.org",          6);
            var labSOA    = await AskFor   (node, "lab.example.org",      6);
            var www       = await Ask      (node, "www.lab.example.org");
            var noName    = await AskForAll(node, "nope.lab.example.org", 1);

            Assert.Multiple(() => {

                Assert.That(node.Records.Zones[0].Serial, Is.EqualTo(parent));
                Assert.That(node.Records.Zones[1].Serial, Is.EqualTo(child + 1));

                // The name servers of the one, outside of it, in both of its
                // NS records - the first the primary of its SOA.
                Assert.That(ns.Answers.Select(answer => answer.Data).Order(), Is.EqualTo(new[] { "ns1.example.net.", "ns2.example.net." }));
                Assert.That(soa.Answers[0].Data, Does.StartWith("ns1.example.net. hostmaster.example.org. "));

                // The other's, and its records, from it.
                Assert.That(labSOA.Answers[0].Data, Does.StartWith("ns.lab.example.org. hostmaster.lab.example.org. "));
                Assert.That(www.Addresses, Is.EqualTo(new[] { "192.0.2.30" }));
                Assert.That(noName.ResponseCode, Is.EqualTo(3));
                Assert.That(noName.Authority[0].Data, Does.StartWith("ns.lab.example.org. "));

            });

        }

        #endregion

        #region Zones_RefuseWhatCannotBe()

        [Test]
        public async Task Zones_RefuseWhatCannotBe()
        {

            var node          = await Started(NewDirectory());

            await AtTheConsole(node, "cnameRecords add example.com www.example.org");

            var anAlias       = await AtTheConsole(node, "zones add example.com");
            var theRoot       = await AtTheConsole(node, "zones add .");
            var aWildcard     = await AtTheConsole(node, "zones add *.example.org");
            var twice         = await AtTheConsole(node, "zones add example.net ns1.example.net NS1.example.net.");
            var noAddress     = await AtTheConsole(node, "zones add example.net");
            var again         = await AtTheConsole(node, "zones add EXAMPLE.net.");
            var cnameAtApex   = await AtTheConsole(node, "cnameRecords add example.net www.example.org");
            var notThere      = await AtTheConsole(node, "zones remove example.info");
            var tooFew        = await AtTheConsole(node, "zones add");

            Assert.Multiple(() => {
                Assert.That(anAlias    [0], Does.Contain("example.com. is an alias of www.example.org.").And.Contain("Remove it first."));
                Assert.That(theRoot    [0], Does.Contain("the root is none"));
                Assert.That(aWildcard  [0], Does.Contain("no wildcard"));
                Assert.That(twice      [0], Does.Contain("NS1.example.net. is given twice"));
                Assert.That(noAddress  [0], Does.Contain("authoritative for example.net. from now on"));
                Assert.That(noAddress  [1], Does.StartWith("ns.example.net. has no address yet").And.Contain("aRecords add ns.example.net. <IPv4>"));
                Assert.That(again      [0], Does.Contain("authoritative for example.net. already"));
                Assert.That(cnameAtApex[0], Does.Contain("is the name of the zone example.net.").And.Contain("no other record"));
                Assert.That(notThere   [0], Does.Contain("not authoritative for example.info.: nothing was removed"));
                Assert.That(tooFew     [0], Does.StartWith("zones add <zone> [<nameServer> ...]"));
            });

            Assert.That(node.Records.Zones.Select(zone => zone.Name.FullName), Is.EqualTo(new[] { "example.net." }));

            // Once it has an address, there is nothing left to say.
            await AtTheConsole(node, "aRecords add ns.example.net 192.0.2.53");

            var listed        = await AtTheConsole(node, "zones example.net");

            Assert.That(String.Join("\n", listed), Does.Not.Contain("no address"));

        }

        #endregion

        #region AZoneBesideItsOwnSOA_IsNoStart()

        [Test]
        public void AZoneBesideItsOwnSOA_IsNoStart()
        {

            var directory = NewDirectory();

            File.WriteAllText(ConfigFileIn(directory),
                              new JObject(new JProperty(DNSServerSettings.SectionName, new JObject(
                                  new JProperty("records", new JArray("example.org. 3600 IN SOA ns.example.org. hostmaster.example.org. 1 2 3 4 5")),
                                  new JProperty("zones",   new JArray(new JObject(new JProperty("name", "example.org"))))
                              ))).ToString());

            var problem = Assert.Throws<InvalidOperationException>(() => new DNSServerNode(
                              HTTPPort:          TestPorts.Free(),
                              AccountsPath:      Path.Combine(directory, "accounts"),
                              ConfigFile:        new WWCPConfigFile(ConfigFileIn(directory)),
                              CertificatesPath:  Path.Combine(directory, "certificates"),
                              LogToConsole:      false,
                              BridgeDebugLog:    false
                          ));

            Assert.That(problem!.Message, Does.Contain("the zone makes its SOA and NS records itself").And.Contain("Take 'example.org. 3600 IN SOA"));

        }

        #endregion

        #region (private) Restarted(Node, Directory)

        /// <summary>
        /// The node stopped, and another started from the same directory: what
        /// it answers with is what was written.
        /// </summary>
        private async Task<DNSServerNode> Restarted(DNSServerNode  Node,
                                                    String         Directory)
        {

            await Node.DisposeAsync();
            nodes.Remove(Node);

            return await Started(Directory);

        }

        #endregion

        #region MXSRVAndPTR_AreAnsweredAsAddedAtTheConsole()

        /// <summary>
        /// The mail exchanges of a name, where a service is, and the name an
        /// address points to - added at the console, asked for over UDP, kept
        /// over a restart, and removed by the name they point to.
        /// </summary>
        [Test]
        public async Task MXSRVAndPTR_AreAnsweredAsAddedAtTheConsole()
        {

            var directory   = NewDirectory();
            var node        = await Started(directory);

            var mx          = await AtTheConsole(node, "mxRecords add example.org 10 mail.example.org");
            var mxBackup    = await AtTheConsole(node, "mxRecords add example.org 20 backup.example.org 2h");
            var srv         = await AtTheConsole(node, "srvRecords add _ocpp._tcp.example.org 0 5 443 csms.example.org");
            var ptr4        = await AtTheConsole(node, "ptrRecords add 192.0.2.10 www.example.org");
            var ptr6        = await AtTheConsole(node, "ptrRecords add 2001:db8::10 www.example.org");

            Assert.Multiple(() => {
                Assert.That(mx,        Has.Some.EqualTo("example.org. answers with the mail exchange mail.example.org., preference 10 from now on, TTL 3600 s."));
                Assert.That(mxBackup,  Has.Some.StartWith("example.org. answers with the mail exchange backup.example.org., preference 20 from now on, TTL 7200 s.")
                                       .And.Some.Contains("7200 s"));
                Assert.That(srv,       Has.Some.EqualTo("_ocpp._tcp.example.org. answers with the service at csms.example.org. port 443, priority 0, weight 5 from now on, TTL 3600 s."));
                Assert.That(ptr4,      Has.Some.StartWith("10.2.0.192.in-addr.arpa. answers with the name www.example.org."));
                Assert.That(ptr6,      Has.Some.StartWith("0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa. answers with the name www.example.org."));
            });

            async Task AnswersAsAdded(DNSServerNode Node)
            {

                var mxAnswer   = await AskFor(Node, "example.org",                 15);
                var srvAnswer  = await AskFor(Node, "_ocpp._tcp.example.org",      33, OverTCP: true);
                var ptrAnswer  = await AskFor(Node, "10.2.0.192.in-addr.arpa",     12);
                var ptr6Answer = await AskFor(Node, "0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa", 12);

                Assert.Multiple(() => {
                    Assert.That(mxAnswer.Answers.Select(answer => answer.Data).Order(),  Is.EqualTo(new[] { "10 mail.example.org.", "20 backup.example.org." }));
                    Assert.That(srvAnswer.Answers.Select(answer => answer.Data),         Is.EqualTo(new[] { "0 5 443 csms.example.org." }));
                    Assert.That(ptrAnswer.Answers.Select(answer => answer.Data),         Is.EqualTo(new[] { "www.example.org." }));
                    Assert.That(ptr6Answer.Answers.Select(answer => answer.Data),        Is.EqualTo(new[] { "www.example.org." }));
                });

            }

            await AnswersAsAdded(node);

            var listed      = await AtTheConsole(node, "mxRecords");

            Assert.That(listed, Has.Some.Contains("10 mail.example.org.").And.Some.Contains("20 backup.example.org."));

            node = await Restarted(node, directory);

            await AnswersAsAdded(node);

            var noNumber    = await AtTheConsole(node, "mxRecords add example.org ten mail.example.org");
            var anAddress   = await AtTheConsole(node, "mxRecords add example.org 10 192.0.2.25");
            var noPort      = await AtTheConsole(node, "srvRecords add _sip._udp.example.org 0 5 0 sip.example.org");
            var tooFew      = await AtTheConsole(node, "srvRecords add _sip._udp.example.org 0 5 sip.example.org");
            var twice       = await AtTheConsole(node, "mxRecords add example.org 10 mail.example.org");

            Assert.Multiple(() => {
                Assert.That(noNumber,   Has.Some.StartWith("'ten' is no preference"));
                Assert.That(anAddress,  Has.Some.StartWith("'192.0.2.25' is an address, and the mail exchange is a name"));
                Assert.That(noPort,     Has.Some.StartWith("'0' is no port"));
                Assert.That(tooFew,     Has.Some.StartWith("srvRecords add <name> <priority> <weight> <port> <target> [<ttl>]"));
                Assert.That(twice,      Has.Some.Contains("already"));
            });

            var mxGone      = await AtTheConsole(node, "mxRecords remove example.org backup.example.org");
            var notThere    = await AtTheConsole(node, "srvRecords remove _ocpp._tcp.example.org nothere.example.org");
            var ptrGone     = await AtTheConsole(node, "ptrRecords remove 192.0.2.10");

            Assert.Multiple(() => {
                Assert.That(mxGone,     Has.Some.EqualTo("example.org. no longer answers with the mail exchange backup.example.org., preference 20."));
                Assert.That(notThere,   Has.Some.EqualTo("_ocpp._tcp.example.org. does not answer with the service at nothere.example.org.: nothing was removed."));
                Assert.That(ptrGone,    Has.Some.EqualTo("10.2.0.192.in-addr.arpa. no longer answers with the name www.example.org.."));
            });

            Assert.That((await AskFor(node, "example.org", 15)).Answers.Select(answer => answer.Data), Is.EqualTo(new[] { "10 mail.example.org." }));
            Assert.That((await AskFor(node, "10.2.0.192.in-addr.arpa", 12)).ResponseCode,              Is.EqualTo(3), "NXDOMAIN, with no record left");

        }

        #endregion

        #region DNSServer_SaysHowItStands()

        [Test]
        public async Task DNSServer_SaysHowItStands()
        {

            var node   = await Started(NewDirectory());

            await AtTheConsole(node, "aRecords add www.example.org 192.0.2.10");
            await Ask(node, "www.example.org");

            var status = String.Join("\n", await AtTheConsole(node, "dnsServer"));

            Assert.Multiple(() => {
                Assert.That(status, Does.Contain("answering       yes"));
                Assert.That(status, Does.Contain("udp://127.0.0.1:"));
                Assert.That(status, Does.Contain("1 A"));
                Assert.That(status, Does.Match(@"answered\s+[1-9]\d* response"));
            });

        }

        #endregion

        #region ABrokenRecord_IsNoStart()

        [Test]
        public void ABrokenRecord_IsNoStart()
        {

            var directory = NewDirectory();

            File.WriteAllText(ConfigFileIn(directory),
                              new JObject(new JProperty(DNSServerSettings.SectionName, new JObject(
                                  new JProperty("records", new JArray("www.example.org. 600 IN A not-an-address"))
                              ))).ToString());

            var problem = Assert.Throws<InvalidOperationException>(() => new DNSServerNode(
                              HTTPPort:          TestPorts.Free(),
                              AccountsPath:      Path.Combine(directory, "accounts"),
                              ConfigFile:        new WWCPConfigFile(ConfigFileIn(directory)),
                              CertificatesPath:  Path.Combine(directory, "certificates"),
                              LogToConsole:      false,
                              BridgeDebugLog:    false
                          ));

            Assert.That(problem!.Message, Does.Contain("not-an-address"));

        }

        #endregion

    }

}
