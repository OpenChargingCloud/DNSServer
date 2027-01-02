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
using System.Security.Cryptography.X509Certificates;
using System.Threading.Channels;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Sockets;

using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;
using cloud.charging.open.protocols.WWCP.Node.TestKit;

using cloud.charging.open.DNSServer.CommandLine;

#endregion

namespace cloud.charging.open.DNSServer.Tests
{

    /// <summary>
    /// End-to-end integration tests for DNS Stateful Operations (DSO, RFC 8490)
    /// and DNS Push Notifications (RFC 8765), including:
    /// - DSO session establishment (Keepalive timers) and live PUSH notifications over TCP
    /// - RFC 8765 §5 refusal of plain TCP when pushOverTCP is disabled, and live PUSH over DoT (TLS)
    /// - Automatic PUSH delivery when a secondary zone syncs an updated AXFR from its primary
    /// - Shared upstream DNSPushProxy for names outside local zones
    /// - Per-client subscription cap enforcement and runtime CLI toggle + persistence
    /// </summary>
    [TestFixture]
    [NonParallelizable]
    public class DSOAndDNSPushTests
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

        private static DNSTCPClient TCPClientOf(DNSServerNode Node)
            => new (IPv4Address.Localhost,
                    Port:          Node.TCPSocket!.Value.Port,
                    QueryTimeout:  Wait);

        private static X509Certificate2 GenerateSelfSignedServerCertificate(String Hostname)
        {

            using var rsa     = RSA.Create(2048);
            var       request = new CertificateRequest($"CN={Hostname}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName(Hostname);
            san.AddIpAddress(System.Net.IPAddress.Loopback);
            request.CertificateExtensions.Add(san.Build());
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid("1.3.6.1.5.5.7.3.1") ], false));

            using var ephemeral = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
            var       pfx       = ephemeral.Export(X509ContentType.Pfx, "ephemeral");

            return X509CertificateLoader.LoadPkcs12(pfx, "ephemeral", X509KeyStorageFlags.Exportable);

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

        private sealed class ChangeInbox
        {

            private readonly Channel<DNSPushChanges> changes = Channel.CreateUnbounded<DNSPushChanges>();

            public Task Handle(DNSPushSubscription Subscription, DNSPushChanges Changes)
            {
                changes.Writer.TryWrite(Changes);
                return Task.CompletedTask;
            }

            public async Task<DNSPushChanges> NextAsync(TimeSpan? Within = null)
                => await changes.Reader.ReadAsync().AsTask().WaitAsync(Within ?? Wait);

        }

        #endregion


        #region DSO_Keepalive_AndDNSPush_DeliverInitialSnapshotAndLiveRecordChangesOverTCP()

        [Test]
        public async Task DSO_Keepalive_AndDNSPush_DeliverInitialSnapshotAndLiveRecordChangesOverTCP()
        {

            var dir  = NewDirectory();
            var node = await StartNode(dir, new JObject(
                           new JProperty("records", new JArray("www.example.org. 300 IN A 192.0.2.10")),
                           new JProperty("dso",     new JObject(
                               new JProperty("enabled",           true),
                               new JProperty("inactivityTimeout", "30s"),
                               new JProperty("keepaliveInterval", "15m"),
                               new JProperty("push",              true),
                               new JProperty("pushOverTCP",       true)
                           ))
                       ));

            await using var tcp  = TCPClientOf(node);
            await using var push = new DNSPushClient(tcp);

            var inbox = new ChangeInbox();
            var sub   = await push.SubscribeAsync(DNSServiceName.Parse("www.example.org."),
                                                  DNSResourceRecordTypes.A,
                                                  OnChanges: inbox.Handle);

            Assert.Multiple(() => {
                Assert.That(sub.State,                Is.EqualTo(DNSPushSubscriptionStates.Subscribed));
                Assert.That(sub.ResponseCode,         Is.EqualTo(DNSResponseCodes.NoError));
                Assert.That(tcp.DSOSessionState,      Is.EqualTo(DSOSessionStates.Established));
                Assert.That(tcp.DSOInactivityTimeout, Is.EqualTo(TimeSpan.FromSeconds(30)));
                Assert.That(tcp.DSOKeepaliveInterval, Is.EqualTo(TimeSpan.FromMinutes(15)));
            });

            // 1. Initial snapshot PUSH right after NOERROR (RFC 8765 §6.2.2).
            var initial = await inbox.NextAsync();
            Assert.Multiple(() => {
                Assert.That(initial.Added.OfType<A>().Select(a => a.IPv4Address.ToString()), Is.EqualTo(new[] { "192.0.2.10" }));
                Assert.That(initial.Removed, Is.Empty);
            });

            // 2. Server-side introspection & CLI output report the live session and subscription.
            await Eventually(() => node.ActivePushSubscriptions.Count == 1 && node.Server?.ActiveDNSPushSubscriptions == 1,
                             "server should track the active DNS Push subscription");

            var status = node.StatusJSON();
            var cliOut = String.Join('\n', await ConsoleOf(node, "dnsServer dso"));

            Assert.Multiple(() => {
                Assert.That(status["dso"]!["activeSessions"]!.Value<Int32>(),                Is.GreaterThanOrEqualTo(1));
                Assert.That(status["dso"]!["activeSubscriptions"]!.Value<Int32>(),           Is.EqualTo(1));
                Assert.That(status["dso"]!["subscriptions"]!.Count(),                        Is.EqualTo(1));
                Assert.That(status["metrics"]!["dso"]!["subscribesAccepted"]!.Value<Int64>(), Is.EqualTo(1));
                Assert.That(cliOut,                                                          Does.Contain("www.example.org."));
            });

            // 3. Adding a second A record with a new TTL (600s vs 300s) harmonizes the RRset TTL
            //    (RFC 2181 §5.2), so DNS Push delivers both the TTL-updated existing record and the new record.
            await ConsoleOf(node, "aRecords add www.example.org 192.0.2.11 600");
            var added = await inbox.NextAsync();
            Assert.Multiple(() => {
                Assert.That(added.Added.OfType<A>().Select(a => (a.IPv4Address.ToString(), (Int32) a.TimeToLive.TotalSeconds)),
                            Is.EquivalentTo(new[] { ("192.0.2.10", 600), ("192.0.2.11", 600) }));
                Assert.That(added.Removed, Is.Empty);
            });

            // 4. Removing the first A record via CLI pushes the removal delta.
            await ConsoleOf(node, "aRecords remove www.example.org 192.0.2.10");
            var removed = await inbox.NextAsync();
            Assert.Multiple(() => {
                Assert.That(removed.Added, Is.Empty);
                Assert.That(removed.Removed.OfType<A>().Select(a => a.IPv4Address.ToString()),
                            Is.EqualTo(new[] { "192.0.2.10" }));
            });

            // 5. Disposing the subscription unsubscribes cleanly.
            await sub.DisposeAsync();

            await Eventually(() => node.ActivePushSubscriptions.Count == 0 && node.Server?.ActiveDNSPushSubscriptions == 0,
                             "disposing the subscription should remove it from server tracking");

            Assert.That(node.Metrics.DSOSubscriptionsEnded, Is.GreaterThanOrEqualTo(1));

        }

        #endregion

        #region DNSPush_RefusesPlainTCPByDefault_AndPushesOverDoT()

        [Test]
        public async Task DNSPush_RefusesPlainTCPByDefault_AndPushesOverDoT()
        {

            var dir            = NewDirectory();
            using var tlsCert  = GenerateSelfSignedServerCertificate("dns.example.org");
            var pfxBytes       = tlsCert.Export(X509ContentType.Pfx, "test-secret");
            var dotPort        = TestPorts.Free();

            // Default DSO: enabled=true, push=true, pushOverTCP=false (RFC 8765 §5 requires TLS/SSH).
            var node = await StartNode(dir, new JObject(
                           new JProperty("records", new JArray("csms.example.org. 300 IN A 198.51.100.5")),
                           new JProperty("dot",     new JObject(new JProperty("enabled", true), new JProperty("port", dotPort.ToUInt16()), new JProperty("certificate", "store")))
                       ));

            var imported = node.Certificates.Import(
                               pfxBytes,
                               CertificateKind.TLSServerIdentity,
                               "test-secret",
                               "dns-tls",
                               [ DNSServerNode.DoTListener ],
                               out _,
                               out var importError
                           );
            Assert.That(imported, Is.True, importError);

            await Eventually(() => node.TLSSocket is not null, "DoT listener did not come up");

            // 1. Plain TCP SUBSCRIBE must be refused while pushOverTCP is false (RFC 8765 §5).
            await using (var tcp      = TCPClientOf(node))
            await using (var tcpPush  = new DNSPushClient(tcp))
            {
                var refused = await tcpPush.SubscribeAsync(DNSServiceName.Parse("csms.example.org."), DNSResourceRecordTypes.A);
                Assert.That(refused.ResponseCode, Is.EqualTo(DNSResponseCodes.Refused));
                Assert.That(refused.State,        Is.EqualTo(DNSPushSubscriptionStates.Waiting));
            }

            // 2. DoT (TLS) SUBSCRIBE succeeds and delivers live PUSH notifications.
            var thumbprint = tlsCert.GetCertHashString();
            await using var tls = new DNSTLSClient(
                                      IPv4Address.Localhost,
                                      TCPPort:                    node.TLSSocket!.Value.Port,
                                      TLSHostname:                "dns.example.org",
                                      RemoteCertificateValidator: (_, cert, _, _, _) => cert?.GetCertHashString() == thumbprint
                                                                                            ? TLSValidationResult.Success()
                                                                                            : TLSValidationResult.Failed("Unexpected test cert"),
                                      QueryTimeout:               Wait
                                  );
            await using var tlsPush = new DNSPushClient(tls);

            var inbox = new ChangeInbox();
            var sub   = await tlsPush.SubscribeAsync(DNSServiceName.Parse("csms.example.org."),
                                                     DNSResourceRecordTypes.A,
                                                     OnChanges: inbox.Handle);

            Assert.That(sub.ResponseCode, Is.EqualTo(DNSResponseCodes.NoError));

            var initial = await inbox.NextAsync();
            Assert.That(initial.Added.OfType<A>().Select(a => a.IPv4Address.ToString()), Is.EqualTo(new[] { "198.51.100.5" }));

            await ConsoleOf(node, "aRecords add csms.example.org 198.51.100.6 300");
            var update = await inbox.NextAsync();
            Assert.That(update.Added.OfType<A>().Select(a => a.IPv4Address.ToString()), Is.EqualTo(new[] { "198.51.100.6" }));

        }

        #endregion

        #region SecondaryZone_AXFRSync_PushesChangesToDNSPushSubscribers()

        [Test]
        public async Task SecondaryZone_AXFRSync_PushesChangesToDNSPushSubscribers()
        {

            var primaryDir   = NewDirectory();
            var secondaryDir = NewDirectory();

            var primary = await StartNode(primaryDir, new JObject(
                              new JProperty("zones", new JArray(
                                  new JObject(
                                      new JProperty("name",        "example.org."),
                                      new JProperty("nameServers", new JArray("ns1.example.org.")),
                                      new JProperty("transfer",    new JArray("127.0.0.1"))
                                  )
                              )),
                              new JProperty("records", new JArray("charger.example.org. 60 IN A 192.0.2.50"))
                          ));

            var primaryEndpoint = $"127.0.0.1:{primary.TCPSocket!.Value.Port.ToUInt16()}";

            var secondary = await StartNode(secondaryDir, new JObject(
                                new JProperty("zones", new JArray(
                                    new JObject(
                                        new JProperty("name",      "example.org."),
                                        new JProperty("primaries", new JArray(primaryEndpoint))
                                    )
                                )),
                                new JProperty("dso", new JObject(
                                    new JProperty("enabled",     true),
                                    new JProperty("push",        true),
                                    new JProperty("pushOverTCP", true)
                                ))
                            ));

            // Wait for initial secondary AXFR sync.
            await Eventually(() => secondary.Records.ExactZoneOf("example.org.")?.HasSyncedData == true,
                             "secondary zone did not complete initial AXFR");

            // Tell primary to NOTIFY this secondary on changes.
            var secondaryUDP = $"127.0.0.1:{secondary.UDPSocket!.Value.Port.ToUInt16()}";
            await ConsoleOf(primary, $"zones notify example.org {secondaryUDP}");

            await using var tcp  = TCPClientOf(secondary);
            await using var push = new DNSPushClient(tcp);

            var inbox = new ChangeInbox();
            var sub   = await push.SubscribeAsync(DNSServiceName.Parse("charger.example.org."),
                                                  DNSResourceRecordTypes.A,
                                                  OnChanges: inbox.Handle);

            Assert.That(sub.ResponseCode, Is.EqualTo(DNSResponseCodes.NoError));

            var snapshot = await inbox.NextAsync();
            Assert.That(snapshot.Added.OfType<A>().Select(a => a.IPv4Address.ToString()), Is.EqualTo(new[] { "192.0.2.50" }));

            // Update record on primary -> NOTIFY -> secondary AXFR -> ResourceRecords change diff -> PUSH!
            await ConsoleOf(primary, "aRecords add charger.example.org 192.0.2.51 60");

            var pushed = await inbox.NextAsync();
            Assert.That(pushed.Added.OfType<A>().Select(a => a.IPv4Address.ToString()), Is.EqualTo(new[] { "192.0.2.51" }));

        }

        #endregion

        #region DNSPushProxy_ForwardsExternalSubscriptionsToUpstream_AndPushesChanges()

        [Test]
        public async Task DNSPushProxy_ForwardsExternalSubscriptionsToUpstream_AndPushesChanges()
        {

            var upstreamDir   = NewDirectory();
            var downstreamDir = NewDirectory();

            var upstream = await StartNode(upstreamDir, new JObject(
                               new JProperty("records", new JArray("api.remote.example.net. 120 IN A 203.0.113.5")),
                               new JProperty("dso",     new JObject(
                                   new JProperty("enabled",     true),
                                   new JProperty("push",        true),
                                   new JProperty("pushOverTCP", true)
                               ))
                           ));

            var upstreamClient = new DNSClient(
                                     [
                                         new DNSServerConfig(IPv4Address.Localhost, upstream.UDPSocket!.Value.Port, DNSTransport.UDP),
                                         new DNSServerConfig(IPv4Address.Localhost, upstream.TCPSocket!.Value.Port, DNSTransport.TCP)
                                     ],
                                     SearchForIPv4DNSServers: false,
                                     SearchForIPv6DNSServers: false,
                                     QueryTimeout:            TimeSpan.FromSeconds(5)
                                 );

            var downstream = await StartNode(downstreamDir,
                                             Section: new JObject(
                                                 new JProperty("forward", new JObject(new JProperty("enabled", true))),
                                                 new JProperty("dso",     new JObject(
                                                     new JProperty("enabled",     true),
                                                     new JProperty("push",        true),
                                                     new JProperty("pushOverTCP", true),
                                                     new JProperty("pushProxy",   true)
                                                 ))
                                             ),
                                             Upstream: upstreamClient);

            Assert.That(downstream.ServerPushProxy, Is.Not.Null, "push proxy should be active when dso.pushProxy and forward.enabled are both true");

            await using var tcp  = TCPClientOf(downstream);
            await using var push = new DNSPushClient(tcp);

            var inbox = new ChangeInbox();
            var sub   = await push.SubscribeAsync(DNSServiceName.Parse("api.remote.example.net."),
                                                  DNSResourceRecordTypes.A,
                                                  OnChanges: inbox.Handle);

            Assert.That(sub.ResponseCode, Is.EqualTo(DNSResponseCodes.NoError));

            var initial = await inbox.NextAsync();
            Assert.That(initial.Added.OfType<A>().Select(a => a.IPv4Address.ToString()), Is.EqualTo(new[] { "203.0.113.5" }));

            await Eventually(() => downstream.ServerPushProxy!.Upstreams.Any(u => u.Name.FullName.Equals("api.remote.example.net.", StringComparison.OrdinalIgnoreCase)),
                             "push proxy should list the watched upstream name");

            var status = downstream.StatusJSON();
            Assert.Multiple(() => {
                Assert.That(status["dso"]!["pushProxy"]!.Value<Boolean>(),                   Is.True);
                Assert.That(status["dso"]!["proxyUpstreams"]!.Count(),                       Is.GreaterThanOrEqualTo(1));
                Assert.That(status["metrics"]!["dso"]!["proxyUpstreams"]!.Value<Int32>(),    Is.GreaterThanOrEqualTo(1));
            });

        }

        #endregion

        #region DSO_EnforcesMaxSubscriptionsPerClient_AndRuntimeTogglePersists()

        [Test]
        public async Task DSO_EnforcesMaxSubscriptionsPerClient_AndRuntimeTogglePersists()
        {

            var dir  = NewDirectory();
            var node = await StartNode(dir, new JObject(
                           new JProperty("records", new JArray("a.example.org. 300 IN A 192.0.2.1",
                                                               "b.example.org. 300 IN A 192.0.2.2")),
                           new JProperty("dso",     new JObject(
                               new JProperty("enabled",                   true),
                               new JProperty("push",                      true),
                               new JProperty("pushOverTCP",               true),
                               new JProperty("maxSubscriptionsPerClient", 1)
                           ))
                       ));

            await using (var tcp  = TCPClientOf(node))
            await using (var push = new DNSPushClient(tcp))
            {

                var first  = await push.SubscribeAsync(DNSServiceName.Parse("a.example.org."), DNSResourceRecordTypes.A);
                var second = await push.SubscribeAsync(DNSServiceName.Parse("b.example.org."), DNSResourceRecordTypes.A);

                Assert.Multiple(() => {
                    Assert.That(first.ResponseCode,            Is.EqualTo(DNSResponseCodes.NoError));
                    Assert.That(second.ResponseCode,           Is.EqualTo(DNSResponseCodes.Refused));
                    Assert.That(node.Metrics.DSOSubscribesRefused, Is.GreaterThanOrEqualTo(1));
                });

            }

            // Runtime toggle off via console command persists to configuration.json and disables DSO on new connections.
            var toggleOut = String.Join('\n', await ConsoleOf(node, "dnsServer dso off"));
            Assert.That(toggleOut, Does.Contain("switched off"));

            var savedConfig = JObject.Parse(File.ReadAllText(Path.Combine(dir, WWCPConfigFile.DefaultFileName)));
            Assert.That(savedConfig[DNSServerSettings.SectionName]!["dso"]!["enabled"]!.Value<Boolean>(), Is.False);

            await using (var tcpAfter  = TCPClientOf(node))
            await using (var pushAfter = new DNSPushClient(tcpAfter))
            {
                var afterOff = await pushAfter.SubscribeAsync(DNSServiceName.Parse("a.example.org."), DNSResourceRecordTypes.A);
                Assert.That(afterOff.State, Is.Not.EqualTo(DNSPushSubscriptionStates.Subscribed));
            }

        }

        #endregion

    }

}
