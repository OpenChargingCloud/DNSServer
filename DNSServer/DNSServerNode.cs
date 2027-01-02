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

using IPAddress = System.Net.IPAddress;
using IPEndPoint = System.Net.IPEndPoint;
using System.Net.Sockets;
using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography.X509Certificates;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.TCP;
using org.GraphDefined.Vanaheimr.Norn.NTS;

using cloud.charging.open.protocols.WWCP.Node;
using cloud.charging.open.protocols.WWCP.Node.Web;
using cloud.charging.open.protocols.WWCP.Node.Logging;
using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;
using cloud.charging.open.protocols.WWCP.Node.Systemd;

using cloud.charging.open.DNSServer.CommandLine;
using cloud.charging.open.DNSServer.SecureShell;

// Inside cloud.charging.open.DNSServer the bare name DNSServer is this
// namespace, so Hermod's server goes by another one.
using HermodDNSServer = org.GraphDefined.Vanaheimr.Hermod.DNS.DNSServer;

// Norn has a SystemdSockets of its own, for its NTS server; the sockets this
// node is handed are the node's.
using SystemdSockets  = cloud.charging.open.protocols.WWCP.Node.Systemd.SystemdSockets;

#endregion

namespace cloud.charging.open.DNSServer
{

    /// <summary>
    /// One name server for a local network: a WWCP node that answers DNS over
    /// UDP and TCP - and over SSH, to the machines it lets in there - with the
    /// records it was given in its web interface, at its command line, over
    /// SSH, or in the "dnsServer" section of its configuration file.
    /// </summary>
    /// <remarks>
    /// <para>
    /// What is this kind's own is the name server: Hermod's DNS server, asked
    /// with an authoritative request handler that looks up in the records (see
    /// <see cref="ResourceRecords"/>), which are written back to the
    /// configuration file whenever they change.
    /// </para>
    /// <para>
    /// DNS over SSH is the subsystem "dns@open.charging.cloud" of the node's
    /// SSH server, which carries DNS over TCP unchanged: a charging station
    /// that runs OCPP over SSH resolves its names over the connection it has
    /// anyway, against the host key it pins for OCPP. It is served to the DNS
    /// clients of the section - machines that sign in with their own keys and
    /// get nothing else - and to every account allowed to run "dnsquery" (see
    /// <see cref="DNSClientSSHSignIns"/>).
    /// </para>
    /// <para>
    /// What every program of this family has - the sign-in, the name servers
    /// it asks itself, the time servers, the certificate store, the SSH server
    /// with its command line, and the log - is the node below.
    /// </para>
    /// </remarks>
    public partial class DNSServerNode : WWCPNode
    {

        #region Data

        /// <summary>
        /// The TCP port the web interface listens on, unless another is given.
        /// </summary>
        /// <remarks>
        /// Beside the PKI's 2360 and the NTS server's 2361, and clear of
        /// everything else of the family, so that it can run on the same bench
        /// as everything it names. Its SSH server is then on 22362.
        /// </remarks>
        public static new readonly  IPPort    DefaultHTTPPort   = IPPort.Parse(2362);

        /// <summary>
        /// What kind of node a DNS server is.
        /// </summary>
        /// <remarks>
        /// "DNSServer" as the organization its accounts are in - which a first
        /// start writes into the accounts file and every start after it reads
        /// back, so it is the one that must never change.
        /// </remarks>
        public static readonly      NodeKind  DNSServerKind     = new (
                                                                      Name:           "DNS server",
                                                                      Tag:            "dnsserver",
                                                                      Product:        "DNSServer",
                                                                      Organization:   "DNSServer",
                                                                      LogFilePrefix:  "dnsserver"
                                                                  );

        /// <summary>
        /// The listener names of DNS over TLS and DNS over HTTPS in the node's
        /// certificate store.
        /// </summary>
        public const                String    DoTListener       = "dot";
        public const                String    DoHListener       = "doh";

        /// <summary>
        /// The kinds of certificate the node's store keeps: the four of TLS -
        /// the roots and certificates the name and time servers this node asks
        /// itself are held to - and the TLS server identities presented on the
        /// web interface, DNS over TLS and DNS over HTTPS.
        /// </summary>
        public static readonly      IReadOnlyList<CertificateKind>  CertificateKinds         = [
                                                                                                   .. CertificateKindExtensions.TLS,
                                                                                                   CertificateKind.TLSServerIdentity
                                                                                               ];

        /// <summary>
        /// The kinds of certificate this node can create signing requests for.
        /// </summary>
        public static readonly      IReadOnlyList<CertificateKind>  CertificateRequestKinds  = [
                                                                                                   CertificateKind.TLSIdentity,
                                                                                                   CertificateKind.TLSServerIdentity
                                                                                               ];

        /// <summary>
        /// The server listeners TLS server identities may be assigned to.
        /// </summary>
        public static readonly      IReadOnlyList<String>           CertificateListeners     = [
                                                                                                   DoTListener,
                                                                                                   DoHListener,
                                                                                                   WebServerCertificate.Listener
                                                                                               ];

        /// <summary>
        /// The port DNS over UDP listens on, as a start that cannot have it says.
        /// </summary>
        public static readonly      NodePort  DNSUDPPort        = new ("DNS over UDP");

        /// <summary>
        /// The port DNS over TCP listens on, as a start that cannot have it says.
        /// </summary>
        public static readonly      NodePort  DNSTCPPort        = new ("DNS over TCP");

        /// <summary>
        /// The port DNS over TLS listens on, as a start that cannot have it says.
        /// </summary>
        public static readonly      NodePort  DNSDOTPort        = new ("DNS over TLS");

        /// <summary>
        /// The port DNS over HTTPS listens on, as a start that cannot have it says.
        /// </summary>
        public static readonly      NodePort  DNSDOHPort        = new ("DNS over HTTPS");

        /// <summary>
        /// The manifest resource prefix of the embedded web interface (see the
        /// EmbedFrontend target of DNSServer.csproj).
        /// </summary>
        public const                String    HTTPRoot          = "cloud.charging.open.DNSServer.HTTPRoot.";

        private readonly Lock                                               settingsGate        = new ();
        private readonly Lock                                               pushSubGate         = new ();
        private readonly SemaphoreSlim                                      serverLifecycleGate = new (1, 1);
        private readonly ConcurrentDictionary<String, DNSClientActivity>    sshActivity         = new (StringComparer.Ordinal);
        private readonly List<(DNSPushSubscriptionInfo Info, DateTimeOffset Since)> activePushSubscriptions = [];

        private Int64                    requestsReceived;
        private Int64                    responsesSent;
        private Boolean                  dnsOverSSHServed;
        private volatile IDNSRequestHandler  queryHandler;
        private EncryptedDNSCertificate  dotCertificate;
        private EncryptedDNSCertificate  dohCertificate;
        private DNSPushWatcher?          serverPushWatcher;
        private DNSPushProxy?            serverPushProxy;

        #endregion

        #region Properties

        /// <summary>
        /// What the "dnsServer" section and the switches of this start said.
        /// </summary>
        public DNSServerSettings  Settings     { get; private set; }

        /// <summary>
        /// The UDP sockets a service manager bound for DNS - systemd, from a
        /// .socket unit -, answered on instead of what "port" and "listen"
        /// say; none where DNS binds its own.
        /// </summary>
        public IReadOnlyList<Socket>  InheritedUDPSockets  { get; } = [];

        /// <summary>
        /// The TCP sockets a service manager bound for DNS, accepted on
        /// instead of what "port" and "listen" say; none where DNS binds its
        /// own.
        /// </summary>
        public IReadOnlyList<Socket>  InheritedTCPSockets  { get; } = [];

        /// <summary>
        /// Whether DNS answers on sockets systemd handed over,
        /// rather than on its own.
        /// </summary>
        public Boolean            SocketsInherited
            => InheritedUDPSockets.Count + InheritedTCPSockets.Count > 0;

        /// <summary>
        /// Persistent on-disk store for per-zone DNSSEC private signing keys.
        /// </summary>
        public DNSSECKeyStore     DNSSECKeys   { get; }

        /// <summary>
        /// Periodic background worker that refreshes DNSSEC signatures before expiry.
        /// </summary>
        public DNSSECResigner     Resigner     { get; }

        /// <summary>
        /// The records answered with.
        /// </summary>
        public ResourceRecords    Records      { get; }

        /// <summary>
        /// The JSON API.
        /// </summary>
        public DNSServerHTTPAPI   API          { get; }

        /// <summary>
        /// Hermod's DNS server, which answers.
        /// </summary>
        public HermodDNSServer    Server       { get; private set; }

        /// <summary>
        /// Whether unicast queries for link-local names (.local.) are answered
        /// from the server's zones and records (RFC 6762 §22.1).
        /// </summary>
        public Boolean            ServeLinkLocal
            => Settings.ServeLinkLocal;

        /// <summary>
        /// The zone transfers - AXFR and IXFR - to the secondaries of the zones.
        /// </summary>
        public ZoneTransfers      Transfers    { get; }

        /// <summary>
        /// What tells the secondaries of a zone of its new serial (NOTIFY).
        /// </summary>
        public ZoneNotifier       Notifier     { get; }

        /// <summary>
        /// Pulls secondary zones from their configured primaries (SOA refresh,
        /// single- or multi-message AXFR, and incoming NOTIFY handling).
        /// </summary>
        public ZoneSynchronizer   Synchronizer { get; }

        /// <summary>
        /// Per-prefix UDP Response Rate Limiter (RRL).
        /// </summary>
        public DNSRateLimiter     RateLimiter  { get; }

        /// <summary>
        /// Detailed lock-free DNS server metrics by transport, query type,
        /// response code, answering mode and rate limiting.
        /// </summary>
        public DNSMetrics         Metrics      { get; }

        /// <summary>
        /// The upstream DNS Push proxy watching external names for subscribers
        /// when <c>dso.pushProxy</c> is enabled, or null.
        /// </summary>
        public DNSPushProxy?      ServerPushProxy
            => serverPushProxy;

        /// <summary>
        /// Currently active DNS Push Notifications (RFC 8765) subscriptions
        /// across all established DSO sessions.
        /// </summary>
        public IReadOnlyList<(DNSPushSubscriptionInfo Info, DateTimeOffset Since)> ActivePushSubscriptions
        {
            get
            {
                lock (pushSubGate)
                    return [ .. activePushSubscriptions ];
            }
        }

        /// <summary>
        /// The machines that may ask over SSH.
        /// </summary>
        public DNSClientSSHSignIns  SSHClients  { get; }

        /// <summary>
        /// Whether DNS is answered over SSH now: switched on in the section, and
        /// the node's SSH server running.
        /// </summary>
        public Boolean            DNSOverSSH
            => dnsOverSSHServed && SSHEnabled;

        /// <summary>
        /// What each login asked over SSH since the start, by its name: the DNS
        /// clients, and the accounts allowed to run "dnsquery".
        /// </summary>
        public IReadOnlyDictionary<String, DNSClientActivity>  SSHActivity
            => sshActivity;

        /// <summary>
        /// Where DNS over UDP listens now, or null while it does not.
        /// </summary>
        public IPSocket?          UDPSocket
            => Server.ActiveUDPUnicastSocket;

        /// <summary>
        /// Where DNS over TCP listens now, or null while it does not.
        /// </summary>
        public IPSocket?          TCPSocket
            => Server.ActiveTCPUnicastSocket;

        /// <summary>
        /// Where DNS over TLS (DoT) listens now, or null while it does not.
        /// </summary>
        public IPSocket?          TLSSocket
            => Server.ActiveTLSUnicastSocket;

        /// <summary>
        /// Where DNS over HTTPS (DoH) listens now, or null while it does not.
        /// </summary>
        public IPSocket?          DoHSocket
            => Server.ActiveHTTP2UnicastSocket ?? Server.ActiveHTTPSUnicastSocket;

        /// <summary>
        /// Where an additional HTTP/1.1-only DoH listener listens beside the
        /// HTTP/2 listener, or null when none is active.
        /// </summary>
        public IPSocket?          DoHHTTP1Socket
            => Server.ActiveHTTP2UnicastSocket is not null
                   ? Server.ActiveHTTPSUnicastSocket
                   : null;

        /// <summary>
        /// Whether DNS is answered now.
        /// </summary>
        public Boolean            IsServing
            => Server.IsRunning;

        /// <summary>
        /// How many DNS requests arrived since the start.
        /// </summary>
        public Int64              RequestsReceived
            => Interlocked.Read(ref requestsReceived);

        /// <summary>
        /// How many DNS responses were sent since the start.
        /// </summary>
        public Int64              ResponsesSent
            => Interlocked.Read(ref responsesSent);

        #endregion

        #region Constructor(s)

        /// <summary>
        /// One DNS server, with its web interface and its command line over SSH.
        /// </summary>
        /// <param name="HTTPHostname">The address the web interface listens on; 127.0.0.1 by default.</param>
        /// <param name="HTTPPort">The TCP port it listens on; <see cref="DefaultHTTPPort"/> by default.</param>
        /// <param name="HTTPServer">An HTTP server to register within, or null to make one.</param>
        /// <param name="BasePath">What everything of this node sits below; the root by default.</param>
        /// <param name="HTTPRootPath">Where the JSON API sits; "/api" below <paramref name="BasePath"/> by default.</param>
        /// <param name="ExtAPI">An HTTPExt API to sign in against, or null for one of this node's own.</param>
        /// <param name="AccountsPath">The directory the accounts live in between starts.</param>
        /// <param name="ConfigFile">Where the configuration - and with it the records - lives between starts.</param>
        /// <param name="DNSClient">How this node resolves names itself, or null to make a client.</param>
        /// <param name="NTSClient">Where the node reads the time for its own check, or null to make a client.</param>
        /// <param name="Frontend">Where the web interface comes from, or null for the embedded bundle.</param>
        /// <param name="CertificatesPath">The directory the node's certificate store lives in between starts.</param>
        /// <param name="Log">Where everything that happens is written, or null to make a log.</param>
        /// <param name="LogToConsole">Whether the log is also written to the console.</param>
        /// <param name="ConsoleLogLevel">How much of it reaches the console.</param>
        /// <param name="LogPath">The directory the log files are written to, or null to write none.</param>
        /// <param name="BridgeDebugLog">Whether what the libraries below write with DebugX is picked up.</param>
        /// <param name="SSH">What the program says about the SSH server.</param>
        /// <param name="Web">What the program says of HTTPS and of the reverse proxies in front.</param>
        /// <param name="CommandLine">What the switches of this start say over the "dnsServer" section, or null for nothing.</param>
        /// <param name="HandedOverSockets">The sockets systemd handed over - those of a .socket unit, SystemdSockets.Current by default; DNS answers on those of its port, UDP and TCP, instead of binding its own.</param>
        public DNSServerNode(org.GraphDefined.Vanaheimr.Hermod.IPAddress? HTTPHostname       = null,
                             IPPort?                                        HTTPPort           = null,
                             HTTPServer?                                    HTTPServer         = null,
                             HTTPPath?                                      BasePath           = null,
                             HTTPPath?                                      HTTPRootPath       = null,
                             HTTPExtAPI?                                    ExtAPI             = null,
                             String?                                        AccountsPath       = null,
                             WWCPConfigFile?                                ConfigFile         = null,
                             DNSClient?                                     DNSClient          = null,
                             NTSClient?                                     NTSClient          = null,
                             IStaticContentSource?                          Frontend           = null,
                             String?                                        CertificatesPath   = null,
                             EventLog?                                      Log                = null,
                             Boolean                                        LogToConsole       = true,
                             LogLevel                                       ConsoleLogLevel    = LogLevel.Info,
                             String?                                        LogPath            = null,
                             Boolean                                        BridgeDebugLog     = true,
                             SSHSettings?                                   SSH                = null,
                             WebConfiguration?                              Web                = null,
                             Func<DNSServerSettings, DNSServerSettings>?    CommandLine        = null,
                             SystemdSockets?                                HandedOverSockets  = null)

            : base(Kind:                  DNSServerKind,
                   Version:               typeof(DNSServerNode).Assembly.GetName().Version?.ToString(3) ?? "0.0.0",
                   HTTPPort:              HTTPPort ?? DefaultHTTPPort,
                   HTTPHostname:          HTTPHostname,
                   HTTPServer:            HTTPServer,
                   BasePath:              BasePath,
                   HTTPRootPath:          HTTPRootPath,
                   ExtAPI:                ExtAPI,
                   AccountsPath:          AccountsPath,
                   Resources:             DNSServerAccess.Resources,
                   RoleDefinitions:       DNSServerAccess.Roles,
                   ConfigFile:            ConfigFile,
                   DNSClient:             DNSClient,
                   NTSClient:             NTSClient,
                   Frontend:              Frontend ?? new EmbeddedContentSource(HTTPRoot, typeof(DNSServerNode).Assembly),
                   CertificatesPath:         CertificatesPath,
                   CertificateKinds:         CertificateKinds,
                   CertificateListeners:     CertificateListeners,
                   CertificateRequestKinds:  CertificateRequestKinds,
                   Log:                      Log,
                   LogToConsole:          LogToConsole,
                   ConsoleLogLevel:       ConsoleLogLevel,
                   LogPath:               LogPath,
                   BridgeDebugLog:        BridgeDebugLog,
                   SSH:                   SSH,
                   Web:                   Web)

        {

            #region The "dnsServer" section, and what the switches say over it

            if (!DNSServerSettings.TryParse(ConfigurationDocument[DNSServerSettings.SectionName], out var settings, out var settingsError))
                throw new InvalidOperationException($"'{this.ConfigFile.Path}': {settingsError} Repair or remove '{this.ConfigFile.Path}' and start again.");

            this.Settings = CommandLine is not null
                                ? CommandLine(settings)
                                : settings;

            #endregion

            #region The sockets systemd handed over for DNS

            if (HandedOverSockets is not null)
                this.HandedOverSockets = HandedOverSockets;

            // By the port, as every listener of a node takes its socket: the
            // port is what the configuration and the banner say. Every socket
            // of it, one for each family the .socket unit binds on a socket of
            // its own. Switched off is switched off, socket or not: --no-udp
            // takes none for UDP, and the node says it was left untaken.
            if (Settings.Port != IPPort.Zero)
            {

                if (Settings.UDP)
                    this.InheritedUDPSockets = HandedOverSocketsFor(Settings.Port, SocketType.Dgram,  "DNS over UDP");

                if (Settings.TCP)
                    this.InheritedTCPSockets = HandedOverSocketsFor(Settings.Port, SocketType.Stream, "DNS over TCP");

                if (SocketsInherited && Settings.Listen is not IPvXAddress)
                    this.Log.Notice($"\"listen\" of the \"{DNSServerSettings.SectionName}\" section and --listen are not used: the .socket unit says " +
                                     "where DNS listens.",
                                    "dnsserver", "systemd");

            }

            #endregion

            #region The records

            if (!ResourceRecords.TryParse(Settings.Records, Settings.DefaultTTL, out var records, out var recordsError))
                throw new InvalidOperationException($"'{this.ConfigFile.Path}': \"records\" of the \"{DNSServerSettings.SectionName}\" section: {recordsError} " +
                                                    $"Repair or remove the record and start again.");

            var configDirectory = Path.GetDirectoryName(Path.GetFullPath(this.ConfigFile.Path)) ?? Environment.CurrentDirectory;
            var dnssecDirectory = String.IsNullOrWhiteSpace(Settings.DNSSECKeysDirectory)
                                      ? Path.Combine(configDirectory, "dnssec")
                                      : Path.IsPathRooted(Settings.DNSSECKeysDirectory)
                                            ? Settings.DNSSECKeysDirectory
                                            : Path.Combine(configDirectory, Settings.DNSSECKeysDirectory);

            this.DNSSECKeys = new DNSSECKeyStore(dnssecDirectory, Settings.DefaultTTL);

            this.Records = new ResourceRecords(Settings.DefaultTTL, WriteRecords, KeyStore: this.DNSSECKeys) {
                               ForwardUnheldNames = Settings.Forward.Enabled
                           };

            if (!this.Records.TryLoad(records, Settings.Zones, out var zonesError))
                throw new InvalidOperationException($"'{this.ConfigFile.Path}': \"zones\" of the \"{DNSServerSettings.SectionName}\" section: {zonesError}");

            this.Log.Info($"The name server answers with {records.Count} record(s) of the \"{DNSServerSettings.SectionName}\" section" +
                          (Settings.Zones.Count > 0
                               ? $", and is authoritative for {Settings.Zones.Count} zone(s): {String.Join(", ", Settings.Zones.Select(zone => zone.Name.FullName))}"
                               : "."),
                          "dnsserver");

            if (!Settings.ServeLinkLocal &&
                (records.Any(record => SpecialUseNames.IsLinkLocal(record.DomainName)) ||
                 Settings.Zones.Any(zone => SpecialUseNames.IsLinkLocal(DNSServiceName.Parse(zone.Name.FullName)))))
            {
                this.Log.Warning("The records or zones hold link-local names (.local. or link-local reverse domains), which unicast queries answer " +
                                 "with NXDOMAIN (RFC 6762 §22.1) while \"serveLinkLocal\" (--serve-link-local, or 'dnsServer linkLocal on') is off.",
                                 "dnsserver");
            }

            #endregion

            #region The name server

            ValidateEncryptedDNSPorts(Settings);

            this.dotCertificate  = MakeCertificate(Settings.DoT.EffectiveCertificate, DoTListener, "DNS over TLS");
            this.dohCertificate  = MakeCertificate(Settings.DoH.EffectiveCertificate, DoHListener, "DNS over HTTPS");

            this.Metrics         = new DNSMetrics();

            this.queryHandler    = BuildQueryHandler(Settings);

            // Rate limiter -> zone transfers & incoming NOTIFY -> authoritative
            // zones/records (and upstream when forwarding is switched on).
            this.Transfers       = new ZoneTransfers(Records, new SwitchableDNSRequestHandler(() => queryHandler));
            this.Transfers.OnNotice         += (level, message) => this.Log.Log(level, message, "dnsserver", "transfer");
            this.Transfers.OnTransferServed += () => this.Metrics.RecordTransferServed();
            this.Transfers.OnNotifyReceived += () => this.Metrics.RecordNotifyReceived();

            this.RateLimiter     = new DNSRateLimiter(Transfers, () => Settings.RateLimit);
            this.RateLimiter.OnThrottled    += slipped => this.Metrics.RecordRateLimited(slipped);

            this.Notifier        = new ZoneNotifier(Settings.DefaultTTL);
            this.Notifier.OnNotice          += (level, message) => this.Log.Log(level, message, "dnsserver", "notify");

            this.Synchronizer    = new ZoneSynchronizer(Records, () => Settings.TSIGKeys);
            this.Synchronizer.OnNotice      += (level, message) => this.Log.Log(level, message, "dnsserver", "secondary");

            this.Resigner        = new DNSSECResigner(Records);
            this.Resigner.OnNotice          += (level, message) => this.Log.Log(level, message, "dnsserver", "dnssec");

            this.Transfers.OnSecondaryNotified += (zone, sender, hintedSerial) => {
                if (IsServing)
                    this.Synchronizer.NotifyReceived(zone, sender, hintedSerial);
            };

            this.Records.OnCommitted += (before, after) => {
                if (IsServing)
                {
                    Notifier.Changed(before, after);
                    Synchronizer.ZonesChanged(before, after);
                }
            };

            this.Server          = CreateServer(Settings, dotCertificate, dohCertificate);

            this.ListenerCertificates.OnShownChanged += (listener, _, _) => {

                var name = listener.ToString();

                if ((name == DoTListener && Settings.DoT.Enabled && dotCertificate.Source.IsStore) ||
                    (name == DoHListener && Settings.DoH.Enabled && dohCertificate.Source.IsStore))
                {
                    _ = ReloadServerOnCertificateChangeAsync();
                }

            };

            #endregion

            #region The JSON API

            this.API = new DNSServerHTTPAPI(
                           HTTPServer:  this.HTTPServer,
                           Node:        this,
                           ExtAPI:      this.ExtAPI,
                           Log:         this.Log,
                           APIPath:     this.HTTPRootPath,
                           Version:     Version
                       );

            #endregion

            #region DNS over SSH: the subsystem, and the machines let in for it

            this.SSHClients = new DNSClientSSHSignIns(
                                  Settings.SSHClients,
                                  HermodDNSServer.SSHSubsystemName,
                                  () => DNSOverSSH
                              );

            this.SSHClients.OnNotice += (level, message) => this.Log.Log(level, message, "dnsserver", "ssh", "auth");

            AddSSHSignIns(SSHClients);

            if (Settings.SSHEnabled)
                ServeDNSOverSSH();

            #endregion

            #region What somebody signed in over SSH gets

            // The DNS server's command line, with its commands beside the
            // node's - whichever program runs this DNS server, and not only
            // DNSServerCLI. Before the node starts, as the node asks.
            CommandLines = (terminal, caller) => new DNSServerCLI(this, terminal, caller);

            #endregion

        }

        #endregion


        #region (private) ServeDNSOverSSH() / StopServingDNSOverSSH()

        /// <summary>
        /// DNS on the node's SSH server, answered by the name server that
        /// answers over UDP and TCP - with the same records and zones.
        /// </summary>
        private void ServeDNSOverSSH()
        {

            if (dnsOverSSHServed)
                return;

            AddSSHSubsystem(new SSHSubsystem(
                                HermodDNSServer.SSHSubsystemName,
                                DNSOverSSHLabel,
                                (context, cancellationToken) => Server.ServeSSHSubsystemAsync(context, cancellationToken),
                                Permission.Run(DNSServerAccess.Query)
                            ));

            dnsOverSSHServed = true;

        }

        private void StopServingDNSOverSSH()
        {

            if (!dnsOverSSHServed)
                return;

            dnsOverSSHServed = false;

            RemoveSSHSubsystem(HermodDNSServer.SSHSubsystemName);

        }

        #endregion

        #region TrySetSSHClients(Clients, out Error, By = null) / TryUpdateSSHClients(...)

        /// <summary>
        /// The machines that may ask over SSH from now on - kept in the "ssh"
        /// of the "dnsServer" section.
        /// </summary>
        public Boolean TrySetSSHClients(IEnumerable<DNSClientEntry>       Clients,
                                        [NotNullWhen(false)] out String?  Error,
                                        String?                           By = null)
        {

            var clients = Clients.ToArray();

            lock (settingsGate)
            {

                var updated = Settings with { SSHClients = clients };

                if (!ConfigFile.TryMergeSection(DNSServerSettings.SectionName,
                                                new JObject(new JProperty("ssh", updated.SSHToJSON())),
                                                out Error))
                    return false;

                Settings = updated;
                SSHClients.Set(clients);

            }

            // Whoever is no longer let in is ended now rather than at the next check.
            RecheckSSHSessions();

            if (!String.IsNullOrWhiteSpace(By))
                Log.Notice($"'{By}' set the DNS clients that may ask over SSH: {(clients.Length == 0 ? "none" : String.Join(", ", clients.Select(client => client.Name)))}.",
                           "dnsserver", "ssh", "auth");

            return true;

        }

        /// <summary>
        /// Atomically reads, validates and updates the DNS SSH clients list
        /// under the settings lock so concurrent CLI and HTTP edits do not
        /// overwrite one another.
        /// </summary>
        public Boolean TryUpdateSSHClients(Func<List<DNSClientEntry>, (Boolean Changed, String Message)>  Mutate,
                                           String?                                                        By,
                                           out String                                                     Message)
        {

            Boolean changed;
            String  said;

            lock (settingsGate)
            {

                var clients = Settings.SSHClients.ToList();
                (changed, said) = Mutate(clients);

                if (!changed)
                {
                    Message = said;
                    return false;
                }

                var updated = Settings with { SSHClients = clients };

                if (!ConfigFile.TryMergeSection(DNSServerSettings.SectionName,
                                                new JObject(new JProperty("ssh", updated.SSHToJSON())),
                                                out var notSaved))
                {
                    Message = $"Not saved: {notSaved}";
                    return false;
                }

                Settings = updated;
                SSHClients.Set(clients);

            }

            RecheckSSHSessions();

            Log.Notice(String.IsNullOrWhiteSpace(By) ? said : $"{said} ({By})",
                       "dnsserver", "ssh", "auth");

            Message = said;
            return true;

        }

        #endregion

        #region TrySetSSHEnabled(Enabled, out Error, By = null)

        /// <summary>
        /// Answer DNS over SSH from now on, or not - kept in the "ssh" of the
        /// "dnsServer" section.
        /// </summary>
        public Boolean TrySetSSHEnabled(Boolean                           Enabled,
                                        [NotNullWhen(false)] out String?  Error,
                                        String?                           By = null)
        {

            lock (settingsGate)
            {

                var updated = Settings with { SSHEnabled = Enabled };

                if (!ConfigFile.TryMergeSection(DNSServerSettings.SectionName,
                                                new JObject(new JProperty("ssh", updated.SSHToJSON())),
                                                out Error))
                    return false;

                Settings = updated;

                if (Enabled)
                    ServeDNSOverSSH();
                else
                    StopServingDNSOverSSH();

            }

            Log.Notice($"DNS over SSH is switched {(Enabled ? "on" : "off")}.{(String.IsNullOrWhiteSpace(By) ? "" : $" ({By})")}",
                       "dnsserver", "ssh");

            return true;

        }

        #endregion

        #region TrySetForward(...) / TrySetServeLinkLocal(...) / TrySetEncryptedDNSAsync(...)

        /// <summary>
        /// Switches upstream DNS forwarding (split-horizon DNS) on or off, or
        /// changes its upstream query timeout, at runtime and in the
        /// configuration file.
        /// </summary>
        public Boolean TrySetForward(Boolean?                          Enabled,
                                     TimeSpan?                         Timeout,
                                     Boolean                           ClearTimeout,
                                     String?                           By,
                                     [NotNullWhen(false)] out String?  Error)
        {

            DNSForwardSettings updatedForward;

            lock (settingsGate)
            {

                updatedForward = new DNSForwardSettings(
                                     Enabled:  Enabled ?? Settings.Forward.Enabled,
                                     Timeout:  ClearTimeout
                                                   ? null
                                                   : Timeout ?? Settings.Forward.Timeout
                                 );

                var updated = Settings with { Forward = updatedForward };

                if (!ConfigFile.TryMergeSection(DNSServerSettings.SectionName,
                                                new JObject(new JProperty("forward", updatedForward.ToJSON())),
                                                out Error))
                    return false;

                Settings                    = updated;
                Records.ForwardUnheldNames  = updatedForward.Enabled;
                queryHandler                = BuildQueryHandler(updated);

            }

            Log.Notice($"Upstream DNS forwarding is {(updatedForward.Enabled
                                                         ? $"switched on{(updatedForward.Timeout is TimeSpan t ? $" (timeout {(Int64) t.TotalSeconds} s)" : "")}"
                                                         : "switched off")}.{(String.IsNullOrWhiteSpace(By) ? "" : $" ({By})")}",
                       "dnsserver", "forward");

            return true;

        }

        /// <summary>
        /// Switches unicast serving of link-local names (.local., RFC 6762 §22.1)
        /// on or off at runtime and in the configuration file.
        /// </summary>
        public Boolean TrySetServeLinkLocal(Boolean                           Enabled,
                                            String?                           By,
                                            [NotNullWhen(false)] out String?  Error)
        {

            lock (settingsGate)
            {

                var updated = Settings with { ServeLinkLocal = Enabled };

                if (!ConfigFile.TryMergeSection(DNSServerSettings.SectionName,
                                                new JObject(new JProperty("serveLinkLocal", Enabled)),
                                                out Error))
                    return false;

                Settings      = updated;
                queryHandler  = BuildQueryHandler(updated);

            }

            Log.Notice($"Unicast serving of link-local names (.local.) is switched {(Enabled ? "on" : "off")}.{(String.IsNullOrWhiteSpace(By) ? "" : $" ({By})")}",
                       "dnsserver");

            return true;

        }

        /// <summary>
        /// Updates UDP Response Rate Limiting (RRL) and/or TCP/DoT stream
        /// concurrency limits at runtime and in the configuration file.
        /// </summary>
        public Boolean TrySetRateLimit(DNSRateLimitSettings              NextRateLimit,
                                       String?                           By,
                                       [NotNullWhen(false)] out String?  Error)
        {

            lock (settingsGate)
            {

                var updated = Settings with { RateLimit = NextRateLimit };

                if (!ConfigFile.TryMergeSection(DNSServerSettings.SectionName,
                                                new JObject(new JProperty("rateLimit", NextRateLimit.ToJSON())),
                                                out Error))
                    return false;

                Settings = updated;
                Server.Options.MaxConcurrentStreams = NextRateLimit.MaxTCPConnections;

            }

            Log.Notice($"DNS rate limiting is {(NextRateLimit.Enabled
                                                    ? $"switched on ({NextRateLimit.ResponsesPerSecond}/s per /{NextRateLimit.IPv4PrefixLength} or /{NextRateLimit.IPv6PrefixLength} prefix, slip {NextRateLimit.Slip})"
                                                    : "switched off")}, max TCP/DoT connections {(NextRateLimit.MaxTCPConnections == 0 ? "unlimited" : NextRateLimit.MaxTCPConnections)}.{(String.IsNullOrWhiteSpace(By) ? "" : $" ({By})")}",
                       "dnsserver", "ratelimit");

            return true;

        }

        /// <summary>
        /// Updates DNS over TLS (DoT) and/or DNS over HTTPS (DoH) settings,
        /// writes them to the configuration file, and restarts the listeners if
        /// the server is running.
        /// </summary>
        public async Task<(Boolean Changed, String? Error)> TrySetEncryptedDNSAsync(DNSDoTSettings?  DoT,
                                                                                    DNSDoHSettings?  DoH,
                                                                                    String?          By)
        {

            await serverLifecycleGate.WaitAsync().ConfigureAwait(false);

            try
            {

                var previous = Settings;
                var updated  = previous with {
                                   DoT = DoT ?? previous.DoT,
                                   DoH = DoH ?? previous.DoH
                               };

                try
                {
                    ValidateEncryptedDNSPorts(updated);
                }
                catch (InvalidOperationException problem)
                {
                    return (false, problem.Message);
                }

                var nextDoTCert = DoT is not null && DoT.EffectiveCertificate != dotCertificate.Source.Beside(ConfigFile.Path)
                                      ? MakeCertificate(updated.DoT.EffectiveCertificate, DoTListener, "DNS over TLS")
                                      : dotCertificate;

                var nextDoHCert = DoH is not null && DoH.EffectiveCertificate != dohCertificate.Source.Beside(ConfigFile.Path)
                                      ? MakeCertificate(updated.DoH.EffectiveCertificate, DoHListener, "DNS over HTTPS")
                                      : dohCertificate;

                // Probe any newly bound encrypted ports before touching the
                // configuration file or stopping the running listeners.
                if (IsServing)
                {
                    try
                    {

                        if (updated.DoT.Enabled &&
                            nextDoTCert.Current is not null &&
                            updated.DoT.EffectivePort != IPPort.Zero &&
                            TLSSocket?.Port != updated.DoT.EffectivePort)
                        {
                            foreach (var address in ListenAddresses(updated.Listen))
                                Probe(address, SocketType.Stream, ProtocolType.Tcp, updated.DoT.EffectivePort, DNSDOTPort);
                        }

                        if (updated.DoH.Enabled &&
                            nextDoHCert.Current is not null)
                        {

                            if (updated.DoH.EffectivePort != IPPort.Zero &&
                                DoHSocket?.Port != updated.DoH.EffectivePort)
                            {
                                foreach (var address in ListenAddresses(updated.Listen))
                                    Probe(address, SocketType.Stream, ProtocolType.Tcp, updated.DoH.EffectivePort, DNSDOHPort);
                            }

                            if (updated.DoH.HTTP2 &&
                                updated.DoH.HTTP1Port is IPPort h1Port &&
                                h1Port != IPPort.Zero &&
                                DoHHTTP1Socket?.Port != h1Port)
                            {
                                foreach (var address in ListenAddresses(updated.Listen))
                                    Probe(address, SocketType.Stream, ProtocolType.Tcp, h1Port, DNSDOHPort);
                            }

                        }

                    }
                    catch (PortUnavailableException problem)
                    {
                        return (false, $"{problem.Whose.Name} port {problem.Port} cannot be bound: {problem.InnerException?.Message ?? problem.Message}");
                    }
                }

                lock (settingsGate)
                {

                    var patch = new JObject();

                    if (DoT is not null)
                        patch.Add(new JProperty("dot", updated.DoT.ToJSON()));

                    if (DoH is not null)
                        patch.Add(new JProperty("doh", updated.DoH.ToJSON()));

                    if (patch.Count > 0 &&
                        !ConfigFile.TryMergeSection(DNSServerSettings.SectionName, patch, out var notSaved))
                    {
                        return (false, notSaved);
                    }

                    Settings       = updated;
                    dotCertificate = nextDoTCert;
                    dohCertificate = nextDoHCert;

                }

                var wasRunning = Server.IsRunning;

                if (wasRunning)
                    await Server.Stop().ConfigureAwait(false);

                Server = CreateServer(Settings, dotCertificate, dohCertificate);

                if (wasRunning)
                {
                    await Server.Start().ConfigureAwait(false);
                    LogEncryptedListeners();
                }

                if (DoT is not null)
                    Log.Notice($"DNS over TLS (DoT) is {(updated.DoT.Enabled ? $"switched on (port {TLSSocket?.Port ?? updated.DoT.EffectivePort})" : "switched off")}.{(String.IsNullOrWhiteSpace(By) ? "" : $" ({By})")}",
                               "dnsserver", "dot", "tls");

                if (DoH is not null)
                    Log.Notice($"DNS over HTTPS (DoH) is {(updated.DoH.Enabled ? $"switched on (port {DoHSocket?.Port ?? updated.DoH.EffectivePort}, path {updated.DoH.EffectivePath})" : "switched off")}.{(String.IsNullOrWhiteSpace(By) ? "" : $" ({By})")}",
                               "dnsserver", "doh", "tls");

                return (true, null);

            }
            finally
            {
                serverLifecycleGate.Release();
            }

        }

        /// <summary>
        /// Updates DNS Stateful Operations (RFC 8490) and DNS Push Notifications
        /// (RFC 8765) settings at runtime, persists them to the configuration
        /// file, gracefully ends open DSO sessions with a Retry Delay, and
        /// restarts the DNS listeners with the new options.
        /// </summary>
        public async Task<(Boolean Changed, String? Error)> TrySetDSOAsync(DNSDSOSettings  DSO,
                                                                           String?         By)
        {

            await serverLifecycleGate.WaitAsync().ConfigureAwait(false);

            try
            {

                lock (settingsGate)
                {

                    var updated = Settings with { DSO = DSO };

                    if (!ConfigFile.TryMergeSection(DNSServerSettings.SectionName,
                                                    new JObject(new JProperty("dso", updated.DSO.ToJSON())),
                                                    out var notSaved))
                    {
                        return (false, notSaved);
                    }

                    Settings = updated;

                }

                var wasRunning = Server.IsRunning;

                if (wasRunning)
                    await Server.Stop().ConfigureAwait(false);

                lock (pushSubGate)
                    activePushSubscriptions.Clear();

                if (DSO.Enabled && DSO.Push && DSO.PushProxy)
                    EnsurePushProxy();
                else
                    await DisposePushProxyAsync().ConfigureAwait(false);

                Server = CreateServer(Settings, dotCertificate, dohCertificate);

                if (wasRunning)
                    await Server.Start().ConfigureAwait(false);

                Log.Notice($"DNS Stateful Operations (DSO) {(DSO.Enabled ? "enabled" : "disabled")}" +
                           (DSO.Enabled
                                ? $": DNS Push {(DSO.Push ? "on" : "off")}" +
                                  (DSO.Push ? $" (over TCP: {(DSO.PushOverTCP ? "on" : "off")}, proxy: {(DSO.PushProxy ? "on" : "off")}, max {(DSO.EffectiveMaxSubscriptionsPerClient?.ToString() ?? "unlimited")}/client)" : "")
                                : "") +
                           $".{(String.IsNullOrWhiteSpace(By) ? "" : $" ({By})")}",
                           "dnsserver", "dso", "push");

                return (true, null);

            }
            finally
            {
                serverLifecycleGate.Release();
            }

        }

        private void EnsurePushProxy()
        {

            if (serverPushProxy is not null)
                return;

            var watcher = new DNSPushWatcher(this.DNSClient);
            var proxy   = new DNSPushProxy(watcher);

            proxy.OnPassedOn += (_, _, name, type, changes, subscribers) => {
                Log.Info($"DNS Push proxy: {name.FullName.TrimEnd('.')} {type} changed upstream ({changes.Added.Count} added, {changes.Removed.Count} removed), pushed to {subscribers} subscriber(s).",
                         "dnsserver", "dso", "push");
                return Task.CompletedTask;
            };

            serverPushWatcher = watcher;
            serverPushProxy   = proxy;

        }

        private async Task DisposePushProxyAsync()
        {

            var proxy   = serverPushProxy;
            var watcher = serverPushWatcher;

            serverPushProxy   = null;
            serverPushWatcher = null;

            if (proxy is not null)
                await proxy.DisposeAsync().ConfigureAwait(false);

            if (watcher is not null)
                await watcher.DisposeAsync().ConfigureAwait(false);

        }

        private async Task ReloadServerOnCertificateChangeAsync()
        {

            await serverLifecycleGate.WaitAsync().ConfigureAwait(false);

            try
            {

                if (!Server.IsRunning)
                    return;

                await Server.Stop().ConfigureAwait(false);

                Server = CreateServer(Settings, dotCertificate, dohCertificate);

                await Server.Start().ConfigureAwait(false);

                LogEncryptedListeners();

            }
            catch (Exception e)
            {
                Log.Warning($"Could not reload encrypted DNS listeners after certificate change: {e.Message}", "dnsserver", "tls");
            }
            finally
            {
                serverLifecycleGate.Release();
            }

        }

        #endregion

        #region (private) BuildQueryHandler / CreateServer / ValidateEncryptedDNSPorts / MakeCertificate

        private sealed class SwitchableDNSRequestHandler(Func<IDNSRequestHandler> Current) : IDNSRequestHandler
        {

            public Task<DNSResponse?> ProcessDNSRequest(DNSPacket          Request,
                                                        CancellationToken  CancellationToken = default)

                => Current().ProcessDNSRequest(Request, CancellationToken);

        }

        private sealed class CountingForwardingHandler(IDNSRequestHandler  Authoritative,
                                                       IDNSRequestHandler  Forwarding,
                                                       DNSMetrics          Metrics) : IDNSRequestHandler
        {

            public async Task<DNSResponse?> ProcessDNSRequest(DNSPacket          Request,
                                                              CancellationToken  CancellationToken = default)
            {

                var local = await Authoritative.ProcessDNSRequest(Request, CancellationToken).ConfigureAwait(false);

                if (local is null || local.ResponseCode != DNSResponseCodes.Refused)
                    return local;

                var forwarded = await Forwarding.ProcessDNSRequest(Request, CancellationToken).ConfigureAwait(false);

                Metrics.RecordForwarded(forwarded is not null && forwarded.ResponseCode != DNSResponseCodes.ServerFailure);

                return forwarded;

            }

        }

        private IDNSRequestHandler BuildQueryHandler(DNSServerSettings CurrentSettings)
        {

            var authoritative = new AuthoritativeDNSRequestHandler(
                                    Records,
                                    RecursionAvailable:   CurrentSettings.Forward.Enabled,
                                    ServeLinkLocalNames:  CurrentSettings.ServeLinkLocal
                                );

            return CurrentSettings.Forward.Enabled
                       ? new CountingForwardingHandler(
                             authoritative,
                             new ForwardingDNSRequestHandler(
                                 () => this.DNSClient,
                                 null,
                                 CurrentSettings.Forward.Timeout
                             ),
                             Metrics
                         )
                       : authoritative;

        }

        private HermodDNSServer CreateServer(DNSServerSettings        CurrentSettings,
                                             EncryptedDNSCertificate  DoTCertificate,
                                             EncryptedDNSCertificate  DoHCertificate)
        {

            var dotCert = CurrentSettings.DoT.Enabled ? DoTCertificate.Current?.Certificate : null;
            var dohCert = CurrentSettings.DoH.Enabled ? DoHCertificate.Current?.Certificate : null;

            var enableHTTP2 = CurrentSettings.DoH.Enabled && CurrentSettings.DoH.HTTP2 && dohCert is not null;
            var enableHTTPS = CurrentSettings.DoH.Enabled && (!CurrentSettings.DoH.HTTP2 || CurrentSettings.DoH.HTTP1Port is not null) && dohCert is not null;
            var httpsPort   = CurrentSettings.DoH.HTTP2 && CurrentSettings.DoH.HTTP1Port is IPPort h1
                                  ? h1
                                  : CurrentSettings.DoH.EffectivePort;

            var server = new HermodDNSServer(
                             RateLimiter,
                             new DNSServerOptions {
                                 // With sockets from systemd, only on those: a port
                                 // of its own beside them would be a second server
                                 // nobody set up, on a port below 1024 it may not have.
                                 EnableUDPUnicast            = CurrentSettings.UDP && (!SocketsInherited || InheritedUDPSockets.Count > 0),
                                 EnableTCPUnicast            = CurrentSettings.TCP && (!SocketsInherited || InheritedTCPSockets.Count > 0),
                                 EnableUDPMulticast          = false,
                                 UDPUnicastSocket            = new IPSocket(CurrentSettings.Listen, CurrentSettings.Port),
                                 TCPUnicastSocket            = new IPSocket(CurrentSettings.Listen, CurrentSettings.Port),
                                 InheritedUDPUnicastSockets  = InheritedUDPSockets,
                                 InheritedTCPUnicastSockets  = InheritedTCPSockets,
                                 MaxConcurrentStreams        = CurrentSettings.RateLimit.MaxTCPConnections,

                                 EnableTLSUnicast            = CurrentSettings.DoT.Enabled && dotCert is not null,
                                 TLSUnicastSocket            = new IPSocket(CurrentSettings.Listen, CurrentSettings.DoT.EffectivePort),
                                 TLSServerCertificate        = dotCert,

                                 EnableHTTP2Unicast          = enableHTTP2,
                                 HTTP2UnicastSocket          = new IPSocket(CurrentSettings.Listen, CurrentSettings.DoH.EffectivePort),
                                 EnableHTTPSUnicast          = enableHTTPS,
                                 HTTPSUnicastSocket          = new IPSocket(CurrentSettings.Listen, httpsPort),
                                 HTTPSPath                   = CurrentSettings.DoH.EffectivePath,
                                 DoHServerCertificate        = dohCert,

                                 // Requests signed with them are verified, and their answers signed (RFC 8945).
                                 TSIGKeys                    = CurrentSettings.TSIGKeys,

                                 // DNS Stateful Operations (RFC 8490) and DNS Push Notifications (RFC 8765).
                                 EnableDSO                         = CurrentSettings.DSO.Enabled,
                                 DSOInactivityTimeout              = CurrentSettings.DSO.EffectiveInactivityTimeout,
                                 DSOKeepaliveInterval              = CurrentSettings.DSO.EffectiveKeepaliveInterval,
                                 EnableDNSPush                     = CurrentSettings.DSO.Enabled && CurrentSettings.DSO.Push,
                                 DNSPushOverTCP                    = CurrentSettings.DSO.PushOverTCP,
                                 DNSPushMaxQueuedChanges           = CurrentSettings.DSO.MaxQueuedChanges,
                                 DNSPushMaxSubscriptionsPerClient  = CurrentSettings.DSO.EffectiveMaxSubscriptionsPerClient,
                                 DNSPushZoneStore                  = Records,
                                 DNSPushProxy                      = CurrentSettings.DSO.Enabled && CurrentSettings.DSO.Push && CurrentSettings.DSO.PushProxy
                                                                         ? serverPushProxy
                                                                         : null
                             }
                         );

            server.OnDNSRequestReceived += (timestamp, _, serverType, request, _) => {

                Interlocked.Increment(ref requestsReceived);
                Metrics.RecordRequest(serverType, request);

                // Over SSH the server knows the client by its login.
                if (serverType == HermodDNSServer.SSHServerType && request.ClientIdentity is String login)
                    sshActivity.AddOrUpdate(login,
                                            _         => DNSClientActivity.None.With(timestamp, request),
                                            (_, seen) => seen.With(timestamp, request));

                return Task.CompletedTask;

            };

            server.OnDNSResponseSent    += (_, _, serverType, response, _) => {
                Interlocked.Increment(ref responsesSent);
                Metrics.RecordResponse(serverType, response);
                return Task.CompletedTask;
            };

            server.OnDNSStreamConnectionRejected += (_, _) => Metrics.RecordTCPConnectionRejected();

            server.OnDNSPushSubscribe += (timestamp, _, subscription, responseCode, refusal, _) => {

                var accepted = responseCode == DNSResponseCodes.NoError;
                Metrics.RecordDNSPushSubscribe(accepted);

                var who = subscription.ClientIdentity ?? subscription.RemoteSocket.ToString();

                if (accepted)
                {
                    lock (pushSubGate)
                        activePushSubscriptions.Add((subscription, timestamp));

                    Log.Info($"DNS Push: '{who}' subscribed to {subscription.Name.FullName} {ADNSResourceRecord.TypeName(subscription.Type)}.",
                             "dnsserver", "dso", "push");
                }
                else
                {
                    Log.Warning($"DNS Push: '{who}' subscribe to {subscription.Name.FullName} {ADNSResourceRecord.TypeName(subscription.Type)} refused ({responseCode}): {refusal}.",
                                "dnsserver", "dso", "push", "security");
                }

                return Task.CompletedTask;

            };

            server.OnDNSPushSubscriptionEnded += (_, _, subscription, reason, _) => {

                Metrics.RecordDNSPushSubscriptionEnded();

                lock (pushSubGate)
                {
                    var index = activePushSubscriptions.FindIndex(entry => entry.Info == subscription);
                    if (index >= 0)
                        activePushSubscriptions.RemoveAt(index);
                }

                var who = subscription.ClientIdentity ?? subscription.RemoteSocket.ToString();
                Log.Info($"DNS Push: subscription of '{who}' to {subscription.Name.FullName} {ADNSResourceRecord.TypeName(subscription.Type)} ended ({reason}).",
                         "dnsserver", "dso", "push");

                return Task.CompletedTask;

            };

            return server;

        }

        private static void ValidateEncryptedDNSPorts(DNSServerSettings Candidate)
        {

            var tcpPort  = Candidate.TCP && Candidate.Port != IPPort.Zero ? Candidate.Port : (IPPort?) null;
            var dotPort  = Candidate.DoT.Enabled && Candidate.DoT.EffectivePort != IPPort.Zero ? Candidate.DoT.EffectivePort : (IPPort?) null;
            var dohPort  = Candidate.DoH.Enabled && Candidate.DoH.EffectivePort != IPPort.Zero ? Candidate.DoH.EffectivePort : (IPPort?) null;
            var h1Port   = Candidate.DoH.Enabled && Candidate.DoH.HTTP2 && Candidate.DoH.HTTP1Port is IPPort p && p != IPPort.Zero ? p : (IPPort?) null;

            if (tcpPort is not null && dotPort == tcpPort)
                throw new InvalidOperationException($"DNS over TCP and DNS over TLS cannot share port {tcpPort}.");

            if (tcpPort is not null && (dohPort == tcpPort || h1Port == tcpPort))
                throw new InvalidOperationException($"DNS over TCP and DNS over HTTPS cannot share port {tcpPort}.");

            if (dotPort is not null && (dohPort == dotPort || h1Port == dotPort))
                throw new InvalidOperationException($"DNS over TLS and DNS over HTTPS cannot share port {dotPort}.");

            if (dohPort is not null && h1Port == dohPort)
                throw new InvalidOperationException($"The HTTP/2 and HTTP/1.1 DoH listeners cannot share port {dohPort}.");

        }

        private EncryptedDNSCertificate MakeCertificate(WebCertificateSource  Source,
                                                        String                ListenerName,
                                                        String                Label)

            => new (Source.Beside(ConfigFile.Path),
                    ListenerCertificates.For(CertificateUsage.Parse(ListenerName), Label),
                    ListenerName,
                    Label,
                    Log);

        private sealed class EncryptedDNSCertificate
        {

            public WebCertificateSource    Source        { get; }
            public ListenerCertificate     Chooser       { get; }
            public String                  ListenerName  { get; }
            public String                  Label         { get; }

            private readonly ServerCertificateFile?  files;

            public EncryptedDNSCertificate(WebCertificateSource  Source,
                                           ListenerCertificate   Chooser,
                                           String                ListenerName,
                                           String                Label,
                                           EventLog              Log)
            {

                this.Source        = Source;
                this.Chooser       = Chooser;
                this.ListenerName  = ListenerName;
                this.Label         = Label;

                if (!Source.IsStore)
                {

                    this.files = new ServerCertificateFile(Source.FullChain!, Source.PrivateKey);

                    this.files.OnLoadFailed += error => Log.Warning($"The certificate of {Label} was not taken from {Source}: {error}",
                                                                    "dnsserver", ListenerName, "tls", "security");

                    if (this.files.LastError is String error)
                        Log.Warning($"The certificate of {Label} could not be read from {Source}: {error}",
                                    "dnsserver", ListenerName, "tls", "security");

                }

            }

            public ServerCertificateChain? Current
                => Source.IsStore
                       ? Chooser.Current
                       : files!.Current;

            public CertificateEntry? StoreEntry
                => Source.IsStore
                       ? Chooser.Entry
                       : null;

            public String? LastError
                => files?.LastError;

            public JObject ToJSON()
            {

                var current = Current;
                var entry   = StoreEntry;

                return new JObject(
                           new JProperty("certificate",  Source.IsStore ? WebTLSConfiguration.StoreText : "files"),
                           new JProperty("fullchain",    Source.FullChain),
                           new JProperty("privateKey",   Source.PrivateKey),
                           new JProperty("label",        entry?.Label),
                           new JProperty("shows",        current?.Certificate.Subject),
                           new JProperty("thumbprint",   current is not null ? CertificateEntry.ThumbprintOf(current.Certificate) : null),
                           new JProperty("notAfter",     current?.Certificate.NotAfter.ToUniversalTime().ToString("o")),
                           new JProperty("problem",      current is null
                                                             ? LastError ?? (Source.IsStore
                                                                                 ? $"The store holds no TLS server identity for '{ListenerName}' that is switched on and valid now."
                                                                                 : "The files hold no certificate yet.")
                                                             : LastError)
                       );

            }

        }

        #endregion

        #region (private) WriteRecords(Lines, Zones)

        /// <summary>
        /// The records and zones into the "dnsServer" section, and nothing else
        /// of it.
        /// </summary>
        private String? WriteRecords(IReadOnlyList<String>  Lines,
                                     IReadOnlyList<Zone>    Zones)
        {

            lock (settingsGate)
            {

                if (!ConfigFile.TryMergeSection(DNSServerSettings.SectionName,
                                                new JObject(new JProperty("records", new JArray(Lines)),
                                                            new JProperty("zones",   new JArray(Zones.Select(zone => zone.ToJSON())))),
                                                out var error))
                    return error;

                Settings = Settings with { Records = Lines, Zones = Zones };

                return null;

            }

        }

        #endregion

        #region ProbePorts()

        /// <summary>
        /// Whether the ports of DNS can be had now: bound and let go of at once,
        /// so that a start that cannot have them ends there and says why.
        /// </summary>
        /// <exception cref="PortUnavailableException">Where one cannot be had.</exception>
        public void ProbePorts()
        {

            var addresses = ListenAddresses(Settings.Listen).ToArray();

            if (!SocketsInherited && Settings.Port != IPPort.Zero)
            {
                foreach (var address in addresses)
                {

                    if (Settings.UDP)
                        Probe(address, SocketType.Dgram,  ProtocolType.Udp, Settings.Port, DNSUDPPort);

                    if (Settings.TCP)
                        Probe(address, SocketType.Stream, ProtocolType.Tcp, Settings.Port, DNSTCPPort);

                }
            }

            if (Settings.DoT.Enabled && dotCertificate.Current is not null && Settings.DoT.EffectivePort != IPPort.Zero)
                foreach (var address in addresses)
                    Probe(address, SocketType.Stream, ProtocolType.Tcp, Settings.DoT.EffectivePort, DNSDOTPort);

            if (Settings.DoH.Enabled && dohCertificate.Current is not null)
            {

                if (Settings.DoH.EffectivePort != IPPort.Zero)
                    foreach (var address in addresses)
                        Probe(address, SocketType.Stream, ProtocolType.Tcp, Settings.DoH.EffectivePort, DNSDOHPort);

                if (Settings.DoH.HTTP2 && Settings.DoH.HTTP1Port is IPPort h1Port && h1Port != IPPort.Zero)
                    foreach (var address in addresses)
                        Probe(address, SocketType.Stream, ProtocolType.Tcp, h1Port, DNSDOHPort);

            }

        }

        private static void Probe(IPAddress     Address,
                                  SocketType    SocketType,
                                  ProtocolType  ProtocolType,
                                  IPPort        Port,
                                  NodePort      Whose)
        {

            using var socket = new Socket(Address.AddressFamily, SocketType, ProtocolType);

            // As Hermod binds: one socket per family, so that an IPv4 client is
            // not handed over as ::ffff:a.b.c.d.
            if (Address.AddressFamily == AddressFamily.InterNetworkV6)
                socket.DualMode = false;

            try
            {

                socket.Bind(new IPEndPoint(Address, Port.ToUInt16()));

                if (SocketType == SocketType.Stream)
                    socket.Listen(1);

            }
            catch (SocketException problem)
            {
                throw new PortUnavailableException(Port, problem, Whose);
            }

        }

        /// <summary>
        /// The addresses DNS is bound to: both wildcards for "any", the one
        /// address otherwise.
        /// </summary>
        private static IEnumerable<IPAddress> ListenAddresses(org.GraphDefined.Vanaheimr.Hermod.IPAddress Listen)

            => Listen is IPvXAddress
                   ? [ IPAddress.IPv6Any, IPAddress.Any ]
                   : [ Listen.ToDotNet() ];

        #endregion


        #region (protected override) OnListening()

        /// <summary>
        /// DNS answered, before the node calls itself started.
        /// </summary>
        protected override async Task OnListening()
        {

            await serverLifecycleGate.WaitAsync().ConfigureAwait(false);

            try
            {

                // Rebuilt here so certificates imported after the constructor
                // (e.g. --import-tls-server-identity) and DSO push proxy are
                // ready before binding.
                if (Settings.DSO.Enabled && Settings.DSO.Push && Settings.DSO.PushProxy)
                    EnsurePushProxy();

                Server = CreateServer(Settings, dotCertificate, dohCertificate);

                ProbePorts();

                await Server.Start().ConfigureAwait(false);

                // Hermod binds before its listeners first wait, and they are not
                // waited for: a bind that failed after the probe is only seen in a
                // socket that is not there.
                if (Server.Options.EnableUDPUnicast && Server.ActiveUDPUnicastSocket is null)
                    throw new PortUnavailableException(Settings.Port, new SocketException((Int32) SocketError.AddressAlreadyInUse), DNSUDPPort);

                if (Server.Options.EnableTCPUnicast && Server.ActiveTCPUnicastSocket is null)
                    throw new PortUnavailableException(Settings.Port, new SocketException((Int32) SocketError.AddressAlreadyInUse), DNSTCPPort);

                if (Server.Options.EnableTLSUnicast && Server.ActiveTLSUnicastSocket is null)
                    throw new PortUnavailableException(Settings.DoT.EffectivePort, new SocketException((Int32) SocketError.AddressAlreadyInUse), DNSDOTPort);

                if (Server.Options.EnableHTTP2Unicast && Server.ActiveHTTP2UnicastSocket is null)
                    throw new PortUnavailableException(Settings.DoH.EffectivePort, new SocketException((Int32) SocketError.AddressAlreadyInUse), DNSDOHPort);

                if (Server.Options.EnableHTTPSUnicast && Server.ActiveHTTPSUnicastSocket is null)
                    throw new PortUnavailableException(Settings.DoH.HTTP2 && Settings.DoH.HTTP1Port is IPPort h1 ? h1 : Settings.DoH.EffectivePort,
                                                       new SocketException((Int32) SocketError.AddressAlreadyInUse),
                                                       DNSDOHPort);

            }
            finally
            {
                serverLifecycleGate.Release();
            }

        }

        #endregion

        #region (protected override) OnStarted()

        protected override Task OnStarted()
        {

            Log.Info($"The JSON API of the name server is at {APIURL}v1/dnsServer", "web", "http");

            Log.Notice($"DNS is answered {ListenersText()}, with {Records.Count} record(s)" +
                       (Records.Zones.Count > 0
                            ? $" and {Records.Zones.Count} zone(s)"
                            : "") +
                       (Settings.Forward.Enabled
                            ? ", forwarding unheld names upstream."
                            : "."),
                       "dnsserver");

            LogEncryptedListeners();

            foreach (var zone in Records.Zones.Where(zone => zone.Transfer.Count > 0 || zone.TransferKeys.Count > 0 || zone.Notify.Count > 0))
                Log.Info($"The zone {zone.Name.FullName} is transferred to {TransferText(zone)}" +
                         (zone.Notify.Count > 0 ? $", and tells {String.Join(", ", zone.Notify.Select(Zone.TextOf))} of each new serial." : "."),
                         "dnsserver", "transfer");

            // RFC 1996 §3.10: a zone may have changed while the server did not run.
            Notifier.All(Records.Zones);

            // Start pulling any configured secondary zones from their primaries.
            Synchronizer.Start();

            // Start automatic background DNSSEC re-signing before signature expiry.
            Resigner.Start();

            if (Settings.SSHEnabled)
            {
                if (SSHEnabled)
                {

                    Log.Notice($"DNS is answered over SSH as well: {SSHURL}, subsystem {HermodDNSServer.SSHSubsystemName}, host key {SSHHostKey ?? "not known yet"} " +
                               $"({SSHClients.Clients.Count(client => client.Enabled && client.Keys.Count > 0)} DNS client(s) with a key, and every account allowed to run '{DNSServerAccess.Query}').",
                               "dnsserver", "ssh");

                    // The SSH server listens where the web interface does, and
                    // that is the loopback address unless the start said --any.
                    if (SSHURL is String sshURL &&
                        (sshURL.Contains("127.0.0.1") || sshURL.Contains("[::1]") || sshURL.Contains("localhost")))
                        Log.Notice("DNS over SSH reaches this machine only: the SSH server listens where the web interface does, on the loopback address. " +
                                   "Start with --any to offer it in the network.",
                                   "dnsserver", "ssh");

                }
                else
                    Log.Warning("DNS over SSH is switched on, but the SSH server of this node is off - so nobody can reach it. Switch SSH on in the \"ssh\" section, or leave out --no-ssh.",
                                "dnsserver", "ssh");
            }

            return Task.CompletedTask;

        }

        private void LogEncryptedListeners()
        {

            var listen = DNSServerSettings.TextOf(Settings.Listen);

            if (Settings.DoT.Enabled)
            {
                if (TLSSocket is IPSocket tlsSocket)
                    Log.Notice($"DNS over TLS (DoT, RFC 7858) is answered on tls://{listen}:{tlsSocket.Port}.",
                               "dnsserver", "dot", "tls");
                else
                    Log.Warning($"DNS over TLS (DoT) is switched on, but has no certificate to show yet ({dotCertificate.ToJSON()["problem"]}). " +
                                $"Add a TLS server identity for '{DoTListener}' to the certificate store, or configure PEM files.",
                                "dnsserver", "dot", "tls");
            }

            if (Settings.DoH.Enabled)
            {
                if (DoHSocket is IPSocket dohSocket)
                    Log.Notice($"DNS over HTTPS (DoH, RFC 8484) is answered on https://{listen}:{dohSocket.Port}{Settings.DoH.EffectivePath}" +
                               $" ({(Settings.DoH.HTTP2 ? "HTTP/2 + HTTP/1.1 via ALPN" : "HTTP/1.1")}).",
                               "dnsserver", "doh", "tls");
                else
                    Log.Warning($"DNS over HTTPS (DoH) is switched on, but has no certificate to show yet ({dohCertificate.ToJSON()["problem"]}). " +
                                $"Add a TLS server identity for '{DoHListener}' to the certificate store, or configure PEM files.",
                                "dnsserver", "doh", "tls");
            }

        }

        #endregion

        #region (protected override) OnStopping()

        protected override async Task OnStopping()
        {

            Notifier.Dispose();
            Synchronizer.Dispose();
            Resigner.Dispose();

            await serverLifecycleGate.WaitAsync().ConfigureAwait(false);

            try
            {
                await Server.Stop().ConfigureAwait(false);
                lock (pushSubGate)
                    activePushSubscriptions.Clear();
                await DisposePushProxyAsync().ConfigureAwait(false);
            }
            finally
            {
                serverLifecycleGate.Release();
            }

            DNSSECKeys.Dispose();

            await base.OnStopping().ConfigureAwait(false);

        }

        #endregion


        #region ListenersText()

        /// <summary>
        /// Where DNS listens, as the banner and the command line say it.
        /// </summary>
        public String ListenersText()
        {

            var listen      = DNSServerSettings.TextOf(Settings.Listen);
            var listenHost  = Settings.Listen.IsIPv6 && Settings.Listen is not IPvXAddress
                                  ? $"[{listen}]"
                                  : listen;

            String plainText;

            // Where systemd bound them, which "port" and "listen" do not say.
            if (SocketsInherited)
                plainText = String.Join(" and ", InheritedUDPSockets.Concat(InheritedTCPSockets).Select(TextOf)) + " (from systemd)";
            else
            {

                var plain = new List<String>();

                if (Settings.UDP)
                    plain.Add($"udp://{listenHost}:{UDPSocket?.Port ?? Settings.Port}");

                if (Settings.TCP)
                    plain.Add($"tcp://{listenHost}:{TCPSocket?.Port ?? Settings.Port}");

                plainText = plain.Count > 0 ? String.Join(" and ", plain) : "UDP/TCP off";

            }

            var encrypted = new List<String>();

            if (TLSSocket is IPSocket tlsSocket)
                encrypted.Add($"tls://{listenHost}:{tlsSocket.Port}");
            else if (!IsServing && Settings.DoT.Enabled)
                encrypted.Add($"tls://{listenHost}:{Settings.DoT.EffectivePort}");

            if (DoHSocket is IPSocket dohSocket)
                encrypted.Add($"https://{listenHost}:{dohSocket.Port}{Settings.DoH.EffectivePath}");
            else if (!IsServing && Settings.DoH.Enabled)
                encrypted.Add($"https://{listenHost}:{Settings.DoH.EffectivePort}{Settings.DoH.EffectivePath}");

            if (DoHHTTP1Socket is IPSocket h1Socket)
                encrypted.Add($"https://{listenHost}:{h1Socket.Port}{Settings.DoH.EffectivePath} (HTTP/1.1)");

            return encrypted.Count == 0
                       ? plainText
                       : $"{plainText}, {String.Join(", ", encrypted)}";

        }

        /// <summary>
        /// One socket, as the listeners are said: udp://0.0.0.0:53,
        /// tcp://[::]:53, or what else it is.
        /// </summary>
        private static String TextOf(Socket Socket)
        {

            var scheme = Socket.SocketType switch {
                             SocketType.Dgram   => "udp",
                             SocketType.Stream  => "tcp",
                             _                  => Socket.SocketType.ToString().ToLowerInvariant()
                         };

            try
            {
                return Socket.LocalEndPoint is IPEndPoint endPoint
                           ? $"{scheme}://{endPoint}"
                           : $"{Socket.AddressFamily} {scheme} socket {Socket.LocalEndPoint}".TrimEnd();
            }
            catch (ObjectDisposedException)
            {
                return $"{scheme} socket, closed";
            }

        }

        #endregion

        #region (static) TransferText(Zone)

        /// <summary>
        /// To whom a zone is transferred, in words: its addresses and prefixes,
        /// and its TSIG keys - or nobody.
        /// </summary>
        public static String TransferText(Zone Zone)

            => Zone.Transfer.Count == 0 && Zone.TransferKeys.Count == 0
                   ? "nobody"
                   : String.Join(", ", [ .. Zone.Transfer.Select(Zone.TextOf), .. Zone.TransferKeys.Select(key => $"TSIG key {key.FullName}") ]);

        #endregion

        #region StatusJSON()

        /// <summary>
        /// How the name server stands.
        /// </summary>
        public JObject StatusJSON()

            => new (
                   new JProperty("serving",           IsServing),
                   new JProperty("listen",            DNSServerSettings.TextOf(Settings.Listen)),
                   new JProperty("socketsInherited",  SocketsInherited),
                   new JProperty("inheritedSockets",  new JArray(InheritedUDPSockets.Concat(InheritedTCPSockets).Select(TextOf))),
                   new JProperty("udp",               UDPSocket?.ToString()),
                   new JProperty("tcp",               TCPSocket?.ToString()),
                   new JProperty("serveLinkLocal",    Settings.ServeLinkLocal),
                   new JProperty("forward",           new JObject(
                       new JProperty("enabled",           Settings.Forward.Enabled),
                       new JProperty("timeout",           Settings.Forward.Timeout is TimeSpan t ? (Int64) t.TotalSeconds : null)
                   )),
                   new JProperty("dot",               new JObject(
                       new JProperty("enabled",           Settings.DoT.Enabled),
                       new JProperty("served",            TLSSocket is not null),
                       new JProperty("port",              (TLSSocket?.Port ?? Settings.DoT.EffectivePort).ToUInt16()),
                       new JProperty("socket",            TLSSocket?.ToString()),
                       new JProperty("certificate",       dotCertificate.ToJSON())
                   )),
                   new JProperty("doh",               new JObject(
                       new JProperty("enabled",           Settings.DoH.Enabled),
                       new JProperty("served",            DoHSocket is not null || DoHHTTP1Socket is not null),
                       new JProperty("port",              (DoHSocket?.Port ?? DoHHTTP1Socket?.Port ?? Settings.DoH.EffectivePort).ToUInt16()),
                       new JProperty("path",              Settings.DoH.EffectivePath.ToString()),
                       new JProperty("http2",             Settings.DoH.HTTP2),
                       new JProperty("http1Port",         DoHHTTP1Socket?.Port.ToUInt16() ?? Settings.DoH.HTTP1Port?.ToUInt16()),
                       new JProperty("socket",            (DoHSocket ?? DoHHTTP1Socket)?.ToString()),
                       new JProperty("http1Socket",       DoHSocket is not null ? DoHHTTP1Socket?.ToString() : null),
                       new JProperty("certificate",       dohCertificate.ToJSON())
                   )),
                   new JProperty("records",           Records.Count),
                   new JProperty("zones",             new JArray(Records.Zones.Select(zone => zone.Name.FullName))),
                   new JProperty("recordTypes",       new JObject(Records.All.
                                                                      GroupBy (record => ADNSResourceRecord.TypeName(record.Type)).
                                                                      OrderBy (group  => group.Key, StringComparer.Ordinal).
                                                                      Select  (group  => new JProperty(group.Key, group.Count())))),
                   new JProperty("requestsReceived",  RequestsReceived),
                   new JProperty("responsesSent",     ResponsesSent),
                   new JProperty("rateLimit",         Settings.RateLimit.ToJSON()),
                   new JProperty("dso",               DSOStatusJSON()),
                   new JProperty("metrics",           Metrics.ToJSON(Server.ActiveStreamConnections,
                                                                     Server.ActiveDSOSessions,
                                                                     Server.ActiveDNSPushSubscriptions,
                                                                     serverPushProxy?.Names ?? 0,
                                                                     Records.SignedZoneCount)),
                   new JProperty("ssh",               new JObject(
                       new JProperty("enabled",           Settings.SSHEnabled),
                       new JProperty("served",            DNSOverSSH),
                       new JProperty("subsystem",         HermodDNSServer.SSHSubsystemName),
                       new JProperty("url",               SSHURL),
                       new JProperty("hostKey",           SSHHostKey),
                       new JProperty("clients",           Settings.SSHClients.Count)
                   ))
               );

        private JObject DSOStatusJSON()
        {

            var json = Settings.DSO.ToJSON();

            json.Add(new JProperty("activeSessions",       Server.ActiveDSOSessions));
            json.Add(new JProperty("activeSubscriptions",  Server.ActiveDNSPushSubscriptions));

            var subs = ActivePushSubscriptions;

            json.Add(new JProperty("subscriptions", new JArray(subs.Select(entry => new JObject(
                new JProperty("client",  entry.Info.ClientIdentity),
                new JProperty("remote",  entry.Info.RemoteSocket.ToString()),
                new JProperty("name",    entry.Info.Name.FullName),
                new JProperty("type",    ADNSResourceRecord.TypeName(entry.Info.Type)),
                new JProperty("class",   entry.Info.Class.ToString()),
                new JProperty("since",   entry.Since.ToString("o"))
            )))));

            var upstreams = serverPushProxy?.Upstreams ?? [];

            json.Add(new JProperty("proxyUpstreams", new JArray(upstreams.Select(up => new JObject(
                new JProperty("name",         up.Name.FullName),
                new JProperty("type",         ADNSResourceRecord.TypeName(up.Type)),
                new JProperty("subscribers",  up.Subscribers),
                new JProperty("mode",         up.Mode.ToString()),
                new JProperty("nameServer",   up.NameServer?.ToString()),
                new JProperty("lastChange",   up.LastChange?.ToString("o"))
            )))));

            return json;

        }

        #endregion

        #region SSHJSON()

        /// <summary>
        /// DNS over SSH as the DNS clients page shows it: whether it is switched
        /// on and served, where a client reaches it and what host key it holds
        /// the server to - and the DNS clients, each key with what it is: its
        /// algorithm, its fingerprint, its comment and its options, beside the
        /// line it was given as, which is what is sent back; and each client
        /// with what it asked over SSH since the start, as the accounts that
        /// asked are.
        /// </summary>
        public JObject SSHJSON()

            => new (
                   new JProperty("enabled",    Settings.SSHEnabled),
                   new JProperty("served",     DNSOverSSH),
                   new JProperty("subsystem",  HermodDNSServer.SSHSubsystemName),
                   new JProperty("url",        SSHURL),
                   new JProperty("hostKey",    SSHHostKey),
                   new JProperty("clients",    new JArray(Settings.SSHClients.Select(client => new JObject(
                       new JProperty("name",       client.Name),
                       new JProperty("enabled",    client.Enabled),
                       new JProperty("keys",       new JArray(client.Keys.Select(KeyJSON))),
                       new JProperty("activity",   ActivityOf(client.Name).ToJSON())
                   )))),
                   new JProperty("accounts",   new JArray(AccountsThatAsked().Select(account => new JObject(
                       new JProperty("name",       account.Key),
                       new JProperty("activity",   account.Value.ToJSON())
                   ))))
               );

        /// <summary>
        /// What the login of this name asked over SSH since the start.
        /// </summary>
        public DNSClientActivity ActivityOf(String Name)

            => sshActivity.TryGetValue(Name, out var activity)
                   ? activity
                   : DNSClientActivity.None;

        /// <summary>
        /// The logins that asked over SSH but are no DNS client: accounts of the
        /// node that may run "dnsquery", each with what it asked.
        /// </summary>
        public IEnumerable<KeyValuePair<String, DNSClientActivity>> AccountsThatAsked()

            => sshActivity.
                   Where  (activity => !(User_Id.TryParse(activity.Key) is User_Id client && SSHClients.Knows(client))).
                   OrderBy(activity => activity.Key, StringComparer.OrdinalIgnoreCase);

        private static JObject KeyJSON(String Line)
        {

            // Every line was parsed before it was taken in; one that does not
            // parse now is said as it stands, with nothing made up about it.
            if (!org.GraphDefined.Vanaheimr.Hermod.SSH.AuthorizedKeysFile.TryParseLine(Line, out var key) ||
                key is null)
            {
                return new JObject(new JProperty("line", Line));
            }

            return new JObject(
                       new JProperty("line",           Line),
                       new JProperty("algorithm",      key.PublicKey.Algorithm),
                       new JProperty("fingerprint",    key.PublicKey.Sha256Fingerprint),
                       new JProperty("comment",        key.PublicKey.Comment.Length > 0 ? key.PublicKey.Comment : null),
                       new JProperty("notAfter",       key.NotAfter?.ToString("o")),
                       new JProperty("options",        new JArray(key.Options)),
                       new JProperty("certAuthority",  key.IsCertAuthority),
                       new JProperty("principals",     key.Principals.Count > 0 ? new JArray(key.Principals) : null)
                   );

        }

        #endregion

        #region ConfigurationJSON()

        /// <summary>
        /// What this DNS server is, as the Configuration page reads it: what the
        /// node below says of itself, and on top the name server.
        /// </summary>
        public override JObject ConfigurationJSON()
        {

            var json = base.ConfigurationJSON();

            json.AddFirst(new JProperty("dnsServer", new JObject(
                              new JProperty("version",   Version),
                              new JProperty("createdAt", CreatedAt.ToString("o")),
                              new JProperty("machine",   Environment.MachineName),
                              new JProperty("runtime",   Environment.Version.ToString()),
                              new JProperty("os",        Environment.OSVersion.ToString()),
                              new JProperty("settings",  Settings.ToJSON()),
                              new JProperty("status",    StatusJSON())
                          )));

            return json;

        }

        #endregion

    }

}
