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
using IPAddress = System.Net.IPAddress;
using System.Net.Sockets;
using System.Buffers.Binary;
using System.Collections.Concurrent;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.protocols.WWCP.Node.Logging;

#endregion

namespace cloud.charging.open.DNSServer
{

    /// <summary>
    /// The live synchronization status of one secondary zone.
    /// </summary>
    public sealed record SecondaryZoneStatus(String           State,
                                             DateTimeOffset?  LastCheckedAt,
                                             DateTimeOffset?  LastTransferredAt,
                                             String?          FromPrimary,
                                             UInt32?          Serial,
                                             Int32            Records,
                                             Int32            Messages,
                                             String?          Error)
    {

        public JObject ToJSON()

            => new (
                   new JProperty("state",              State),
                   new JProperty("lastCheckedAt",      LastCheckedAt?.    ToString("o")),
                   new JProperty("lastTransferredAt",  LastTransferredAt?.ToString("o")),
                   new JProperty("fromPrimary",        FromPrimary),
                   new JProperty("serial",             Serial),
                   new JProperty("records",            Records),
                   new JProperty("messages",           Messages),
                   new JProperty("error",              Error)
               );

    }


    /// <summary>
    /// Secondary zone synchronization (RFC 1034 §4.3.5, RFC 1996, RFC 5936,
    /// RFC 8945): pulls secondary zones from their configured primary servers
    /// over TCP (SOA refresh check followed by single- or multi-message AXFR),
    /// schedules SOA refresh/retry timers, marks unreachable zones expired
    /// once their SOA expire window elapses, and wakes immediately on incoming
    /// NOTIFY or manual refresh.
    /// </summary>
    public sealed class ZoneSynchronizer(ResourceRecords               Records,
                                         Func<IReadOnlyList<TSIGKey>>  TSIGKeys,
                                         Func<DateTimeOffset>?         Now = null) : IDisposable
    {

        #region Data

        /// <summary>
        /// Maximum number of DNS messages accepted in one incoming AXFR stream.
        /// </summary>
        public const Int32 MaxTransferMessages = 4096;

        /// <summary>
        /// Per-primary TCP connect and read timeout.
        /// </summary>
        public TimeSpan TransferTimeout { get; set; } = TimeSpan.FromSeconds(10);

        /// <summary>
        /// Floor applied to automatic refresh/retry intervals so a tiny SOA
        /// timer cannot spin in a tight loop.
        /// </summary>
        public TimeSpan MinimumTimerInterval { get; set; } = TimeSpan.FromSeconds(1);

        private sealed class ZoneWorker
        {
            public readonly SemaphoreSlim            Wake       = new (0, 1);
            public readonly SemaphoreSlim            SyncMutex  = new (1, 1);
            public readonly CancellationTokenSource  Cancel     = new ();
            public          IPAddress?               PreferredPrimary;
            public          Task?                    Loop;
        }

        private readonly Func<DateTimeOffset>                               now       = Now ?? (() => DateTimeOffset.UtcNow);
        private readonly ConcurrentDictionary<String, SecondaryZoneStatus>  statuses  = new (StringComparer.Ordinal);
        private readonly ConcurrentDictionary<String, ZoneWorker>           workers   = new (StringComparer.Ordinal);
        private readonly CancellationTokenSource                            stopping  = new ();
        private          Int32                                              started;
        private          Int32                                              disposed;

        #endregion

        #region Properties

        /// <summary>
        /// Live synchronization status of every secondary zone, keyed by its
        /// normalized apex name.
        /// </summary>
        public IReadOnlyDictionary<String, SecondaryZoneStatus> Statuses
            => statuses;

        #endregion

        #region Events

        /// <summary>
        /// A secondary zone synchronized, stayed up to date, failed to reach
        /// its primaries, or expired.
        /// </summary>
        public event Action<LogLevel, String>? OnNotice;

        #endregion


        #region StatusOf(Apex)

        public SecondaryZoneStatus? StatusOf(String Apex)

            => statuses.TryGetValue(ResourceRecords.Normalized(Apex), out var status)
                   ? status
                   : null;

        #endregion

        #region Start() / ZonesChanged(Before, After) / NotifyReceived(...)

        /// <summary>
        /// Starts background refresh/retry loops for all configured secondary
        /// zones.
        /// </summary>
        public void Start()
        {

            if (Volatile.Read(ref disposed) != 0)
                return;

            Interlocked.Exchange(ref started, 1);

            foreach (var zone in Records.Zones.Where(zone => zone.IsSecondary))
                EnsureWorker(zone);

        }

        /// <summary>
        /// Reconciles active background workers when zones are added, removed,
        /// or have their primaries changed.
        /// </summary>
        public void ZonesChanged(IReadOnlyList<Zone>  Before,
                                 IReadOnlyList<Zone>  After)
        {

            if (Volatile.Read(ref disposed) != 0)
                return;

            var afterSecondary = After.Where(zone => zone.IsSecondary).ToDictionary(zone => zone.Apex, StringComparer.Ordinal);

            foreach (var apex in workers.Keys.ToArray())
            {

                if (!afterSecondary.TryGetValue(apex, out var current))
                {
                    StopWorker(apex, RemoveStatus: true);
                    continue;
                }

                var previous = Before.FirstOrDefault(z => z.Apex == apex);

                if (previous is not null &&
                    (!previous.Primaries.SequenceEqual(current.Primaries) ||
                     (previous.PrimaryKey?.FullName ?? "") != (current.PrimaryKey?.FullName ?? "")))
                {
                    if (Volatile.Read(ref started) != 0 && workers.TryGetValue(apex, out var worker))
                        WakeWorker(worker);
                }

            }

            if (Volatile.Read(ref started) != 0)
            {
                foreach (var zone in afterSecondary.Values)
                    EnsureWorker(zone);
            }

        }

        /// <summary>
        /// Wakes a secondary zone immediately when an authorized NOTIFY arrives
        /// from one of its primaries (RFC 1996).
        /// </summary>
        public void NotifyReceived(Zone       Zone,
                                   IPAddress  SenderAddress,
                                   UInt32?    HintedSerial)
        {

            if (Volatile.Read(ref disposed) != 0 || !Zone.IsSecondary)
                return;

            if (Zone.HasSyncedData &&
                !Zone.IsExpired(now()) &&
                HintedSerial is UInt32 hinted &&
                !ZoneTransfers.IsBefore(Zone.Serial, hinted))
            {
                return;
            }

            var worker = EnsureWorker(Zone);
            worker.PreferredPrimary = SenderAddress;
            WakeWorker(worker);

        }

        #endregion

        #region RefreshNowAsync(ZoneName, ForceTransfer = false, CancellationToken = default)

        /// <summary>
        /// Synchronizes the named secondary zone right now and returns the
        /// updated status.
        /// </summary>
        public async Task<(Boolean Succeeded, SecondaryZoneStatus? Status, String Message)>
            RefreshNowAsync(String             ZoneName,
                            Boolean            ForceTransfer      = false,
                            CancellationToken  CancellationToken  = default)
        {

            if (Records.ExactZoneOf(ZoneName) is not Zone zone)
                return (false, null, $"The name server has no zone {ZoneName}.");

            if (!zone.IsSecondary)
                return (false, null, $"{zone.Name.FullName} is a primary zone, not a secondary zone.");

            var worker = EnsureWorker(zone);

            var status = await SyncOnceAsync(zone.Apex, worker, ForceTransfer, CancellationToken).ConfigureAwait(false);

            var ok = status.Error is null;

            var message = ok
                              ? status.State == "upToDate"
                                    ? $"Secondary zone {zone.Name.FullName} is up to date with {status.FromPrimary} (serial {status.Serial})."
                                    : $"Secondary zone {zone.Name.FullName} transferred from {status.FromPrimary}: serial {status.Serial}, {status.Records} record(s) in {status.Messages} message(s)."
                              : $"Secondary zone {zone.Name.FullName} could not be synchronized: {status.Error}";

            return (ok, status, message);

        }

        #endregion


        #region (private) Worker loop & synchronization

        private ZoneWorker EnsureWorker(Zone Zone)
        {

            var apex = Zone.Apex;

            statuses.TryAdd(apex,
                            new SecondaryZoneStatus(
                                State:              Zone.HasSyncedData
                                                        ? Zone.IsExpired(now()) ? "expired" : "synced"
                                                        : "pending",
                                LastCheckedAt:      Zone.SyncedAt,
                                LastTransferredAt:  Zone.SyncedAt,
                                FromPrimary:        null,
                                Serial:             Zone.HasSyncedData ? Zone.Serial : null,
                                Records:            Zone.SyncedRecords.Count,
                                Messages:           Zone.HasSyncedData ? 1 : 0,
                                Error:              null
                            ));

            return workers.GetOrAdd(apex, key => {

                var worker = new ZoneWorker();

                if (Volatile.Read(ref started) != 0)
                    worker.Loop = Task.Run(() => RunWorkerAsync(key, worker), CancellationToken.None);

                return worker;

            });

        }

        private static void WakeWorker(ZoneWorker Worker)
        {
            if (Worker.Wake.CurrentCount == 0)
            {
                try { Worker.Wake.Release(); } catch (SemaphoreFullException) { } catch (ObjectDisposedException) { }
            }
        }

        private void StopWorker(String   Apex,
                                Boolean  RemoveStatus)
        {

            if (workers.TryRemove(Apex, out var worker))
            {
                try { worker.Cancel.Cancel(); } catch (ObjectDisposedException) { }
            }

            if (RemoveStatus)
                statuses.TryRemove(Apex, out _);

        }

        private async Task RunWorkerAsync(String      Apex,
                                          ZoneWorker  Worker)
        {

            using var linked = CancellationTokenSource.CreateLinkedTokenSource(stopping.Token, Worker.Cancel.Token);
            var token        = linked.Token;

            try
            {

                while (!token.IsCancellationRequested)
                {

                    var status = await SyncOnceAsync(Apex, Worker, ForceTransfer: false, token).ConfigureAwait(false);

                    if (Records.ExactZoneOf(Apex) is not { IsSecondary: true } currentZone)
                        break;

                    var delay = status.Error is null
                                    ? currentZone.Refresh
                                    : currentZone.Retry;

                    if (delay < MinimumTimerInterval)
                        delay = MinimumTimerInterval;

                    // If the zone carries synced data that will expire before the
                    // next retry, wake at the expiry boundary as well so status and
                    // logs reflect expiration promptly.
                    if (status.Error is not null &&
                        currentZone.SyncedAt is DateTimeOffset lastSync)
                    {
                        var untilExpire = (lastSync + currentZone.Expire) - now();
                        if (untilExpire > TimeSpan.Zero && untilExpire < delay)
                            delay = untilExpire;
                    }

                    await Worker.Wake.WaitAsync(delay, token).ConfigureAwait(false);

                }

            }
            catch (OperationCanceledException)
            { }
            catch (Exception e)
            {
                Say(LogLevel.Warning, $"Background synchronizer for secondary zone '{Apex}' stopped unexpectedly: {e.Message}");
            }

        }

        private async Task<SecondaryZoneStatus> SyncOnceAsync(String             Apex,
                                                              ZoneWorker         Worker,
                                                              Boolean            ForceTransfer,
                                                              CancellationToken  CancellationToken)
        {

            await Worker.SyncMutex.WaitAsync(CancellationToken).ConfigureAwait(false);

            try
            {

                if (Records.ExactZoneOf(Apex) is not { IsSecondary: true } zone)
                {
                    return new SecondaryZoneStatus("removed", now(), null, null, null, 0, 0, "The secondary zone was removed.");
                }

                var previousStatus = StatusOf(Apex);
                TSIGKey? tsigKey   = null;

                if (zone.PrimaryKey is DomainName keyName)
                {

                    tsigKey = TSIGKeys().FirstOrDefault(k => ResourceRecords.Normalized(k.Name.FullName) == ResourceRecords.Normalized(keyName.FullName));

                    if (tsigKey is null)
                    {

                        var missingKey = $"TSIG key '{keyName.FullName}' is not configured in \"tsigKeys\".";
                        var failed     = BuildFailedStatus(zone, previousStatus, missingKey);
                        statuses[Apex] = failed;
                        Say(LogLevel.Warning, $"Secondary zone {zone.Name.FullName}: {missingKey}");
                        return failed;

                    }

                }

                var preferred = Interlocked.Exchange(ref Worker.PreferredPrimary, null);

                var orderedPrimaries = preferred is null
                                           ? zone.Primaries
                                           : [
                                                 .. zone.Primaries.Where(p => Unmap(p.Address).Equals(Unmap(preferred))),
                                                 .. zone.Primaries.Where(p => !Unmap(p.Address).Equals(Unmap(preferred)))
                                             ];

                String? lastError = null;

                foreach (var primary in orderedPrimaries)
                {

                    var primaryText = Zone.TextOf(primary);

                    try
                    {

                        var outcome = await PullFromPrimaryAsync(zone, primary, tsigKey, ForceTransfer, CancellationToken).ConfigureAwait(false);

                        var moment = now();

                        if (outcome.UpToDate)
                        {

                            Records.TryTouchSecondaryRefresh(zone.Name.FullName, moment, out _);

                            var upToDate = new SecondaryZoneStatus(
                                               State:              "upToDate",
                                               LastCheckedAt:      moment,
                                               LastTransferredAt:  previousStatus?.LastTransferredAt ?? zone.SyncedAt ?? moment,
                                               FromPrimary:        primaryText,
                                               Serial:             zone.Serial,
                                               Records:            zone.SyncedRecords.Count,
                                               Messages:           previousStatus?.Messages ?? 1,
                                               Error:              null
                                           );

                            statuses[Apex] = upToDate;

                            Say(LogLevel.Info, $"Secondary zone {zone.Name.FullName} checked against {primaryText}: up to date at serial {zone.Serial}.");

                            return upToDate;

                        }

                        if (!Records.TryApplySecondaryTransfer(zone.Name.FullName,
                                                               outcome.OpeningSOA!,
                                                               outcome.Records,
                                                               moment,
                                                               out var updatedZone,
                                                               out var saveError))
                        {
                            lastError = $"Transfer from {primaryText} could not be saved: {saveError}";
                            continue;
                        }

                        var synced = new SecondaryZoneStatus(
                                         State:              "synced",
                                         LastCheckedAt:      moment,
                                         LastTransferredAt:  moment,
                                         FromPrimary:        primaryText,
                                         Serial:             updatedZone!.Serial,
                                         Records:            outcome.Records.Count,
                                         Messages:           outcome.Messages,
                                         Error:              null
                                     );

                        statuses[Apex] = synced;

                        Say(LogLevel.Notice,
                            $"Secondary zone {zone.Name.FullName} transferred from {primaryText}: serial {updatedZone.Serial}, " +
                            $"{outcome.Records.Count} record(s) in {outcome.Messages} message(s).");

                        return synced;

                    }
                    catch (OperationCanceledException) when (CancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception e)
                    {
                        lastError = $"{primaryText}: {e.Message}";
                    }

                }

                var failureStatus = BuildFailedStatus(zone, previousStatus, lastError ?? "No primary server answered.");
                statuses[Apex]    = failureStatus;

                Say(failureStatus.State == "expired" ? LogLevel.Error : LogLevel.Warning,
                    failureStatus.State == "expired"
                        ? $"Secondary zone {zone.Name.FullName} expired and could not reach any primary ({failureStatus.Error}); answering SERVFAIL until a primary answers."
                        : $"Secondary zone {zone.Name.FullName} could not reach its primary ({failureStatus.Error}); retrying in {(Int64) zone.Retry.TotalSeconds} s.");

                return failureStatus;

            }
            finally
            {
                Worker.SyncMutex.Release();
            }

        }

        private SecondaryZoneStatus BuildFailedStatus(Zone                  Zone,
                                                      SecondaryZoneStatus?  Previous,
                                                      String                Error)
        {

            var moment  = now();
            var expired = Zone.IsExpired(moment);

            return new SecondaryZoneStatus(
                       State:              expired ? "expired" : "retrying",
                       LastCheckedAt:      moment,
                       LastTransferredAt:  Previous?.LastTransferredAt ?? Zone.SyncedAt,
                       FromPrimary:        Previous?.FromPrimary,
                       Serial:             Zone.HasSyncedData ? Zone.Serial : null,
                       Records:            Zone.SyncedRecords.Count,
                       Messages:           Previous?.Messages ?? 0,
                       Error:              Error
                   );

        }

        private sealed record PrimaryPullOutcome(Boolean                            UpToDate,
                                                 SOA?                               OpeningSOA,
                                                 IReadOnlyList<IDNSResourceRecord>  Records,
                                                 Int32                              Messages);

        private async Task<PrimaryPullOutcome> PullFromPrimaryAsync(Zone               Zone,
                                                                    IPEndPoint         Primary,
                                                                    TSIGKey?           TSIGKey,
                                                                    Boolean            ForceTransfer,
                                                                    CancellationToken  CancellationToken)
        {

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            timeout.CancelAfter(TransferTimeout);
            var token = timeout.Token;

            using var tcp = new TcpClient(Primary.AddressFamily);
            await tcp.ConnectAsync(Primary.Address, Primary.Port, token).ConfigureAwait(false);

            var stream = tcp.GetStream();

            // 1. SOA refresh check when we already hold a copy of the zone.
            if (Zone.HasSyncedData && !ForceTransfer)
            {

                var (soaQueryId, soaQueryFrame, soaRequestMAC) = BuildQueryFrame(Zone.Name, DNSResourceRecordTypes.SOA, TSIGKey);

                await stream.WriteAsync(soaQueryFrame, token).ConfigureAwait(false);
                await stream.FlushAsync(token).ConfigureAwait(false);

                var soaReplyBytes = await ReadFrameAsync(stream, token).ConfigureAwait(false);
                var soaReply      = ParseAndVerifyFrame(soaReplyBytes, soaQueryId, TSIGKey, FirstFrame: true, RequestMAC: soaRequestMAC, PriorMAC: null, PreviousTimeSigned: null, out _, out _);

                if (soaReply.ResponseCode != DNSResponseCodes.NoError)
                    throw new InvalidOperationException($"SOA query answered {soaReply.ResponseCode}.");

                var remoteSOA = soaReply.Answers.OfType<SOA>().FirstOrDefault()
                                ?? throw new InvalidOperationException("SOA response carried no SOA record.");

                if (!ZoneTransfers.IsBefore(Zone.Serial, remoteSOA.Serial))
                    return new PrimaryPullOutcome(UpToDate: true, null, [], 0);

            }

            // 2. Full or multi-message AXFR over the same TCP stream (RFC 5936 §2.2).
            var (axfrId, axfrFrame, axfrRequestMAC) = BuildQueryFrame(Zone.Name, DNSResourceRecordTypes.AXFR, TSIGKey);

            await stream.WriteAsync(axfrFrame, token).ConfigureAwait(false);
            await stream.FlushAsync(token).ConfigureAwait(false);

            SOA?                       openingSOA         = null;
            var                        recordsBetweenSOAs = new List<IDNSResourceRecord>();
            var                        messages           = 0;
            Byte[]?                    priorMAC           = null;
            UInt64?                    previousTimeSigned = null;
            var                        apex               = Zone.Apex;

            while (messages < MaxTransferMessages)
            {

                // Refresh per-message read budget so large multi-message transfers
                // do not time out mid-stream while frames keep arriving.
                timeout.CancelAfter(TransferTimeout);

                var frameBytes = await ReadFrameAsync(stream, token).ConfigureAwait(false);
                var parsed     = ParseAndVerifyFrame(frameBytes,
                                                     axfrId,
                                                     TSIGKey,
                                                     FirstFrame:          messages == 0,
                                                     RequestMAC:          axfrRequestMAC,
                                                     PriorMAC:            priorMAC,
                                                     PreviousTimeSigned:  previousTimeSigned,
                                                     out priorMAC,
                                                     out previousTimeSigned);

                messages++;

                if (parsed.ResponseCode != DNSResponseCodes.NoError)
                    throw new InvalidOperationException($"AXFR answered {parsed.ResponseCode}.");

                if (parsed.Answers.Count == 0)
                    throw new InvalidOperationException("AXFR message carried an empty answer section.");

                foreach (var record in parsed.Answers)
                {

                    if (record is SOA soa &&
                        ResourceRecords.Normalized(soa.DomainName.FullName) == apex)
                    {

                        if (openingSOA is null)
                        {
                            openingSOA = soa;
                            continue;
                        }

                        // Closing SOA terminates the AXFR stream (RFC 5936 §2.2).
                        if (soa.Serial != openingSOA.Serial)
                            throw new InvalidOperationException($"AXFR closing SOA serial ({soa.Serial}) did not match opening SOA serial ({openingSOA.Serial}).");

                        return new PrimaryPullOutcome(
                                   UpToDate:    false,
                                   OpeningSOA:  openingSOA,
                                   Records:     recordsBetweenSOAs,
                                   Messages:    messages
                               );

                    }

                    if (openingSOA is null)
                        throw new InvalidOperationException($"AXFR began with {ADNSResourceRecord.TypeName(record.Type)} instead of the zone's SOA record.");

                    recordsBetweenSOAs.Add(record);

                }

            }

            throw new InvalidOperationException($"AXFR exceeded {MaxTransferMessages} messages without a closing SOA.");

        }

        private static (UInt16 Id, Byte[] FramedMessage, Byte[]? RequestMAC) BuildQueryFrame(DomainName              ZoneName,
                                                                                             DNSResourceRecordTypes  QueryType,
                                                                                             TSIGKey?                TSIGKey)
        {

            var id     = (UInt16) Random.Shared.Next(0, UInt16.MaxValue + 1);
            var packet = new DNSPacket(
                             TransactionId:        id,
                             QueryOrResponse:      DNSQueryResponse.Query,
                             Opcode:               0,
                             AuthoritativeAnswer:  false,
                             Truncation:           false,
                             RecursionDesired:     false,
                             RecursionAvailable:   false,
                             ResponseCode:         DNSResponseCodes.NoError,
                             Questions:            [ new DNSQuestion(DNSServiceName.Parse(ZoneName.FullName), QueryType, DNSQueryClasses.IN) ],
                             AnswerRRs:            [],
                             AuthorityRRs:         [],
                             AdditionalRRs:        []
                         );

            using var rawStream = new MemoryStream();
            packet.Serialize(rawStream);
            var wire = rawStream.ToArray();

            Byte[]? requestMAC = null;

            if (TSIGKey is not null)
            {
                wire       = TSIGSigner.Sign(wire, TSIGKey);
                requestMAC = TSIGSigner.Verify(wire, TSIGKey).MAC;
            }

            var framed = new Byte[wire.Length + 2];
            BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (UInt16) wire.Length);
            Buffer.BlockCopy(wire, 0, framed, 2, wire.Length);

            return (id, framed, requestMAC);

        }

        private static async Task<Byte[]> ReadFrameAsync(NetworkStream      Stream,
                                                         CancellationToken  CancellationToken)
        {

            var lengthPrefix = new Byte[2];
            await Stream.ReadExactlyAsync(lengthPrefix, CancellationToken).ConfigureAwait(false);

            var length = BinaryPrimitives.ReadUInt16BigEndian(lengthPrefix);

            if (length < 12)
                throw new InvalidDataException($"DNS stream frame of {length} octets is shorter than a DNS header.");

            var payload = new Byte[length];
            await Stream.ReadExactlyAsync(payload, CancellationToken).ConfigureAwait(false);

            return payload;

        }

        private sealed record ParsedFrame(DNSResponseCodes          ResponseCode,
                                          List<IDNSResourceRecord>  Answers);

        private static ParsedFrame ParseAndVerifyFrame(Byte[]      Frame,
                                                       UInt16      ExpectedId,
                                                       TSIGKey?    TSIGKey,
                                                       Boolean     FirstFrame,
                                                       Byte[]?     RequestMAC,
                                                       Byte[]?     PriorMAC,
                                                       UInt64?     PreviousTimeSigned,
                                                       out Byte[]? NextPriorMAC,
                                                       out UInt64? NextTimeSigned)
        {

            NextPriorMAC   = PriorMAC;
            NextTimeSigned = PreviousTimeSigned;

            Byte[] unsigned = Frame;

            if (TSIGKey is not null)
            {

                var verification = FirstFrame
                                       ? TSIGSigner.Verify(Frame, TSIGKey, RequestMAC: RequestMAC)
                                       : TSIGSigner.VerifySubsequent(Frame, TSIGKey, PriorMAC!, PreviousTimeSigned);

                if (!verification.IsValid)
                    throw new InvalidOperationException($"TSIG verification failed: {verification.Description}");

                if (!TSIGSigner.TryStripTSIG(Frame, out var stripped, out var tsig) ||
                    stripped is null || tsig is null)
                    throw new InvalidOperationException("Verified TSIG message could not be stripped.");

                unsigned       = stripped;
                NextPriorMAC   = tsig.MAC;
                NextTimeSigned = tsig.TimeSigned;

            }
            else if (TSIGSigner.TryStripTSIG(Frame, out var stripped, out _) && stripped is not null)
            {
                unsigned = stripped;
            }

            var id = BinaryPrimitives.ReadUInt16BigEndian(unsigned.AsSpan(0, 2));

            if (id != ExpectedId)
                throw new InvalidOperationException($"Unexpected DNS transaction ID {id} (expected {ExpectedId}).");

            if ((unsigned[2] & 0x80) == 0)
                throw new InvalidOperationException("Received a DNS query where a response was expected.");

            var responseCode = (DNSResponseCodes) (unsigned[3] & 0x0F);
            var qdCount      = BinaryPrimitives.ReadUInt16BigEndian(unsigned.AsSpan(4, 2));
            var anCount      = BinaryPrimitives.ReadUInt16BigEndian(unsigned.AsSpan(6, 2));

            using var stream = new MemoryStream(unsigned) { Position = 12 };

            for (var q = 0; q < qdCount; q++)
            {
                DNSTools.ExtractName(stream);
                stream.Position += 4;
            }

            var answers = new List<IDNSResourceRecord>(anCount);

            for (var i = 0; i < anCount; i++)
            {
                var rr = DNSInfo.ReadResourceRecord(stream)
                         ?? throw new InvalidDataException("Could not read resource record from transfer response.");
                answers.Add(rr);
            }

            return new ParsedFrame(responseCode, answers);

        }

        private static IPAddress Unmap(IPAddress Address)
            => Address.IsIPv4MappedToIPv6
                   ? Address.MapToIPv4()
                   : Address;

        #endregion

        #region Stop() / Dispose()

        public void Stop()
        {

            try
            {
                stopping.Cancel();
            }
            catch (ObjectDisposedException)
            { }

            foreach (var apex in workers.Keys.ToArray())
                StopWorker(apex, RemoveStatus: false);

        }

        public void Dispose()
        {

            if (Interlocked.Exchange(ref disposed, 1) != 0)
                return;

            Stop();
            stopping.Dispose();

        }

        #endregion

        #region (private) Say(Level, Text)

        private void Say(LogLevel Level, String Text)
            => OnNotice?.Invoke(Level, Text);

        #endregion

    }

}
