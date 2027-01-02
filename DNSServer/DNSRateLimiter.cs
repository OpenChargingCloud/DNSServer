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
using System.Net.Sockets;
using System.Collections.Concurrent;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace cloud.charging.open.DNSServer
{

    /// <summary>
    /// Per-client-prefix UDP Response Rate Limiting (RRL): throttles excessive
    /// UDP queries per IPv4/IPv6 network prefix to mitigate spoofing and
    /// reflection/amplification floods while leaving authenticated/stream
    /// transports (TCP, DoT, DoH, DNS-over-SSH) unaffected.
    /// </summary>
    /// <remarks>
    /// When a client prefix exceeds its window budget, <c>Slip</c> controls
    /// whether every N-th throttled query receives a tiny truncated (<c>TC=1</c>)
    /// reply so legitimate resolvers behind the same prefix retry over TCP, or
    /// whether every excess query is dropped silently (<c>Slip == 0</c>).
    /// </remarks>
    public sealed class DNSRateLimiter(IDNSRequestHandler         Inner,
                                       Func<DNSRateLimitSettings> CurrentSettings,
                                       Func<DateTimeOffset>?      Now = null) : IDNSRequestHandler
    {

        #region Data

        /// <summary>
        /// Maximum number of tracked client prefixes kept simultaneously so a
        /// spoofed-prefix flood remains strictly bounded in memory.
        /// </summary>
        public const Int32 MaxTrackedPrefixes = 4096;

        private sealed class PrefixBucket
        {
            public readonly Lock  Gate = new ();
            public Int64          WindowIndex;
            public Int32          AllowedInWindow;
            public Int64          OverLimitCount;
            public Int64          LastTouchedTicks;
        }

        private readonly Func<DateTimeOffset>                        now      = Now ?? (() => DateTimeOffset.UtcNow);
        private readonly ConcurrentDictionary<String, PrefixBucket>  buckets  = new (StringComparer.Ordinal);
        private          Int64                                       dropped;
        private          Int64                                       slipped;

        #endregion

        #region Properties

        /// <summary>
        /// UDP requests silently dropped by RRL since the start.
        /// </summary>
        public Int64 Dropped
            => Interlocked.Read(ref dropped);

        /// <summary>
        /// UDP requests answered with a truncated (<c>TC=1</c>) RRL slip reply
        /// so legitimate clients retry over TCP.
        /// </summary>
        public Int64 Slipped
            => Interlocked.Read(ref slipped);

        #endregion

        #region Events

        /// <summary>
        /// Fired when a UDP query is throttled: <c>true</c> when answered with a
        /// truncated slip reply, <c>false</c> when silently dropped.
        /// </summary>
        public event Action<Boolean>? OnThrottled;

        #endregion


        #region ProcessDNSRequest(Request, CancellationToken)

        public Task<DNSResponse?> ProcessDNSRequest(DNSPacket          Request,
                                                    CancellationToken  CancellationToken = default)
        {

            // RRL applies strictly to unauthenticated unicast UDP datagrams;
            // stream (TCP, DoT, SSH) and HTTPS (DoH) clients completed a
            // transport handshake and cannot spoof their source address.
            if (Request.OverStream || Request.OverHTTP || Request.ReceivedViaMulticast)
                return Inner.ProcessDNSRequest(Request, CancellationToken);

            var settings = CurrentSettings();

            if (!settings.Enabled || settings.ResponsesPerSecond <= 0)
                return Inner.ProcessDNSRequest(Request, CancellationToken);

            var moment      = now();
            var windowTicks = Math.Max(1L, settings.WindowSeconds * TimeSpan.TicksPerSecond);
            var windowIndex = moment.UtcTicks / windowTicks;
            var budget      = Math.Max(1, settings.ResponsesPerSecond * Math.Max(1, settings.WindowSeconds));
            var prefixKey   = PrefixKeyOf(Request.RemoteSocket.IPAddress.ToDotNet(), settings.IPv4PrefixLength, settings.IPv6PrefixLength);

            if (buckets.Count >= MaxTrackedPrefixes && !buckets.ContainsKey(prefixKey))
                PruneStaleBuckets(moment.UtcTicks - (windowTicks * 2));

            var bucket = buckets.GetOrAdd(prefixKey, _ => new PrefixBucket {
                             WindowIndex       = windowIndex,
                             LastTouchedTicks  = moment.UtcTicks
                         });

            Boolean allowed;
            Int64   overCount = 0;

            lock (bucket.Gate)
            {

                bucket.LastTouchedTicks = moment.UtcTicks;

                if (bucket.WindowIndex != windowIndex)
                {
                    bucket.WindowIndex      = windowIndex;
                    bucket.AllowedInWindow  = 0;
                }

                if (bucket.AllowedInWindow < budget)
                {
                    bucket.AllowedInWindow++;
                    allowed = true;
                }
                else
                {
                    bucket.OverLimitCount++;
                    overCount = bucket.OverLimitCount;
                    allowed   = false;
                }

            }

            if (allowed)
                return Inner.ProcessDNSRequest(Request, CancellationToken);

            if (settings.Slip > 0 && (overCount % settings.Slip) == 0)
            {

                Interlocked.Increment(ref slipped);
                OnThrottled?.Invoke(true);

                var opt = Request.AdditionalRRs.OfType<OPT>().Any()
                              ? new IDNSResourceRecord[] { new OPT(UDPPayloadSize: 1232, ExtendedRCODE: 0, Version: 0, Flags: 0) }
                              : [];

                return Task.FromResult<DNSResponse?>(
                           Request.CreateResponse(
                               Opcode:               Request.Opcode,
                               AuthoritativeAnswer:  false,
                               Truncation:           true,
                               RecursionDesired:     Request.RecursionDesired,
                               RecursionAvailable:   false,
                               ResponseCode:         DNSResponseCodes.NoError,
                               AnswerRRs:            [],
                               AuthorityRRs:         [],
                               AdditionalRRs:        opt
                           )
                       );

            }

            Interlocked.Increment(ref dropped);
            OnThrottled?.Invoke(false);

            return Task.FromResult<DNSResponse?>(null);

        }

        #endregion

        #region (static) PrefixKeyOf(Address, IPv4PrefixLength, IPv6PrefixLength)

        public static String PrefixKeyOf(IPAddress  Address,
                                         Int32      IPv4PrefixLength,
                                         Int32      IPv6PrefixLength)
        {

            var unmapped = Address.IsIPv4MappedToIPv6
                               ? Address.MapToIPv4()
                               : Address;

            var bytes        = unmapped.GetAddressBytes();
            var maxBits      = bytes.Length * 8;
            var prefixLength = Math.Clamp(unmapped.AddressFamily == AddressFamily.InterNetwork
                                              ? IPv4PrefixLength
                                              : IPv6PrefixLength,
                                          0,
                                          maxBits);

            var fullBytes = prefixLength / 8;
            var remBits   = prefixLength % 8;

            if (fullBytes < bytes.Length && remBits > 0)
            {
                var mask = (Byte) (0xFF << (8 - remBits));
                bytes[fullBytes] &= mask;
                fullBytes++;
            }

            for (var i = fullBytes; i < bytes.Length; i++)
                bytes[i] = 0;

            return $"{new IPAddress(bytes)}/{prefixLength}";

        }

        private void PruneStaleBuckets(Int64 OlderThanTicks)
        {

            foreach (var entry in buckets)
                if (Volatile.Read(ref entry.Value.LastTouchedTicks) < OlderThanTicks)
                    buckets.TryRemove(entry.Key, out _);

            if (buckets.Count >= MaxTrackedPrefixes)
            {
                foreach (var key in buckets.Keys.Take(MaxTrackedPrefixes / 4))
                    buckets.TryRemove(key, out _);
            }

        }

        #endregion

    }

}
