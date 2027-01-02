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

using cloud.charging.open.protocols.WWCP.Node.Logging;

#endregion

namespace cloud.charging.open.DNSServer
{

    /// <summary>
    /// Periodic background worker that automatically re-signs DNSSEC-enabled
    /// primary zones once their RRSIGs enter the configured <see cref="ZoneDNSSEC.ResignBefore"/>
    /// lead window (RFC 6781), bumping the SOA serial so secondaries are notified.
    /// </summary>
    public sealed class DNSSECResigner : IDisposable
    {

        #region Data

        private readonly ResourceRecords       records;
        private readonly TimeSpan              checkInterval;
        private readonly Func<DateTimeOffset>  now;
        private          Timer?                timer;
        private          Int32                 running;
        private          Boolean               disposed;

        #endregion

        #region Events

        public event Action<LogLevel, String>? OnNotice;

        #endregion

        #region Constructor(s)

        public DNSSECResigner(ResourceRecords        Records,
                              TimeSpan?              CheckInterval = null,
                              Func<DateTimeOffset>?  Now           = null)
        {
            this.records       = Records;
            this.checkInterval = CheckInterval ?? TimeSpan.FromMinutes(15);
            this.now           = Now ?? (() => DateTimeOffset.UtcNow);
        }

        #endregion

        #region Start() / CheckNow()

        public void Start()
        {
            if (disposed || timer is not null)
                return;

            timer = new Timer(_ => CheckNow(), null, checkInterval, checkInterval);
        }

        /// <summary>
        /// Inspect all DNSSEC-enabled primary zones and immediately re-sign any
        /// whose RRSIG expiration is within <see cref="ZoneDNSSEC.ResignBefore"/>.
        /// Returns how many zones were re-signed.
        /// </summary>
        public Int32 CheckNow()
        {

            if (disposed || Interlocked.CompareExchange(ref running, 1, 0) != 0)
                return 0;

            var resigned = 0;

            try
            {
                foreach (var zone in records.ZonesDueForResign(now()))
                {
                    if (records.TryResignZone(zone.Name.FullName, out var updated, out var state, out var error, out _))
                    {
                        resigned++;
                        OnNotice?.Invoke(LogLevel.Notice,
                                         $"Automatically re-signed DNSSEC zone {updated!.Name.FullName}: serial {updated.Serial}, signatures valid until {state!.SignaturesExpireAt:O}.");
                    }
                    else
                    {
                        OnNotice?.Invoke(LogLevel.Error,
                                         $"Automatic DNSSEC re-sign of {zone.Name.FullName} failed: {error}");
                    }
                }
            }
            catch (Exception e)
            {
                OnNotice?.Invoke(LogLevel.Error, $"Automatic DNSSEC re-sign check failed: {e.Message}");
            }
            finally
            {
                Interlocked.Exchange(ref running, 0);
            }

            return resigned;

        }

        #endregion

        #region Dispose()

        public void Dispose()
        {
            if (disposed)
                return;
            disposed = true;
            timer?.Dispose();
            timer = null;
        }

        #endregion

    }

}
