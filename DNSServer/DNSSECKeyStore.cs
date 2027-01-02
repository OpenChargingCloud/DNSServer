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

using System.Globalization;
using System.Text;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace cloud.charging.open.DNSServer
{

    /// <summary>
    /// Persistent on-disk store for authoritative DNSSEC signing keys.
    /// One JSON file per zone lives in <see cref="Directory"/> (mode 0700 / 0600 on Unix),
    /// kept strictly separate from configuration.json so private keys are never exposed
    /// over the settings or zones JSON APIs.
    /// </summary>
    public sealed class DNSSECKeyStore : IDisposable
    {

        #region (private) StoredKey

        private sealed record StoredKey(String            Role,
                                        Byte              Algorithm,
                                        UInt16            KeyTag,
                                        UInt16            Flags,
                                        DateTimeOffset    CreatedAt,
                                        Boolean           Active,
                                        String            PrivateKeyBase64,
                                        DNSSECSigningKey  Key);

        #endregion

        #region Data

        private readonly Lock                                   gate    = new ();
        private readonly Dictionary<String, List<StoredKey>>    byZone  = new (StringComparer.Ordinal);
        private readonly TimeSpan                               keyTTL;
        private          Boolean                                disposed;

        #endregion

        #region Properties

        /// <summary>Directory on disk holding per-zone DNSSEC private key files.</summary>
        public String Directory { get; }

        #endregion

        #region Constructor(s)

        public DNSSECKeyStore(String     Directory,
                              TimeSpan?  KeyTTL = null)
        {
            this.Directory = Path.GetFullPath(Directory);
            this.keyTTL    = KeyTTL ?? TimeSpan.FromHours(1);
        }

        #endregion

        #region EnsureKeys(ZoneName, Policy)

        /// <summary>
        /// Return the active signing keys for <paramref name="ZoneName"/> matching
        /// <paramref name="Policy"/>, loading them from disk or generating and
        /// persisting fresh ones when none match yet.
        /// </summary>
        public (IReadOnlyList<DNSSECSigningKey> Keys, IReadOnlyList<DNSSECKeySummary> Summaries)
            EnsureKeys(DomainName  ZoneName,
                       ZoneDNSSEC  Policy)
        {

            lock (gate)
            {

                ObjectDisposedException.ThrowIf(disposed, this);

                var apex = Normalize(ZoneName.FullName);
                var list = LoadLocked(apex, ZoneName);

                var active = list.Where(k => k.Active && k.Algorithm == Policy.Algorithm).ToList();

                var needSingle = Policy.SingleKey;
                var hasCSK     = active.Any(k => k.Role == "CSK");
                var hasKSK     = active.Any(k => k.Role == "KSK");
                var hasZSK     = active.Any(k => k.Role == "ZSK");

                var dirty = false;

                // Deactivate keys of a different algorithm or incompatible split/CSK mode.
                for (var i = 0; i < list.Count; i++)
                {
                    var k = list[i];
                    if (!k.Active)
                        continue;

                    var compatible = k.Algorithm == Policy.Algorithm &&
                                     (needSingle ? k.Role == "CSK" : k.Role is "KSK" or "ZSK");

                    if (!compatible)
                    {
                        list[i] = k with { Active = false };
                        dirty   = true;
                    }
                }

                if (needSingle)
                {
                    if (!hasCSK)
                    {
                        list.Add(GenerateStored(ZoneName, Policy.Algorithm, "CSK", KeySigningKey: true));
                        dirty = true;
                    }
                }
                else
                {
                    if (!hasKSK)
                    {
                        list.Add(GenerateStored(ZoneName, Policy.Algorithm, "KSK", KeySigningKey: true));
                        dirty = true;
                    }
                    if (!hasZSK)
                    {
                        list.Add(GenerateStored(ZoneName, Policy.Algorithm, "ZSK", KeySigningKey: false));
                        dirty = true;
                    }
                }

                if (dirty)
                    SaveLocked(apex, ZoneName, list);

                return ActiveResult(list);

            }

        }

        #endregion

        #region Rollover(ZoneName, Policy, Role)

        /// <summary>
        /// Generate fresh replacement key(s) for <paramref name="Role"/>, retire the
        /// previous active key(s) of that role, persist atomically, and return the
        /// newly active key set.
        /// </summary>
        public (IReadOnlyList<DNSSECSigningKey> Keys, IReadOnlyList<DNSSECKeySummary> Summaries)
            Rollover(DomainName         ZoneName,
                     ZoneDNSSEC         Policy,
                     DNSSECRolloverRole Role)
        {

            lock (gate)
            {

                ObjectDisposedException.ThrowIf(disposed, this);

                var apex = Normalize(ZoneName.FullName);
                var list = LoadLocked(apex, ZoneName);

                var rotateCSK = Policy.SingleKey;
                var rotateKSK = !Policy.SingleKey && Role is DNSSECRolloverRole.KSK or DNSSECRolloverRole.All;
                var rotateZSK = !Policy.SingleKey && Role is DNSSECRolloverRole.ZSK or DNSSECRolloverRole.All;

                for (var i = 0; i < list.Count; i++)
                {
                    var k = list[i];
                    if (!k.Active)
                        continue;

                    var retire = k.Algorithm != Policy.Algorithm ||
                                 (rotateCSK) ||
                                 (rotateKSK && k.Role == "KSK") ||
                                 (rotateZSK && k.Role == "ZSK") ||
                                 (!Policy.SingleKey && k.Role == "CSK");

                    if (retire)
                        list[i] = k with { Active = false };
                }

                if (rotateCSK)
                    list.Add(GenerateStored(ZoneName, Policy.Algorithm, "CSK", KeySigningKey: true));
                else
                {
                    if (rotateKSK || !list.Any(k => k.Active && k.Role == "KSK"))
                        list.Add(GenerateStored(ZoneName, Policy.Algorithm, "KSK", KeySigningKey: true));
                    if (rotateZSK || !list.Any(k => k.Active && k.Role == "ZSK"))
                        list.Add(GenerateStored(ZoneName, Policy.Algorithm, "ZSK", KeySigningKey: false));
                }

                SaveLocked(apex, ZoneName, list);

                return ActiveResult(list);

            }

        }

        #endregion

        #region SummariesOf(ZoneName, Policy)

        /// <summary>
        /// Return public summaries of active keys already present for <paramref name="ZoneName"/>
        /// without generating new keys.
        /// </summary>
        public IReadOnlyList<DNSSECKeySummary> SummariesOf(DomainName  ZoneName,
                                                           ZoneDNSSEC  Policy)
        {
            lock (gate)
            {
                if (disposed || !Policy.Enabled)
                    return [];

                var apex = Normalize(ZoneName.FullName);
                var list = LoadLocked(apex, ZoneName);
                return ActiveResult(list).Summaries;
            }
        }

        #endregion

        #region (private) Helpers

        private StoredKey GenerateStored(DomainName  ZoneName,
                                         Byte        Algorithm,
                                         String      Role,
                                         Boolean     KeySigningKey)
        {
            var generated = DNSSECSigningKey.Generate(ZoneName, Algorithm, KeySigningKey: KeySigningKey, TimeToLive: keyTTL);
            return new StoredKey(
                       Role:              Role,
                       Algorithm:         Algorithm,
                       KeyTag:            generated.KeyTag,
                       Flags:             generated.DNSKEY.Flags,
                       CreatedAt:         DateTimeOffset.UtcNow,
                       Active:            true,
                       PrivateKeyBase64:  generated.ExportPrivateKeyBase64(),
                       Key:               generated
                   );
        }

        private static (IReadOnlyList<DNSSECSigningKey> Keys, IReadOnlyList<DNSSECKeySummary> Summaries)
            ActiveResult(List<StoredKey> List)
        {
            var active = List.Where(k => k.Active).
                              OrderByDescending(k => k.Key.IsKeySigningKey).
                              ThenBy(k => k.KeyTag).
                              ToArray();

            var keys      = active.Select(k => k.Key).ToArray();
            var summaries = active.Select(k => new DNSSECKeySummary(
                                                   Role:           k.Role,
                                                   KeyTag:         k.KeyTag,
                                                   Algorithm:      k.Algorithm,
                                                   AlgorithmName:  DNSSECSigning.AlgorithmName(k.Algorithm),
                                                   Flags:          k.Flags,
                                                   CreatedAt:      k.CreatedAt,
                                                   DNSKEY:         k.Key.DNSKEY.ToZoneFileString(),
                                                   DSSha256:       k.Key.DelegationSigner(2).ToZoneFileString(),
                                                   DSSha384:       k.Key.DelegationSigner(4).ToZoneFileString()
                                               )).
                                   ToArray();

            return (keys, summaries);
        }

        private List<StoredKey> LoadLocked(String      Apex,
                                           DomainName  ZoneName)
        {

            if (byZone.TryGetValue(Apex, out var cached))
                return cached;

            var list = new List<StoredKey>();
            var path = FilePathOf(Apex);

            if (File.Exists(path))
            {
                var doc = JObject.Parse(File.ReadAllText(path, Encoding.UTF8));
                if (doc["keys"] is JArray arr)
                {
                    foreach (var item in arr.OfType<JObject>())
                    {
                        var role    = item["role"]?.Value<String>() ?? "ZSK";
                        var alg     = (Byte) (item["algorithm"]?.Value<Int32>() ?? 0);
                        var active  = item["active"]?.Value<Boolean>() ?? true;
                        var privB64 = item["privateKey"]?.Value<String>();
                        if (String.IsNullOrWhiteSpace(privB64) || !DNSSECSigning.IsSupportedForSigning(alg))
                            continue;

                        var createdText = item["createdAt"]?.Value<String>();
                        var createdAt   = createdText is not null &&
                                          DateTimeOffset.TryParse(createdText, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsed)
                                              ? parsed
                                              : DateTimeOffset.UtcNow;

                        var isKSK   = role is "KSK" or "CSK";
                        var key     = DNSSECSigningKey.ImportBase64(ZoneName, alg, privB64, KeySigningKey: isKSK, TimeToLive: keyTTL);

                        list.Add(new StoredKey(
                                     Role:              role,
                                     Algorithm:         alg,
                                     KeyTag:            key.KeyTag,
                                     Flags:             key.DNSKEY.Flags,
                                     CreatedAt:         createdAt,
                                     Active:            active,
                                     PrivateKeyBase64:  privB64,
                                     Key:               key
                                 ));
                    }
                }
            }

            byZone[Apex] = list;
            return list;

        }

        private void SaveLocked(String           Apex,
                                DomainName       ZoneName,
                                List<StoredKey>  List)
        {

            if (!System.IO.Directory.Exists(Directory))
            {
                System.IO.Directory.CreateDirectory(Directory);
                if (!OperatingSystem.IsWindows())
                {
                    try
                    {
                        File.SetUnixFileMode(Directory,
                                             UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                    }
                    catch { }
                }
            }

            var doc = new JObject(
                          new JProperty("zone", ZoneName.FullName),
                          new JProperty("keys", new JArray(List.Select(k => new JObject(
                              new JProperty("role",        k.Role),
                              new JProperty("algorithm",   k.Algorithm),
                              new JProperty("keyTag",      k.KeyTag),
                              new JProperty("flags",       k.Flags),
                              new JProperty("createdAt",   k.CreatedAt.ToString("o", CultureInfo.InvariantCulture)),
                              new JProperty("active",      k.Active),
                              new JProperty("privateKey",  k.PrivateKeyBase64)
                          ))))
                      );

            var path = FilePathOf(Apex);
            var tmp  = path + ".tmp";

            File.WriteAllText(tmp, doc.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

            if (!OperatingSystem.IsWindows())
            {
                try
                {
                    File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                }
                catch { }
            }

            File.Move(tmp, path, overwrite: true);

        }

        private String FilePathOf(String Apex)
        {
            var safe = new StringBuilder(Apex.Length);
            foreach (var ch in Apex)
                safe.Append(Char.IsLetterOrDigit(ch) || ch is '.' or '-' or '_' ? ch : '_');
            return Path.Combine(Directory, $"{(safe.Length == 0 ? "root" : safe.ToString())}.dnssec.json");
        }

        private static String Normalize(String Name)
            => Name.Trim().TrimEnd('.').ToLowerInvariant();

        #endregion

        #region Dispose()

        public void Dispose()
        {
            lock (gate)
            {
                if (disposed)
                    return;
                disposed = true;
                foreach (var list in byZone.Values)
                    foreach (var entry in list)
                        try { entry.Key.Dispose(); } catch { }
                byZone.Clear();
            }
        }

        #endregion

    }

}
