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
using System.Diagnostics.CodeAnalysis;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace cloud.charging.open.DNSServer
{

    /// <summary>
    /// Authenticated denial of existence chain used when signing a zone.
    /// </summary>
    public enum DNSSECDenialMode
    {
        /// <summary>NSEC chain (RFC 4034 §4, RFC 4035 §2.3).</summary>
        NSEC,
        /// <summary>NSEC3 hashed chain (RFC 5155, RFC 9276 §3.1 defaults).</summary>
        NSEC3
    }

    /// <summary>
    /// Which key role(s) to rotate during a DNSSEC key rollover.
    /// </summary>
    public enum DNSSECRolloverRole
    {
        /// <summary>Rotate the Zone Signing Key (ZSK, or CSK in single-key mode).</summary>
        ZSK,
        /// <summary>Rotate the Key Signing Key (KSK, or CSK in single-key mode).</summary>
        KSK,
        /// <summary>Rotate all active signing keys of the zone.</summary>
        All
    }


    /// <summary>
    /// Per-zone online DNSSEC signing policy stored in the "dnssec" object of a
    /// primary zone in configuration.json. Private keys are NEVER stored here;
    /// they live in <see cref="DNSSECKeyStore"/>.
    /// </summary>
    public sealed record ZoneDNSSEC
    {

        #region Defaults

        /// <summary>Default signing algorithm: ECDSAP256SHA256 (13, RFC 8624 §3.1).</summary>
        public const Byte DefaultAlgorithm = 13;

        /// <summary>Default RRSIG validity window: 30 days (matching dnssec-signzone).</summary>
        public static readonly TimeSpan DefaultSignatureValidity = TimeSpan.FromDays(30);

        /// <summary>Default lead time before RRSIG expiry to trigger automatic re-signing: 7 days.</summary>
        public static readonly TimeSpan DefaultResignBefore = TimeSpan.FromDays(7);

        /// <summary>Minimum allowed RRSIG validity window.</summary>
        public static readonly TimeSpan MinSignatureValidity = TimeSpan.FromHours(1);

        /// <summary>Maximum allowed RRSIG validity window.</summary>
        public static readonly TimeSpan MaxSignatureValidity = TimeSpan.FromDays(365);

        /// <summary>Minimum allowed re-sign lead time.</summary>
        public static readonly TimeSpan MinResignBefore = TimeSpan.FromMinutes(10);

        /// <summary>Maximum NSEC3 extra iterations (RFC 9276 §3.1 recommends 0).</summary>
        public const UInt16 MaxNSEC3Iterations = 100;

        /// <summary>Disabled default.</summary>
        public static readonly ZoneDNSSEC Disabled = new ();

        #endregion

        #region Properties

        /// <summary>Whether online DNSSEC signing is enabled for this primary zone.</summary>
        public Boolean           Enabled            { get; init; } = false;

        /// <summary>DNSSEC algorithm number (8, 10, 13, 14, 15 or 16; default 13 = ECDSAP256SHA256).</summary>
        public Byte              Algorithm          { get; init; } = DefaultAlgorithm;

        /// <summary>Authenticated denial of existence chain: NSEC3 (default) or NSEC.</summary>
        public DNSSECDenialMode  Denial             { get; init; } = DNSSECDenialMode.NSEC3;

        /// <summary>Extra NSEC3 hash iterations (RFC 9276 §3.1 recommends 0).</summary>
        public UInt16            NSEC3Iterations    { get; init; } = 0;

        /// <summary>Optional NSEC3 salt as uppercase hex (empty by default per RFC 9276 §3.1).</summary>
        public String            NSEC3Salt          { get; init; } = "";

        /// <summary>Whether NSEC3 Opt-Out is enabled for insecure delegations (RFC 5155 §6).</summary>
        public Boolean           NSEC3OptOut        { get; init; } = false;

        /// <summary>How long freshly generated RRSIG signatures stay valid.</summary>
        public TimeSpan          SignatureValidity  { get; init; } = DefaultSignatureValidity;

        /// <summary>How long before RRSIG expiry the background resigner refreshes signatures.</summary>
        public TimeSpan          ResignBefore       { get; init; } = DefaultResignBefore;

        /// <summary>
        /// When false (default), the zone uses a separate KSK (flags 257) and ZSK (flags 256).
        /// When true, the zone uses a single Combined Signing Key (CSK, flags 257).
        /// </summary>
        public Boolean           SingleKey          { get; init; } = false;

        #endregion

        #region Helpers

        /// <summary>
        /// NSEC3 parameters for <see cref="DNSSECZoneSigner.Sign"/>, or null when using NSEC.
        /// </summary>
        public NSEC3Parameters? ToNSEC3Parameters()
            => Denial == DNSSECDenialMode.NSEC3
                   ? new NSEC3Parameters(
                         String.IsNullOrEmpty(NSEC3Salt) ? [] : Convert.FromHexString(NSEC3Salt),
                         NSEC3Iterations,
                         NSEC3OptOut
                     )
                   : null;

        #endregion

        #region (static) TryParse(JSON, Where, out DNSSEC, out Error)

        public static Boolean TryParse(JToken                                 JSON,
                                       String                                 Where,
                                       [NotNullWhen(true)]  out ZoneDNSSEC?   DNSSEC,
                                       [NotNullWhen(false)] out String?       Error,
                                       ZoneDNSSEC?                            Defaults = null)
        {

            DNSSEC = null;
            Error  = null;

            if (JSON is not JObject obj)
            {
                Error = $"{Where}: \"dnssec\" must be a JSON object.";
                return false;
            }

            String[] knownKeys = [
                "enabled", "algorithm", "denial",
                "nsec3Iterations", "nsec3Salt", "nsec3OptOut",
                "signatureValidity", "resignBefore", "singleKey"
            ];

            foreach (var property in obj.Properties())
                if (!knownKeys.Contains(property.Name, StringComparer.Ordinal))
                {
                    Error = $"{Where}: \"dnssec\" has unknown key \"{property.Name}\" (expected one of {String.Join(", ", knownKeys.Select(k => $"\"{k}\""))}).";
                    return false;
                }

            var d = Defaults ?? Disabled;

            var enabled = d.Enabled;
            if (obj["enabled"] is JToken enabledTok && enabledTok.Type != JTokenType.Null)
            {
                if (enabledTok.Type != JTokenType.Boolean)
                {
                    Error = $"{Where}: \"dnssec.enabled\" must be true or false.";
                    return false;
                }
                enabled = enabledTok.Value<Boolean>();
            }

            var algorithm = d.Algorithm;
            if (obj["algorithm"] is JToken algTok && algTok.Type != JTokenType.Null)
            {
                if (algTok.Type == JTokenType.Integer)
                {
                    var val = algTok.Value<Int64>();
                    if (val is < 0 or > Byte.MaxValue || !DNSSECSigning.IsSupportedForSigning((Byte) val))
                    {
                        Error = $"{Where}: \"dnssec.algorithm\" {val} is not supported for signing (use 8/RSASHA256, 10/RSASHA512, 13/ECDSAP256SHA256, 14/ECDSAP384SHA384, 15/ED25519 or 16/ED448).";
                        return false;
                    }
                    algorithm = (Byte) val;
                }
                else if (algTok.Type == JTokenType.String)
                {
                    if (!DNSSECSigning.TryParseSigningAlgorithm(algTok.Value<String>()!, out algorithm))
                    {
                        Error = $"{Where}: \"dnssec.algorithm\" '{algTok}' is not supported for signing (use 8/RSASHA256, 10/RSASHA512, 13/ECDSAP256SHA256, 14/ECDSAP384SHA384, 15/ED25519 or 16/ED448).";
                        return false;
                    }
                }
                else
                {
                    Error = $"{Where}: \"dnssec.algorithm\" must be a DNSSEC algorithm number or name.";
                    return false;
                }
            }

            var denial = d.Denial;
            if (obj["denial"] is JToken denialTok && denialTok.Type != JTokenType.Null)
            {
                if (denialTok.Type != JTokenType.String)
                {
                    Error = $"{Where}: \"dnssec.denial\" must be \"nsec\" or \"nsec3\".";
                    return false;
                }
                switch (denialTok.Value<String>()!.Trim().ToLowerInvariant())
                {
                    case "nsec":  denial = DNSSECDenialMode.NSEC;  break;
                    case "nsec3": denial = DNSSECDenialMode.NSEC3; break;
                    default:
                        Error = $"{Where}: \"dnssec.denial\" must be \"nsec\" or \"nsec3\", not '{denialTok}'.";
                        return false;
                }
            }

            var nsec3Iterations = d.NSEC3Iterations;
            if (obj["nsec3Iterations"] is JToken iterTok && iterTok.Type != JTokenType.Null)
            {
                if (iterTok.Type != JTokenType.Integer || iterTok.Value<Int64>() is < 0 or > MaxNSEC3Iterations)
                {
                    Error = $"{Where}: \"dnssec.nsec3Iterations\" must be an integer between 0 and {MaxNSEC3Iterations} (RFC 9276 §3.1 recommends 0).";
                    return false;
                }
                nsec3Iterations = (UInt16) iterTok.Value<Int64>();
            }

            var nsec3Salt = d.NSEC3Salt;
            if (obj["nsec3Salt"] is JToken saltTok && saltTok.Type != JTokenType.Null)
            {
                if (saltTok.Type != JTokenType.String)
                {
                    Error = $"{Where}: \"dnssec.nsec3Salt\" must be an empty string or even-length hex string (at most 32 bytes).";
                    return false;
                }
                var raw = saltTok.Value<String>()!.Trim();
                if (raw.Equals("-", StringComparison.Ordinal) || raw.Equals("none", StringComparison.OrdinalIgnoreCase))
                    raw = "";
                if (raw.Length > 64 || (raw.Length % 2) != 0 || !IsHex(raw))
                {
                    Error = $"{Where}: \"dnssec.nsec3Salt\" '{saltTok}' must be empty or even-length hexadecimal (at most 64 hex chars).";
                    return false;
                }
                nsec3Salt = raw.ToUpperInvariant();
            }

            var nsec3OptOut = d.NSEC3OptOut;
            if (obj["nsec3OptOut"] is JToken optOutTok && optOutTok.Type != JTokenType.Null)
            {
                if (optOutTok.Type != JTokenType.Boolean)
                {
                    Error = $"{Where}: \"dnssec.nsec3OptOut\" must be true or false.";
                    return false;
                }
                nsec3OptOut = optOutTok.Value<Boolean>();
            }

            var validity = d.SignatureValidity;
            if (obj["signatureValidity"] is JToken valTok && valTok.Type != JTokenType.Null)
            {
                if (!TryParseDuration(valTok, out validity) || validity < MinSignatureValidity || validity > MaxSignatureValidity)
                {
                    Error = $"{Where}: \"dnssec.signatureValidity\" must be between 1h and 365d.";
                    return false;
                }
            }

            var resignBefore = d.ResignBefore;
            if (obj["resignBefore"] is JToken resignTok && resignTok.Type != JTokenType.Null)
            {
                if (!TryParseDuration(resignTok, out resignBefore) || resignBefore < MinResignBefore)
                {
                    Error = $"{Where}: \"dnssec.resignBefore\" must be at least 10m.";
                    return false;
                }
            }
            else if (resignBefore >= validity)
            {
                resignBefore = TimeSpan.FromSeconds(Math.Max(MinResignBefore.TotalSeconds, Math.Floor(validity.TotalSeconds / 4)));
            }

            if (resignBefore >= validity)
            {
                Error = $"{Where}: \"dnssec.resignBefore\" ({(Int64) resignBefore.TotalSeconds}s) must be shorter than \"dnssec.signatureValidity\" ({(Int64) validity.TotalSeconds}s).";
                return false;
            }

            var singleKey = d.SingleKey;
            if (obj["singleKey"] is JToken singleKeyTok && singleKeyTok.Type != JTokenType.Null)
            {
                if (singleKeyTok.Type != JTokenType.Boolean)
                {
                    Error = $"{Where}: \"dnssec.singleKey\" must be true or false.";
                    return false;
                }
                singleKey = singleKeyTok.Value<Boolean>();
            }

            DNSSEC = new ZoneDNSSEC {
                         Enabled            = enabled,
                         Algorithm          = algorithm,
                         Denial             = denial,
                         NSEC3Iterations    = nsec3Iterations,
                         NSEC3Salt          = nsec3Salt,
                         NSEC3OptOut        = nsec3OptOut,
                         SignatureValidity  = validity,
                         ResignBefore       = resignBefore,
                         SingleKey          = singleKey
                     };

            return true;

        }

        private static Boolean IsHex(String Text)
        {
            foreach (var ch in Text)
                if (!Uri.IsHexDigit(ch))
                    return false;
            return true;
        }

        private static Boolean TryParseDuration(JToken Token, out TimeSpan Duration)
        {
            Duration = TimeSpan.Zero;
            if (Token.Type == JTokenType.Integer)
            {
                var secs = Token.Value<Int64>();
                if (secs <= 0) return false;
                Duration = TimeSpan.FromSeconds(secs);
                return true;
            }
            if (Token.Type == JTokenType.String &&
                DNSServerSettings.TryParseTTL(Token.Value<String>()!, out Duration))
                return Duration > TimeSpan.Zero;
            return false;
        }

        #endregion

        #region ToJSON()

        public JObject ToJSON()
            => new (
                   new JProperty("enabled",            Enabled),
                   new JProperty("algorithm",          Algorithm),
                   new JProperty("algorithmName",      DNSSECSigning.AlgorithmName(Algorithm)),
                   new JProperty("denial",             Denial == DNSSECDenialMode.NSEC3 ? "nsec3" : "nsec"),
                   new JProperty("nsec3Iterations",    NSEC3Iterations),
                   new JProperty("nsec3Salt",          NSEC3Salt),
                   new JProperty("nsec3OptOut",        NSEC3OptOut),
                   new JProperty("signatureValidity",  (Int64) SignatureValidity.TotalSeconds),
                   new JProperty("resignBefore",       (Int64) ResignBefore.TotalSeconds),
                   new JProperty("singleKey",          SingleKey)
               );

        /// <summary>
        /// Compact configuration representation persisted in configuration.json
        /// (omits computed display fields such as algorithmName).
        /// </summary>
        public JObject ToConfigJSON()
            => new (
                   new JProperty("enabled",            Enabled),
                   new JProperty("algorithm",          Algorithm),
                   new JProperty("denial",             Denial == DNSSECDenialMode.NSEC3 ? "nsec3" : "nsec"),
                   new JProperty("nsec3Iterations",    NSEC3Iterations),
                   new JProperty("nsec3Salt",          NSEC3Salt),
                   new JProperty("nsec3OptOut",        NSEC3OptOut),
                   new JProperty("signatureValidity",  (Int64) SignatureValidity.TotalSeconds),
                   new JProperty("resignBefore",       (Int64) ResignBefore.TotalSeconds),
                   new JProperty("singleKey",          SingleKey)
               );

        #endregion

    }


    /// <summary>
    /// Public metadata of one active DNSSEC signing key (never carries private key material).
    /// </summary>
    public sealed record DNSSECKeySummary(String          Role,
                                          UInt16          KeyTag,
                                          Byte            Algorithm,
                                          String          AlgorithmName,
                                          UInt16          Flags,
                                          DateTimeOffset  CreatedAt,
                                          String          DNSKEY,
                                          String          DSSha256,
                                          String          DSSha384)
    {

        public JObject ToJSON()
            => new (
                   new JProperty("role",           Role),
                   new JProperty("keyTag",         KeyTag),
                   new JProperty("algorithm",      Algorithm),
                   new JProperty("algorithmName",  AlgorithmName),
                   new JProperty("flags",          Flags),
                   new JProperty("createdAt",      CreatedAt.ToString("o", CultureInfo.InvariantCulture)),
                   new JProperty("dnskey",         DNSKEY),
                   new JProperty("dsSha256",       DSSha256),
                   new JProperty("dsSha384",       DSSha384)
               );

    }


    /// <summary>
    /// Live signing status of a primary zone, exposed by the JSON API and CLI.
    /// </summary>
    public sealed record ZoneDNSSECState(ZoneDNSSEC                       Settings,
                                         Boolean                          Signed,
                                         DateTimeOffset?                  SignedAt,
                                         DateTimeOffset?                  SignaturesExpireAt,
                                         IReadOnlyList<DNSSECKeySummary>  Keys)
    {

        public JObject ToJSON()
        {
            var json = Settings.ToJSON();
            json.Add(new JProperty("signed",             Signed));
            json.Add(new JProperty("signedAt",           SignedAt?.ToString("o", CultureInfo.InvariantCulture)));
            json.Add(new JProperty("signaturesExpireAt", SignaturesExpireAt?.ToString("o", CultureInfo.InvariantCulture)));
            json.Add(new JProperty("keys",               new JArray(Keys.Select(k => k.ToJSON()))));
            return json;
        }

    }

}
