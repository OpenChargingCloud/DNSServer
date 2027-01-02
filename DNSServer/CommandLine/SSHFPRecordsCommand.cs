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

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace cloud.charging.open.DNSServer.CommandLine
{

    /// <summary>
    /// The SSHFP records of the name server: SSH host public-key fingerprints
    /// published in DNS (RFC 4255, RFC 6594, RFC 7479, RFC 8709).
    /// </summary>
    /// <remarks>
    /// <code>
    /// sshfpRecords                                                          every SSHFP record
    /// sshfpRecords &lt;name&gt;                                                   the SSHFP records of one host
    /// sshfpRecords add &lt;name&gt; &lt;algorithm&gt; &lt;fingerprintType&gt; &lt;hex&gt; [&lt;ttl&gt;]   publish the fingerprint
    /// sshfpRecords remove &lt;name&gt; [&lt;algorithm&gt; &lt;fingerprintType&gt; &lt;hex&gt; | &lt;hex&gt;]
    /// </code>
    /// Algorithm is 1 (rsa), 2 (dsa), 3 (ecdsa), 4 (ed25519) or 6 (ed448);
    /// fingerprint type is 1 (sha1, 40 hex digits) or 2 (sha256, 64 hex digits).
    /// </remarks>
    /// <param name="CLI">The command line of the DNS server.</param>
    public class SSHFPRecordsCommand(DNSServerCLI CLI) : TypedRecordsCommand(CLI,
                                                                             DNSResourceRecordTypes.SSHFP,
                                                                             CommandName,
                                                                             "<algorithm> <fingerprintType> <hex>",
                                                                             "host.example.org 4 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                                                                             DataWords:     3,
                                                                             ValueWord:     "<hex>",
                                                                             ValueExample:  "host.example.org 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    {

        /// <summary>
        /// The name this is typed as.
        /// </summary>
        public const String CommandName = "sshfpRecords";

    }

}
