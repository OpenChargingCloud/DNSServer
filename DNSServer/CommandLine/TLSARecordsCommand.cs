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
    /// The TLSA records of the name server: DANE TLS certificate associations
    /// for a service port and host (RFC 6698).
    /// </summary>
    /// <remarks>
    /// <code>
    /// tlsaRecords                                                                 every TLSA record
    /// tlsaRecords &lt;name&gt;                                                          the TLSA records of one name
    /// tlsaRecords add &lt;name&gt; &lt;usage&gt; &lt;selector&gt; &lt;matchingType&gt; &lt;hex&gt; [&lt;ttl&gt;]      bind the certificate or key
    /// tlsaRecords remove &lt;name&gt; [&lt;usage&gt; &lt;selector&gt; &lt;matchingType&gt; &lt;hex&gt; | &lt;hex&gt;]
    /// </code>
    /// Usage is 0 (pkix-ta), 1 (pkix-ee), 2 (dane-ta) or 3 (dane-ee); selector
    /// is 0 (cert) or 1 (spki); matching type is 0 (full), 1 (sha256) or 2
    /// (sha512).
    /// </remarks>
    /// <param name="CLI">The command line of the DNS server.</param>
    public class TLSARecordsCommand(DNSServerCLI CLI) : TypedRecordsCommand(CLI,
                                                                            DNSResourceRecordTypes.TLSA,
                                                                            CommandName,
                                                                            "<usage> <selector> <matchingType> <hex>",
                                                                            "_443._tcp.example.org 3 1 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                                                                            DataWords:     4,
                                                                            ValueWord:     "<hex>",
                                                                            ValueExample:  "_443._tcp.example.org 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    {

        /// <summary>
        /// The name this is typed as.
        /// </summary>
        public const String CommandName = "tlsaRecords";

    }

}
