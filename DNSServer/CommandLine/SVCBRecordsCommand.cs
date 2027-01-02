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
    /// The SVCB records of the name server: general service bindings with
    /// alternative endpoints and SvcParams (RFC 9460).
    /// </summary>
    /// <remarks>
    /// <code>
    /// svcbRecords                                                        every SVCB record
    /// svcbRecords &lt;name&gt;                                                 the SVCB records of one service
    /// svcbRecords add &lt;name&gt; &lt;priority&gt; &lt;target&gt; [&lt;param&gt; ...] [&lt;ttl&gt;]   bind the service endpoint
    /// svcbRecords remove &lt;name&gt; [&lt;priority&gt; &lt;target&gt; [&lt;param&gt; ...] | &lt;target&gt;]
    /// </code>
    /// Priority 0 is AliasMode (target is another name); priority 1..65535 is
    /// ServiceMode (target "." means the owner name itself, followed by optional
    /// SvcParams such as alpn="h2", port=8443, ipv4hint=192.0.2.10).
    /// </remarks>
    /// <param name="CLI">The command line of the DNS server.</param>
    public class SVCBRecordsCommand(DNSServerCLI CLI) : TypedRecordsCommand(CLI,
                                                                            DNSResourceRecordTypes.SVCB,
                                                                            CommandName,
                                                                            "<priority> <target> [<param> ...]",
                                                                            "_dns.resolver.arpa 1 dns.example.org alpn=dot port=853",
                                                                            DataWords:          2,
                                                                            ValueWord:          "<target>",
                                                                            ValueExample:       "_dns.resolver.arpa dns.example.org",
                                                                            VariableDataWords:  true)
    {

        /// <summary>
        /// The name this is typed as.
        /// </summary>
        public const String CommandName = "svcbRecords";

    }

}
