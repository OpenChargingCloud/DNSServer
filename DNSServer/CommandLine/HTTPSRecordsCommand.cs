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
    /// The HTTPS records of the name server: HTTPS service bindings with ALPN,
    /// port, ECH and IP hints (RFC 9460).
    /// </summary>
    /// <remarks>
    /// <code>
    /// httpsRecords                                                        every HTTPS record
    /// httpsRecords &lt;name&gt;                                                 the HTTPS records of one name
    /// httpsRecords add &lt;name&gt; &lt;priority&gt; &lt;target&gt; [&lt;param&gt; ...] [&lt;ttl&gt;]   bind the HTTPS endpoint
    /// httpsRecords remove &lt;name&gt; [&lt;priority&gt; &lt;target&gt; [&lt;param&gt; ...] | &lt;target&gt;]
    /// </code>
    /// Priority 0 is AliasMode (e.g. at a zone apex where CNAME cannot stand);
    /// priority 1..65535 is ServiceMode (target "." means the owner name itself,
    /// followed by optional SvcParams such as alpn="h2,h3", port=8443,
    /// ipv4hint=192.0.2.10, ipv6hint=2001:db8::10).
    /// </remarks>
    /// <param name="CLI">The command line of the DNS server.</param>
    public class HTTPSRecordsCommand(DNSServerCLI CLI) : TypedRecordsCommand(CLI,
                                                                             DNSResourceRecordTypes.HTTPS,
                                                                             CommandName,
                                                                             "<priority> <target> [<param> ...]",
                                                                             "example.org 1 . alpn=\"h2,h3\"",
                                                                             DataWords:          2,
                                                                             ValueWord:          "<target>",
                                                                             ValueExample:       "example.org .",
                                                                             VariableDataWords:  true)
    {

        /// <summary>
        /// The name this is typed as.
        /// </summary>
        public const String CommandName = "httpsRecords";

    }

}
