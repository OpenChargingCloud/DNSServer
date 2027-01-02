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
    /// The CAA records of the name server: which certification authorities may
    /// issue TLS certificates for a domain (RFC 8659).
    /// </summary>
    /// <remarks>
    /// <code>
    /// caaRecords                                                   every CAA record
    /// caaRecords &lt;name&gt;                                            the CAA records of one name
    /// caaRecords add &lt;name&gt; &lt;flags&gt; &lt;tag&gt; "&lt;value&gt;" [&lt;ttl&gt;]        the name answers with the CAA policy as well
    /// caaRecords remove &lt;name&gt; [&lt;flags&gt; &lt;tag&gt; "&lt;value&gt;" | "&lt;value&gt;"]
    /// </code>
    /// Flags are 0, or 128 for issuer-critical; tags are ASCII letters and
    /// digits such as "issue", "issuewild" or "iodef".
    /// </remarks>
    /// <param name="CLI">The command line of the DNS server.</param>
    public class CAARecordsCommand(DNSServerCLI CLI) : TypedRecordsCommand(CLI,
                                                                           DNSResourceRecordTypes.CAA,
                                                                           CommandName,
                                                                           "<flags> <tag> \"<value>\"",
                                                                           "example.org 0 issue \"letsencrypt.org\"",
                                                                           DataWords:     3,
                                                                           ValueWord:     "<flags> <tag> \"<value>\"",
                                                                           ValueExample:  "example.org 0 issue \"letsencrypt.org\"")
    {

        /// <summary>
        /// The name this is typed as.
        /// </summary>
        public const String CommandName = "caaRecords";

    }

}
