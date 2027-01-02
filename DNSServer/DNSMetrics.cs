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

using System.Collections.Concurrent;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace cloud.charging.open.DNSServer
{

    /// <summary>
    /// Lock-free DNS traffic and answering metrics collected since the server
    /// started: counts broken down by transport (UDP, TCP, DoT, DoH, SSH),
    /// query type, response code, authoritative vs. forwarded vs. transfer
    /// handling, and rate limiting.
    /// </summary>
    public sealed class DNSMetrics
    {

        #region Data

        private sealed class CounterBox
        {
            public Int64 Value;
        }

        private sealed class TransportPair
        {
            public Int64 Requests;
            public Int64 Responses;
        }

        private readonly TransportPair  udp  = new ();
        private readonly TransportPair  tcp  = new ();
        private readonly TransportPair  dot  = new ();
        private readonly TransportPair  doh  = new ();
        private readonly TransportPair  ssh  = new ();

        private readonly ConcurrentDictionary<String, CounterBox>  queryTypes     = new (StringComparer.Ordinal);
        private readonly ConcurrentDictionary<String, CounterBox>  responseCodes  = new (StringComparer.Ordinal);

        private Int64  authoritativeResponses;
        private Int64  forwardedQueries;
        private Int64  forwardFailures;
        private Int64  truncatedResponses;
        private Int64  noDataResponses;
        private Int64  transfersServed;
        private Int64  notifiesReceived;
        private Int64  rateLimitDropped;
        private Int64  rateLimitSlipped;
        private Int64  tcpConnectionsRejected;
        private Int64  dsoSubscribesAccepted;
        private Int64  dsoSubscribesRefused;
        private Int64  dsoSubscriptionsEnded;
        private Int64  dnssecDOQueries;
        private Int64  dnssecSignedResponses;

        #endregion

        #region Properties

        public Int64 AuthoritativeResponses => Interlocked.Read(ref authoritativeResponses);
        public Int64 ForwardedQueries       => Interlocked.Read(ref forwardedQueries);
        public Int64 ForwardFailures        => Interlocked.Read(ref forwardFailures);
        public Int64 TruncatedResponses     => Interlocked.Read(ref truncatedResponses);
        public Int64 NoDataResponses        => Interlocked.Read(ref noDataResponses);
        public Int64 TransfersServed        => Interlocked.Read(ref transfersServed);
        public Int64 NotifiesReceived       => Interlocked.Read(ref notifiesReceived);
        public Int64 RateLimitDropped       => Interlocked.Read(ref rateLimitDropped);
        public Int64 RateLimitSlipped       => Interlocked.Read(ref rateLimitSlipped);
        public Int64 TCPConnectionsRejected => Interlocked.Read(ref tcpConnectionsRejected);
        public Int64 DSOSubscribesAccepted  => Interlocked.Read(ref dsoSubscribesAccepted);
        public Int64 DSOSubscribesRefused   => Interlocked.Read(ref dsoSubscribesRefused);
        public Int64 DSOSubscriptionsEnded  => Interlocked.Read(ref dsoSubscriptionsEnded);
        public Int64 DNSSECDOQueries        => Interlocked.Read(ref dnssecDOQueries);
        public Int64 DNSSECSignedResponses  => Interlocked.Read(ref dnssecSignedResponses);

        #endregion


        #region Recording methods

        public void RecordRequest(String     ServerType,
                                  DNSPacket  Request)
        {

            Interlocked.Increment(ref PairFor(ServerType).Requests);

            foreach (var question in Request.Questions)
            {
                var typeName = ADNSResourceRecord.TypeName(question.QueryType);
                var box      = queryTypes.GetOrAdd(typeName, _ => new CounterBox());
                Interlocked.Increment(ref box.Value);
            }

            if (Request.AdditionalRRs.OfType<OPT>().Any(opt => opt.DnssecOK))
                Interlocked.Increment(ref dnssecDOQueries);

        }

        public void RecordResponse(String     ServerType,
                                   DNSPacket  Response)
        {

            Interlocked.Increment(ref PairFor(ServerType).Responses);

            var rcodeName = ResponseCodeName(Response.ResponseCode);
            var box       = responseCodes.GetOrAdd(rcodeName, _ => new CounterBox());
            Interlocked.Increment(ref box.Value);

            if (Response.AuthoritativeAnswer)
                Interlocked.Increment(ref authoritativeResponses);

            if (Response.Truncation)
                Interlocked.Increment(ref truncatedResponses);

            if (Response.Opcode == 0 &&
                Response.ResponseCode == DNSResponseCodes.NoError &&
                !Response.Truncation &&
                !Response.AnswerRRs.Any(rr => rr is not OPT))
            {
                Interlocked.Increment(ref noDataResponses);
            }

            if (Response.AnswerRRs.Any(rr => rr is RRSIG or NSEC or NSEC3) ||
                Response.AuthorityRRs.Any(rr => rr is RRSIG or NSEC or NSEC3) ||
                Response.AdditionalRRs.Any(rr => rr is RRSIG))
            {
                Interlocked.Increment(ref dnssecSignedResponses);
            }

        }

        public void RecordForwarded(Boolean Succeeded)
        {
            Interlocked.Increment(ref forwardedQueries);
            if (!Succeeded)
                Interlocked.Increment(ref forwardFailures);
        }

        public void RecordTransferServed()
            => Interlocked.Increment(ref transfersServed);

        public void RecordNotifyReceived()
            => Interlocked.Increment(ref notifiesReceived);

        public void RecordRateLimited(Boolean Slipped)
        {
            if (Slipped)
                Interlocked.Increment(ref rateLimitSlipped);
            else
                Interlocked.Increment(ref rateLimitDropped);
        }

        public void RecordTCPConnectionRejected()
            => Interlocked.Increment(ref tcpConnectionsRejected);

        public void RecordDNSPushSubscribe(Boolean Accepted)
        {
            if (Accepted)
                Interlocked.Increment(ref dsoSubscribesAccepted);
            else
                Interlocked.Increment(ref dsoSubscribesRefused);
        }

        public void RecordDNSPushSubscriptionEnded()
            => Interlocked.Increment(ref dsoSubscriptionsEnded);

        #endregion

        #region Helpers & ToJSON(ActiveTCPConnections)

        private TransportPair PairFor(String ServerType)

            => ServerType switch {
                   "TCP Unicast"                       => tcp,
                   "TLS Unicast"                       => dot,
                   "HTTPS Unicast" or "HTTP/2 Unicast" => doh,
                   "SSH"                               => ssh,
                   _                                   => udp
               };

        public static String ResponseCodeName(DNSResponseCodes Code)

            => Code switch {
                   DNSResponseCodes.NoError         => "NOERROR",
                   DNSResponseCodes.FormatError     => "FORMERR",
                   DNSResponseCodes.ServerFailure   => "SERVFAIL",
                   DNSResponseCodes.NameError       => "NXDOMAIN",
                   DNSResponseCodes.NotImplemented  => "NOTIMP",
                   DNSResponseCodes.Refused         => "REFUSED",
                   DNSResponseCodes.YXDomain        => "YXDOMAIN",
                   DNSResponseCodes.YXRRSet         => "YXRRSET",
                   DNSResponseCodes.NXRRSet         => "NXRRSET",
                   DNSResponseCodes.NotAuthorized   => "NOTAUTH",
                   DNSResponseCodes.NotZone         => "NOTZONE",
                   DNSResponseCodes.BadVersion      => "BADVERS",
                   DNSResponseCodes.BadCookie       => "BADCOOKIE",
                   _                                => Code.ToString()
               };

        private static JObject PairJSON(TransportPair Pair)

            => new (
                   new JProperty("requests",   Interlocked.Read(ref Pair.Requests)),
                   new JProperty("responses",  Interlocked.Read(ref Pair.Responses))
               );

        public JObject ToJSON(Int32 ActiveTCPConnections,
                              Int32 ActiveDSOSessions          = 0,
                              Int32 ActiveDNSPushSubscriptions = 0,
                              Int32 PushProxyUpstreams         = 0,
                              Int32 SignedZones                = 0)

            => new (
                   new JProperty("byTransport", new JObject(
                       new JProperty("udp",  PairJSON(udp)),
                       new JProperty("tcp",  PairJSON(tcp)),
                       new JProperty("dot",  PairJSON(dot)),
                       new JProperty("doh",  PairJSON(doh)),
                       new JProperty("ssh",  PairJSON(ssh))
                   )),
                   new JProperty("byQueryType", new JObject(
                       queryTypes.
                           Select (entry => (Key: entry.Key, Count: Interlocked.Read(ref entry.Value.Value))).
                           Where  (entry => entry.Count > 0).
                           OrderByDescending(entry => entry.Count).
                           ThenBy (entry => entry.Key, StringComparer.Ordinal).
                           Select (entry => new JProperty(entry.Key, entry.Count))
                   )),
                   new JProperty("byResponseCode", new JObject(
                       responseCodes.
                           Select (entry => (Key: entry.Key, Count: Interlocked.Read(ref entry.Value.Value))).
                           Where  (entry => entry.Count > 0).
                           OrderByDescending(entry => entry.Count).
                           ThenBy (entry => entry.Key, StringComparer.Ordinal).
                           Select (entry => new JProperty(entry.Key, entry.Count))
                   )),
                   new JProperty("answering", new JObject(
                       new JProperty("authoritative",     AuthoritativeResponses),
                       new JProperty("forwarded",         ForwardedQueries),
                       new JProperty("forwardFailures",   ForwardFailures),
                       new JProperty("noData",            NoDataResponses),
                       new JProperty("truncated",         TruncatedResponses),
                       new JProperty("transfers",         TransfersServed),
                       new JProperty("notifiesReceived",  NotifiesReceived)
                   )),
                   new JProperty("rateLimit", new JObject(
                       new JProperty("dropped",               RateLimitDropped),
                       new JProperty("slipped",               RateLimitSlipped),
                       new JProperty("tcpRejected",           TCPConnectionsRejected),
                       new JProperty("activeTCPConnections",  ActiveTCPConnections)
                   )),
                   new JProperty("dso", new JObject(
                       new JProperty("activeSessions",        ActiveDSOSessions),
                       new JProperty("activeSubscriptions",   ActiveDNSPushSubscriptions),
                       new JProperty("subscribesAccepted",    DSOSubscribesAccepted),
                       new JProperty("subscribesRefused",     DSOSubscribesRefused),
                       new JProperty("subscriptionsEnded",    DSOSubscriptionsEnded),
                       new JProperty("proxyUpstreams",        PushProxyUpstreams)
                   )),
                   new JProperty("dnssec", new JObject(
                       new JProperty("signedZones",           SignedZones),
                       new JProperty("doQueries",             DNSSECDOQueries),
                       new JProperty("signedResponses",       DNSSECSignedResponses)
                   ))
               );

        #endregion

    }

}
