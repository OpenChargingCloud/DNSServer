# DNSServer

![The EV charging test environment, the DNS server (DNS) highlighted](docs/EVChargingTestEnvironment.svg)

One name server for a local network, as a WWCP node: Hermod's DNS server,
answering over UDP, TCP, TLS (DoT, RFC 7858) and HTTPS (DoH over HTTP/2 and
HTTP/1.1, RFC 8484) with the records of the `dnsServer` section of the
node's configuration file, authoritatively for the primary and secondary zones it names - pulling
secondary zones over TCP (SOA check + single- or multi-message AXFR, with
optional TSIG and incoming NOTIFY) and serving primary and secondary zones to
downstream secondaries (single- and multi-message AXFR and IXFR, with RFC 8945
§ 5.3.1 chained TSIG and NOTIFY), with runtime-editable SOA parameters,
per-prefix UDP Response Rate Limiting (RRL), TCP/DoT stream concurrency limits,
DNS Stateful Operations (DSO, RFC 8490) with DNS Push Notifications (RFC 8765)
and optional upstream push proxy, and detailed per-transport/qtype/rcode/DSO
metrics - optionally forwarding names
outside local zones and records to the node's own upstream DNS client
(split-horizon DNS), and over SSH, as the subsystem
`dns@open.charging.cloud` of the node's SSH server, to the DNS clients of the
section and the accounts allowed to run `dnsquery`. A web interface, a JSON API
below `/api/v1/dnsServer`, and a command line at the console and over SSH list,
add and remove them (`dnsServer`, `records`, `aRecords`, `aaaaRecords`,
`txtRecords`, `cnameRecords`, `mxRecords`, `srvRecords`, `ptrRecords`,
`caaRecords`, `tlsaRecords`, `sshfpRecords`, `svcbRecords` and `httpsRecords`,
`zones`, and `dnsClients` for the machines that may ask over SSH).

Under systemd it answers on the sockets a `.socket` unit hands over for its
port, UDP and TCP (`HandedOverSockets`, by `HandedOverSocketsFor`). It then
binds no port of its own, so it needs neither root nor `CAP_NET_BIND_SERVICE`
for 53.

It is not built alone: [DNSServerCLI](https://github.com/OpenChargingCloud/DNSServerCLI)
carries it as a submodule beside the libraries it needs, and runs its tests.
