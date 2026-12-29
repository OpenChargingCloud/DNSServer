# Working on DNSServer

DNSServer is one name server for a local network, as a WWCP node, in C# on
.NET 11. It is authoritative for its zones and records over UDP, TCP, DoT
(RFC 7858), DoH (RFC 8484) and SSH. It also covers zone transfers with TSIG and
NOTIFY, secondary zones, DSO and DNS Push (RFC 8490, RFC 8765), online DNSSEC
signing, RRL and split-horizon forwarding. A web interface, a JSON API and a
command line manage it. Use English for code, comments, documentation and
commit messages.

## It is not built alone

This repository has no solution and no CI of its own. It is a submodule of
[DNSServerCLI](https://github.com/OpenChargingCloud/DNSServerCLI). Its
projects reference their siblings by relative path, so they only build inside
that checkout:

```
DNSServerCLI/
├── DNSServerCLI/          the program: Program.cs, the switches
└── libs/
    ├── DNSServer/         this repository
    ├── Hermod/  Styx/  Norn/  Urdr/
    └── WWCP_Node/  WWCP_Core/
```

DNSServerCLI's CI and nightly run the tests of this repository. A change
here reaches them only once the gitlink in DNSServerCLI is advanced.

## Find the right file

| Area | Where |
| --- | --- |
| The node: start, listeners, settings applied, records and zones in effect | `DNSServer/DNSServerNode.cs`, `DNSServerNode.Records.cs` |
| The `dnsServer` section of the configuration file | `DNSServer/DNSServerSettings.cs` |
| Resource records as they are configured | `DNSServer/ResourceRecords.cs` |
| Zones, SOA, NS; secondaries, transfers, NOTIFY | `DNSServer/Zone.cs`, `ZoneSynchronizer.cs`, `ZoneTransfers.cs`, `ZoneNotifier.cs` |
| Online DNSSEC signing and its keys | `DNSServer/ZoneDNSSEC.cs`, `DNSSECKeyStore.cs`, `DNSSECResigner.cs` |
| Rate limiting and metrics | `DNSServer/DNSRateLimiter.cs`, `DNSMetrics.cs` |
| Resources and roles (`nameserver`, `dnsquery`; `operator`, `hostmaster`, `dnsclient`) | `DNSServer/DNSServerAccess.cs` |
| The JSON API below `/api/v1/dnsServer` | `DNSServer/HTTPAPI/DNSServerHTTPAPI.cs` |
| The commands at the console and over SSH | `DNSServer/CommandLine/` (one `*Command.cs` per command) |
| DNS over SSH (`dns@open.charging.cloud`) and its clients | `DNSServer/SecureShell/` |
| The web interface | `DNSServer/Frontend/` (TypeScript, SCSS, webpack) |
| Tests | `DNSServerTests/`; the frontend's own `DNSServer/Frontend/src/**/*.test.ts` |

What is on the wire belongs to
[Hermod](https://github.com/Vanaheimr/Hermod): the DNS message format, the
listeners, TLS, HTTP and SSH. Everything every node has belongs to
[WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node): the configuration
file, sign-in, the certificate store, the SSH command line, the shared
frontend under `@node/`. That includes `queryDNS`, which asks the node's own
upstream name servers. Fix a defect in them there, and do not work around it
here.

## Build and test

You need the .NET 11 SDK and Node 22 or newer (CI uses 24.x). Run these from
the DNSServerCLI root:

```sh
dotnet build DNSServerCLI.slnx
dotnet test libs/DNSServer/DNSServerTests/DNSServerTests.csproj
```

- The build runs `npm ci` and `npm run build` in `DNSServer/Frontend` when
  their inputs changed, and embeds `dist/` as resources named
  `cloud.charging.open.DNSServer.HTTPRoot.*`. `-p:SkipFrontendBuild=true`
  builds the backend alone. Without an earlier `dist/`, that gives an
  assembly without a web interface and a warning, not an error.
- The bundle also depends on `../WWCP_Node/Frontend/src`. Those files are
  inputs of the build target. Keep it that way.
- To run one test class, add `--filter "FullyQualifiedName~ZoneTransferTests"`.
- The frontend's checks run in `DNSServer/Frontend`:

  ```sh
  npm run typecheck
  npm run typecheck:test
  npm test
  ```

  `npm test` loads `../../../WWCP_Node/Frontend/test/resolve.ts`, so it also
  needs the sibling checkout.

## Rules to keep

- **The RFC decides.** Name the RFC and its section in the comment.
- **What is configured is written back.** Every record, zone or client that is
  added or removed, at the prompt, over the API or in the web interface, takes
  effect at once. It is also written to the `dnsServer` section, so the next
  start answers the same. A value in the file that cannot be read stops the
  start; it is not skipped.
- **Every change is checked against the roles.** Reading needs `nameserver`
  read, changing needs `nameserver` edit, asking over SSH needs `dnsquery`
  run. A new endpoint or command says which one it needs, and a test shows that
  an `operator` is turned away.
- **The prompt, the API and the web interface say the same.** A new kind of
  record or setting gets all three, and the README of DNSServerCLI and its
  switches if it can be set at start.
- **A query is hostile until it is parsed.** Nothing a client sends may throw
  out of a listener.
- **Never bind 53 in a test.** Tests listen on the loopback address, on
  `IPPort.Zero`, and read the port back.
- **Public members are somebody's API.** DNSServerCLI and the family's
  programs build on them.
- **Private keys stay out of the repository**, the DNSSEC signing keys too.
  They live in the key directory beside `configuration.json`.

## Write tests

- Add a test that fails without the change, and see it fail.
- Start nodes the way the existing fixtures do, with
  `CommandLine: settings => settings with { Port = IPPort.Zero }`, and ask them
  over UDP and TCP as a resolver would.
- When a test waits for something the server does, wait for it explicitly. Do
  not assume an order or sleep. Flaky nightlies came from exactly that.
- `DNSServerConformance` runs WWCP_Node_TestKit's suite against a DNS server.
  Do not weaken it here. A rule that does not fit is discussed in WWCP_Node.
- Frontend pages are tested against a stand-in server in `*.test.ts` beside
  the page.

## Packages

- NuGet versions follow the rest of the family; the NUnit adapter and
  `Microsoft.NET.Test.Sdk` are bumped in every repository together.
- npm: **TypeScript stays at 6.x**, because ts-loader cannot use the
  TypeScript 7 compiler. Overrides in `package.json` exist for advisories;
  read the commit that added one before you remove it. Commit
  `package-lock.json`, never `node_modules/` or `dist/`.

## Style

Follow the file you are in: framework type names (`String`, `UInt16`,
`Boolean`), PascalCase parameters, named arguments aligned in columns,
block-scoped namespaces, a `#region` per member and XML documentation on
public members. New files start with the AGPL header of the existing ones. A
comment says why, not what, in full sentences.

## Prepare the change

- Update [README.md](README.md) when behaviour changes. Update DNSServerCLI's
  README when switches, commands or roles change.
- The subject of a commit is a sentence that says what is true now; the body
  says why.
- Commit and push only when the maintainer asks. Push to all three remotes,
  `origin` (GitHub), `git1` and `git2`, before the gitlink in DNSServerCLI is
  advanced.
- State which checks you ran and which you left out.
