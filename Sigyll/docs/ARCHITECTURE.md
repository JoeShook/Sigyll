# Sigyll Architecture

How the parts of Sigyll fit together when it runs as a service: who reaches it, through which door, and what the
rest of the world reads from it. For how keys, issuance and the audit record are protected, see
[SECURITY-ARCHITECTURE.md](SECURITY-ARCHITECTURE.md).

## Deployment map

![People and programs reach the Sigyll portal through its web pages, REST API and ACME server. Only the portal asks the CA to sign. The CA publishes CRLs and CA certificates that relying parties read.](images/deployment-map.svg)

Black lines are in use today. Gold lines are the ACME path, drawn as if it were finished; see
[What exists today](#what-exists-today). A dashed line is a call made in the other direction, or one that does
not involve Sigyll.

The drawing uses Google Cloud Run as the example host. Nothing in it depends on that host: the same parts run
under the Aspire AppHost on a desktop, with Vault in place of Secret Manager.

### What the map says

- **Every request to sign takes the same road.** A person in the portal's pages, an app on the REST API and an
  ACME client all end at the portal, and the portal makes one RA API call to the CA. The portal holds no CA key.
- **People reach the CA only through the sign-in proxy.** The admin app has no public door.
- **Relying parties never talk to Sigyll.** They read CRLs and CA certificates from the publication point, so a
  certificate can be checked while Sigyll is down.
- **Sigyll is not in the call when a certificate is used.** A client presents its UDAP certificate to an
  authorization server, which checks the chain and the CRL on its own.

### The parts

| Part | What it is | Reached by |
|---|---|---|
| Sigyll admin (the CA) | Issues, renews and revokes; signs CRLs on a schedule; holds trust domains, certificate profiles, recipes and the audit trail | Operators, through the sign-in proxy; the portal, through the RA API, each call signed with the portal's own key |
| Sigyll portal (the RA) | Requests and the approval queue, API clients and their grants, ACME accounts and orders | People in a browser, apps on the REST API, ACME clients |
| Accounts service | An OpenID Connect provider the portal hands sign-in to | The portal, with a signed client key |
| Publication point | A web server or storage bucket holding CRLs and CA certificates | The CA writes; anyone reads |
| Database | One PostgreSQL server with a CA database and a portal database, both owned by Flyway scripts | The CA and the portal, each its own database |
| Secret store | The master key that wraps CA keys. Until a deployment retires it, also the RA API's shared key of earlier releases | Both apps, at start |

### The three doors of the portal

| Door | Who uses it | How the caller is known |
|---|---|---|
| Web pages | Requesters, RA staff, portal admins | Sign-in at the accounts service |
| REST API (`/api/v1`) | Apps such as UdapEd, ordering one certificate or a recipe of them | A token from a signed key, bound to the sender (DPoP) |
| ACME server (`/acme`, RFC 8555) | Servers and clients that renew on their own: an EHR client, a FHIR server, later UdapEd | An ACME account bound to a vetted portal account |

## How a server keeps its UDAP certificate current

The ACME path once it is finished:

1. A person at the organisation signs in to the portal once and RA staff vet them.
2. RA staff issue that account an ACME binding credential.
3. The ACME client on the server registers an ACME account with the credential. From here no person is involved.
4. The client orders a certificate for its name. The portal proves the name by fetching a challenge file from
   the server (http-01).
5. The client sends its certificate request. The portal passes it to the CA over the RA API; the CA signs with
   the trust domain's certificate profile and issuing CA.
6. The client downloads the certificate and chain and installs them.
7. Before expiry the client repeats steps 4 to 6 on its own schedule.

## Issuance

Every certificate Sigyll signs for a profile goes through one class, `CertificateIssuanceService`
(`Sigyll.Common/Services`). The drawing shows each way a request arrives and what the class decides on its own.

![Six ways to ask for a certificate all end at the issuance core, which decides the issuing CA's state, the names, the dates and the CRL and issuer addresses, signs, and checks the finished certificate against its profile before it is stored.](images/issuance-flow.svg)

### Who decides what

| Decided by | What |
|---|---|
| The caller | Trust domain, certificate profile, subject, names, key or CSR, and the dates asked for. The operator's dialog also picks the issuing CA; for portal orders `OrderIssuer` picks it from the trust domain's settings |
| The caller's own rules | What only that way in knows: the RA's proof of each name, an API client's allowed names and trust domains, ACME's validated identifiers |
| The core | Whether the profile is offered in the trust domain, whether the issuing CA can still issue, whether names, policies and key fit, whether the dates fit, the CRL and issuer addresses, and whether the finished certificate matches its profile |

- **Addresses.** The CRL Distribution Point and Authority Information Access addresses belong to the issuing CA
  (next section). `IssuanceAddressRules` reads the CA's written addresses; the profile says only whether a
  certificate carries them. A request has no field for them and no caller can name others. A profile that includes
  an address the CA does not have is refused, with a message that says where to set it.
- **The files behind the addresses.** Before signing, `IssuerPublishing` makes sure the issuing CA's certificate
  and current CRL are at each of the CA's addresses that lies under one of the trust domain's publishing locations.
  A file that cannot be written stops the certificate. The hourly CRL job puts a missing CA certificate back, as it
  does the CRL. An address outside every publishing location is not Sigyll's to publish and is not checked.
- **Whether the addresses answer.** Writing a file does not prove a relying party can read it. "Check the
  addresses" on a CA's page downloads each published address and says what is there. Like every download of a CRL
  or CA certificate, it asks only addresses under a safe download URL an Admin has listed.
- **The key.** A profile lists the keys it allows, with one default (`ProfileKeys`). The core holds the key to
  that list whoever made it: the key it makes itself for an operator, a CSR's key, and so every portal order and
  recipe entry, which arrive as CSRs. Callers may say so sooner (the portal answers `key-not-allowed` from the
  catalog; a recipe is checked when saved and before a run), but none of them decides.
- **The id.** Outside the CA a trust domain, a profile and a recipe are known by their public ids and by nothing
  else: the portal's grants, requests, ACME settings and the API's orders all carry ids, and the CA refuses a call
  that names one without its id. A name is what people read and may change freely. An entry of a recipe has such an
  id too: it stays with the entry through every edit, and a run of some entries and a renewal go by it, never by the
  label. A profile merged into another
  leaves its id behind (`CertificateProfileFormerNames`), which `CertificateProfileNames.FindAsync` leads to the
  one that stays; the catalog carries it as `FormerIds`, so a grant for the merged profile covers the one that
  stays.
- **The hash.** The hash a certificate or CRL is signed with is the issuing CA's (`CaSignatureHash`, column
  `CaCertificates.SignatureHash`; null means the one that goes with the CA's key). A profile no longer decides
  it, so two certificates from one CA cannot be signed differently by accident. Everything that signs with a CA's
  key asks `CaSignatureHash.Of`: the three issuing paths, re-signing a CA certificate, and both CRL paths.
- **The last check.** `ProfileConformance.Check` reads the signed certificate and compares it with the profile:
  the key, basic constraints, key usage, extended key usage, policies, kinds of name, validity, the two addresses, and that
  the issuer is the CA that was chosen. A difference stops issuance before anything is stored or returned.
- **The same check, later.** The Profile check page (`/profile-check`) runs `ProfileConformance` over the
  certificates already issued and lists the ones that differ, so certificates from before the check can be found and
  replaced.

### The issuance gate

An end-entity certificate can be asked for in six ways: by an operator on the admin site, by a person's request in
the portal, by ACME, by an API client's order, by an API client's renewal, and by a recipe. Each used to carry its
own copy of the rules, written into a page, an endpoint or one route's service, and a rule added to one was simply
absent from the others. They now pass one list (`IssuanceGate`, `Sigyll.Common/Services/Issuance`), run inside
the core by both of its issuing methods before anything is signed: the core rules, `IssuanceGate.Rules`, which
hold in every trust domain, and then the rules of each framework the trust domain adopted (see
[Trust frameworks](#trust-frameworks)).

- **An order says what stands behind it.** `IssuanceEvidence` names the route, who asked, on whose word the names
  are the requester's to have (`NameAuthority`: the operator's decision, domain validation, a staff approval, the
  or the staff grant to an API client), and on whose word an exchange purpose is allowed
  (`PurposeAuthority`). Every member is required and none has a value that means "not checked", so code that
  reaches the core without saying does not compile. The endpoints of the RA API only translate what the portal
  sent into that evidence; they decide nothing.
- **The core rules, in order.**

  | Rule | What it holds every route to |
  |---|---|
  | `evidence-fits-route` | The names and purposes are vouched for in a way the route allows: ACME by domain validation only, an API client by its staff grant, on an order, a renewal and a recipe run alike (a recipe says which certificates are made; their names are the client's) |
  | `requester-named` | Who asked is named; it goes into the audit entry with the route and both authorities |
  | `trust-domain-enabled` | The trust domain is enabled |
  | `validity-within-profile` | The certificate is valid for no longer than the profile's days |
  | `name-types-listed` | Every name is of a type the profile lists (`SubjectAltNameTypes`), where it lists any, or one an adopted framework makes optional (`TrustFramework.OptionalSanTypes`). A listed type is also required, which the core checks before the gate |
  | `review-honoured` | A certificate is issued on domain validation alone only from a profile that allows it: one flagged to allow issuing without review, and not flagged as needing Registration Authority approval |
  | `names-validated` | Where names stand on domain validation, every name is a DNS name and was validated |
  | `subject-vouched-for` | The subject is the one staff were shown and approved or, on domain validation, empty or one common name that is a validated DNS name. Two subjects are compared part by part, not as text. A subject with two attributes in one part (`CN=a + O=b`) is approved as text and may not read back the same on every platform; it is then refused |
  | `frameworks-understood` | Every framework the trust domain adopted is one this Sigyll knows, and its settings can be read. Otherwise nothing is issued there: a rule that cannot be run is not skipped |

- **Then the adopted frameworks' rules,** in the registry's order. `IssuanceGate.RulesFor(facts)` is the list one
  order passes; `IssuanceGate.AllRules` is every rule there is, for anything that lists them.

  | Framework | Rule | What it holds every route to, where the framework is adopted |
  |---|---|---|
  | `tefca` | `exchange-purpose-listed` | A name carries only an exchange purpose code that is on TEFCA's list (`ExchangePurposeSan.ListedCodes`), whoever asks and whatever the certificate is for |
  | `tefca` | `exchange-purposes` | A name never carries two exchange purposes that conflict and, where a subscriber is behind the order, only a code that subscriber is authorized for |
  | `tefca` | `exchange-purpose-required` | A client certificate carries at least one exchange purpose in a URI name, whoever asks. A server certificate's name is its address and needs none |

- **A refusal is told apart from a fault.** A rule's refusal comes back with `Refused` set and the rule's id
  (`RefusedByRule`), and the RA API answers 403 for it and 400 for a request it could not carry out. An API
  client's answer also says when the rule was `name-types-listed`, so the portal gives it a problem code of its own.
  The answer to a person's request and an ACME order says what kind of refusal it is (`RefusalKind`, one of
  `IssuanceRefusals`: the CSR, its key, the names, or policy; none for a fault of the CA's own). An ACME client is
  told by the kind and never in the CA's words.
- **To add a rule** every trust domain is held to, add it to `IssuanceGate.Rules`. A rule for only some trust
  domains belongs to a framework. To add a route, add it to `IssuanceRoute` and say in `evidence-fits-route` what
  may vouch for it; there is no other place to put either.

What the gate does not hold yet: re-signing an existing certificate with its own key, and CA certificates, which
only an operator makes. A new CA certificate's names are held to its profile's types all the same, by the core.

**What the CA takes on the portal's word.** The gate decides from the CA's own profile whether a review is needed,
and compares the subject with the one the portal says staff approved. That staff did approve is the portal's word:
`RaApprovalRef` is the portal's own reference, kept for the audit trail, and the CA has nothing to check it against.

### Trust frameworks

Some rules are for every trust domain and some only for the trust domains of one community: TEFCA's exchange
purposes mean nothing in another PKI. A rule of the second kind is not a column on `TrustDomains` and not a row in
a table of loose keys and values. It belongs to a **framework**: a class in the code with a permanent id, which a
trust domain **adopts**.

The classes and tables are drawn in [Object model](#object-model-the-gate-frameworks-and-adoption).

- **A framework is code.** `TrustFramework` (`Sigyll.Common/Services/Frameworks`) has an id that never changes
  (lowercase, such as `tefca`), a name and description for the editor, the ids of frameworks it cannot be adopted
  with, the types of name it makes optional (TEFCA: an NPI), its settings type and its issuance rules. `TrustFrameworks.All` is the list of them, and its order is the
  order their rules run in.
- **Adoption is a row.** `TrustDomainFrameworks` (`V37__trust_domain_frameworks.sql`) holds one row for each
  framework a trust domain adopted, unique on the pair, with the framework's settings as JSON, when it was adopted
  and by whom. The row holds the id, never the name. A trust domain may adopt several frameworks.
  `TrustDomainService.SetFrameworksAsync` (Admin only) takes the whole list a trust domain is to follow. It checks
  all of it first, refusing a pair where either framework names the other in `ConflictsWith`, and then stores the
  frameworks and one audit entry for each that was adopted, changed or dropped in one transaction: all of it or
  none. It is also told what the editor showed, and refuses when someone else changed the list since.
- **Settings are typed.** A framework reads its own JSON into its own class and checks it. A setting it does not
  know is an error, not something to drop: it may have been written by a newer Sigyll. TEFCA has one, the query
  parameter that can also carry an exchange purpose (`TefcaFrameworkSettings`, in `Sigyll.Contracts` so the portal
  reads the same class).
- **How the gate picks rules.** The core loads the trust domain's rows into `AdoptedFrameworks`, a required member
  of `IssuanceFacts`, so an order cannot reach the gate without saying which frameworks apply. The gate runs the
  core rules and then each adopted framework's rules with that trust domain's settings. A framework's rules touch
  only the trust domains that adopted it: where TEFCA is not adopted, a name that happens to hold a purpose code
  is issued and nothing reads the code. An order that names a trust domain other than the one its issuing CA is in,
  which only an operator can make, is held to the rules of both.
- **A framework that is not known stops issuance.** A row whose id is not in the registry, or whose settings
  cannot be read, fails the core rule `frameworks-understood`, and the trust domain issues nothing until an Admin
  stops using the framework or corrects its settings in the editor. Skipping it would leave out a rule someone
  chose.
- **Everything else that reads a framework's rule asks the same way.** The conformance check and revocation by
  exchange purpose take the TEFCA settings of the certificate's own trust domain, and leave a certificate alone
  where TEFCA is not adopted. The check issuance runs by itself goes by the same thing, never by a profile's name
  (`TefcaConformanceService.CheckWhereFollowedAsync`); an operator may still ask it of any certificate. The portal gets each trust domain's `frameworks` in the catalogue
  (`CatalogTrustDomain.Frameworks`, ids and settings) and checks a request's purposes only where `tefca` is
  listed; the CA has the last word either way. A framework the portal does not know changes nothing there: the
  portal neither fails nor guesses at its rules, and the CA applies them. The portal's Exchange Purposes page, its
  menu item, and the exchange purposes shown on organizations and apps appear only while a trust domain in the
  catalogue follows TEFCA; what was recorded stays stored either way.
- **A withdrawn purpose is looked for on every route that can carry one.** `ExchangePurposeService` reads
  `CertificateRequests` and `ApiCertificates` (orders, renewals and recipe runs; `OrganizationId` there is the
  organization the app acted for when it asked). An ACME order has DNS names only. A new route that issues
  certificates with URI names has to be added to `FindIssuedCarryingAsync` and `CertificateRoute`.
- **Every rule is tested on every route.** `IssuanceRuleByRouteTests` crosses `IssuanceGate.AllRules` with
  `IssuanceRoute` and sends an order that breaks the rule through the services that issue. A new rule or route
  fails there until it says how an order breaks it, or why the rule cannot apply.
- **Export and import.** A trust domain export lists its frameworks with their settings. An import refuses a file
  that names a framework this Sigyll does not know, settings it cannot read, or a pair that conflicts. A file
  from before frameworks adopts `tefca` where it said the trust domain used exchange purposes, and nothing
  otherwise.
- **To add a framework:** write a settings class and a `TrustFramework<TSettings>` with a new id, add it to
  `TrustFrameworks.All`, and name in `ConflictsWith` any it cannot live with. If it has settings an operator
  edits, add their fields to `TrustDomainFrameworksSection.razor` (the "Frameworks" section of the trust domain
  editor). No table changes. Never reuse or change an id: rows, exports and the portal's catalogue refer to it.

### Object model: the gate, frameworks and adoption

The classes behind the two sections above, and how an order travels through them. GitHub draws the diagram from
the text below; change the text when a class changes. `TypedTrustFramework<TSettings>` in the drawing is the class
`TrustFramework<TSettings>`.

```mermaid
classDiagram
    direction TB

    class CertificateIssuanceService {
        IssueCertificateAsync(request)
        IssueCertificateFromCsrAsync(request)
        -RefusalInAsync(...)
    }
    class IssuanceGate {
        <<static>>
        Rules : IssuanceRule[]
        AllRules : IssuanceRule[]
        RulesFor(facts) IssuanceRule[]
        Refusal(facts) FirstRuleThatFails
    }
    class IssuanceRule {
        Id : string
        Says : string
        Refusal(facts) string?
    }
    class IssuanceFacts {
        Evidence
        TrustDomain
        Profile
        SubjectAltNames
        Subject, NotBefore, NotAfter
        Frameworks
    }
    class IssuanceEvidence {
        Route : IssuanceRoute
        Requester : string
        Names : NameAuthority
        Purposes : PurposeAuthority
    }
    class IssuanceRoute {
        <<enumeration>>
        Operator
        PortalRequest
        Acme
        ApiOrder
        ApiRenewal
        Recipe
    }
    class AdoptedFrameworks {
        LoadAsync(db, trustDomainId)$
        Known : AdoptedFramework[]
        Problems : string[]
        SettingsOf~T~(frameworkId)
    }
    class AdoptedFramework {
        Framework : TrustFramework
        Settings : object
        Rules : IssuanceRule[]
    }
    class TrustFrameworks {
        <<registry>>
        All : TrustFramework[]
        Find(id)
        Conflict(framework, adopted)
    }
    class TrustFramework {
        <<abstract>>
        Id : string
        Name, Description
        ConflictsWith : string[]
        OptionalSanTypes : SanType[]
        ReadSettings(json)
        Rules(settings) IssuanceRule[]
    }
    class TypedTrustFramework~TSettings~ {
        <<abstract>>
        #Check(settings) string?
        #Rules(settings) IssuanceRule[]
    }
    class TefcaFramework {
        Id : tefca
        rule exchange-purpose-listed
        rule exchange-purposes
        rule exchange-purpose-required
    }
    class TefcaFrameworkSettings {
        ExchangePurposeQueryParameter : string?
    }
    class TrustDomain {
        <<table>>
        PublicId, Name, Enabled
    }
    class TrustDomainFramework {
        <<table>>
        FrameworkId : string
        Settings : jsonb
        AdoptedAt, AdoptedBy
    }
    class TrustDomainService {
        SetFrameworksAsync(trustDomainId, frameworks)
    }

    CertificateIssuanceService ..> IssuanceFacts : builds
    CertificateIssuanceService ..> IssuanceGate : asks before signing
    IssuanceGate o-- IssuanceRule : core rules
    IssuanceGate ..> IssuanceFacts : reads
    IssuanceFacts *-- IssuanceEvidence
    IssuanceFacts *-- AdoptedFrameworks
    IssuanceFacts --> TrustDomain
    IssuanceEvidence --> IssuanceRoute
    AdoptedFrameworks *-- AdoptedFramework
    AdoptedFramework --> TrustFramework
    AdoptedFramework o-- IssuanceRule : framework rules with this trust domain settings
    AdoptedFrameworks ..> TrustDomainFramework : loaded from
    AdoptedFrameworks ..> TrustFrameworks : finds each id in
    TrustFrameworks o-- TrustFramework
    TrustFramework <|-- TypedTrustFramework
    TypedTrustFramework <|-- TefcaFramework
    TefcaFramework ..> TefcaFrameworkSettings : settings
    TrustDomain "1" *-- "*" TrustDomainFramework : adopts
    TrustDomainService ..> TrustDomainFramework : writes and audits
```

| Class | File | What it is |
|---|---|---|
| `CertificateIssuanceService` | `Sigyll.Common/Services/CertificateIssuanceService.cs` | The core every route ends in. Builds the facts, loads the trust domain's frameworks, asks the gate, then signs |
| `IssuanceGate`, `IssuanceFacts`, `IssuanceRule` | `Sigyll.Common/Services/Issuance/IssuanceGate.cs` | The one list of rules, what a rule is told, and what a rule is |
| `IssuanceEvidence`, `IssuanceRoute`, `NameAuthority`, `PurposeAuthority` | `Sigyll.Common/Services/Issuance/IssuanceEvidence.cs` | What stands behind an order: the route, who asked, and on whose word its names and purposes are taken |
| `TrustFramework`, `TrustFramework<TSettings>` | `Sigyll.Common/Services/Frameworks/TrustFramework.cs` | The base of every framework: a permanent id, typed settings, and the rules it adds |
| `TrustFrameworks` | `Sigyll.Common/Services/Frameworks/TrustFrameworks.cs` | The registry: every framework there is, in the order their rules run |
| `TefcaFramework` | `Sigyll.Common/Services/Frameworks/TefcaFramework.cs` | The first framework, and its rules |
| `TefcaFrameworkSettings` | `Sigyll.Contracts/TrustFrameworks.cs` | TEFCA's settings, in the contracts so the portal reads the same class |
| `TefcaNames`, `ExchangePurposeSan` | `Sigyll.Contracts` | What TEFCA asks of a certificate's names and how a purpose is read from one. `TefcaFramework`'s rules are these, and the portal tells a requester by the same ones before a request is sent |
| `AdoptedFrameworks`, `AdoptedFramework` | `Sigyll.Common/Services/Frameworks/AdoptedFrameworks.cs` | What one trust domain adopted, as the gate is told it |
| `TrustDomainFramework` | `Sigyll.Common/Data/Entities` (table `TrustDomainFrameworks`) | One row for each framework a trust domain adopted, with its settings |
| `TrustDomainService.SetFrameworksAsync` | `Sigyll.Common/Services/TrustDomainService.cs` | The only writer of those rows; the editor's section is `TrustDomainFrameworksSection.razor` |

Where a new thing goes:

- **A rule for every trust domain:** a line in `IssuanceGate.Rules`.
- **A rule for one community:** a line in that framework's `Rules(settings)`.
- **A new community:** a new `TrustFramework<TSettings>` class, added to `TrustFrameworks.All`.
- **A new way to ask for a certificate:** a member of `IssuanceRoute`, and a line in `evidence-fits-route`.

Each of these fails `IssuanceRuleByRouteTests` until the new rule is shown to refuse on every route, so a rule
cannot hold on one route and be missing on another.

### Published addresses belong to the CA

Each CA has a list of published addresses (table `CaPublishedAddresses`, class `CaAddresses`), of two kinds: where
its CRL is and where its certificate is. An address is either **written into certificates** (every certificate
the CA issues names it) or only **also published at** (the file is kept there for certificates already in use
that point there). Three things read the list and nothing else decides an address:

| Reader | What it takes |
|---|---|
| Issuance | The written addresses, for every certificate the CA signs, whoever asked |
| Publishing (the CRL job, Publish CRL, the issuer check before signing) | Every address under a publishing location of the trust domain: the file is written at each |
| The CA's page, the issue dialog, the Profile check page | The list as it is |

- **Where the list comes from.** A new CA gets the default layout under each base URL of its trust domain,
  `crls/{CA name}.crl` and `certs/{CA name}.cer`, or the addresses the operator chose in the issue dialog. A CA
  that never had a list (one from before version 1.56.0, an imported one) is given its first when Sigyll starts
  and again whenever one is needed: the default layout as the written addresses, plus every other address its
  unexpired certificates and its sub-CAs name as "also published at", so nothing in use stops resolving. Where
  every profile the trust domain offers spelled out one and the same address template, that layout is kept in
  place of the default. The fill is recorded in the audit trail (`ca.addresses-set`) and happens once: a CA whose
  list was set, even to nothing, is left alone. A CA in a trust domain with no base URL gets none and is tried
  again later.
- **Who changes it.** An Admin, under Published addresses on the CA's page (`CaAddressService`, audited as
  `ca.addresses-changed` with the list before and after). Addresses are full http or https addresses and are
  stored percent-encoded, as a certificate carries them.
- **Certificates issued earlier** keep the addresses inside them. The Profile check page lists the ones in use
  that name something other than what their CA writes now. An end-entity certificate is brought up to date by
  renewing it. A CA certificate can be re-signed there with the same key, subject, dates and extensions and its
  issuer's current addresses (`ResignCheck` refuses a result that differs in anything else); this needs both
  keys held in P12 files.
- **What a profile still says.** `IncludeCdp` and `IncludeAia`. The profile's old address templates
  (`CdpUrlTemplate`, `AiaUrlTemplate`) are read only when a CA is given its first list; the columns go in a
  later release.

### Why certificates without addresses were possible before

Until version 1.54.0 the CRL and issuer addresses were two lists on the request. Each caller expanded the
profile's templates itself, and the core wrote the extensions only when the profile asked for them and the list
was not empty. A caller that left the list empty, or a trust domain with no base URL, gave a certificate without
the extension and no error. The admin dialog filled the lists; the paths added later for the portal each had to
repeat that work, and one that did not still issued. Nothing looked at the finished certificate. The rule now
lives in the one place every path shares, an empty result is a refusal, and the finished certificate is checked.

From 1.54.0 to 1.55.1 the core still worked the addresses out at each issuance, from the profile's templates,
the trust domain's base URLs and the CA's name, and publishing followed whatever issued certificates named. Two
profiles, a renamed CA or a hand-typed override could give one CA's certificates different addresses, and a file
could be missing at the one a new certificate named. Since 1.56.0 the addresses are a property of the CA.

## Where things are in the code

The [operator guide](guide/README.md) says what Sigyll does and leaves out class, file and table names. They are
here, by subject. A migration is a Flyway file under `dist/AlloyDB`; the CA's and the portal's are numbered apart.

### Design decisions

- **Sigyll.Common has no UI dependencies** — reusable by CLI tools, APIs, tests
- **Service layer enforced**: Business logic lives in `Sigyll.Common/Services/` (not in UI code-behinds). UI pages
  inject services, not `IDbContextFactory`. Services extracted: `DashboardService`, `CertificateProfileService`,
  `TrustDomainService`, `CertificateManagementService`, `CertificatePublishingService`, `CertificateExportService`
- **Validators as a separate concern**: `Sigyll.Common/Validators/` contains business rule validators injected
  into services (e.g., `IssuanceValidator` into `CertificateIssuanceService`). The warning about CDP or AIA URLs
  that a renewal would change is one of them, not code in the dialog
- **Provider projects are separate assemblies** — `Sigyll.Vault` and `Sigyll.Gcp` implement
  `ISigningProvider` from `Sigyll.Common`, keeping provider-specific dependencies (Vault HTTP, Google.Cloud.Kms)
  out of the core library
- **CertificateIssuanceService** and all DTOs in Common for multi-host consumption
- **Extension helpers** extracted from Udap.PKI.Generator test project into Sigyll.Common
  (`CertificateExtensionHelpers`: AddAuthorityKeyIdentifier, MakeCdp, BuildAiaExtension)
- **Tree highlighting** via JS interop into FluentTreeItem shadow DOM (avoids Blazor re-render/collapse); the
  highlights target the `positioning-region` inside the item's shadow DOM
- **Re-sign updates in-place** to preserve child relationships (vs creating new entity): the same database row,
  with a new `CertificateRequest` built on the same public key
- **Preset profiles** seeded idempotently on startup
- **`StoreProviderHint`** metadata tracks which provider holds each key (e.g., `"vault-transit:sigil-abc123"`,
  `"gcp-kms:sigil-def456"`); a key generated and used in a remote provider has
  `StoreProviderHint = "{provider}:{keyId}"`

### Signing providers

- **`ISigningProvider` interface** in `Sigyll.Common` — pluggable signing abstraction
  - `GenerateKeyAsync` — creates key pair in the provider
  - `GetPublicKeyAsync` — retrieves public key for certificate building
  - `SignDataAsync` — signs TBS (to-be-signed) data
- **`SigningKeyReference`** record — identifies a key across provider boundaries (provider, keyId, algorithm, size)
- **`SigningProviderOptions`** — configuration-driven provider selection: `"local"`, `"vault-transit"`, or
  `"gcp-kms"`
- **`RemoteCertificateBuilder`** — BouncyCastle-based certificate assembly with async remote signing (avoids
  sync-over-async deadlock in Blazor Server)
- **`LocalSigningProvider`** (in `Sigyll.Common`) is the default provider
- **`Sigyll.Vault`** converts Vault's P1363 ECDSA signatures to DER
- **`Sigyll.Pkcs11`** is the PKCS #11 provider
- **`Sigyll.Gcp`** signs a pre-computed digest through the `AsymmetricSign` API
- The issuance engine uses the .NET `CertificateRequest` API with BouncyCastle extension helpers, and takes serial
  numbers from `RandomNumberGenerator.GetBytes(16)`. `CertificateIssuanceService.VerifyIssuedBy` is the guard that
  links a certificate only to the CA that signed it (BouncyCastle DN match and signature verification)
- **Dockerfile** is a multi-stage build for VS Container Tools compatibility. Under the AppHost, Aspire's
  `WithHttpsCertificateConfiguration` injects the trusted development certificate into containers, and the Vault
  container's Transit keys are created by a lifecycle hook

### Classes, tables and migrations by subject

| Subject | In the CA | In the portal |
|---|---|---|
| Certificate profiles a trust domain offers | `TrustDomainProfiles` (`Sigyll.Common/Services`) is the one place that answers whether a trust domain offers a profile; `CertificateIssuanceService` asks it for every certificate it makes or signs from a CSR. Table `TrustDomainCertificateProfiles` (`V19__trust_domain_certificate_profiles.sql`) | |
| Public ids | Column `PublicId` on trust domains, certificate profiles and recipes; `CertificateRecipeEntries.PublicId` for a recipe's entries (`V36__recipe_entry_ids.sql`) | `Organizations.PublicId`, which the CA knows an organization by (`V28__organization_ids.sql`) |
| The Trust Domains page | The splitter is a `FluentSplitter`; tree items are `InitiallyExpanded`; the extension table's column drag is JS interop. Archiving sets `IsArchived` and `ArchivedAt`. The Expiry Warning box is the stored flag still named `AutoRenew`. The theme toggle is the FluentUI theme service and the menu a `FluentNavMenu`. The dialog resize handle uses center-based mouse tracking and sets the `--dialog-width` CSS variable to penetrate FluentDialog's shadow DOM | |
| Profile check | `ProfileConformanceReportService`; "Certificates that name other addresses" is `CaAddressService.FindMismatchesAsync` | |
| Re-signed CAs | The earlier certificates of a re-signed CA are kept in `SupersededCaCertificates` | |
| Recipes | Tables `CertificateRecipes`, `CertificateRecipeEntries` and `TrustDomainCertificateRecipes` (`V20__certificate_recipes.sql`). Faults are a list in code (`RecipeFault.All`); one more is one more entry there. `ThrowawayIssuer` makes the `untrusted` fault's root; `RecipeEntryNames` makes a faulted certificate's names. A run is `RecipeRunService` (`Sigyll.Contracts/RecipeRunApi.cs`) | `ApiRecipeRuns`, and `ApiClientRecipeGrants` (`V16__api_recipes.sql`); a certificate's entry id came with `V24__recipe_entry_id.sql`. The portal asks `CatalogResponse.FindRecipeById` |
| Export and download | `CertificateExportService` in `Sigyll.Common` does Copy Key and Copy Cert; a key is exportable only when `CertSecurityLevel` is `Software` | |
| Export to Vault KV | `VaultExportService` (`Sigyll.Common`) and `VaultKvClient` (`Sigyll.Vault`); settings in `VaultExportSettings` and `TrustDomains.VaultNamespace` (Flyway V4); `TrustDomains.VaultBackupEnabled` (V5); `VaultBackupExcluded` (V6); `VaultExportedAt` (V7) | |
| Export and import between instances | `TreeExportService`, `TreeImportService` and `TreeArchive` (`Sigyll.Common/Services/Transfer`) | |
| Orders from the portal | The RA API endpoints are in `Sigyll/Program.cs`, their contracts in `Sigyll.Contracts/ClientIssuanceApi.cs`, the service is `ClientIssuanceService`. `IssuedCertificates.IssuedThroughRa` and `ApiClientId` say that the portal asked for a certificate and for which API client (`V39__issued_through_portal.sql`); `RaOrganizationId` says for which organization of the portal (`V43__issued_for_organization.sql`; `RaOrganization` holds the rule). The CA chosen to sign is `TrustDomains.OrderIssuingCaId` (`V21__order_issuing_ca.sql`); the two API settings of a trust domain are in `V17__api_software_p12.sql` | The portal asks `CatalogResponse.FindById` whether a pair is offered |
| Who asked for a certificate | `IssuedCertificates.RaRequesterId` and `RaRequestedFor` beside `ApiClientId` and `RaOrganizationId` (`V45__who_asked_for_a_certificate.sql`); names in table `RaParties`, kept by `RaParties` (`Sigyll.Common/Services/Issuance`) from `OrderOrigin` on each order and from `POST /api/ra/parties`. `CertificateSearchService` searches and resolves them; the page is `Certificates.razor`, the shared view `CertificateOriginView.razor` | `PortalDbContext.OrderOriginAsync` fills `OrderOrigin`; `PartyNames` (a hosted service) sends every name. Staff search the portal's own records with `PortalCertificateSearchService` (`AllCertificates.razor`, `/ra/certificates`) |
| Signed calls from the portal | The token is `Sigyll.Contracts/RaCallToken.cs`, used by both sides | Table `CaCallKeys`; the portal's client is `CaApiClient` |
| A person's pages | | `RequestWording` holds the words for where a request stands; `RequesterOverviewService` reads the lists; `Offering` (`Sigyll.Portal/Services`) puts a profile into the words of the request page; the look is `Sigyll.Portal/wwwroot/css/look.css` |
| Staff, organizations, status | | `StaffService`, and `StaffAuthority`, which every service that acts for staff asks before a change (`Sigyll.Portal/Services/Staff`); `OrganizationService`, `OrganizationAuthority` (`Sigyll.Portal/Services`) and tables `OrganizationTrustDomains` and `OrganizationDomains` (`DnsDomain` brings a typed domain to the form kept); `PortalStatusService` (`Sigyll.Portal/Services/Status`) |
| Account mail and addresses | | `Sigyll.Portal/Services/Email` (MailKit); `PublicAddress` works out the portal's own address; the emailed sign-in code is `Sigyll.Portal/Components/Account/EmailCodes.cs` |
| ACME | | `Sigyll.Portal/Services/Acme`; `AcmeExternalAccountService.CreateAsync` makes a binding credential and `RevokeAsync` revokes one |
| Sign-in provider and sessions | | `Sigyll.Portal/Services/SignIn`; the sign-in key is protected by `ISignInKeyProtector` and its expiry came with `V14__sign_in_key_expiry.sql`; the rule that the portal's own sign-in is closed also holds in `PortalSignInManager.SignInWithClaimsAsync`; session limits are `Sigyll.Portal/Components/Account/PortalSession.cs` |
| API clients | | `Sigyll.Portal/Services/ApiAccess`. The token endpoint is OpenIddict's; its tables and the portal's own are in `V8__api_access.sql`. Key expiry is `V12__api_key_expiry.sql`, what was uploaded for a key `V13__api_key_upload.sql`. DPoP is `Dpop.cs` there, with accepted proofs in `ApiDpopProofs` (`V10__api_dpop.sql`). Orders are `ApiCertificates` (`V9__api_issuance.sql`). An app's own limits are the columns `CertificatesPerHour` and `CertificatesPerDay` on `ApiClients` (`V18__api_client_limits.sql`), null for the default. The organization an app acts for is `ApiClients.OrganizationId` (`V23__api_client_organization.sql`), set by `ApiClientService.RegisterAsync` and nowhere else; `ApiClientOrganizationRule` is what every order, renewal and recipe run asks of it. `V30__app_owner_is_organization_member.sql` made the owners of earlier apps members |

### Tests by subject

| Subject | Tests |
|---|---|
| Signing providers (`_tests/Sigyll.Signing.Tests`) | **LocalSigningProvider**: key generation (RSA/ECDSA), signature verification round-trip, multi-hash support, error handling. **VaultTransitSigningProvider**: P1363→DER conversion correctness (P-256, P-384), high-bit padding, leading-zero trimming, fuzz-style round-trip. **SigningKeyReference**: record equality, deconstruction |
| Issuance rules | `IssuanceRulesTests` (every way in gives the same extensions), `CaAddressesTests` (a CA's first addresses, changing them, where files go, re-signing), `IssuanceRulesPostgresTests` (the RA API and the table) |
| Recipes | `_tests/Sigyll.Signing.Tests/RecipeTests.cs`, `_tests/Sigyll.Integration.Tests/RecipesPostgresTests.cs`; the `untrusted` fault in `_tests/Sigyll.Signing.Tests/IssuanceRulesTests.cs` (the same extensions as a good certificate, the throwaway root as the chain and in the P12, nothing stored, RSA, ECDSA and ML-DSA) |
| ACME (`_tests/Sigyll.Portal.Integration.Tests/Acme`) | A small ACME client written for the tests drives full orders against the portal on PostgreSQL, with stand-ins for the CA's RA API and for the web servers that answer http-01 |
| Sign-in provider | `_tests/Sigyll.Portal.Integration.Tests/SignIn`, against a stand-in provider (`FakeProvider`) that is set up with settings alone |
| Session limits | `SignIn/SessionLimitTests.cs` in `_tests/Sigyll.Portal.Integration.Tests`, on a clock the tests move. `SignIn/SessionInABrowserTests.cs` checks the page's script in a real browser; it runs with the pictures (`SIGYLL_LOOK_SHOTS`) |
| API clients | `_tests/Sigyll.Portal.Integration.Tests/ApiAccess`: key uploads that are taken and refused; and, against the portal on PostgreSQL, tokens for an approved app and refusals for a pending or suspended one, a wrong key, a wrong audience, an expired, over-long, replayed or unidentified assertion, a missing scope, and the API with and without a token. With a stand-in for the CA: grants and what `profiles` answers, orders with a CSR and with a key made by the CA (the P12 loads with the app's password for RSA, ECDSA and, where the platform has it, ML-DSA-87), the password rule, repeats under an `Idempotency-Key`, both kinds of limit, lists and pages, an app's own certificates only, revoking by the app and by staff, and a suspended app |
| API clients and recipes | `_tests/Sigyll.Portal.Integration.Tests/ApiAccess/ApiRecipeTests.cs`: recipe grants, what `recipes` answers, the zip and its manifest, the records, the password and name rules, a run counting once, a run of some entries by id, repeats, a certificate that fails, a run that makes nothing, and a certificate from a throwaway CA that cannot be revoked. An app's own limits are in `ApiIssuanceTests.cs`: the numbers the app is told, what it is held to, and who may set them |
| The CA's side of an API order | `_tests/Sigyll.Signing.Tests/ClientIssuanceServiceTests.cs`: the CA's side with real CAs: the P12 for RSA, ECDSA and ML-DSA-87, with and without the root, the trust domain setting, the subject rules, the order of subject alternative names, validity, and revoking by serial number |
| Signed calls | `_tests/Sigyll.Signing.Tests/RaSignedCallTests.cs`: the token (wrong key, expired, dated ahead, audience, body, path, method, forged claim), reading a key from each form, registering and revoking, replay, expiry, two keys at once, keys from settings, the shared key taken only while configured, and the portal's own `CaApiClient` signing against the CA's check. `_tests/Sigyll.Integration.Tests/RaSignedCallPostgresTests.cs`: signed calls against the CA host over PostgreSQL. `_tests/Sigyll.Portal.Integration.Tests/CaConnection/CaCallKeyTests.cs`: make, verify, use and replace a key |

## What exists today

As of December 2026. The [operator guide](guide/README.md) and [ROADMAP.md](../../ROADMAP.md) are the record; this table
only says which lines of the map to trust.

| Path | State | Detail |
|---|---|---|
| Operator to admin app | In use | |
| People to portal pages | In use | Sign-in goes to the accounts service |
| Apps to the REST API | In use | UdapEd is the first client |
| Scheduled CRLs to the publication point | In use | |
| Portal to CA, signed calls | Built; each deployment switches over once | The portal makes its key on its CA Connection page and an Admin registers the public half on the CA's Portal Keys page. Until then, and while `Ra:ApiKey` is still set, the shared key of earlier releases lets the portal in. See [SECURITY-ARCHITECTURE.md](SECURITY-ARCHITECTURE.md), "Separation of duties" |
| ACME accounts, orders, http-01 | Built, off by default | Behind `Acme:Enabled`. Not yet tried with a real ACME client |
| Page for the binding credential | Not built | The service exists; RA staff have no page for step 2 |
| UDAP names over ACME | Not built | ACME orders take DNS names only. A UDAP client certificate carries a URI name, so step 4 needs a rule for it |
| Certificate profile per order | Not built | One profile and one trust domain for the whole ACME server |
| Renewal timing advice (ARI), revocation over ACME | Not built | |

## Changing the drawing

`images/deployment-map.svg` and `images/issuance-flow.svg` are written by hand: plain shapes and text on a grid 1200 wide, with the colours in
the `<style>` block at the top. Edit it in a text editor and look at it in a browser.
