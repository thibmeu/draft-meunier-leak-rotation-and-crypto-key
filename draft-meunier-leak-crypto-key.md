---
title: From API Keys to HTTP Message Signatures
abbrev: From API Keys to Signatures
docname: draft-meunier-leak-crypto-key-latest
category: std
submissiontype: IETF
v: 3
area: "Security"
venue:
  group: "LEAK"
  type: ""
  mail: "leak@ietf.org"
  subscribe: "https://mailman3.ietf.org/mailman3/lists/leak.ietf.org/"
  arch: "https://mailarchive.ietf.org/arch/browse/leak/"
  github: "thibmeu/draft-meunier-leak-rotation-and-crypto-key"
  latest: "https://thibmeu.github.io/draft-meunier-leak-rotation-and-crypto-key/draft-meunier-leak-crypto-key.html"

author:
  - fullname: Thibault Meunier
    organization: Cloudflare
    email: ot-ietf@thibault.uk
normative:
  RFC8288:
  RFC7638:
  RFC9110:
  RFC9421:
  RFC9530:
  WEBBOTAUTH: I-D.ietf-webbotauth-httpsig-protocol
  ROTATION:
    title: API Key Rotation over HTTP
    author:
      - fullname: Thibault Meunier
    seriesinfo:
      Internet-Draft: draft-meunier-leak-rotation-00
    date: December 2026
...

--- abstract

This document describes how a client can use an existing API key
to register the URL of its public keys. The client then signs HTTP
requests with its own private key. The origin retires the API key.

--- middle

# Introduction

Consider a script that downloads invoices from three providers.
Each gets a copy of its API key on every request. The script could
instead use a keystore that signs requests without exposing the
private key to the script ({{RFC9421}}). Signature-Agent
({{WEBBOTAUTH}}) tells each provider where to find the public keys.

Verifying the signature tells the origin which key signed the request.
It does not tell the origin whose invoices the script can download.

The origin already has that information for the API key. We describe
how to associate those permissions with a Signature-Agent URL. We
call this enrollment.

# Relationship to API Key Rotation

{::boilerplate bcp14-tagged}

We use the terminology and system model of {{ROTATION}}. The client
can enroll directly with an existing key. It need not rotate first.
An origin can support either operation independently.

Rotation replaces a bearer credential with another. Enrollment lets
the client stop sending one. Both operations consume the same key.
If two copies race to rotate or enroll, at most one operation can
succeed.

# Who controls the signing keys?

The account holder authorizes enrollment for a given API key. This
grants an additional permission. Permission to download invoices
does not imply permission to decide who else can download them.

The script could register a public key with each provider. When
that key changes, all three providers would need the new one.

Registering a directory URL lets the client publish a second key,
switch to it and remove the first in one place. Enrollment proves
possession of one private key, but every key in the directory can
exercise the same permissions. The account holder therefore needs
to trust whoever can change the directory.

## How long does the association last?

The origin MUST set an expiry for the association. It can outlast
the API key but MUST NOT outlast the original authorization
({{ROTATION}}). Publishing another key or signing a fresh request
does not extend that deadline.

> **Editor's note:** How does the script learn when the association
> expires? It should find out before the next invoice request fails.

## What if the API key leaked?

We assume the attacker has a copy of the API key and controls
neither the client's signing keys nor its directory. If the API key
alone authorizes enrollment, the attacker can register their own
URL first. They can produce a perfectly valid signature.

The origin MUST obtain independent account-holder approval of the
URL unless the account holder explicitly allows enrollment with
the API key alone. In either case the origin MUST notify the
account holder through the management channel and record the URL
and time of enrollment.

The account holder can remove the association and revoke the entire
key chain through that channel. Revocation of the chain also
removes any association established with a key in that chain.

# Enrollment

The client publishes its keys at `https://client.example/keys.json`.
The origin can also host the directory and supply its URL during
account setup.

The origin advertises a separate endpoint using the link relation
`api-key-enrollment` ({{RFC8288}}). Losing a signature field cannot
turn enrollment into rotation. The client MUST apply the endpoint
policy in {{ROTATION}}, including the prohibition on redirects.
See {{example}}.

~~~aasvg
+--------+                                   +--------+
| Client |                                   | Origin |
+---+----+                                   +---+----+
    |                                            |
    +--- POST /enroll with API key ------------->|
    |<-- 403 Forbidden, Accept-Signature --------+
    |                                            |
    +--- Signed POST /enroll with API key ------>|
    |    and Signature-Agent URL                 |
    |                                            |
    |<-- 2xx ------------------------------------+
    |                                            |
    +--- Signed GET /invoices ------------------>|
    |<-- 200 OK ---------------------------------+
    |                                            |
~~~

## Obtaining a nonce

The client presents its API key in Authorization as in {{ROTATION}}
and the directory URL in the `sig` member of Signature-Agent.
Both POSTs have empty bodies. The first changes no permissions.

A missing or invalid key results in the Bearer challenge defined
in {{ROTATION}}. If approval is outstanding, the origin returns
403 (Forbidden) without a challenge. The client can start again
once the account holder approves that URL for that key.

For an eligible key with the required approval, the origin MUST
return 403 (Forbidden) with `Cache-Control: no-store` and
Accept-Signature ({{Section 5 of RFC9421}}). It requests a single
signature labeled `sig` covering the following components in order.

* `@method`
* `@target-uri`
* `authorization`
* The `sig` member of `signature-agent`, selected with the `key`
  component parameter.

The challenge includes the `created` and `expires` flags, the tag
`web-bot-auth` and an unpredictable, short-lived `nonce`. The origin
MUST bind the nonce to the API key, endpoint and exact directory
URL. The client MUST NOT sign a request in response to a challenge
that does not match this profile.

## Registering a URL

The client repeats the POST once, signing the requested components
({{RFC9421}}). Covering Authorization binds the signature to the
key whose permissions the client wants to associate with the URL.
The client MUST include the nonce and the `keyid`, tag and time
parameters of {{WEBBOTAUTH}}. The `keyid` is the base64url encoded
SHA-256 JWK thumbprint ({{RFC7638}}) without padding.

The origin MUST check the key, permission, challenge binding, times
and coverage. It verifies the thumbprint and signature with the
public key obtained from the signed URL following {{WEBBOTAUTH}}.
It MUST reject invalid signatures, stale or reused nonces and
requests with multiple URLs or signatures. A failed check leaves
the API key unchanged.

Two API keys for the same account can grant different permissions.
The origin therefore allows only one active association per URL.
If the URL is already registered, the origin returns 409 (Conflict)
and leaves the existing permissions unchanged.

The origin MUST atomically check that the URL is available, recheck
approval, consume the current key and unused nonce and associate
the URL with at most the permissions of the API key.

The origin MUST include `Cache-Control: no-store` on a successful
(2xx) response. For instance, it can return 204 (No Content).
A client receiving 202 (Accepted) MUST NOT assume enrollment has
completed ({{Section 15.3.3 of RFC9110}}).

The retirement rules in {{ROTATION}} apply. Until retirement the
old key can still access the API. It cannot rotate or enroll again.
To skip overlap the client sends `API-Key-Retire: ?1` on both POSTs.
If present, the origin MUST bind the value to the nonce and require
coverage of `api-key-retire` as the last component.

## Using the registered URL

The client omits the API key and signs requests using {{WEBBOTAUTH}}.
For access to this account the origin MUST require coverage of the
Signature-Agent member, `@method` and `@target-uri`. Covering only
the authority would let a signature for November's invoice also
work for December's.

For requests with content the client also covers Content-Digest
({{RFC9530}}) and the origin verifies it. The origin requires coverage
of any other field that changes the authorized operation.

On each request the origin checks that the signature is valid and
the association is active and unexpired. For operations that must
run only once, it consumes a fresh nonce atomically with the
operation. A signature can otherwise be replayed until it expires.

If the enrollment response is lost, the client still has its private key.
It can try a signed request for a resource it could previously access.
A failure alone does not tell the client whether enrollment succeeded.
The account holder can check which URL the origin registered.

# Security Considerations

> **Editor's note:** This section is a work in progress.

The origin checks eligibility and any required approval before
fetching a directory. It verifies the signature against the key
published at the signed URL even when another directory advertises
the same key identifier.

The origin MUST restrict directory fetches to permitted HTTPS
destinations and MUST NOT follow redirects. It checks the destination
on every fetch to avoid exposing internal services.

Removing a key from the directory can take time to reach caches.
Revoking the association at the origin disables access even with
a cached public key.

The signature base includes the API key in the Authorization
field. The client and origin MUST exclude both the field and
the signature base from logs, including when verification fails.

# Privacy Considerations

Using the same URL with several origins allows them to correlate
requests from the same client.

# IANA Considerations

TODO. Register the `api-key-enrollment` link relation.

--- back

# Example of Enrollment {#example}

The script downloads its November invoice over HTTPS. In this
example the origin offers enrollment. A backslash at the end of a line
and the following line break are for display only.

~~~ http
GET /invoices/11 HTTP/1.1
Host: origin.example
X-API-Key: abcd1234
~~~

~~~ http
HTTP/1.1 200 OK
Date: Fri, 30 Nov 2029 12:00:00 GMT
Cache-Control: no-store
Link: </enroll>; rel="api-key-enrollment"
API-Key-Expires: @1891987200
Content-Type: application/json
Content-Length: 14

["invoice-11"]
~~~

The account holder has approved `https://client.example/keys.json`
for this key. The directory contains the following public key.

~~~ json
{"keys":[{
  "kty":"OKP",
  "crv":"Ed25519",
  "x":"2l8iXnyapv-9hIwGpR11LWGl8w_TeL7CsFqVts5cVxQ"
}]}
~~~

The script asks to enroll that URL. The origin asks the script
to sign the request with a fresh nonce.

~~~ http
POST /enroll HTTP/1.1
Host: origin.example
Authorization: Bearer abcd1234
Content-Length: 0
Signature-Agent: sig="https://client.example/keys.json"
~~~

~~~ http
HTTP/1.1 403 Forbidden
Date: Fri, 30 Nov 2029 12:00:01 GMT
Cache-Control: no-store
Content-Length: 0
Accept-Signature: sig=("@method" "@target-uri" "authorization"\
 "signature-agent";key="sig");created;expires;\
nonce="tpKuiQWr0bOBozCCYFAcJZyBzWdrTvfq";tag="web-bot-auth"
~~~

The script repeats the request with a signature. The origin
registers the URL and retires the API key.

~~~ http
POST /enroll HTTP/1.1
Host: origin.example
Authorization: Bearer abcd1234
Content-Length: 0
Signature-Agent: sig="https://client.example/keys.json"
Signature-Input: sig=("@method" "@target-uri" "authorization"\
 "signature-agent";key="sig");created=1890734402;\
expires=1890734462;nonce="tpKuiQWr0bOBozCCYFAcJZyBzWdrTvfq";\
tag="web-bot-auth";\
keyid="_J_ytCrnJT6EG3Ebbnq9X5Bu7bSHG1mGhRP3JZ8ga6g"
Signature: sig=:hjMkW3jF3q256H0MlQOyVvDgvilXUAzWZhlb1H8q+zEKL4oFkd\
vyXXenRSdZdvyIYuxXmIPVYcDIJVsN1n+ZAQ==:
~~~

~~~ http
HTTP/1.1 204 No Content
Date: Fri, 30 Nov 2029 12:00:02 GMT
Cache-Control: no-store
~~~

On 31 December the script signs the request for its next invoice.
It no longer sends the API key.

~~~ http
GET /invoices/12 HTTP/1.1
Host: origin.example
Signature-Agent: sig="https://client.example/keys.json"
Signature-Input: sig=("@method" "@target-uri" "signature-agent";\
key="sig");created=1893412800;expires=1893412860;\
tag="web-bot-auth";\
keyid="_J_ytCrnJT6EG3Ebbnq9X5Bu7bSHG1mGhRP3JZ8ga6g"
Signature: sig=:K4JW9sQKNc8A+GyKmKTNxz2HVxog0/Hv1k+IesVZZKNnBFq6Jo\
d4Lhe8UZfNmVS70isLeB+GPr6HvKXRyn5LDw==:
~~~

~~~ http
HTTP/1.1 200 OK
Date: Mon, 31 Dec 2029 12:00:00 GMT
Cache-Control: no-store
Content-Type: application/json
Content-Length: 14

["invoice-12"]
~~~

# Acknowledgments
{:numbered="false"}

TODO.

# Changelog
{:numbered="false"}

draft-meunier-leak-crypto-key-00

- Initial draft.
