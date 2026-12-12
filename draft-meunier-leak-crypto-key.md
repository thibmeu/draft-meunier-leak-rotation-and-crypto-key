---
title: From API Keys to HTTP Message Signatures
abbrev: From API Keys to Signatures
docname: draft-meunier-leak-crypto-key-latest
category: std
submissiontype: IETF
v: 3
area: "ART"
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
  WEB-LINKING: RFC8288
  JWK-THUMBPRINT: RFC7638
  HTTP: RFC9110
  HTTP-MESSAGE-SIGNATURES: RFC9421
  DIGEST-FIELDS: RFC9530
  SIGNATURE-AGENT: I-D.ietf-webbotauth-httpsig-protocol
  ROTATION:
    title: API Key Rotation over HTTP
    author:
      - fullname: Thibault Meunier
    seriesinfo:
      Internet-Draft: draft-meunier-leak-rotation-00
    date: December 2026
informative:
  ANTHROPIC:
    title: "OpenAI SDK compatibility"
    target: https://platform.claude.com/docs/en/api/openai-sdk
    author:
      - org: Anthropic
  GEMINI:
    title: "OpenAI compatibility"
    target: https://ai.google.dev/gemini-api/docs/openai
    author:
      - org: Google
  AI-GATEWAY:
    title: "AI Gateway REST API"
    target: https://developers.cloudflare.com/ai-gateway/usage/rest-api/
    author:
      - org: Cloudflare
  OPENROUTER:
    title: "Create a chat completion"
    target: https://openrouter.ai/docs/api/api-reference/chat/create-a-chat-completion
    author:
      - org: OpenRouter
  OPENAI:
    title: "Create chat completion"
    target: https://platform.openai.com/docs/api-reference/chat/create
    author:
      - org: OpenAI
...

--- abstract

This document describes how a client can use an existing API key
to register the URL of its public keys. The client then signs HTTP
requests with its own private key. The origin retires the API key.

--- middle

# Introduction

Consider a script that makes inference requests to three different
providers. Each gets a copy of its API key on every request.

With SSH public key authentication, the account holder can
authorize a public key on each server. The script proves it holds
the corresponding private key by signing data specific to the
session. The script can do this without sending the private key
to the server.

Over HTTP, the script signs each request
({{HTTP-MESSAGE-SIGNATURES}}) and tells the origin where to find
its public keys using the `Signature-Agent` header
({{Section 5.2.1 of SIGNATURE-AGENT}}).

Verifying the signature tells the origin which key signed the request.
It does not tell the origin which models the script can use.

The origin already has that information for the API key. We describe
how to associate those permissions with a Signature-Agent URL. We
call this enrollment.

Each provider decides which requests to authorize. There is no
need for a separate authorization server or for the providers to
agree on a common authority.

# Terminology {#terms}

{::boilerplate bcp14-tagged}

We use the terminology and system model of {{ROTATION}}. An origin
can support either operation. The client can enroll without
rotating first.

Rotation replaces a bearer credential with another. Enrollment lets
the client stop sending one. Both operations consume the same key.
If two copies race to rotate or enroll, at most one operation can
succeed.

# Who controls the signing keys?

The account holder authorizes enrollment for a given API key. This
grants an additional permission. Permission to make inference
requests does not imply permission to decide who else can make
them on the same account.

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
> expires? It should find out before the next inference request fails.

## What if the API key leaked?

If the API key alone authorizes enrollment, an attacker with a
copy can register their own URL first. Their signature proves
they hold the private key. It says nothing about who was given
the API key and who is in control of it now.

The origin MUST obtain independent account-holder approval of the
URL unless the account holder explicitly allows enrollment with
the API key alone. In either case the origin SHOULD notify
the account holder through the management channel and record the
URL and time of enrollment.

The account holder can remove the association through that channel.
Revoking the chain also removes any association made with a key
in that chain.

# Enrollment

The client publishes its public keys in a directory
({{Section 5.5.1 of SIGNATURE-AGENT}}). The origin can also host the
directory and supply its URL during account setup.

For example, the script can publish the following key at
`https://client.example/keys.json`.

~~~ json
{"keys":[{
  "kty":"OKP",
  "crv":"Ed25519",
  "x":"Z9r4jz5P1aofS5cS4wvy6l70dRIzYgeMsHJZ_x-DDtg"
}]}
~~~

The origin advertises a separate endpoint using the link relation
`api-key-enrollment` ({{WEB-LINKING}}).

For instance, the origin can advertise `/enroll` as follows.

~~~ http
Link: </enroll>; rel="api-key-enrollment"
~~~

The client MUST apply the endpoint policy in {{ROTATION}},
including the prohibition on redirects.

Each signed request MUST carry one Ed25519 signature labeled `sig`
({{HTTP-MESSAGE-SIGNATURES}}) and one Signature-Agent member
with the same label.
The signature parameters MUST be `created`, `expires` and `keyid`,
plus `nonce` when requested. The `keyid` is the base64url encoded
SHA-256 JWK thumbprint ({{JWK-THUMBPRINT}}) without padding.

The following example shows how the script enrolls its directory
and signs its next request. See {{example}} for the full exchange.
In the examples, a backslash at the end of a line and the
following line break are for display only.

~~~aasvg
+--------+                                   +--------+
| Client |                                   | Origin |
+---+----+                                   +---+----+
    |                                            |
    +--- POST /enroll with API key ------------->|
    |<-- 4xx, Accept-Signature ------------------+
    |                                            |
    +--- Signed POST /enroll with API key ------>|
    |    and Signature-Agent URL                 |
    |                                            |
    |<-- 2xx ------------------------------------+
    |                                            |
    +--- Signed POST /infer -------------------->|
    |<-- 200 OK ---------------------------------+
    |                                            |
~~~

## Obtaining a nonce

The client sends an empty POST with its API key in Authorization
using the Bearer scheme ({{ROTATION}}) and the directory URL in
the `sig` member of Signature-Agent. This request changes no
permissions.

The script starts with an unsigned POST to `/enroll`.

~~~ http
POST /enroll HTTP/1.1
Host: origin.example
Authorization: Bearer abcd1234
Content-Length: 0
Signature-Agent: sig="https://client.example/keys.json"
~~~

A missing or invalid key results in the Bearer challenge defined
in {{ROTATION}}. Pending approval, the origin returns 403 (Forbidden)
without Accept-Signature.

For an eligible key with the required approval, the origin MUST
return a 4xx response with `Cache-Control: no-store` and
Accept-Signature ({{Section 5 of HTTP-MESSAGE-SIGNATURES}}). A 401
response also requires WWW-Authenticate ({{Section 15.5.2 of HTTP}}).
The requested signature covers the following components in order.

* `@method` as defined in {{Section 2.2.1 of HTTP-MESSAGE-SIGNATURES}}
* `@target-uri` as defined in {{Section 2.2.2 of HTTP-MESSAGE-SIGNATURES}}
* `authorization` as defined in {{Section 11.6.2 of HTTP}}
* One value within `signature-agent`, as defined in {{SIGNATURE-AGENT}},
  selected with the `key` component parameter.

The origin requests `created` and `expires` and supplies an
unpredictable, short-lived `nonce`. It MUST bind the nonce to the
API key, endpoint and exact directory URL. The client MUST NOT
sign in response to a challenge that does not match this profile.

In this example the origin uses a 403 response to ask the script
to sign its next POST.

~~~ http
HTTP/1.1 403 Forbidden
Cache-Control: no-store
Content-Length: 0
Accept-Signature: sig=("@method" "@target-uri" "authorization"\
 "signature-agent";key="sig");created;expires;\
nonce="TRK93_IrrwP_CNU3U_eNjMb_LVzA0FtJ"
~~~

## Registering a URL

The client repeats the empty POST once with the requested signature.
Covering Authorization binds the signature to the API key whose
permissions the client wants to associate with the URL.

The script adds two fields to its POST. The `nonce` comes from
Accept-Signature and the `keyid` identifies the key in the directory.

~~~ http
Signature-Input: sig=("@method" "@target-uri" "authorization"\
 "signature-agent";key="sig");created=1890734402;\
expires=1890734462;nonce="TRK93_IrrwP_CNU3U_eNjMb_LVzA0FtJ";\
keyid="_0bwKGT7QgbwV-I28yE3uaWotFNvz5AoXH4L3FoSLPM"
Signature: sig=:5bUAJ3/AVPA6JkmrqTp98Pp2EIvB5DwGFw0PH74xKw43VNG2M2\
An6Oey5OkoWCI51noyw+VuXLa5r1yI29GVDg==:
~~~

The origin MUST check the key, permission, challenge binding,
times and coverage. It MUST verify the signature with the key
whose thumbprint matches `keyid` in the directory at the signed
URL. It MUST reject stale or reused nonces, multiple URLs or
signatures and any request that fails these checks. A failed
check leaves the API key unchanged.

Two API keys for the same account can grant different permissions.
The origin therefore allows only one active association per URL.
If the URL is already registered, the origin returns 409 (Conflict)
and leaves the existing permissions unchanged.

The origin MUST atomically check that the URL is available, recheck
approval, consume the current key and unused nonce and associate
the URL with at most the permissions of the API key.

The origin MUST include `Cache-Control: no-store` on a successful
(2xx) response. A client receiving 202 (Accepted) MUST NOT assume
enrollment has completed ({{Section 15.3.3 of HTTP}}).

Here the origin confirms enrollment with 204 (No Content).

~~~ http
HTTP/1.1 204 No Content
Cache-Control: no-store
~~~

The retirement rules in {{ROTATION}} apply. Until retirement the
old key can still access the API. It cannot rotate or enroll again.
To skip overlap the client sends `API-Key-Retire: ?1` on both POSTs.
If present, the origin MUST bind the value to the nonce and require
coverage of `api-key-retire` as the last component.

## Using the registered URL

The client omits the API key and signs each request.
For access to this account the origin MUST require coverage of the
Signature-Agent member, `@method` and `@target-uri`.

For requests with content the client also covers Content-Digest
({{DIGEST-FIELDS}}) and the origin verifies it. Otherwise, someone could
change the model or the prompt without invalidating the signature.
The origin requires coverage of any other field that changes the
authorized operation.

On its next inference request the script also signs Content-Type
and Content-Digest.

~~~ http
POST /infer HTTP/1.1
Host: origin.example
Signature-Agent: sig="https://client.example/keys.json"
Content-Type: application/json
Content-Length: 27
Content-Digest: sha-256=:\
eDozxW2RRVYHMr5J+68kAqrwZMtj8m54DJYOSU3Zzs4=:
Signature-Input: sig=("@method" "@target-uri" "signature-agent";\
key="sig" "content-type" "content-digest");created=1890734403;\
expires=1890734463;\
keyid="_0bwKGT7QgbwV-I28yE3uaWotFNvz5AoXH4L3FoSLPM"
Signature: sig=:oMJ3GSx8meuLChkT9/CuNyJJu1x9fks7GGNQLBOx1b7/1I/rnQ\
nJRtJ7X1hqw6+OPsdk0EtUuZdKKOfZPAf0Aw==:

{"prompt":"What is 2 + 3?"}
~~~

The origin MUST verify the signature against the registered
directory, check its validity period and ensure the association
is active and unexpired. It MUST prevent caches from serving the
response to another client, for instance with `Cache-Control: no-store`.

For operations that must run only once, the origin consumes a
fresh nonce atomically with the operation.
A signature can otherwise be replayed until it expires.

If the enrollment response is lost, the client still has its private
key. It can sign its next inference request. If that fails, the
account holder can check which URL the origin registered.

# Security Considerations

The origin checks eligibility and any required approval before
fetching a directory. It MUST NOT reassign a URL while signatures
from an earlier association can still be accepted.

The origin MUST restrict directory fetches to permitted HTTPS
destinations and MUST NOT follow redirects. It checks the destination
on every fetch to avoid exposing internal services.

Removing a key from the directory can take time to reach caches.
Revoking the association at the origin disables access even with
a cached public key.

The enrollment signature base includes the API key in
Authorization. The client and origin MUST exclude both the field and
the signature base from logs, including when verification fails.

# Privacy Considerations

Using the same URL with several origins allows them to correlate
requests from the same client.

# IANA Considerations

TODO. Register the `api-key-enrollment` link relation.

--- back

# Inference APIs as a use case

For instance, the script can use the same Chat Completions request
format with OpenAI ({{OPENAI}}), Anthropic ({{ANTHROPIC}}), Gemini
({{GEMINI}}), OpenRouter ({{OPENROUTER}}) and Cloudflare AI Gateway
({{AI-GATEWAY}}).

Suppose the script has an API key for each of three providers.
If they support enrollment, the script can register the same
directory with all three. One provider might let it use a single
model while another lets it use several. When the script changes
signing keys, it updates the directory once.

# Example of Enrollment {#example}

The script makes an inference request over HTTPS using `X-API-Key`.
The origin offers enrollment. We omit the inference response bodies.
A backslash at the end of a line and the following line break are
for display only.

~~~ http
POST /infer HTTP/1.1
Host: origin.example
X-API-Key: abcd1234
Content-Type: application/json
Content-Length: 27

{"prompt":"What is 2 + 2?"}
~~~

~~~ http
HTTP/1.1 200 OK
Date: Fri, 30 Nov 2029 12:00:00 GMT
Cache-Control: no-store
Link: </enroll>; rel="api-key-enrollment"
API-Key-Expires: @1891987200
Content-Type: application/json
~~~

The account holder has approved `https://client.example/keys.json`
for this key. The directory contains the following public key.

~~~ json
{"keys":[{
  "kty":"OKP",
  "crv":"Ed25519",
  "x":"Z9r4jz5P1aofS5cS4wvy6l70dRIzYgeMsHJZ_x-DDtg"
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
nonce="TRK93_IrrwP_CNU3U_eNjMb_LVzA0FtJ"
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
expires=1890734462;nonce="TRK93_IrrwP_CNU3U_eNjMb_LVzA0FtJ";\
keyid="_0bwKGT7QgbwV-I28yE3uaWotFNvz5AoXH4L3FoSLPM"
Signature: sig=:5bUAJ3/AVPA6JkmrqTp98Pp2EIvB5DwGFw0PH74xKw43VNG2M2\
An6Oey5OkoWCI51noyw+VuXLa5r1yI29GVDg==:
~~~

~~~ http
HTTP/1.1 204 No Content
Date: Fri, 30 Nov 2029 12:00:02 GMT
Cache-Control: no-store
~~~

The script signs its next inference request. It no longer sends
the API key.

~~~ http
POST /infer HTTP/1.1
Host: origin.example
Signature-Agent: sig="https://client.example/keys.json"
Content-Type: application/json
Content-Length: 27
Content-Digest: sha-256=:\
eDozxW2RRVYHMr5J+68kAqrwZMtj8m54DJYOSU3Zzs4=:
Signature-Input: sig=("@method" "@target-uri" "signature-agent";\
key="sig" "content-type" "content-digest");created=1890734403;\
expires=1890734463;\
keyid="_0bwKGT7QgbwV-I28yE3uaWotFNvz5AoXH4L3FoSLPM"
Signature: sig=:oMJ3GSx8meuLChkT9/CuNyJJu1x9fks7GGNQLBOx1b7/1I/rnQ\
nJRtJ7X1hqw6+OPsdk0EtUuZdKKOfZPAf0Aw==:

{"prompt":"What is 2 + 3?"}
~~~

~~~ http
HTTP/1.1 200 OK
Date: Fri, 30 Nov 2029 12:00:03 GMT
Cache-Control: no-store
Content-Type: application/json
~~~

# Acknowledgments
{:numbered="false"}

TODO.

# Changelog
{:numbered="false"}

draft-meunier-leak-crypto-key-00

- Initial draft.
