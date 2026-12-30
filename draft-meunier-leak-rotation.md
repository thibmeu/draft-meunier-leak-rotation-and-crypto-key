---
title: API Key Rotation over HTTP
docname: draft-meunier-leak-rotation-latest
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
  latest: "https://thibmeu.github.io/draft-meunier-leak-rotation-and-crypto-key/draft-meunier-leak-rotation.html"

author:
  - fullname: Thibault Meunier
    organization: Cloudflare
    email: ot-ietf@thibault.uk
normative:
  JSON: RFC8259
  WEB-LINKING: RFC8288
  WELL-KNOWN: RFC8615
  HTTP: RFC9110
  HTTP-CACHE: RFC9111
  PROBLEM-DETAILS: RFC9457
  STRUCTURED-HEADERS: RFC9651
  IDEMPOTENCY-KEY: I-D.ietf-httpapi-idempotency-key-header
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
  KEY-LEAKS:
    title: Keeping secrets out of public repositories
    target: https://github.blog/news-insights/product-news/keeping-secrets-out-of-public-repositories/
    author:
      - org: GitHub
...

--- abstract

This document describes how a client can rotate an API key before
it expires. In an ordinary API response, the origin tells the client
when the key expires and where to ask for a replacement.

--- middle

# Introduction

Consider a script that makes inference requests to three different
providers. All three providers let you copy an API key from their
website. Each has a different way to manage it.

A key checked into a public repository can leak ({{KEY-LEAKS}}).
Giving the key an expiration date limits how long the copy works.
It also gives the script an expiration date unless someone replaces
the key.

The response to an inference request could already tell the script
when its key expires and where to rotate it.

For instance, the script can use the same Chat Completions request
format with OpenAI ({{OPENAI}}), Anthropic ({{ANTHROPIC}}), Gemini
({{GEMINI}}), OpenRouter ({{OPENROUTER}}) and Cloudflare AI Gateway
({{AI-GATEWAY}}). It still needs to know how to replace each key.

> **Editor's note:** We could move these links to a section on
> use cases.

An origin can advertise rotation while clients that rely on manual
rotation continue to use their existing keys. How a client presents
its key on ordinary API requests is up to the API. For instance,
one provider might use `X-API-Key` and another `Authorization`.

# Terminology {#terms}

{::boilerplate bcp14-tagged}

**API key**
: An opaque credential a client presents to access an HTTP API.

**Origin**
: The server exposing the API. It issues API keys or delegates
  issuance to a separate issuer. It associates each key with an
  account and a set of permissions.

**Account holder**
: A person or organisation that can manage and revoke keys through
  a separate channel, for instance by logging in to the origin's
  website.

**Client**
: Software that makes requests on behalf of the account holder.
  An account holder can have several clients.

**Attacker**
: Someone who obtained a copy of the API key. We assume the attacker
  has no access to the running clients or the account holder's
  management channel.

In this example, two clients share an API key. The attacker has a
copy of the same key.

~~~aasvg
+------------------+
| Account holder   |
| +--------------+ |
| | Client A     | |    API key
| |              +------------+
| +--------------+ |          |
| +--------------+ |          |    +--------+     +-------------+
| | Client B     | |  API key |    |        |     | H(API key)  |
| |              +------------+--->| Origin +---->|      |      |
| +--------------+ |          |    |        |     |      v      |
+------------------+          |    +--------+     | Account ID  |
                              |                   +-------------+
  +--------------+            |
  | Attacker     |    API key |
  |              +------------+
  +--------------+
~~~
{: #system title="Three copies of the same API key"}

The origin looks up the account using a hash of the API key,
H(API key). All three requests lead to the same account. From
the key alone, the origin cannot tell which copy was used.

# Who can rotate a key? {#trust}

Permission to make inference requests does not imply permission
to replace the key used to make them. The origin MUST explicitly
authorise rotation for each key.

If the key alone authorises rotation, any of the three holders in
{{system}} can rotate it. An origin can also require a management
credential or restrict where rotation requests come from.

The origin issues at most one replacement per key. Otherwise an
attacker could keep a separate key while the client continued to
work. If the client rotates first, the leaked copy becomes useless
once the old key is retired. If the attacker rotates first, the
client loses the ability to rotate. Two legitimate clients sharing
a key can see the same failure. Account holders SHOULD give each
client its own key.

The origin SHOULD notify the account holder of each
rotation through a channel independent of the key. It records which
key changed and when, without revealing the secret.

## How long does access last? {#lifetime}

Suppose the account holder grants the script access for a year and
the origin issues keys that last a month. With a week of access left,
the script can only get a key valid for that last week.

The origin sets the lifetime of the authorisation separately from
that of each key. A replacement MUST NOT outlast that authorisation.
If the origin allows indefinite renewal, an attacker who rotates
first can keep renewing access until the account holder intervenes.

# Rotation

The following example shows how the script rotates its key
between two inference requests. See {{example}} for the full
exchange.

~~~aasvg
+--------+                                   +--------+
| Client |                                   | Origin |
+---+----+                                   +---+----+
    |                                            |
    +--- POST /infer with the old key ---------->|
    |<-- 200 OK, rotation link and expiry -------+
    |                                            |
    +--- POST /rotate with current key --------->|
    |<-- 200 OK, new key ------------------------+
    |                                            |
    +--- POST /infer with the new key ---------->|
    |<-- 200 OK ---------------------------------+
    |                                            |
~~~

## Discovering the endpoint {#discovery}

The script sends its key in `X-API-Key`.

~~~ http
X-API-Key: abcd1234
~~~

An origin MAY advertise a rotation endpoint using the Link field
({{WEB-LINKING}}) with the relation type `api-key-rotation`.

For instance, the origin can advertise `/rotate` as follows.

~~~ http
Link: </rotate>; rel="api-key-rotation"
~~~

The origin MAY also send `API-Key-Expires`, a Structured Field
Item of type Date ({{STRUCTURED-HEADERS}}). Either field can appear
on its own.

Here the key expires on 15 December 2029 at 00:00 UTC.

~~~ http
API-Key-Expires: @1891987200
~~~

On an ordinary response the date applies to the key used for the
request. Omitting it says nothing about how long the key will work.

An origin MAY advertise a rotation endpoint for all its APIs at
`/.well-known/api-key-rotation` ({{WELL-KNOWN}}). A client MAY
fetch this URI over HTTPS from the API origin if it has not
identified a rotation link. If the client identifies a rotation
link but rejects its target because it is invalid or violates
the client's policy, the client MUST NOT fall back to
well-known discovery.

On a GET request to this URI, the origin returns 200 (OK) with
`Content-Type: application/json` and a JSON object ({{JSON}})
containing a `rotation_endpoint` member whose string value is the
URI reference of the rotation endpoint.

Clients MUST ignore unrecognized members of the response object.

For example, the origin can advertise `/rotate` as follows.

~~~ http
GET /.well-known/api-key-rotation HTTP/1.1
Host: origin.example
~~~

~~~ http
HTTP/1.1 200 OK
Content-Type: application/json
Content-Length: 31

{"rotation_endpoint":"/rotate"}
~~~

The client MUST NOT send the API key when requesting the
well-known URI. The origin MUST NOT require authentication
for this request.

The client resolves a rotation link against the request URI.
In the well-known document, `rotation_endpoint` MUST be an
absolute-path reference or an absolute HTTPS URI.

In either case, the client MUST only send the key to a
same-origin HTTPS endpoint allowed by its own policy and
MUST NOT follow redirects. For instance, a link or well-known
document cannot override a path configured when the client
received the key.

The origin MUST prevent reuse of key-specific fields for a different
key, for instance with `Cache-Control: no-store` ({{HTTP-CACHE}}).
Even a private cache can serve more than one key.

## Asking for a replacement

The client decides when to rotate within the policy set by the
origin. It sends a POST without content to the rotation endpoint.
For this POST the client MUST present the current key in Authorization
using the Bearer scheme and MUST include an Idempotency-Key field
({{IDEMPOTENCY-KEY}}) with a fresh, unpredictable value.

The script presents the same key it sent in `X-API-Key`.

~~~ http
POST /rotate HTTP/1.1
Host: origin.example
Authorization: Bearer abcd1234
Idempotency-Key: "8e03978e-40d5-43e8-bc93-6894a57f9324"
Content-Length: 0
~~~

> **Editor's note:** Should we use Bearer or define a field for
> the API key? Some keys do not fit the Bearer syntax. The origin
> might also require a management credential in Authorization.

A missing or malformed Idempotency-Key value results in 400 (Bad
Request). The origin MUST check that the key is current and
eligible, consume its rotation and enrolment permissions, issue
one replacement and bind the result to the old key and
Idempotency-Key value in a single atomic operation. The
replacement MUST NOT grant any additional permissions.

On success the origin MUST return 200 (OK) with
`Content-Type: application/json`, `Cache-Control: no-store`
and `API-Key-Expires`. The response body is a JSON object
({{JSON}}) with an `api_key` member whose string value is the
replacement key. It MUST fit both the API's existing credential
format and the Bearer syntax. The origin MUST give the replacement
a finite lifetime and report its expiry in this response.

Clients MUST ignore unrecognized members of the response
object.

For example, the origin can return a replacement key that expires
on 15 January 2030 at 00:00 UTC.

~~~ http
HTTP/1.1 200 OK
Content-Type: application/json
Content-Length: 22
API-Key-Expires: @1894665600
Cache-Control: no-store

{"api_key":"efgh5678"}
~~~

The script can now use its new key.

~~~ http
X-API-Key: efgh5678
~~~

## What happens to the old key? {#states}

By default the origin retires the old key as soon as rotation or
enrolment succeeds. It MAY allow a bounded overlap, for instance
to let outstanding requests finish. Until retirement, any copy
can still access the API. Overlap MUST end by the old key's expiry.

| Key state | Access the API | Rotate or enrol |
|-----------|----------------|------------------|
| Current | If authorised | If authorised |
| In overlap | Until retirement | No |
| Retired, expired or revoked | No | No |

A missing or invalid key results in an error. This can be
401 (Unauthorized) with a Bearer challenge ({{HTTP}}).
The origin MAY distinguish expired and revoked keys using the problem
types `https://iana.org/assignments/http-problem-types#api-key-expired`
and `https://iana.org/assignments/http-problem-types#api-key-revoked`
({{PROBLEM-DETAILS}}).

For instance, if the script waits until the key expires, the
origin can respond as follows.

~~~ http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer
Content-Type: application/problem+json

{
  "type":
  "https://iana.org/assignments/http-problem-types#api-key-expired"
}
~~~

A valid key without rotation permission and a second rotation
with a different Idempotency-Key value during overlap both result
in errors. For instance, the origin can return 403 (Forbidden) for
the former and 409 (Conflict) for the latter.

## What if the response is lost?

Suppose the rotation request times out and the script can still
make inference requests with the old key. Did the rotation fail,
or is the old key still in overlap?

When the origin generates the new secret, recovery is a security
issue. If presenting the old key were enough to recover the new
one, anyone with a leaked copy could do the same. A client that
registers its own public key already has the private key.

The client saves its Idempotency-Key value before sending the
request. If the response is lost, it retries the same POST to the
same endpoint with the same old key and Idempotency-Key value. Once
it saves the replacement, it discards the Idempotency-Key value.

The origin MUST bound and document a recovery window. A window of
10 minutes is RECOMMENDED. The window starts when rotation
completes and retries MUST NOT extend it. During the window, even
after the old key is retired, a matching retry MUST return 200
(OK) with the same `api_key`, `API-Key-Expires` and
`Cache-Control: no-store`, provided the replacement is still
current. If the original request is still in progress, the origin
SHOULD return 409 (Conflict) ({{IDEMPOTENCY-KEY}}).

The origin MUST NOT return the replacement once the window ends or
if the replacement has expired, been revoked or been rotated or
enrolled. Any attempt with another Idempotency-Key value fails, so
a lost response recovers while a competing rotation keeps failing.

If recovery fails or the window has passed, the account holder
checks the rotation history through the management channel. If the
old key is still current, the script can try again with a fresh
Idempotency-Key value. If the origin issued a key that the script
lost, the account holder revokes the chain and provisions a new
key.

# Security Considerations

> **Editor's note:** This section is a work in progress.

Enabling rotation for an existing key also enables it for every
copy that has already leaked. An origin SHOULD issue a fresh key
when granting rotation permission if it cannot account for existing
copies. On suspected compromise, the account holder SHOULD revoke
the entire chain.

The origin can delegate issuance but MUST control the rotation
link, the well-known document and the endpoints they advertise.
For instance, a tenant able to insert a link into an API response
could point it at a resource they control on the same origin.

The client MUST NOT put the key in the rotation URL. The client,
origin and intermediaries that terminate TLS MUST exclude the API
key and the rotation Idempotency-Key field from logs, including
the rotation response body and whichever field carries the key on
ordinary requests.

During the recovery window, the old key and Idempotency-Key value
together recover the replacement. Clients SHOULD use a random UUID
or at least 128 bits of randomness so the value cannot be guessed.
Any component that stores recovery responses MUST key them by both
the old key and the Idempotency-Key value, protect them against
unauthorised access and discard them once recovery ends.
Encrypting the stored replacement with a key derived from the
Idempotency-Key value avoids keeping a secret recoverable from
storage alone.

The origin MUST let the account holder revoke the entire chain
independently of any key in it. Revocation ends overlap and
recovery, covers all replacements already issued and prevents
further rotation or enrolment. The origin SHOULD bound and
document the time it takes all servers to enforce retirement and
revocation.

# Privacy Considerations

Rotation records can reveal when a client is active. A source
address can help investigate an unexpected rotation. It can also
identify a user and does not prove which copy of a key was used.

# IANA Considerations

## Link Relation Type Registration

IANA is requested to register the following link relation type in the
"Link Relation Types" registry ({{WEB-LINKING}}):

Relation Name:
: `api-key-rotation`

Description:
: Refers to a resource that can be used to rotate the API key used to
  access the link context.

Reference:
: This document, {{discovery}}

Notes:
: None

## Well-Known URI Registration

IANA is requested to register the following well-known URI in the
"Well-Known URIs" registry ({{WELL-KNOWN}}):

URI suffix:
: `api-key-rotation`

Change controller:
: IETF

Specification document(s):
: This document, {{discovery}}

Status:
: permanent

Related information:
: None

## HTTP Field Name Registration

IANA is requested to register the following HTTP field in the
"Hypertext Transfer Protocol (HTTP) Field Name Registry" ({{HTTP}},
{{STRUCTURED-HEADERS}}):

Field Name:
: `API-Key-Expires`

Status:
: permanent

Structured Type:
: Item

Specification document(s):
: This document, {{discovery}}

Comments:
: None

## HTTP Problem Types Registration

IANA is requested to register the following problem types in the
"HTTP Problem Types" registry ({{PROBLEM-DETAILS}}):

For expired API keys:

Type URI:
: `https://iana.org/assignments/http-problem-types#api-key-expired`

Title:
: API Key Expired

Recommended HTTP status code:
: 401

Reference:
: This document, {{states}}

For revoked API keys:

Type URI:
: `https://iana.org/assignments/http-problem-types#api-key-revoked`

Title:
: API Key Revoked

Recommended HTTP status code:
: 401

Reference:
: This document, {{states}}

--- back

# Example of API Key Rotation {#example}

The script makes an inference request over HTTPS using `X-API-Key`.
The origin advertises rotation in its response. We omit the
inference response bodies.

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
Link: </rotate>; rel="api-key-rotation"
API-Key-Expires: @1891987200
Content-Type: application/json
~~~

The key expires on 15 December. The script presents the same
key in Authorization to ask for a replacement.

~~~ http
POST /rotate HTTP/1.1
Host: origin.example
Authorization: Bearer abcd1234
Idempotency-Key: "8e03978e-40d5-43e8-bc93-6894a57f9324"
Content-Length: 0
~~~

~~~ http
HTTP/1.1 200 OK
Date: Fri, 30 Nov 2029 12:00:01 GMT
Content-Type: application/json
Content-Length: 22
API-Key-Expires: @1894665600
Cache-Control: no-store

{"api_key":"efgh5678"}
~~~

The script saves the value of `api_key` from the response body.
The new key expires on 15 January. The script uses it for the next
inference request.

~~~ http
POST /infer HTTP/1.1
Host: origin.example
X-API-Key: efgh5678
Content-Type: application/json
Content-Length: 27

{"prompt":"What is 2 + 3?"}
~~~

~~~ http
HTTP/1.1 200 OK
Date: Fri, 30 Nov 2029 12:00:02 GMT
Cache-Control: no-store
Content-Type: application/json
~~~

## Discovery via Well-Known URI

Without a rotation link, the script can discover the endpoint
from the well-known URI.

~~~ http
GET /.well-known/api-key-rotation HTTP/1.1
Host: origin.example
~~~

~~~ http
HTTP/1.1 200 OK
Date: Fri, 30 Nov 2029 12:00:00 GMT
Content-Type: application/json
Content-Length: 31

{"rotation_endpoint":"/rotate"}
~~~

The script then sends the same POST request to `/rotate` as in the
example above.

# Acknowledgements
{:numbered="false"}

TODO.

# Changelog
{:numbered="false"}

draft-meunier-leak-rotation-00

- Initial draft.
