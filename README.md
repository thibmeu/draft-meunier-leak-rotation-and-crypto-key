# API keys over HTTP

[Read the editor's copies](https://thibmeu.github.io/draft-meunier-leak-rotation-and-crypto-key/) or
[discuss the drafts on the LEAK mailing list](https://mailarchive.ietf.org/arch/browse/leak/).

* [API Key Rotation over HTTP](draft-meunier-leak-rotation.md)
  ([HTML](https://thibmeu.github.io/draft-meunier-leak-rotation-and-crypto-key/draft-meunier-leak-rotation.html))
  describes how a client replaces an API key before it expires.
* [From API Keys to HTTP Message Signatures](draft-meunier-leak-crypto-key.md)
  ([HTML](https://thibmeu.github.io/draft-meunier-leak-rotation-and-crypto-key/draft-meunier-leak-crypto-key.html))
  describes how a client uses its API key to enroll a signing identity.

The [Rust example](examples/rotation.rs) shows concurrent rotation and
enrollment. The [TypeScript example](examples/enrollment.ts) signs and
verifies an enrollment request with a disposable key.

```sh
rustc examples/rotation.rs -o /tmp/rotation && /tmp/rotation
node examples/enrollment.ts
```

## Local previews

With kramdown-rfc, xml2rfc and npm installed, run the following from the
repository root.

```sh
npm install
export PATH="$PWD/node_modules/.bin:$PATH"
for draft in draft-*.md
do
  kramdown-rfc "$draft" > "${draft%.md}.xml"
  xml2rfc --html --text "${draft%.md}.xml"
done
```

## LEAK discussions

* [Rotation discovery](https://mailarchive.ietf.org/arch/msg/leak/iG6PPBrhttWuYo4LBRcDGrGKPaQ)
  separates support for rotation, trust in an endpoint and the time
  it takes revocation to take effect.
* [API Key Rotation](https://mailarchive.ietf.org/arch/msg/leak/SSIAo79D5h0_TrSxFfi_cFKr700)
  covers discovery, key status and recovery after a lost response.
* [Replacing API keys from the API side](https://mailarchive.ietf.org/arch/msg/leak/FCMk3bwRu6ss3jES3jpe1v3BhRc)
  describes how an API can validate existing keys alongside OAuth
  access tokens while clients migrate independently.
* [LEAK STOP](https://mailarchive.ietf.org/arch/msg/leak/fpG0OI7d_dyqXMaSANt8-1EkseU)
  uses a JWT bearer grant to obtain API keys or OAuth access tokens.
