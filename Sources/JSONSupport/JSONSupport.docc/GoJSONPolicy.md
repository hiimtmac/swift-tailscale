# Go JSON wire policy

Decode JSON the way Go's `encoding/json` does where a general-purpose parser would accept more or match differently.

## Overview

Tailscale's control server, DERP servers and state files are written in Go, so Go's `encoding/json` defines which JSON the project must accept and reject. A general-purpose decoder differs from it in small but observable ways: how object keys match fields, which integer spellings are legal, and how strictly it checks punctuation and skipped values. The swift-serialization parser (<doc:SerializationDependency>) handles values and string syntax; this target adds the Go rules as small composable pieces. `Control`, `ControlNative`, `DERP` and `TailscaleHTTPS` use them. Model-level rules, such as defaults, `null` handling and which duplicate key wins, stay with each consumer's models: generated conformances alone do not establish them.

## Matching field names

Go matches an object key to a struct field case-insensitively using Unicode *simple* folding. ``GoJSONField`` holds a lowercase ASCII schema name and implements swift-serialization's `DeserializationField`:

- ASCII `A`–`Z` in the input fold to lowercase.
- `ſ` (U+017F, long s) matches `s` and `K` (U+212A, Kelvin sign) matches `k`, because those are the only non-ASCII simple folds onto ASCII letters.
- Expanding folds do not apply: `ß` does not match `ss`.
- The whole key must match; `versions` does not match `version`.

Formats whose keys match exactly, such as the key file, use ``JSONFieldName`` instead.

## Integers

``CheckedJSONInteger`` decodes any fixed-width integer with Go's rules, and ``CheckedJSONIntegerStrategy`` applies the same decoding to ordinary integer properties of `@SerializeBy` generated codecs. Go rejects `1.0`, `1e0`, leading zeros such as `01`, a leading `+`, quoted numbers, `null`, booleans and containers. A signed `-0` is accepted; an unsigned `-0` is rejected.

The number visitor checks that spelling on the borrowed token, which must be an optional `-` followed by digits with no superfluous leading zero, and then asks swift-serialization to perform the checked range conversion on the same `UTF8Span`, so no `String` or JSON tree is created. Overflow is a deserialization error.

Numeric *object keys* follow Go's decimal string conversion instead, through ``CheckedJSONInteger/decodeKey(_:)``: leading zeros are allowed, a sign only for signed destinations, and decimals, exponents and whitespace are rejected.

`decodeValue(from:)` and the number visitor carry `@specialized` attributes for all twelve standard integer widths with swift-serialization's concrete parser (`JSONParserDeserializer`). Without them the checked path stayed generic across the package module boundary and was measured substantially slower; other decoders use the generic fallback.

## Punctuation

swift-serialization accepts some malformed punctuation, such as trailing commas, so consumers run ``GoJSONSyntax/validatePunctuation(_:)`` over the complete input before decoding. It rejects trailing commas at every depth, mismatched brackets and object keys that do not start with a quote after a comma, including inside unknown fields. Punctuation inside strings is ignored. A fixed 127-entry stack records whether each open container is an object without building a tree, and so also rejects documents nested deeper than 127 arrays and objects, the Rust reference's serde_json limit, before the recursive decoder sees them (<doc:SerializationDependency#Nested-JSON-and-thread-stacks>).

## Skipped and opaque values

``JSONIgnoredValue`` consumes an unknown field's value through the parser, so its syntax is still checked, without keeping a value tree. swift-serialization's automatic skip path does not validate the full number grammar, so the ignored value visits numbers explicitly and checks them with ``JSONNumberSyntax``. That check validates spelling only, never narrowing the value or exponent, so unknown and opaque numbers larger than any Swift numeric type stay valid.

## Reference behavior

The rules above are Go's, taken from `encoding/json` as used by Go tailscale v1.90.0 and checked against Go 1.25.3 where tests record it. They correct the parser's general-purpose behavior; they do not select a different reference. DERP's handshake field and integer rules are difference D3 and the Control `/key` field match is CT2; both are owned by their consumers.

## Validation

`Tests/JSONSupportTests` covers folding, punctuation, nesting limits, integer limits for every width, lexical rules, key rules and fuzz replay of the saved JSON inputs. Consumer boundaries have their own regressions, such as `Tests/DERPTests/InfoSyntaxRegressionTests.swift`.

```sh
scripts/validation-swift.py test --no-parallel --filter JSONSupportTests
scripts/checks/check-serialization.sh debug --regressions-only
```
