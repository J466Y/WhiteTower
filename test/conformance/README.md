# Conformance kit

Checks that a module implements the module contracts ([specification, section 9](../../docs/contracts/module-contract-v0.1.md#9-conformance)). This is the skeleton built in plan P0-03; plan P1-07 completes it.

## What is here

| Path | Content |
| --- | --- |
| [`vectors/`](vectors/) | Language-neutral test vectors: combination semantics, the gate, signed bundles, module manifests, the hashed mode of arguments, the tooling of agents (`tooling.json`: definition hashes, URLs as `url_host` reads and normalizes them, and references after redaction), the arguments that policies see (`arguments.json`: the four transforms, and tools' records of `context.args`), the catalog check (`catalog-check.json`: blocks of each kind, tooling that the catalog does not list, results, and the check's place among the reasons), exposure (`exposure.json`: `tool.expose`, with `calls_decided` and a usage rule), and usage rules (`usage-rules.json`: the statements that the generator writes, the check of generated text, and the decisions that rules give, with the rules that each names) |
| [`profile/`](profile/) | Reference implementation of the decision profile on `cedar-go`: the check of requests against the profile, request mapping, combining algorithm, gate, and the catalog check with blocks, which decides a tool or model action in the order of section 6.6. Also the generator of usage rules, the check of generated text, and the rules that a decision names |
| [`bundle/`](bundle/) | Reference implementation of the bundle format: canonical manifests, signatures, verification, with the I-JSON in its own canonical form that manifests and catalog files must be, read by `ReadIJSON` of [`internal/platform/canonical`](../../internal/platform/canonical/), which the core uses too, and catalog files checked against their schema and section 7.7's rules on keys, references, servers and argument names |
| [`manifest/`](manifest/) | The tests of the reference reader of module manifests written in YAML, [`internal/platform/manifest`](../../internal/platform/manifest/), which the core uses too (plan P1-07.1): MAN-1's refusals, I-JSON, canonical JSON; and the generator of the manifest vectors |
| [`internal/platform/canonical`](../../internal/platform/canonical/) | Reference reader and writer of the canonical JSON of section 4.10, which writes integers exactly, whatever their size, and refuses repeated member names, lone surrogates and numbers beyond a double where it writes them. The core uses it too |
| [`internal/tooling`](../../internal/tooling/) | Reference implementation of what an enforcement point reports of an agent's tooling (section 4.10): definition hashes; references and their string forms, with the URLs that `url_host` reads (section 6.11) and normalizes; and the redaction of EP-14, with the deployment's rules. Also a tool's record of `context.args`, with the transforms of section 6.11 (EP-19), and the catalog file that the bundle verifier and the catalog check read (section 7.7). The core uses it too, for the reports it receives (plan P1-16, step 4) |
| [`kit/`](kit/) | The kit: a fake core that speaks the module API, the driver client, and the scenarios |
| [`stubep/`](stubep/) | A minimal enforcement point in Go, enough to run the scenarios end to end. Not a product |
| [`python/check_vectors.py`](python/check_vectors.py) | The vectors checked with Python: `cedarpy`, `cryptography`, PyYAML, `jsonschema` and `idna` |
| [`driver-protocol.md`](driver-protocol.md) | How the kit tells a module under test what to do |

The canonical JSON and the tooling code were the kit's own until plan P1-16 moved them into `internal/`, so that the core reuses them rather than keeping a second copy ([internals](../../docs/development/internals.md#the-core-reuses-the-kits-reference-implementations)). Their vectors still check them, on both stacks.

## How the kit works

The kit plays the core. It serves the module API (registry, watch with scripted state and leases, bundles, acknowledgements, events) over HTTP/2 with TLS, and drives the module under test through a small HTTP protocol, the driver. Because both sides are network protocols, the kit tests a module written in any language.

A scenario scripts the core's side, then checks what the module decides and what reaches the core: registrations, acknowledgements and events. Scenarios never trust what a module says about its own state.

Scenarios S-01, "start closed", and S-17, "stale renewals", run today against the stub enforcement point. The other thirty scenarios of the specification are designed and are implemented in P1-07, each tied to the obligations it checks.

## Running it

```sh
go test ./test/conformance/... ./internal/platform/canonical ./internal/tooling  # vectors (Go, cedar-go, yaml.v3, gowebpki/jcs, the canonical JSON, x/net/idna), the reference implementations' own tests, the stub's, and scenarios S-01 and S-17 against the stub
python test/conformance/python/check_vectors.py  # the same vectors with cedarpy, cryptography, PyYAML, jsonschema and idna
```

The Python check needs `cedarpy`, `cryptography`, PyYAML, `jsonschema` and `idna`; the virtual environment of `hack/spikes/agt` has all five. It reads manifests from PyYAML's events, never its types, since PyYAML reads YAML 1.1. It reads the `$` that ends the request schema's patterns at the end of the string only, as ECMA-262 does, where Python's regular expressions also match it before a final line break. For the canonical JSON of section 4.10, it reads JSON text with the standard library's `json`, keeping repeated member names, and lifts Python's limit of 4300 digits on integers. It reads a bundle's JWS header, manifest and catalog file as I-JSON, each number by its exact value from its digits, as the Go verifier does, since `Decimal` cannot read every exponent that JSON allows, and compares a manifest and a catalog file with the canonical JSON it writes of them. It converts hosts to A-labels with the `idna` package's `uts46_remap`, without the STD3 rules, then Punycode, and checks joiners and Bidi itself, since `uts46_remap` does not; `idna.encode` applies IDNA 2008, which refuses underscores. The `idna` package's tables are of a later version of Unicode than the standard library's `unicodedata`, so it refuses a host with a code point that `unicodedata` does not know, and reads each host with one version. Its standard library cannot read Unicode's White_Space property, so it lists the property's 25 characters. It decides the cases of `catalog-check.json`, `exposure.json` and `usage-rules.json` in the order of section 6.6, as the Go profile's `Decide` does. It writes and checks usage rules as the Go profile does, and compares statements once parsed as the canonical JSON of cedarpy's JSON form, since Python reads `1` and `true` as equal.

## Changing the vectors

- `combination.json`, `fail-closed.json`, `hashed-arguments.json`, `tooling.json`, `arguments.json`, `catalog-check.json`, `exposure.json` and `usage-rules.json` are edited by hand. Both implementations must still pass. The statements of `usage-rules.json`'s generator cases, and the `tool.expose` statement of `exposure.json`'s usage rule, are text that the generator writes, which both stacks compare exactly.
- The bundle vectors are generated, because their signatures must match their bytes: change `bundle_vectors_test.go`, then run `go test ./test/conformance -run TestBundleVectorsAreCurrent -update`.
- The manifest vectors are generated from the examples of `api/manifest` and the documents of the reader's tests, so that they follow both: after either changes, run `go test ./test/conformance/manifest -run TestManifestVectorsAreCurrent -update`.
- Vectors are part of the contract: changing their meaning needs an RFC.
