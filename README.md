# asn1

Pure-Lin, zero-dependency strict ASN.1 DER/PEM codec built around a Flat-Arena TLV representation (`NodeId = I32`), with a built-in OID registry (RSA, ECDSA, Ed25519, **SM2/SM3/SM4**, **ML-KEM**, **ML-DSA**) and Sans-IO X.509 v3 certificate / PKCS#10 CSR support.

- Requires **Lin `>=0.20.2`** ([`github.com/linlang-dev/lin`](https://github.com/linlang-dev/lin))
- Zero external dependencies, zero `unsafe`, zero FFI (pure Lin)
- Strict DER canonicality enforcement (RFC/ITU-T X.690) with hard pre-allocation budgets (`Asn1Limits`)

## Installation

Add `asn1` to `lin.toml`:

```toml
[dependencies]
"lin-community/asn1" = ">=0.1.0"
```

## Quick Start

```lin
import asn1

let encoded = asn1.EncodeSequence(asn1.EncodeI64(42).AsSlice())
match asn1.ParseDer(encoded.AsSlice()) {
	.Ok(doc) => {
		match doc.ChildAt(doc.Root(), 0) {
			.Some(child) => {
				let _ = doc.DecodeI64(child)
			}
			.None => {}
		}
	}
	.Err(e) => panic(e.ToString())
}

// PEM armor round-trip (supports LF and CRLF)
let pem = asn1.EncodePem("CERTIFICATE", encoded.AsSlice())
let _ = asn1.DecodePem(pem, "CERTIFICATE")

// OID encoding/decoding (SM2, SM3, SM4, ML-KEM, ML-DSA, RSA, ECDSA, Ed25519)
let _ = asn1.EncodeOid(asn1.OID_SM2_WITH_SM3)
```

### Building a PKCS#10 CSR (Sans-IO Signer Callback)

```lin
let sans: List[String] = ["api.example.com", "10.0.0.5"]
let csrDer = asn1.BuildCsrDer(
	"api.example.com",
	spkiDer.AsSlice(),
	asn1.OID_SM2_WITH_SM3,
	sans,
	(tbs: Slice[U8]) => mySigner.Sign(tbs)
)
```

### Parsing an X.509 v3 Certificate Summary

```lin
match asn1.ParseX509Summary(certDer.AsSlice()) {
	.Ok(summary) => {
		let _ = summary.subjectCn
		let _ = summary.issuerCn
		let _ = summary.sigAlgOid
		let _ = summary.notBeforeSec
		let _ = summary.notAfterSec
		let _ = summary.publicKeyCurveOid
		let _ = summary.sanDns
		let _ = summary.sanIps
		let _ = summary.keyUsageBits
		let _ = summary.isCa
	}
	.Err(e) => panic(e.ToString())
}
```

## API Overview

| Module | Key Exports |
| --- | --- |
| `errors.lin` | `Asn1ErrorKind` (`InvalidDer`, `NonCanonical`, `TrailingBytes`, `InvalidPem`, `InvalidOid`, `LimitExceeded`), `Asn1Error` |
| `types.lin` | `NodeId` (`I32`), `INVALID_NODE`, `Asn1Limits`, `DerNode`, `DerDoc`, `PemBlock`, `X509Summary` (`subjectCn`, `issuerCn`, `notBeforeSec`, `notAfterSec`, `keyUsageBits`, `sanDns`, `sanIps`, `sigAlgOid`, `spkiDer`, ...), `CsrSummary`, `KU_*` (`KU_DIGITAL_SIGNATURE`..`KU_CRL_SIGN`), `KEY_USAGE_*`, `TAG_*` |
| `der.lin` | `ParseDer(data: Slice[U8]) -> DerDoc ! Asn1Error`, `ParseDerWithLimits(data, limits)`, `DerBitString`, `DerDoc` accessors (`Encode`, `EncodeNode`, `Content`, `FullBytes`, `Children`, `ChildAt`, `IsContext`, `IsSequence`, `DecodeBool`, `DecodeI64`, `DecodeIntegerBytes`, `DecodeBitString`, `DecodeOctetString`, `DecodeNull`, `DecodeOid`, `DecodeString`, `DecodeTime`) |
| `der_encode.lin` | `AppendDerLength`, `EncodeTlv`, `EncodeSequence`, `EncodeSet`, `EncodeContext`, `EncodeBool`, `EncodeNull`, `EncodeSignedIntegerBytes`, `EncodeUnsignedIntegerBytes`, `EncodeI64`, `EncodeBitString`, `EncodeOctetString`, `EncodeUtf8String`, `EncodePrintableString`, `EncodeIa5String`, `EncodeUtcTime`, `EncodeGeneralizedTime` |
| `pem.lin` | `DecodePem(text: String, expectedLabel: String) -> PemBlock ! Asn1Error`, `DecodePemWithLimits`, `DecodeAllPem`, `DecodeAllPemWithLimits`, `EncodePem(label: String, der: Slice[U8]) -> String` |
| `oid.lin` | `EncodeOid`, `EncodeOidTlv`, `DecodeOid`, `ValidateOidContent`, `OidName`, `OidUsesNullParams`, `OID_*` constants (RSA, ECDSA, Ed25519, X25519, SM2/SM3/SM4, ML-KEM-512/768/1024, ML-DSA-44/65/87, SHA-2, X.509 DN & extensions) |
| `x509.lin` | `ParseX509Summary(der: Slice[U8]) -> X509Summary ! Asn1Error`, `ParseX509SummaryWithLimits`, `ParseCertificateChainPem`, `BuildSelfSignedCertDer` |
| `csr.lin` | `BuildCsrDer(subjectCn, spkiDer, sigAlgOid, sans, signFn) -> List[U8] ! Asn1Error`, `ParseCsrSummary`, `ParseCsrSummaryWithLimits` |

## Security & Strictness Guarantees

- **Strict DER canonicality**: rejects indefinite length (`0x80`), reserved length (`0xFF`), non-minimal long-form lengths, redundant leading zeros in lengths/integers/OID subidentifiers/high tags, non-canonical booleans (`!= 0x00 && != 0xFF`), non-zero unused padding bits in `BIT STRING`, constructed primitive strings/octet/bit strings, non-empty `NULL`, and trailing bytes after the root TLV.
- **Pre-allocation budgets**: `Asn1Limits` enforces `maxBytes` (`1 MiB`), `maxDepth` (`64`), and `maxNodes` (`65,536`) before descending or allocating.
- **Iterative parser**: uses an explicit heap frame stack (`ParseFrame`) rather than OS call-stack recursion.
- **Strict PEM parsing**: rejects NUL bytes, mismatched or malformed boundary lines, blank/non-base64 lines, and non-zero RFC 4648 padding bits; supports both LF and CRLF line endings.

## Performance Baselines

Measured with isolated `lin bench 0.20.2` (`aarch64-macos`, `samples=5, warmup=50ms, time=200ms`):

| Benchmark | Median | +/- | Mean | Throughput | B/op | allocs/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `BenchParseCertDer` | 251.2 us | 10.5% | 267.8 us | 1.4 MB/s | 16.1 KB | 183 |
| `BenchBuildCsrDer` | 186.4 us | 14.5% | 183.9 us | - | 6.8 KB | 100 |
| `BenchPemDecode` | 72.3 us | 19.6% | 76.5 us | 7.4 MB/s | 2.2 KB | 16 |
| `BenchOidEncodeDecode` | 24.2 us | 25.7% | 26.8 us | - | 921 B | 26 |

Reproduce locally:

```bash
lin bench . --samples 5 --time 200ms
```

## Verification

```bash
lin fmt --check .
lin check --deny-warnings .
lin test --no-cache -v .
lin test --no-cache --race -v .
```

## Known Limitations

- Strict DER only: does not accept non-canonical legacy BER encodings (such as indefinite-length encodings or constructed `OCTET STRING`/`BIT STRING`).
- Does not include CMS/PKCS#7, PKCS#12, or CRL/OCSP codecs.
- `EncodeOid` / `DecodeOid` support OID arcs fitting within `U64` (arcs overflowing `U64` return `.InvalidOid`).
- `BMPString` decoding covers UCS-2 code points (1–3 byte UTF-8) without UTF-16 surrogate pair decoding.
- `BuildSelfSignedCertDer` / `BuildCsrDer` do not perform cryptographic signing internally; callers inject `signFn`.
- In `TestConcurrentParseRace`, a `Channel[I64].New(4)` token gate (capacity equal to worker count, non-serializing) is used to work around the Lin `0.20.2` `--race` heap-reuse false positive (`#ISSUE-061`).

## License

Apache-2.0
