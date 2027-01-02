# asn1

[English](README.md) | 简体中文

纯 Lin、零依赖的严格 ASN.1 DER/PEM 编解码器，采用扁平 Arena TLV（`NodeId = I32`）存储，内置常用 OID 注册表（RSA、ECDSA、Ed25519、**SM2/SM3/SM4**、**ML-KEM**、**ML-DSA**），并提供 Sans-IO 的 X.509 v3 证书摘要解析与 PKCS#10 CSR 构建能力。

- 最低要求：**Lin `>=0.22.0`**（[`github.com/linlang-dev/lin`](https://github.com/linlang-dev/lin)）
- 零外部依赖、零 `unsafe`、零 FFI（纯 Lin）
- 严格遵守 DER 规范性（X.690），并提供分配前硬预算（`Asn1Limits`）

## 安装

在 `lin.toml` 中添加依赖：

```toml
[dependencies]
"lin-community/asn1" = ">=0.1.7"
```

## 快速上手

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

// PEM 装甲往返（同时兼容 LF 与 CRLF）
let pem = asn1.EncodePem("CERTIFICATE", encoded.AsSlice())
let _ = asn1.DecodePem(pem, "CERTIFICATE")

// OID 编解码（含 SM2、SM3、SM4、ML-KEM、ML-DSA、RSA、ECDSA、Ed25519）
let _ = asn1.EncodeOid(asn1.OID_SM2_WITH_SM3)
```

### 构建 PKCS#10 CSR（注入签名回调，Sans-IO）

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

### 解析 X.509 v3 证书摘要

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

## API 概览

| 模块 | 主要导出 |
| --- | --- |
| `errors.lin` | `Asn1ErrorKind`（`InvalidDer`、`NonCanonical`、`TrailingBytes`、`InvalidPem`、`InvalidOid`、`LimitExceeded`）、`Asn1Error` |
| `types.lin` | `NodeId`（`I32`）、`INVALID_NODE`、`Asn1Limits`、`DerNode`、`DerDoc`、`PemBlock`、`X509Summary`（`subjectCn`、`issuerCn`、`notBeforeSec`、`notAfterSec`、`keyUsageBits`、`sanDns`、`sanIps`、`sigAlgOid`、`spkiDer` 等）、`CsrSummary`、`KU_*`（`KU_DIGITAL_SIGNATURE`..`KU_CRL_SIGN`）、`KEY_USAGE_*`、`TAG_*` |
| `der.lin` | `ParseDer(data: Slice[U8]) -> DerDoc ! Asn1Error`、`ParseDerWithLimits(data, limits)`、`ValidateDerSlice(data, limits)`、`DerBitString` |
| `der_doc.lin` | `DerDoc` 方法（`Encode`、`EncodeNode`、`Content`、`FullBytes`、`Children`、`ChildAt`、`FirstChild`、`NextSibling`、`ChildCount`、`IntegerSlice`、`OctetStringSlice`、`IsContext`、`IsSequence`、`DecodeBool`、`DecodeI64`、`DecodeIntegerBytes`、`DecodeBitString`、`DecodeOctetString`、`DecodeNull`、`DecodeOid`、`DecodeString`、`DecodeTime`） |
| `der_encode.lin` | `AppendDerLength`、`AppendTlvInto`、`EncodeTlv`、`EncodeSequence`、`EncodeSet`、`EncodeContext`、`EncodeBool`、`EncodeNull`、`EncodeSignedIntegerBytes`、`EncodeUnsignedIntegerBytes`、`EncodeI64`、`EncodeBitString`、`EncodeOctetString`、`EncodeUtf8String`、`EncodePrintableString`、`EncodeIa5String`、`EncodeUtcTime`、`EncodeGeneralizedTime` |
| `der_builder.lin` | `DerBuilder`、`Pkcs8PrivateKeyInfo`、`EncodePkcs8PrivateKeyDer`、`ParsePkcs8PrivateKeyDer`、`ParsePkcs8PrivateKeyDerWithLimits` |
| `pem.lin` | `DecodePem(text: String, expectedLabel: String) -> PemBlock ! Asn1Error`、`DecodePemWithLimits`、`DecodePemInto`、`DecodeAllPem`、`DecodeAllPemWithLimits`、`EncodePem(label: String, der: Slice[U8]) -> String` |
| `oid.lin` | `EncodeOid`、`EncodeOidInto`、`EncodeOidTlv`、`DecodeOid`、`DecodeOidInto`、`ValidateOidContent`、`OidName`、`OidUsesNullParams`、`OID_*` 常量（RSA、ECDSA、Ed25519、X25519、SM2/SM3/SM4、ML-KEM-512/768/1024、ML-DSA-44/65/87、SHA-2、X.509 DN 与扩展） |
| `x509.lin` | `ParseX509Summary(der: Slice[U8]) -> X509Summary ! Asn1Error`、`ParseX509SummaryWithLimits`、`ParseCertificateChainPem`、`BuildSelfSignedCertDer` |
| `csr.lin` | `BuildCsrDer(subjectCn, spkiDer, sigAlgOid, sans, signFn) -> List[U8] ! Asn1Error`、`ParseCsrSummary`、`ParseCsrSummaryWithLimits` |

## 安全与严格性保证

- **严格 DER 规范性**：拒收不定长（`0x80`）、保留长度（`0xFF`）、非最短长格式长度、长度/整数/OID 子标识符/高标签号冗余前导零、非规范布尔值（非 `0x00`/`0xFF`）、`BIT STRING` 非零填充位、构造型原始字符串/八位串/位串、非空 `NULL` 以及根元素后的尾随字节。
- **分配前硬预算**：`Asn1Limits` 在分配与下钻前强制校验 `maxBytes`（`1 MiB`）、`maxDepth`（`64`）与 `maxNodes`（`65,536`）。
- **显式迭代解析栈**：使用堆上 `ParseFrame` 栈替代系统调用栈递归，防止深嵌套触发栈溢出。
- **严格 PEM 解析**：拒收 NUL 字节、不匹配或畸形边界行、空行/非 Base64 字符行以及 RFC 4648 非零填充位；同时支持 LF 与 CRLF 换行。

## 性能基准

在 `Lin 0.22.0`（`aarch64-macos`，`--opt speed --time 100ms --samples 3`，零 `unsafe` 纯 Lin）下实测：

| 基准测试 | `0.1.7` 中位数 | 吞吐量 | B/op | allocs/op |
| --- | ---: | ---: | ---: | ---: |
| `BenchParseCertDer` | **10.3 us** (`-7.6%`) | 34.8 MB/s | 5.8 KB | 27 |
| `BenchBuildCsrDer` | **3.4 us** | - | 688 B | 5 |
| `BenchPemDecode` | **4.4 us** | 122.9 MB/s | 483 B | 2 |
| `BenchOidEncodeDecode` | **552.9 ns** | - | 65 B | 2 |
| `BenchPemDecodeInto` | **3.8 us** (`-14.7%`) | 140.6 MB/s | **0 B** | **0** |
| `BenchOidEncodeDecodeInto` | **517.1 ns** (`-9.0%`) | - | **0 B** | **0** |
| `BenchValidateDerSlice` | **1.3 us** (`-2.4%`) | 284.6 MB/s | **0 B** | **0** |

本地复现：

```bash
lin bench --opt speed --time 100ms --samples 3 .
```

## 验证命令

```bash
lin fmt --check .
lin check --deny-warnings --include-tests .
lin test --no-cache -v .
lin test --no-cache --opt speed -v .
lin test --no-cache --race -v .
```

## Known Limitations

- 仅支持严格 DER，不兼容非规范的遗留 BER 编码（如不定长编码、构造型 `OCTET STRING`/`BIT STRING`）。
- 不包含 CMS/PKCS#7、PKCS#12 及 CRL/OCSP 编解码。
- `EncodeOid` / `DecodeOid` 支持可放入 `U64` 的弧值（超出 `U64` 时返回 `.InvalidOid`）。
- `BMPString` 解码覆盖 UCS-2 码点（1–3 字节 UTF-8），暂不包含 UTF-16 代理对解码。
- `BuildSelfSignedCertDer` / `BuildCsrDer` 不内置私钥签名实现，由调用方注入 `signFn` 回调。

## 许可证

Apache-2.0
