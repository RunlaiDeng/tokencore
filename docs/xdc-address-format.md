# XDC public address formatting

`org.consenlabs.tokencore.wallet.address.XdcAddress` is an opt-in Java 8
offline codec for public addresses in a caller-selected XDC context.
The [XDC API address-format example](https://docs.xdc.network/api/#address-format)
shows that changing the prefix does not change the underlying 20 bytes:

```java
String evm = XdcAddress.toEvm("xdc71C7656EC7ab88b098defB751B7401B5f6d8976F");
// 0x71C7656EC7ab88b098defB751B7401B5f6d8976F
String xdc = XdcAddress.toXdc(evm);
// xdc71C7656EC7ab88b098defB751B7401B5f6d8976F
```

Input uses the explicit lowercase `xdc` or `0x` prefix followed by exactly
40 ASCII hexadecimal characters. The converter rejects unprefixed input,
whitespace and malformed bytes. Text conversion preserves the body case;
it neither verifies nor repairs any address checksum. `decode` returns
the same 20 bytes from either form. `encodeXdc` and `encodeEvm` take exactly
20 bytes and emit lowercase hexadecimal, without a checksum.

This distinguishes representations, not networks. The caller independently
supplies the chain and any required address-verification policy. The codec
does not query a node or imply that an address exists. Generic EVM
validation, signing, routes and online support are unchanged.
