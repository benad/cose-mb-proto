# Encoded Message to Image

Document version ID: 20261203

This defines a process to encode a `COSE_MB` object into an image.

Encode the binary CBOR message into a QR image. Users are free to place the QR code as part of a bigger picture, as long as the code remains clear to scan back and its four-module quiet zone is intact.

The prototype maps the exact `COSE_MB` CBOR bytes one-to-one through ISO-8859-1 characters, allowing the QR encoder's numeric, alphanumeric, and byte modes without UTF-8 expansion. Decoding converts the ISO-8859-1 characters back to the original bytes, so arbitrary binary values are preserved. The encoder uses QR error-correction level Q (approximately 25%), integer module scaling, and a four-module quiet zone. It emits PNG and supports decoding PNG in the CLI; the web page can decode image formats supported by the browser. One image must contain one complete `COSE_MB` object. C1 subjects, CRC32 fields, fragment headers, and base64 encoding are not inserted into the image transport.

QR supports versions 1 through 40. At error-correction level Q, the nominal byte-mode ceiling of a version-40 symbol is 1,663 bytes before accounting for mode and ECI overhead. Actual acceptance is determined for the exact payload by the encoder, including segmentation into QR modes and all COSE, CBOR, signature, encryption, compression, and reply metadata. The prototype rejects a `COSE_MB` object that does not fit a single version-40 Q symbol; it does not silently truncate or split it.

For a larger message, use [C1 text](Encoded%20Message%20to%20Text.md) fragments today. A future transport change may define assembly from separate QR images or from a grid of QR codes in one larger image. That fragmentation format is intentionally not implied by the current document.

References:

- ISO/IEC 18004:2024
- [Wikipedia: QR code](https://en.wikipedia.org/wiki/QR_code)
