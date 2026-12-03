import assert from "node:assert/strict";
import { decodeQR } from "@sythos/js_barcode_universal/qr";
import {
  decodeQrImage,
  encodeQrPng,
  qrImageData,
  qrMatrix,
  type RgbaImage,
} from "./qr.ts";
import { decodeQrPng } from "./qr_png.ts";
import { encodeCbor } from "./cose.ts";
import { decodeProfileBytes, encodeProfileBytes } from "./message.ts";

function latin1Bytes(text: string): Uint8Array {
  return Uint8Array.from(text, (character) => {
    const value = character.codePointAt(0);
    if (value === undefined || value > 255) {
      throw new Error(`Decoded QR character is outside ISO-8859-1: ${value}`);
    }
    return value;
  });
}

function joinImages(left: RgbaImage, right: RgbaImage): RgbaImage {
  const gap = 40;
  const width = left.width + gap + right.width;
  const height = Math.max(left.height, right.height);
  const data = new Uint8ClampedArray(width * height * 4);
  data.fill(255);
  for (
    const [image, offsetX] of [
      [left, 0],
      [right, left.width + gap],
    ] as const
  ) {
    for (let y = 0; y < image.height; y++) {
      const source = y * image.width * 4;
      const target = (y * width + offsetX) * 4;
      data.set(image.data.subarray(source, source + image.width * 4), target);
    }
  }
  return { data, width, height };
}

function invert(image: RgbaImage): RgbaImage {
  const data = new Uint8ClampedArray(image.data);
  for (let offset = 0; offset < data.length; offset += 4) {
    data[offset] = 255 - data[offset];
    data[offset + 1] = 255 - data[offset + 1];
    data[offset + 2] = 255 - data[offset + 2];
  }
  return { data, width: image.width, height: image.height };
}

Deno.test("QR preserves exact arbitrary COSE_MB bytes", async () => {
  const object = Uint8Array.from({ length: 768 }, (_, index) => index % 256);
  const wrapper = await encodeCbor(
    new Map<number, unknown>([[0, object], [1, 77]]),
  );
  const decoded = decodeQR(qrMatrix(wrapper), { charset: "iso-8859-1" });
  assert.deepEqual(latin1Bytes(decoded.text), wrapper);
  const image = qrImageData(wrapper);
  assert.deepEqual(decodeQrImage(image), wrapper);
  assert.deepEqual(decodeQrImage(invert(image)), wrapper);
  const png = await encodeQrPng(wrapper);
  assert.deepEqual(decodeQrPng(png.bytes), wrapper);
});

Deno.test("QR preserves deterministic 1,100-byte profile wrappers", async () => {
  for (const seed of [1, 10, 13, 30]) {
    let state = seed;
    const body = Uint8Array.from({ length: 1093 }, () => {
      state ^= state << 13;
      state ^= state >>> 17;
      state ^= state << 5;
      return state & 255;
    });
    const wrapper = await encodeProfileBytes(body, 2);
    const decoded = decodeQR(qrMatrix(wrapper), { charset: "iso-8859-1" });
    assert.deepEqual(latin1Bytes(decoded.text), wrapper, `seed ${seed} matrix`);
    assert.deepEqual(
      decodeQrImage(qrImageData(wrapper)),
      wrapper,
      `seed ${seed} image`,
    );
    const png = await encodeQrPng(wrapper);
    assert.deepEqual(
      decodeQrPng(png.bytes),
      wrapper,
      `seed ${seed} PNG`,
    );
  }
});

Deno.test("QR rejects absent, ambiguous, wrong-profile, and oversized data", async () => {
  const blank: RgbaImage = {
    data: new Uint8ClampedArray(64 * 64 * 4).fill(255),
    width: 64,
    height: 64,
  };
  assert.throws(() => decodeQrImage(blank), /No QR code/);
  const first = await encodeCbor(
    new Map<number, unknown>([[0, new Uint8Array([1])], [1, 1]]),
  );
  const second = await encodeCbor(
    new Map<number, unknown>([[0, new Uint8Array([2])], [1, 2]]),
  );
  assert.throws(
    () => decodeQrImage(joinImages(qrImageData(first), qrImageData(second))),
    /multiple QR codes/,
  );
  assert.throws(
    () => decodeProfileBytes(decodeQrImage(qrImageData(first)), 2),
    /profile ID 2/,
  );
  await assert.rejects(
    () => encodeQrPng(new Uint8Array(6000)),
    /does not fit.*fragmentation is not implemented/,
  );
});
