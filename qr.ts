import { detectAndDecodeQR, encodeQR } from "@sythos/js_barcode_universal/qr";
import { binarize, LuminanceSource } from "@sythos/js_barcode_universal/image";
import { toPNG, toPNGDataURI } from "@sythos/js_barcode_universal/render/png";

export interface RgbaImage {
  data: Uint8Array | Uint8ClampedArray;
  width: number;
  height: number;
}

export interface QrPng {
  bytes: Uint8Array;
  dataUrl: string;
  width: number;
  height: number;
}

export const qrEcc = "Q";
export const qrScale = 5;
export const qrMargin = 4;
export const maxImageBytes = 16 * 1024 * 1024;
export const maxImagePixels = 16 * 1024 * 1024;
export const maxImageDimension = 8192;

const pngSignature = new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10]);
const renderOptions = {
  scale: qrScale,
  margin: qrMargin,
  dark: "#000000",
  light: "#ffffff",
};

export function isPng(bytes: Uint8Array): boolean {
  if (bytes.length < pngSignature.length) return false;
  return pngSignature.every((value, index) => bytes[index] === value);
}

export function validateRgbaImage(image: RgbaImage): void {
  const { width, height, data } = image;
  validateImageDimensions(width, height);
  if (data.length !== width * height * 4) {
    throw new Error("Image does not contain complete RGBA pixels");
  }
}

export function validateImageDimensions(width: number, height: number): void {
  if (
    !Number.isSafeInteger(width) || !Number.isSafeInteger(height) ||
    width < 1 || height < 1 || width > maxImageDimension ||
    height > maxImageDimension || width * height > maxImagePixels
  ) {
    throw new Error("Image dimensions exceed the supported raster limit");
  }
}

function bytesToLatin1(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => String.fromCharCode(byte)).join("");
}

function latin1ToBytes(text: string): Uint8Array {
  return Uint8Array.from(text, (character, index) => {
    const value = character.codePointAt(0);
    if (value === undefined || value > 255) {
      throw new Error(
        `QR payload is not ISO-8859-1 binary data at character ${index}`,
      );
    }
    return value;
  });
}

export function qrMatrix(bytes: Uint8Array) {
  if (!bytes.length) throw new Error("Cannot encode an empty COSE_MB message");
  try {
    return encodeQR(bytesToLatin1(bytes), {
      ecc: qrEcc,
      charset: "iso-8859-1",
      kanji: false,
    });
  } catch (error) {
    if (
      error instanceof Error &&
      (error.message.includes("too long") ||
        error.message.includes("does not fit") ||
        error.message.includes("exceed"))
    ) {
      throw new Error(
        `COSE_MB payload (${bytes.length} bytes) does not fit a single version-40 QR image at error correction level Q (25%); QR image fragmentation is not implemented`,
        { cause: error },
      );
    }
    throw error;
  }
}

export function qrImageData(bytes: Uint8Array): RgbaImage {
  const matrix = qrMatrix(bytes);
  const width = (matrix.width + qrMargin * 2) * qrScale;
  const height = (matrix.height + qrMargin * 2) * qrScale;
  const data = new Uint8ClampedArray(width * height * 4);
  data.fill(255);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const moduleX = Math.floor(x / qrScale) - qrMargin;
      const moduleY = Math.floor(y / qrScale) - qrMargin;
      if (
        moduleX >= 0 && moduleX < matrix.width &&
        moduleY >= 0 && moduleY < matrix.height && matrix.get(moduleX, moduleY)
      ) {
        const offset = (y * width + x) * 4;
        data[offset] = 0;
        data[offset + 1] = 0;
        data[offset + 2] = 0;
      }
    }
  }
  const image = { data, width, height };
  validateRgbaImage(image);
  return image;
}

export async function encodeQrPng(bytes: Uint8Array): Promise<QrPng> {
  const matrix = qrMatrix(bytes);
  const image = {
    width: (matrix.width + qrMargin * 2) * qrScale,
    height: (matrix.height + qrMargin * 2) * qrScale,
  };
  if (
    image.width * image.height > maxImagePixels ||
    image.width > maxImageDimension || image.height > maxImageDimension
  ) throw new Error("Encoded QR image exceeds the raster limit");
  const encoded = await toPNG(matrix, renderOptions);
  if (encoded.length > maxImageBytes) {
    throw new Error("Encoded PNG exceeds the supported image-size limit");
  }
  return {
    bytes: encoded,
    dataUrl: await toPNGDataURI(matrix, renderOptions),
    width: image.width,
    height: image.height,
  };
}

interface Point {
  x: number;
  y: number;
}

type QrResult = {
  text: string;
  corners: Point[];
  bytes?: Uint8Array;
};

function maskResult(image: RgbaImage, corners: Point[]): void {
  const xs = corners.map((point) => point.x);
  const ys = corners.map((point) => point.y);
  const padding = Math.max(
    2,
    Math.ceil(Math.min(image.width, image.height) / 100),
  );
  const left = Math.max(0, Math.floor(Math.min(...xs)) - padding);
  const top = Math.max(0, Math.floor(Math.min(...ys)) - padding);
  const right = Math.min(image.width - 1, Math.ceil(Math.max(...xs)) + padding);
  const bottom = Math.min(
    image.height - 1,
    Math.ceil(Math.max(...ys)) + padding,
  );
  for (let y = top; y <= bottom; y++) {
    for (let x = left; x <= right; x++) {
      const offset = (y * image.width + x) * 4;
      image.data[offset] = 255;
      image.data[offset + 1] = 255;
      image.data[offset + 2] = 255;
      image.data[offset + 3] = 255;
    }
  }
}

export function decodeQrImage(image: RgbaImage): Uint8Array {
  validateRgbaImage(image);
  const working: RgbaImage = {
    data: new Uint8ClampedArray(image.data),
    width: image.width,
    height: image.height,
  };
  const detect = (candidate: RgbaImage): QrResult[] => {
    const source = LuminanceSource.fromImageData(candidate);
    for (const luminance of [source, source.invert()]) {
      for (const mode of ["auto", "global"] as const) {
        try {
          const results = detectAndDecodeQR(binarize(luminance, mode));
          if (results.length) {
            return results.map((result) => ({
              ...result,
              bytes: latin1ToBytes(result.text),
            }));
          }
        } catch {
          // No validated QR candidate in this thresholding pass.
        }
      }
    }
    return [];
  };
  const first = detect(working);
  if (!first.length) throw new Error("No QR code found in image");
  if (first.length > 1) throw new Error("Image contains multiple QR codes");
  const [result] = first;
  if (!result.bytes) throw new Error("QR code does not contain binary data");
  if (result.corners.length) {
    maskResult(working, result.corners);
    if (detect(working).length) {
      throw new Error("Image contains multiple QR codes");
    }
  }
  return new Uint8Array(result.bytes);
}
