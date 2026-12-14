// Injected by the bundler wherever the SDK's log package refers to the Node global `Buffer`: the `buffer` package
// (6.0.3), plus the one encoding Node has and it lacks, "base64url" (RFC 4648 §5), which the log package uses to read
// stream-bundle signatures.
import { Buffer } from "buffer";

const toBase64 = text => {
  const standard = String(text).replace(/-/g, "+").replace(/_/g, "/");
  return standard + "=".repeat((4 - (standard.length % 4)) % 4);
};

const from = Buffer.from;
Buffer.from = function fromWithBase64url(value, encodingOrOffset, length) {
  if (typeof value === "string" && typeof encodingOrOffset === "string" && encodingOrOffset.toLowerCase() === "base64url") {
    if (/[^A-Za-z0-9_-]/.test(value.replace(/=+$/, ""))) return from.call(Buffer, "", "utf8").subarray(0, 0);
    return from.call(Buffer, toBase64(value), "base64");
  }
  return from.call(Buffer, value, encodingOrOffset, length);
};

const toString = Buffer.prototype.toString;
Buffer.prototype.toString = function toStringWithBase64url(encoding, start, end) {
  if (typeof encoding === "string" && encoding.toLowerCase() === "base64url") {
    return toString.call(this, "base64", start, end).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  return toString.call(this, encoding, start, end);
};

const byteLength = Buffer.byteLength;
Buffer.byteLength = function byteLengthWithBase64url(value, encoding) {
  if (typeof value === "string" && typeof encoding === "string" && encoding.toLowerCase() === "base64url") {
    return Buffer.from(value, "base64url").length;
  }
  return byteLength.call(Buffer, value, encoding);
};

export { Buffer };
