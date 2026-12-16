// A bare JavaScriptCore or Jint context has no TextEncoder.
if (typeof globalThis.TextEncoder === "undefined") {
  globalThis.TextEncoder = class TextEncoder {
    encode(text = "") {
      const escaped = unescape(encodeURIComponent(String(text)));
      const out = new Uint8Array(escaped.length);
      for (let i = 0; i < escaped.length; i++) out[i] = escaped.charCodeAt(i);
      return out;
    }
  };
}
if (typeof globalThis.TextDecoder === "undefined") {
  globalThis.TextDecoder = class TextDecoder {
    decode(bytes) {
      let s = "";
      for (const b of bytes) s += String.fromCharCode(b);
      return decodeURIComponent(escape(s));
    }
  };
}
